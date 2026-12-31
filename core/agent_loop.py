# SPDX-License-Identifier: MIT
"""Haris ONE v2.0 Open-Ended Autonomous ReAct & Self-Healing Agent Loop.

Unlike fixed-recipe scripts, `HarisAgentLoop` executes ANY arbitrary multi-step
goal using a real iterative Think -> Tool-Call -> Observe -> Self-Heal -> Finish
loop across a dynamic Tool Registry (Files, Web, Code, Sandbox Shell, Browser,
Desktop GUI, Android ADB, Memory, and Parallel Swarm).

Supports native pure-stdlib (`urllib.request`) adapters for:
  - Gemini (`GEMINI_API_KEY`)
  - OpenAI / OpenRouter / Groq / vLLM (`OPENAI_API_KEY`, `OPENAI_BASE_URL`)
  - Anthropic Claude (`ANTHROPIC_API_KEY`)
  - Ollama Local Free Models (`http://127.0.0.1:11434`)
  - Built-in Multi-Step Heuristic Planner ($0 offline fallback)

Every tool execution routes through `HarisOrchestrator` (Pre-Egress Redactor,
Cross-Step EgressGuard, Never-List, Ed25519 Receipts) and captures all
`RollbackHandle`s for 1-Click Full Task Undo.
"""
from __future__ import annotations

import ipaddress
import json
import os
import secrets
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from core.brain import CompositeRollbackHandle
from core.orchestrator import HarisOrchestrator
from core.capabilities import CapabilityAuthority
from core.proof_chain import ProofChain
from core.redactor import redact_payload
from core.taint_engine import InformationFlowGuard, SinkKind, TaintLabel, TaintedValue


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    parameters: dict[str, Any]
    handler: Callable[[dict[str, Any]], tuple[Any, Any | None]]  # returns (output, optional_rollback_handle)
    action_type: str = "read"


@dataclass
class LoopStepTrace:
    step_num: int
    thought: str
    tool_name: str
    tool_args: dict[str, Any]
    ok: bool
    verdict: str
    output: Any = None
    error: str | None = None
    elapsed_ms: float = 0.0
    receipt_sig: str | None = None


@dataclass
class AgentLoopResult:
    run_id: str
    goal: str
    provider: str
    status: str  # "completed" | "blocked" | "max_steps" | "error"
    final_answer: str
    steps: list[LoopStepTrace] = field(default_factory=list)
    reversible: bool = False
    elapsed_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "goal": self.goal,
            "provider": self.provider,
            "status": self.status,
            "final_answer": self.final_answer,
            "reversible": self.reversible,
            "elapsed_ms": self.elapsed_ms,
            "steps": [
                {
                    "step_num": s.step_num,
                    "thought": s.thought,
                    "tool_name": s.tool_name,
                    "tool_args": s.tool_args,
                    "ok": s.ok,
                    "verdict": s.verdict,
                    "output": s.output,
                    "error": s.error,
                    "elapsed_ms": s.elapsed_ms,
                    "receipt_sig": s.receipt_sig,
                }
                for s in self.steps
            ],
        }


def _validate_llm_base_url(base: str) -> str:
    """Court fix (v2, re-applied v5): never send an API key to a
    private/metadata host or over plain http to a non-loopback host."""
    parsed = urllib.parse.urlsplit(base)
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise ValueError("llm_base_url_missing_host")
    is_loopback = host in ("localhost",) or host.endswith(".localhost")
    try:
        ip = ipaddress.ip_address(host)
        is_loopback = is_loopback or ip.is_loopback
        if not ip.is_loopback and (
            ip.is_private or ip.is_link_local or ip.is_reserved or ip.is_unspecified
        ):
            raise ValueError(f"llm_base_url_private_host_blocked:{host}")
    except ValueError as exc:
        if "llm_base_url" in str(exc):
            raise
    if host.endswith((".local", ".internal")):
        raise ValueError(f"llm_base_url_private_host_blocked:{host}")
    if parsed.scheme != "https" and not is_loopback:
        raise ValueError("llm_base_url_requires_https")
    return base.rstrip("/")


class LLMDriver:
    """Pure-stdlib multi-provider JSON ReAct driver (Gemini / OpenAI / Anthropic / Ollama / Mock)."""

    def __init__(
        self,
        provider: str = "auto",
        *,
        model: str | None = None,
        api_key: str | None = None,
        base_url: str | None = None,
        timeout: float = 30.0,
        custom_decider: Callable[[str, list[dict[str, Any]], list[dict[str, Any]]], dict[str, Any]] | None = None,
    ):
        self.provider = self._resolve_provider(provider)
        self.model = model
        self.api_key = api_key
        self.base_url = base_url
        self.timeout = timeout
        self._custom_decider = custom_decider

    def _resolve_provider(self, provider: str) -> str:
        if provider != "auto":
            return provider
        if os.environ.get("GEMINI_API_KEY"):
            return "gemini"
        if os.environ.get("OPENAI_API_KEY"):
            return "openai"
        if os.environ.get("ANTHROPIC_API_KEY"):
            return "anthropic"
        return "offline"

    def _build_system_prompt(self, tools: list[dict[str, Any]]) -> str:
        tool_list = "\n".join(f"- {t['name']}: {t['description']} | params={json.dumps(t['parameters'])}" for t in tools)
        return (
            "You are Haris ONE v2.0, an autonomous personal OS agent.\n"
            "Available tools:\n"
            f"{tool_list}\n\n"
            "Respond ONLY with strict JSON:\n"
            '{"thought": "brief reasoning", "action": "tool_name" | "FINISH", "args": {...}, "final_answer": "..."}\n'
            "If a tool call fails, self-heal by adjusting parameters or trying another tool."
        )

    def decide_next(
        self,
        goal: str,
        tools: list[dict[str, Any]],
        history: list[dict[str, Any]],
    ) -> dict[str, Any]:
        if self._custom_decider is not None:
            return self._custom_decider(goal, tools, history)

        sys_prompt = self._build_system_prompt(tools)
        user_msg = json.dumps({"goal": goal, "observations": history[-8:]}, ensure_ascii=False)

        if self.provider == "gemini":
            key = self.api_key or os.environ.get("GEMINI_API_KEY", "")
            mdl = self.model or os.environ.get("HARIS_GEMINI_MODEL", "gemini-2.5-flash")
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{mdl}:generateContent"
            body = json.dumps({
                "systemInstruction": {"parts": [{"text": sys_prompt}]},
                "contents": [{"parts": [{"text": user_msg}]}],
                "generationConfig": {"responseMimeType": "application/json", "temperature": 0.1},
            }).encode("utf-8")
            req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json", "x-goog-api-key": key}, method="POST")
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return json.loads(data["candidates"][0]["content"]["parts"][0]["text"])

        if self.provider == "openai":
            key = self.api_key or os.environ.get("OPENAI_API_KEY", "")
            base = _validate_llm_base_url(self.base_url or os.environ.get("OPENAI_BASE_URL") or "https://api.openai.com/v1")
            mdl = self.model or os.environ.get("HARIS_OPENAI_MODEL", "gpt-4o-mini")
            body = json.dumps({
                "model": mdl,
                "messages": [{"role": "system", "content": sys_prompt}, {"role": "user", "content": user_msg}],
                "response_format": {"type": "json_object"},
                "temperature": 0.1,
            }).encode("utf-8")
            req = urllib.request.Request(f"{base}/chat/completions", data=body, headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"}, method="POST")
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return json.loads(data["choices"][0]["message"]["content"])

        if self.provider == "anthropic":
            key = self.api_key or os.environ.get("ANTHROPIC_API_KEY", "")
            mdl = self.model or os.environ.get("HARIS_ANTHROPIC_MODEL", "claude-3-5-sonnet-latest")
            body = json.dumps({
                "model": mdl,
                "max_tokens": 1024,
                "system": sys_prompt,
                "messages": [{"role": "user", "content": user_msg}],
            }).encode("utf-8")
            req = urllib.request.Request(
                "https://api.anthropic.com/v1/messages",
                data=body,
                headers={"Content-Type": "application/json", "x-api-key": key, "anthropic-version": "2023-06-01"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return json.loads(data["content"][0]["text"])

        if self.provider == "ollama":
            base = _validate_llm_base_url(self.base_url or os.environ.get("HARIS_OLLAMA_URL") or "http://127.0.0.1:11434")
            mdl = self.model or os.environ.get("HARIS_OLLAMA_MODEL", "qwen2.5:7b")
            body = json.dumps({"model": mdl, "prompt": f"{sys_prompt}\n\n{user_msg}", "format": "json", "stream": False}).encode("utf-8")
            req = urllib.request.Request(f"{base}/api/generate", data=body, headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return json.loads(data.get("response", "{}"))

        # Offline multi-step heuristic fallback (chains available tools intelligently)
        return self._offline_heuristic(goal, tools, history)

    def _offline_heuristic(self, goal: str, tools: list[dict[str, Any]], history: list[dict[str, Any]]) -> dict[str, Any]:
        names = {t["name"] for t in tools}
        done_tools = {h["tool"] for h in history}
        g = goal.lower()
        if ("audit_repo" in names) and ("audit_repo" not in done_tools) and any(k in g for k in ("audit", "repo", "code", "todo", "scan", "summarize", "summary", "python", "workspace", "files", "مشروع", "كود", "لخص", "افحص")):
            return {"thought": "Inspect codebase first", "action": "audit_repo", "args": {"rel_dir": "."}}
        if ("find_duplicates" in names) and ("find_duplicates" not in done_tools) and any(k in g for k in ("dup", "duplicate", "مكرر")):
            return {"thought": "Scan for SHA-256 duplicates", "action": "find_duplicates", "args": {"rel_dir": "."}}
        if ("organize_folder" in names) and ("organize_folder" not in done_tools) and any(k in g for k in ("organize", "sort", "رتب", "نظم")):
            return {"thought": "Organize workspace folder", "action": "organize_folder", "args": {"rel_dir": ".", "dry_run": False}}
        if ("write_report" in names) and ("write_report" not in done_tools) and history and any(k in g for k in ("report", "save", "تقرير", "احفظ")):
            return {
                "thought": "Save consolidated report from collected observations",
                "action": "write_report",
                "args": {"rel_path": "haris_agent_report.md", "content": json.dumps(history, indent=2, ensure_ascii=False)},
            }
        return {
            "thought": "All required steps completed",
            "action": "FINISH",
            "final_answer": f"Completed {len(history)} step(s) for goal: {goal}",
        }


class HarisAgentLoop:
    """Open-ended ReAct + Self-Healing Autonomous Agent backed by HarisOrchestrator."""

    REQUESTER_ID = "haris_agent_loop"

    _UNTRUSTED_SOURCE_HINTS = ("web", "browser", "fetch", "http", "email", "clipboard", "scrape")
    _INTEGRITY_SINK_MAP = {
        "shell": SinkKind.SHELL_EXEC,
        "command": SinkKind.SHELL_EXEC,
        "exec": SinkKind.SHELL_EXEC,
        "run_command": SinkKind.SHELL_EXEC,
        "navigate": SinkKind.URL_NAVIGATE,
        "visit": SinkKind.URL_NAVIGATE,
        "compile_skill": SinkKind.SKILL_COMPILE,
    }

    def __init__(
        self,
        *,
        orchestrator: HarisOrchestrator | None = None,
        driver: LLMDriver | None = None,
        flow_guard: InformationFlowGuard | None = None,
        capability_authority: CapabilityAuthority | None = None,
        proof_chain: ProofChain | None = None,
        max_steps: int = 12,
        max_consecutive_errors: int = 3,
    ):
        self.orchestrator = orchestrator or HarisOrchestrator()
        self.driver = driver or LLMDriver("auto")
        self.flow_guard = flow_guard or InformationFlowGuard()
        self.capability_authority = capability_authority or CapabilityAuthority()
        self.proof_chain = proof_chain
        self.max_steps = max(1, min(max_steps, 30))
        self.max_consecutive_errors = max(1, max_consecutive_errors)
        self._tools: dict[str, ToolSpec] = {}
        self._undo_registry: dict[str, CompositeRollbackHandle] = {}

    def register_tool(self, spec: ToolSpec) -> None:
        self._tools[spec.name] = spec

    def list_tool_schemas(self) -> list[dict[str, Any]]:
        return [
            {"name": t.name, "description": t.description, "parameters": t.parameters}
            for t in self._tools.values()
        ]

    def run(
        self,
        goal: str,
        *,
        out_of_band_consent: Callable | None = None,
    ) -> AgentLoopResult:
        run_id = secrets.token_hex(8)
        t0 = time.perf_counter()
        schemas = self.list_tool_schemas()
        observations: list[dict[str, Any]] = []
        traces: list[LoopStepTrace] = []
        undo_handles: list[Any] = []
        consecutive_errors = 0
        session_taint: set[TaintLabel] = {TaintLabel.TRUSTED_USER}
        run_cap_tok = (
            self.capability_authority.mint(
                holder=run_id,
                allowed_tools=list(self._tools.keys()),
                max_uses=self.max_steps,
                ttl_sec=600.0,
            )
            if self._tools
            else None
        )

        for step_num in range(1, self.max_steps + 1):
            st0 = time.perf_counter()
            try:
                decision = self.driver.decide_next(goal, schemas, observations)
            except Exception as exc:
                elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
                return AgentLoopResult(run_id, goal, self.driver.provider, "error", f"Planner error: {exc}", traces, bool(undo_handles), elapsed)

            thought = str(decision.get("thought", ""))
            action_name = str(decision.get("action", "FINISH")).strip()
            args = decision.get("args") if isinstance(decision.get("args"), dict) else {}

            if action_name.upper() == "FINISH":
                if undo_handles:
                    self._undo_registry[run_id] = CompositeRollbackHandle(tx_id=run_id, handles=undo_handles)
                elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
                return AgentLoopResult(
                    run_id=run_id,
                    goal=goal,
                    provider=self.driver.provider,
                    status="completed",
                    final_answer=str(decision.get("final_answer", "Task completed.")),
                    steps=traces,
                    reversible=bool(undo_handles),
                    elapsed_ms=elapsed,
                )

            spec = self._tools.get(action_name)
            if spec is None:
                consecutive_errors += 1
                err_msg = f"unknown_tool:{action_name}"
                observations.append({"step": step_num, "tool": action_name, "ok": False, "error": err_msg})
                traces.append(LoopStepTrace(step_num, thought, action_name, args, False, "error", error=err_msg, elapsed_ms=round((time.perf_counter() - st0) * 1000.0, 2)))
                if consecutive_errors >= self.max_consecutive_errors:
                    break
                continue

            box: dict[str, Any] = {"handle": None, "exc": None}

            def _exec_tool(snap: dict[str, Any]) -> Any:
                try:
                    out, h = spec.handler(snap["arguments"])
                    box["handle"] = h
                    return out
                except Exception as exc:
                    clean_exc, _ = redact_payload(f"{type(exc).__name__}: {exc}")
                    box["exc"] = clean_exc
                    return None

            # Mandatory v5.0 DIFC Taint + OCAP Macaroon enforcement BEFORE tool execution!
            tool_low = f"{spec.name} {spec.action_type}".lower()
            matched_sink = None
            for hint, sk in self._INTEGRITY_SINK_MAP.items():
                if hint in tool_low:
                    matched_sink = sk
                    break
            if matched_sink is not None:
                tv_args = TaintedValue(value=args, labels=frozenset(session_taint), provenance=(f"loop:{run_id}",))
                fdec = self.flow_guard.check_flow(tv_args, matched_sink)
                if not fdec.allowed:
                    step_ms = round((time.perf_counter() - st0) * 1000.0, 2)
                    traces.append(LoopStepTrace(step_num, thought, spec.name, args, False, "block", error=fdec.reason, elapsed_ms=step_ms))
                    if self.proof_chain is not None:
                        self.proof_chain.append(event_type="policy_decision", actor_id=run_id, intent={"tool": spec.name}, verdict="deny", reason_codes=[fdec.reason], outcome_status="refused")
                    return AgentLoopResult(run_id, goal, self.driver.provider, "block", f"Stopped by Haris DIFC Taint Engine: {fdec.reason}", traces, bool(undo_handles), round((time.perf_counter() - t0) * 1000.0, 2))

            if run_cap_tok is not None:
                cdec = self.capability_authority.verify_and_consume(run_cap_tok, tool_name=spec.name, expected_holder=run_id)
                if not cdec.allowed:
                    step_ms = round((time.perf_counter() - st0) * 1000.0, 2)
                    traces.append(LoopStepTrace(step_num, thought, spec.name, args, False, "block", error=cdec.reason, elapsed_ms=step_ms))
                    return AgentLoopResult(run_id, goal, self.driver.provider, "block", f"Stopped by Haris OCAP Authority: {cdec.reason}", traces, bool(undo_handles), round((time.perf_counter() - t0) * 1000.0, 2))

            gate_action = {
                "type": spec.action_type,
                "tool": spec.name,
                "target": str(args.get("rel_path") or args.get("url") or args.get("package") or args.get("rel_dir") or spec.name),
                "text": json.dumps(args, sort_keys=True, ensure_ascii=False, default=str),
                "arguments": args,
            }
            outcome = self.orchestrator.run_action(
                self.REQUESTER_ID,
                gate_action,
                hand=_exec_tool,
                out_of_band_consent=out_of_band_consent,
            )
            step_ms = round((time.perf_counter() - st0) * 1000.0, 2)
            sig = (outcome.receipt or {}).get("signature", "")[:16] if outcome.receipt else None

            if not outcome.executed:
                traces.append(LoopStepTrace(step_num, thought, spec.name, args, False, outcome.decision.verdict, error=",".join(outcome.decision.reasons), elapsed_ms=step_ms, receipt_sig=sig))
                if undo_handles:
                    self._undo_registry[run_id] = CompositeRollbackHandle(tx_id=run_id, handles=undo_handles)
                return AgentLoopResult(
                    run_id=run_id,
                    goal=goal,
                    provider=self.driver.provider,
                    status=outcome.decision.verdict,
                    final_answer=f"Stopped by Haris Guardian ({outcome.decision.verdict}): {', '.join(outcome.decision.reasons)}",
                    steps=traces,
                    reversible=bool(undo_handles),
                    elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                )

            if box["exc"] is not None:
                # Self-healing: feed redacted error back to the planner so it can recover on next step!
                consecutive_errors += 1
                observations.append({"step": step_num, "tool": spec.name, "ok": False, "error": box["exc"]})
                traces.append(LoopStepTrace(step_num, thought, spec.name, args, False, "error", error=box["exc"], elapsed_ms=step_ms, receipt_sig=sig))
                if consecutive_errors >= self.max_consecutive_errors:
                    break
                continue

            consecutive_errors = 0
            if any(h in tool_low for h in self._UNTRUSTED_SOURCE_HINTS):
                session_taint.add(TaintLabel.UNTRUSTED_WEB)
            if self.proof_chain is not None:
                self.proof_chain.append(event_type="agent_step", actor_id=run_id, intent={"tool": spec.name}, verdict="allow", reason_codes=["executed"], target_ref=spec.name, outcome_status="executed")
            if box["handle"] is not None:
                undo_handles.append(box["handle"])
            observations.append({"step": step_num, "tool": spec.name, "ok": True, "output": outcome.output})
            traces.append(LoopStepTrace(step_num, thought, spec.name, args, True, "allowed", output=outcome.output, elapsed_ms=step_ms, receipt_sig=sig))

        if undo_handles:
            self._undo_registry[run_id] = CompositeRollbackHandle(tx_id=run_id, handles=undo_handles)
        return AgentLoopResult(
            run_id=run_id,
            goal=goal,
            provider=self.driver.provider,
            status="max_steps",
            final_answer=f"Reached step/error budget after {len(traces)} step(s).",
            steps=traces,
            reversible=bool(undo_handles),
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )

    def undo(self, run_id: str) -> dict[str, Any]:
        h = self._undo_registry.get(run_id)
        if h is None:
            return {"ok": False, "reason": "unknown_or_non_reversible_run_id", "run_id": run_id}
        return h.rollback()
