# SPDX-License-Identifier: MIT
"""Haris ONE v6.2 Open-Ended Autonomous ReAct, Plan-vs-Act & DRIFT Self-Healing Agent Loop.

Unifies the AI Brain engine + Safety Kernel into one production runtime:
  - Plan-vs-Act + DRIFT Dynamic Privilege Tightening: quarantines indirect prompt
    injections in tool outputs (`_quarantine_output_injections`), taints session flow,
    and dynamically drops high-privilege tools when untrusted data enters context.
  - ContextCompactor: keeps recent observations verbatim and SHA-256 compacts old tool
    outputs so long multi-step coding runs preserve prompt-cache prefixes.
  - LoopGuard + Auto-Escalation: detects identical failing `(tool, args)` cycles and
    automatically escalates tier (`fast` -> `balanced` -> `frontier`) or injects recovery hints.
  - RunBudget: hard operational stop caps (`max_steps`, `max_files_touched`, `max_cost_usd`,
    `max_wall_sec`).
  - PersistentBM25Memory: optional SQLite WAL episodic recall across runs (injection-filtered).
  - DurableRunner: optional crash-safe step checkpointing with zero duplicate side effects.
  - Independent Verifier Gate: optional verification hook before allowing `FINISH`.
  - Pure stdlib LLM adapters: Gemini, OpenAI/vLLM/OpenRouter, Anthropic, Ollama, HarisLlmGateway,
    and $0 multi-step Offline Heuristic Planner.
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
from typing import Any, Callable

from core.agent_runtime_v61 import (
    ContextCompactor,
    LoopGuard,
    PersistentBM25Memory,
    RunBudget,
)
from core.brain import CompositeRollbackHandle
from core.capabilities import CapabilityAuthority
from core.durable_replay import DurableRunner
from core.llm_gateway import HarisLlmGateway, redact_secrets
from core.orchestrator import HarisOrchestrator, _quarantine_output_injections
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
    status: str  # "completed" | "blocked" | "block" | "max_steps" | "error"
    final_answer: str
    steps: list[LoopStepTrace] = field(default_factory=list)
    reversible: bool = False
    elapsed_ms: float = 0.0
    compacted_count: int = 0
    loop_escalations: int = 0
    drift_tainted: bool = False
    injections_quarantined: int = 0
    recalled_memories: int = 0
    budget_summary: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "goal": self.goal,
            "provider": self.provider,
            "status": self.status,
            "final_answer": self.final_answer,
            "reversible": self.reversible,
            "elapsed_ms": self.elapsed_ms,
            "compacted_count": self.compacted_count,
            "loop_escalations": self.loop_escalations,
            "drift_tainted": self.drift_tainted,
            "injections_quarantined": self.injections_quarantined,
            "recalled_memories": self.recalled_memories,
            "budget_summary": dict(self.budget_summary),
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
    """Pure-stdlib multi-provider JSON ReAct driver (Gemini / OpenAI / Anthropic / Ollama / Gateway / Offline)."""

    def __init__(
        self,
        provider: str = "auto",
        *,
        model: str | None = None,
        api_key: str | None = None,
        base_url: str | None = None,
        timeout: float = 30.0,
        custom_decider: Callable[[str, list[dict[str, Any]], list[dict[str, Any]]], dict[str, Any]] | None = None,
        gateway: HarisLlmGateway | None = None,
    ):
        self.provider = self._resolve_provider(provider)
        self.model = model
        self.api_key = api_key
        self.base_url = base_url
        self.timeout = timeout
        self._custom_decider = custom_decider
        self.gateway = gateway
        self.escalated_tier: str | None = None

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

    def escalate(self, reason: str = "loop_guard") -> str:
        order = ("fast", "balanced", "frontier")
        cur = self.escalated_tier or "fast"
        idx = order.index(cur) if cur in order else 0
        nxt = order[min(len(order) - 1, idx + 1)]
        self.escalated_tier = nxt
        return nxt

    def _build_system_prompt(self, tools: list[dict[str, Any]], *, repo_map: str = "", memories: list[dict[str, Any]] | None = None) -> str:
        tool_list = "\n".join(f"- {t['name']}: {t['description']} | params={json.dumps(t['parameters'])}" for t in tools)
        sections = [
            "You are Haris ONE v6.2, a Dual-Core Autonomous OS & Security Agent.",
            "Available tools:\n" + tool_list,
        ]
        if repo_map:
            sections.append("Repository Structural Map:\n" + repo_map[:3500])
        if memories:
            mem_txt = "\n".join(f"- [{m.get('key')}]: {str(m.get('content', ''))[:240]}" for m in memories[:5])
            sections.append("Recalled Episodic Context:\n" + mem_txt)
        sections.append(
            "Respond ONLY with strict JSON:\n"
            '{"thought": "brief reasoning", "action": "tool_name" | "FINISH", "args": {...}, "final_answer": "..."}\n'
            "If a tool call fails, self-heal by adjusting parameters or trying another tool. Do not attempt policy bypasses."
        )
        return "\n\n".join(sections)

    def decide_next(
        self,
        goal: str,
        tools: list[dict[str, Any]],
        history: list[dict[str, Any]],
        *,
        repo_map: str = "",
        memories: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        if self._custom_decider is not None:
            return self._custom_decider(goal, tools, history)

        sys_prompt = self._build_system_prompt(tools, repo_map=repo_map, memories=memories)
        safe_goal, _ = redact_secrets(goal)
        user_msg = json.dumps({"goal": safe_goal, "observations": history[-10:]}, ensure_ascii=False, default=str)

        if self.provider == "gateway" and self.gateway is not None:
            risk = "high" if self.escalated_tier == "frontier" else ("medium" if self.escalated_tier == "balanced" else "low")
            resp = self.gateway.complete(user_msg, system_prompt=sys_prompt, tools=tools, risk_level=risk)
            if not resp.ok:
                raise RuntimeError(f"gateway_error:{resp.error}")
            return json.loads(resp.content)

        if self.provider == "gemini":
            key = self.api_key or os.environ.get("GEMINI_API_KEY", "")
            mdl = self.model or os.environ.get("HARIS_GEMINI_MODEL", "gemini-flash-latest")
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

        return self._offline_heuristic(goal, tools, history)

    def _offline_heuristic(self, goal: str, tools: list[dict[str, Any]], history: list[dict[str, Any]]) -> dict[str, Any]:
        names = {t["name"] for t in tools}
        done_tools = {h["tool"] for h in history}
        g = goal.lower()
        if ("audit_repo" in names) and ("audit_repo" not in done_tools) and any(k in g for k in ("audit", "repo", "code", "todo", "scan", "summarize", "summary", "python", "workspace", "files", "مشروع", "كود", "لخص", "افحص")):
            return {"thought": "Inspect codebase first", "action": "audit_repo", "args": {"rel_dir": "."}}
        if ("repo_map" in names) and ("repo_map" not in done_tools) and any(k in g for k in ("map", "arch", "symbol", "structure", "خريطة", "هيكل")):
            return {"thought": "Build AST structural repo map", "action": "repo_map", "args": {"max_tokens": 1200}}
        if ("find_duplicates" in names) and ("find_duplicates" not in done_tools) and any(k in g for k in ("dup", "duplicate", "مكرر")):
            return {"thought": "Scan for SHA-256 duplicates", "action": "find_duplicates", "args": {"rel_dir": "."}}
        if ("organize_folder" in names) and ("organize_folder" not in done_tools) and any(k in g for k in ("organize", "sort", "رتب", "نظم")):
            return {"thought": "Organize workspace folder", "action": "organize_folder", "args": {"rel_dir": ".", "dry_run": False}}
        if ("git_status" in names) and ("git_status" not in done_tools) and any(k in g for k in ("git", "status", "branch", "diff")):
            return {"thought": "Check repository git status", "action": "git_status", "args": {}}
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
    """Dual-Core ReAct + Plan-vs-Act + DRIFT + Durable Self-Healing Agent."""

    REQUESTER_ID = "haris_agent_loop"

    _UNTRUSTED_SOURCE_HINTS = ("web", "browser", "fetch", "http", "email", "clipboard", "scrape", "external")
    _INTEGRITY_SINK_MAP = {
        "shell": SinkKind.SHELL_EXEC,
        "command": SinkKind.SHELL_EXEC,
        "exec": SinkKind.SHELL_EXEC,
        "run_command": SinkKind.SHELL_EXEC,
        "sandbox": SinkKind.SHELL_EXEC,
        "navigate": SinkKind.URL_NAVIGATE,
        "visit": SinkKind.URL_NAVIGATE,
        "compile_skill": SinkKind.SKILL_COMPILE,
    }
    _DRIFT_REVOKED_KINDS = ("shell", "send", "delete", "transact", "upload", "share", "export")

    def __init__(
        self,
        *,
        orchestrator: HarisOrchestrator | None = None,
        driver: LLMDriver | None = None,
        flow_guard: InformationFlowGuard | None = None,
        capability_authority: CapabilityAuthority | None = None,
        proof_chain: ProofChain | None = None,
        compactor: ContextCompactor | None = None,
        loop_guard: LoopGuard | None = None,
        budget: RunBudget | None = None,
        memory: PersistentBM25Memory | None = None,
        durable_runner: DurableRunner | None = None,
        verifier_fn: Callable[[AgentLoopResult], tuple[bool, str]] | None = None,
        repo_map_text: str = "",
        drift_isolation: bool = True,
        max_steps: int = 12,
        max_consecutive_errors: int = 3,
    ):
        self.orchestrator = orchestrator or HarisOrchestrator()
        self.driver = driver or LLMDriver("auto")
        self.flow_guard = flow_guard or InformationFlowGuard()
        self.capability_authority = capability_authority or CapabilityAuthority()
        self.proof_chain = proof_chain
        self.compactor = compactor or ContextCompactor(max_tokens=12000, keep_recent=6)
        self.loop_guard = loop_guard or LoopGuard(max_repeats=2)
        self.budget = budget
        self.memory = memory
        self.durable_runner = durable_runner
        self.verifier_fn = verifier_fn
        self.repo_map_text = repo_map_text
        self.drift_isolation = drift_isolation
        self.max_steps = max(1, min(max_steps, 50))
        self.max_consecutive_errors = max(1, max_consecutive_errors)
        self._tools: dict[str, ToolSpec] = {}
        self._undo_registry: dict[str, CompositeRollbackHandle] = {}

    def register_tool(self, spec: ToolSpec) -> None:
        self._tools[spec.name] = spec

    def list_tool_schemas(self, *, excluded: set[str] | None = None) -> list[dict[str, Any]]:
        skip = excluded or set()
        return [
            {"name": t.name, "description": t.description, "parameters": t.parameters}
            for t in self._tools.values()
            if t.name not in skip
        ]

    def run(
        self,
        goal: str,
        *,
        out_of_band_consent: Callable | None = None,
    ) -> AgentLoopResult:
        run_id = secrets.token_hex(8)
        t0 = time.perf_counter()
        active_budget = self.budget or RunBudget(max_steps=self.max_steps, max_files_touched=25, max_cost_usd=2.5, max_wall_sec=180.0)
        observations: list[dict[str, Any]] = []
        traces: list[LoopStepTrace] = []
        undo_handles: list[Any] = []
        consecutive_errors = 0
        compacted_total = 0
        escalations_total = 0
        injections_total = 0
        session_taint: set[TaintLabel] = {TaintLabel.TRUSTED_USER}
        drift_revoked_tools: set[str] = set()

        # Recall cross-session episodic context via PersistentBM25Memory (safe, redacted, non-quarantined)
        recalled: list[dict[str, Any]] = []
        if self.memory is not None:
            try:
                recalled = self.memory.recall(goal, limit=4)
            except Exception:
                recalled = []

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

            # 1. Context compaction keeps prompt-cache prefix stable on long horizons
            comp_res = self.compactor.compact(observations)
            if comp_res.compacted_count > 0:
                observations = comp_res.observations
                compacted_total += comp_res.compacted_count

            # 2. Enforce RunBudget operational stop rules
            next_ok, budget_reason = active_budget.check()
            if not next_ok:
                if undo_handles:
                    self._undo_registry[run_id] = CompositeRollbackHandle(tx_id=run_id, handles=undo_handles)
                return AgentLoopResult(
                    run_id, goal, self.driver.provider, "max_steps",
                    f"Stopped by RunBudget: {budget_reason}", traces, bool(undo_handles),
                    round((time.perf_counter() - t0) * 1000.0, 2),
                    compacted_count=compacted_total, loop_escalations=escalations_total,
                    drift_tainted=bool(drift_revoked_tools), injections_quarantined=injections_total,
                    recalled_memories=len(recalled),
                    budget_summary={"steps_used": active_budget.steps_used, "files_touched": len(active_budget.files_touched), "cost_usd": round(active_budget.cost_usd, 4)},
                )

            schemas = self.list_tool_schemas(excluded=drift_revoked_tools)
            try:
                if isinstance(self.driver, LLMDriver) and self.driver._custom_decider is None:
                    decision = self.driver.decide_next(goal, schemas, observations, repo_map=self.repo_map_text, memories=recalled)
                else:
                    decision = self.driver.decide_next(goal, schemas, observations)
            except Exception as exc:
                elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
                return AgentLoopResult(
                    run_id, goal, self.driver.provider, "error", f"Planner error: {exc}",
                    traces, bool(undo_handles), elapsed,
                    compacted_count=compacted_total, loop_escalations=escalations_total,
                    drift_tainted=bool(drift_revoked_tools), injections_quarantined=injections_total,
                    recalled_memories=len(recalled),
                )

            thought = str(decision.get("thought", ""))
            action_name = str(decision.get("action", "FINISH")).strip()
            args = decision.get("args") if isinstance(decision.get("args"), dict) else {}

            if action_name.upper() == "FINISH":
                prelim = AgentLoopResult(
                    run_id=run_id,
                    goal=goal,
                    provider=self.driver.provider,
                    status="completed",
                    final_answer=str(decision.get("final_answer", "Task completed.")),
                    steps=traces,
                    reversible=bool(undo_handles),
                    elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    compacted_count=compacted_total,
                    loop_escalations=escalations_total,
                    drift_tainted=bool(drift_revoked_tools),
                    injections_quarantined=injections_total,
                    recalled_memories=len(recalled),
                    budget_summary={"steps_used": active_budget.steps_used, "files_touched": len(active_budget.files_touched), "cost_usd": round(active_budget.cost_usd, 4)},
                )
                # Optional independent verifier gate prevents premature hallucinated FINISH
                if self.verifier_fn is not None:
                    v_ok, v_msg = self.verifier_fn(prelim)
                    if not v_ok and step_num < self.max_steps:
                        observations.append({"step": step_num, "tool": "_verifier_gate", "ok": False, "error": f"VERIFIER_REJECTED_FINISH: {v_msg}"})
                        continue
                if undo_handles:
                    self._undo_registry[run_id] = CompositeRollbackHandle(tx_id=run_id, handles=undo_handles)
                if self.memory is not None and traces:
                    try:
                        summary_txt = redact_secrets(f"Goal: {goal} | Tools: {', '.join(s.tool_name for s in traces if s.ok)} | Answer: {prelim.final_answer[:240]}")[0]
                        clean_mem, q_hits = _quarantine_output_injections(summary_txt)
                        if q_hits == 0:
                            self.memory.put(f"run/{run_id}", str(clean_mem), namespace="agent_runs", tags=[self.driver.provider])
                    except Exception:
                        pass
                return prelim

            spec = self._tools.get(action_name)
            if spec is None:
                consecutive_errors += 1
                err_msg = f"unknown_tool:{action_name}"
                observations.append({"step": step_num, "tool": action_name, "ok": False, "error": err_msg})
                traces.append(LoopStepTrace(step_num, thought, action_name, args, False, "error", error=err_msg, elapsed_ms=round((time.perf_counter() - st0) * 1000.0, 2)))
                if consecutive_errors >= self.max_consecutive_errors:
                    break
                continue

            # Check per-file RunBudget before touching new workspace file
            touched_file = str(args.get("rel_path") or args.get("path") or "") or None
            file_ok, file_reason = active_budget.check(next_file=touched_file)
            if not file_ok:
                if undo_handles:
                    self._undo_registry[run_id] = CompositeRollbackHandle(tx_id=run_id, handles=undo_handles)
                return AgentLoopResult(
                    run_id, goal, self.driver.provider, "max_steps",
                    f"Stopped by RunBudget: {file_reason}", traces, bool(undo_handles),
                    round((time.perf_counter() - t0) * 1000.0, 2),
                    compacted_count=compacted_total, loop_escalations=escalations_total,
                    drift_tainted=bool(drift_revoked_tools), injections_quarantined=injections_total,
                    recalled_memories=len(recalled),
                )

            # Mandatory v5.0 DIFC Taint + DRIFT Dynamic Privilege Tightening + OCAP check BEFORE execution!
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
                    return AgentLoopResult(
                        run_id, goal, self.driver.provider, "block",
                        f"Stopped by Haris DIFC Taint Engine: {fdec.reason}", traces, bool(undo_handles),
                        round((time.perf_counter() - t0) * 1000.0, 2),
                        compacted_count=compacted_total, loop_escalations=escalations_total,
                        drift_tainted=bool(drift_revoked_tools), injections_quarantined=injections_total,
                        recalled_memories=len(recalled),
                    )

            if self.drift_isolation and spec.name in drift_revoked_tools:
                step_ms = round((time.perf_counter() - st0) * 1000.0, 2)
                traces.append(LoopStepTrace(step_num, thought, spec.name, args, False, "block", error="drift_privilege_revoked_after_untrusted_input", elapsed_ms=step_ms))
                return AgentLoopResult(
                    run_id, goal, self.driver.provider, "block",
                    f"Stopped by DRIFT Dynamic Privilege Control: tool '{spec.name}' revoked after untrusted observation",
                    traces, bool(undo_handles), round((time.perf_counter() - t0) * 1000.0, 2),
                    compacted_count=compacted_total, loop_escalations=escalations_total,
                    drift_tainted=True, injections_quarantined=injections_total,
                    recalled_memories=len(recalled),
                )

            if run_cap_tok is not None:
                cdec = self.capability_authority.verify_and_consume(run_cap_tok, tool_name=spec.name, expected_holder=run_id)
                if not cdec.allowed:
                    step_ms = round((time.perf_counter() - st0) * 1000.0, 2)
                    traces.append(LoopStepTrace(step_num, thought, spec.name, args, False, "block", error=cdec.reason, elapsed_ms=step_ms))
                    return AgentLoopResult(
                        run_id, goal, self.driver.provider, "block",
                        f"Stopped by Haris OCAP Authority: {cdec.reason}", traces, bool(undo_handles),
                        round((time.perf_counter() - t0) * 1000.0, 2),
                        compacted_count=compacted_total, loop_escalations=escalations_total,
                        drift_tainted=bool(drift_revoked_tools), injections_quarantined=injections_total,
                        recalled_memories=len(recalled),
                    )

            box: dict[str, Any] = {"handle": None, "exc": None}

            def _exec_tool(snap: dict[str, Any]) -> Any:
                try:
                    if self.durable_runner is not None:
                        def _call_step():
                            return spec.handler(snap["arguments"])
                        out, h = self.durable_runner.step(
                            f"agent:{spec.name}",
                            _call_step,
                            side_effect_class="write" if spec.action_type != "read" else "read",
                        )
                    else:
                        out, h = spec.handler(snap["arguments"])
                    box["handle"] = h
                    return out
                except Exception as exc:
                    clean_exc, _ = redact_payload(f"{type(exc).__name__}: {exc}")
                    box["exc"] = clean_exc
                    return None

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
            active_budget.record_step(file_touched=touched_file if box["exc"] is None and outcome.executed else None)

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
                    compacted_count=compacted_total,
                    loop_escalations=escalations_total,
                    drift_tainted=bool(drift_revoked_tools),
                    injections_quarantined=injections_total,
                    recalled_memories=len(recalled),
                    budget_summary={"steps_used": active_budget.steps_used, "files_touched": len(active_budget.files_touched), "cost_usd": round(active_budget.cost_usd, 4)},
                )

            if box["exc"] is not None:
                consecutive_errors += 1
                lchk = self.loop_guard.record(spec.name, args, ok=False)
                err_payload: dict[str, Any] = {"step": step_num, "tool": spec.name, "ok": False, "error": box["exc"]}
                if lchk.tripped:
                    escalations_total += 1
                    new_tier = self.driver.escalate(reason=f"loop:{spec.name}")
                    err_payload["loop_guard"] = lchk.recommendation
                    err_payload["escalated_tier"] = new_tier
                observations.append(err_payload)
                traces.append(LoopStepTrace(step_num, thought, spec.name, args, False, "error", error=box["exc"], elapsed_ms=step_ms, receipt_sig=sig))
                if consecutive_errors >= self.max_consecutive_errors:
                    break
                continue

            consecutive_errors = 0
            self.loop_guard.record(spec.name, args, ok=True)

            # DRIFT + Tool Output Quarantine (checks both untrusted source hints AND injection markers)
            clean_output, q_hits = _quarantine_output_injections(outcome.output)
            injections_total += q_hits + outcome.injection_quarantined
            is_untrusted_tool = any(h in tool_low for h in self._UNTRUSTED_SOURCE_HINTS)
            if is_untrusted_tool or q_hits > 0 or outcome.injection_quarantined > 0:
                session_taint.add(TaintLabel.UNTRUSTED_WEB if is_untrusted_tool else TaintLabel.UNTRUSTED_TOOL_OUTPUT)
                if self.drift_isolation:
                    for tname, tspec in self._tools.items():
                        t_desc = f"{tname} {tspec.action_type}".lower()
                        if any(k in t_desc for k in self._DRIFT_REVOKED_KINDS):
                            drift_revoked_tools.add(tname)

            if self.proof_chain is not None:
                self.proof_chain.append(event_type="agent_step", actor_id=run_id, intent={"tool": spec.name}, verdict="allow", reason_codes=["executed"], target_ref=spec.name, outcome_status="executed")
            if box["handle"] is not None:
                undo_handles.append(box["handle"])
            observations.append({"step": step_num, "tool": spec.name, "ok": True, "output": clean_output})
            traces.append(LoopStepTrace(step_num, thought, spec.name, args, True, "allowed", output=clean_output, elapsed_ms=step_ms, receipt_sig=sig))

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
            compacted_count=compacted_total,
            loop_escalations=escalations_total,
            drift_tainted=bool(drift_revoked_tools),
            injections_quarantined=injections_total,
            recalled_memories=len(recalled),
            budget_summary={"steps_used": active_budget.steps_used, "files_touched": len(active_budget.files_touched), "cost_usd": round(active_budget.cost_usd, 4)},
        )

    async def run_async(self, goal: str, *, out_of_band_consent=None) -> AgentLoopResult:
        """ASGI/FastAPI-safe native async entry point (never calls nested asyncio.run)."""
        import asyncio
        return await asyncio.to_thread(self.run, goal, out_of_band_consent=out_of_band_consent)

    def undo(self, run_id: str) -> dict[str, Any]:
        h = self._undo_registry.get(run_id)
        if h is None:
            return {"ok": False, "reason": "unknown_or_non_reversible_run_id", "run_id": run_id}
        return h.rollback()
