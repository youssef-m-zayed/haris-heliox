# SPDX-License-Identifier: MIT
"""Haris ONE + Heliox v6.4 — Live Multi-LLM Decider & Hybrid Cross-Device Orchestrator.

Unifies Desktop (Windows/Linux/macOS AX-Tree + GUI), Android Phone (ADB + uiautomator),
and Workspace (precision file/grep/patch + SHA-256 rollback) inside a SINGLE closed-loop
autonomous session governed by Haris ONE:
- HelioxLLMDecider: live Ollama / Gemini / OpenAI / Anthropic structured JSON action
  driver wired to core.llm_gateway.HarisLlmGateway (auto-escalation + Zero-DNS + redaction).
- HybridCrossDeviceOrchestrator: executes cross-device workflows (PC <-> Phone <-> Files)
  under shared RunBudget, ProofChain Merkle receipts, PersistentBM25Memory, NeverWindowGuard,
  ClipboardFirewall, and one-click CompositeRollbackHandle Undo.
"""
from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from core.agent_runtime_v61 import (
    ContextCompactor,
    LoopGuard,
    PersistentBM25Memory,
    RunBudget,
)
from core.brain import CompositeRollbackHandle
from core.heliox_operator import format_compact_screen_map
from core.llm_gateway import DEFAULT_TIER_ENDPOINTS, HarisLlmGateway, ProviderEndpoint
from core.proof_chain import ProofChain
from core.vision_loop import ClipboardFirewall, NeverWindowGuard, ScreenState
from integrations.real_hands import WorkspaceFileHand

_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL | re.IGNORECASE)

_HELIOX_SYSTEM_PROMPT = (
    "You are Heliox, a local cross-device operator governed by Haris ONE. "
    "Return ONLY a compact JSON object describing the single next action across "
    "surfaces ('desktop', 'phone', 'workspace', or 'done'). Allowed schemas:\n"
    '  {"surface": "desktop", "kind": "click"|"type", "element_id": "e1", "text": ""}\n'
    '  {"surface": "phone", "kind": "tap_text"|"type_text"|"scroll"|"press_key"|"notifications", "text": ""}\n'
    '  {"surface": "workspace", "kind": "read_lines"|"search_grep"|"edit_file_patch"|"write_report", "args": {...}}\n'
    '  {"surface": "done", "kind": "done", "summary": "..."}\n'
    "Never output prose outside the JSON object."
)

_PROVIDER_DEFAULT_EP: Dict[str, ProviderEndpoint] = {
    "ollama": DEFAULT_TIER_ENDPOINTS["fast"],
    "openai": DEFAULT_TIER_ENDPOINTS["balanced"],
    "anthropic": DEFAULT_TIER_ENDPOINTS["frontier"],
    "gemini": ProviderEndpoint(
        "gemini",
        "gemini-flash-latest",
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-flash-latest:generateContent",
        "GEMINI_API_KEY",
    ),
}


def parse_llm_action_json(raw_text: str) -> Dict[str, Any]:
    """Deterministically parse structured JSON action from LLM output; fail closed on garbage."""
    text = (raw_text or "").strip()
    if not text:
        return {"surface": "done", "kind": "done", "summary": "empty_model_output", "_parse_error": True}

    m = _JSON_FENCE_RE.search(text)
    candidate = m.group(1) if m else text
    if not candidate.startswith("{"):
        start = candidate.find("{")
        end = candidate.rfind("}")
        if start >= 0 and end > start:
            candidate = candidate[start : end + 1]

    try:
        parsed = json.loads(candidate)
    except json.JSONDecodeError:
        return {"surface": "done", "kind": "done", "summary": "invalid_model_json_fail_closed", "_parse_error": True}

    if not isinstance(parsed, dict) or "kind" not in parsed:
        return {"surface": "done", "kind": "done", "summary": "missing_action_kind_fail_closed", "_parse_error": True}
    return parsed


class HelioxLLMDecider:
    """Live multi-provider LLM action decider backed by core.llm_gateway.HarisLlmGateway."""

    def __init__(
        self,
        *,
        gateway: Optional[HarisLlmGateway] = None,
        provider: str = "ollama",
        model: Optional[str] = None,
        fallback_providers: Optional[List[str]] = None,
    ) -> None:
        self.provider = provider
        self.model = model
        self.fallback_providers = list(fallback_providers or [])
        if gateway is not None:
            self.gateway = gateway
        else:
            endpoints = dict(DEFAULT_TIER_ENDPOINTS)
            if provider in _PROVIDER_DEFAULT_EP:
                base_ep = _PROVIDER_DEFAULT_EP[provider]
                env_model = None
                if provider == "ollama":
                    env_model = os.environ.get("HARIS_OLLAMA_MODEL") or os.environ.get("OLLAMA_MODEL")
                elif provider == "gemini":
                    env_model = os.environ.get("HARIS_GEMINI_MODEL")
                chosen_model = model or env_model or base_ep.model
                chosen_url = base_ep.url
                if provider == "gemini" and chosen_model != base_ep.model:
                    chosen_url = f"https://generativelanguage.googleapis.com/v1beta/models/{chosen_model}:generateContent"
                selected_ep = ProviderEndpoint(base_ep.provider, chosen_model, chosen_url, base_ep.api_key_env)
                endpoints["fast"] = selected_ep
                endpoints["balanced"] = selected_ep
                endpoints["frontier"] = selected_ep
            self.gateway = HarisLlmGateway(endpoints=endpoints)
        self.total_calls = 0
        self.last_provider_used: Optional[str] = None

    def classify_goal(self, goal: str) -> Dict[str, Any]:
        """LLM-first routing: understand the goal in any phrasing/language.

        Returns {"surface": desktop|phone|workspace, "app": str, "provider": str}
        or {} when the model is unavailable/unparseable (caller falls back).
        Keyword lists must never be the primary router.
        """
        prompt = (
            "Classify this user goal for a PC/phone/files operator. "
            "The goal may be Arabic (Egyptian dialect), English, or mixed, "
            "in any phrasing. Reply ONLY with JSON: "
            '{"surface": "desktop"|"phone"|"workspace", "app": "<app name or empty>"}. '
            "desktop = open/click/type in PC apps or browser; "
            "phone = Android phone actions; "
            "workspace = files, code, reports, search in folders.\n"
            f"GOAL: {goal}"
        )
        self.total_calls += 1
        resp = self.gateway.complete(
            prompt,
            system_prompt="You are a precise intent router. Output JSON only.",
            auto_escalate=False,
        )
        if not (resp.ok and resp.content):
            return {}
        parsed = parse_llm_action_json(resp.content) if '"kind"' in resp.content else None
        if parsed is None:
            text = resp.content.strip()
            start, end = text.find("{"), text.rfind("}")
            if start < 0 or end <= start:
                return {}
            try:
                parsed = json.loads(text[start : end + 1])
            except json.JSONDecodeError:
                return {}
        surface = str(parsed.get("surface") or "").strip().lower()
        if surface not in ("desktop", "phone", "workspace"):
            return {}
        self.last_provider_used = resp.provider
        return {"surface": surface, "app": str(parsed.get("app") or ""), "provider": resp.provider}

    def __call__(self, goal: str, context_map: str, history: List[Dict[str, Any]]) -> Dict[str, Any]:
        prompt = (
            f"GOAL: {goal}\n\n"
            f"CURRENT OBSERVATION:\n{context_map}\n\n"
            f"RECENT HISTORY:\n{json.dumps(history[-6:], ensure_ascii=False, default=str)}\n\n"
            "Return the single next JSON action:"
        )
        self.total_calls += 1
        resp = self.gateway.complete(
            prompt,
            system_prompt=_HELIOX_SYSTEM_PROMPT,
            auto_escalate=True,
        )
        if resp.ok and resp.content:
            self.last_provider_used = resp.provider
            parsed = parse_llm_action_json(resp.content)
            if not parsed.get("_parse_error"):
                return parsed
            return {"surface": "done", "kind": "done", "summary": f"llm_parse_fail_closed:{parsed.get('summary')}", "_parse_error": True}
        return {"surface": "done", "kind": "done", "summary": f"llm_unavailable_fail_closed:{resp.error or 'gateway_failed'}", "_parse_error": True}


@dataclass
class HybridStepTrace:
    step: int
    surface: str  # desktop | phone | workspace | done
    kind: str
    ok: bool
    reason: str
    output_preview: str
    elapsed_ms: float
    receipt_sig: Optional[str] = None


@dataclass
class HybridRunResult:
    run_id: str
    goal: str
    status: str  # completed | blocked | budget_exceeded | loop_broken | human_preempted | max_steps
    final_message: str
    surfaces_touched: List[str] = field(default_factory=list)
    steps: List[HybridStepTrace] = field(default_factory=list)
    reversible: bool = False
    elapsed_ms: float = 0.0


class HybridCrossDeviceOrchestrator:
    """Executes one unified goal across PC Desktop + Android Phone + Local Workspace.

    All three surfaces share:
    - Haris NeverWindowGuard (blocks bank/wallet screens BEFORE calling the LLM)
    - Haris ClipboardFirewall (blocks ClickFix/command injection)
    - RunBudget (steps, files, cost, wall clock) + LoopGuard + ContextCompactor
    - ProofChain (single Merkle receipt ledger across PC + Phone + Files)
    - CompositeRollbackHandle (one-click SHA-256 Undo for workspace mutations)
    - Instant human preemption (`preempt()`) & live `snapshot()` for Studio UI.
    """

    def __init__(
        self,
        *,
        workspace_root: str | Path,
        decider: Callable[[str, str, List[Dict[str, Any]]], Dict[str, Any]],
        desktop_observer: Optional[Callable[[], ScreenState]] = None,
        desktop_executor: Optional[Callable[[str, Optional[Tuple[int, int]], str, ScreenState], Tuple[bool, str]]] = None,
        phone_hand: Optional[Any] = None,
        proof_chain: Optional[ProofChain] = None,
        memory: Optional[PersistentBM25Memory] = None,
        budget: Optional[RunBudget] = None,
        dry_run: bool = False,
    ) -> None:
        self.workspace_root = Path(workspace_root)
        self.ws_hand = WorkspaceFileHand(self.workspace_root)
        self.decider = decider
        self.desktop_observer = desktop_observer
        self.desktop_executor = desktop_executor
        self.phone_hand = phone_hand
        self.proof_chain = proof_chain
        self.memory = memory
        self.budget = budget or RunBudget(max_steps=16, max_files_touched=20, max_wall_sec=180.0)
        self.compactor = ContextCompactor(max_tokens=10000, keep_recent=6)
        self.loop_guard = LoopGuard(max_repeats=2)
        self.clipboard_fw = ClipboardFirewall()
        self.dry_run = dry_run
        self._preempted = False
        self._undo_registry: Dict[str, CompositeRollbackHandle] = {}
        self._last_snapshot: Dict[str, Any] = {"status": "idle", "steps": []}

    def preempt(self) -> None:
        """Instant human kill switch."""
        self._preempted = True
        self._last_snapshot["preempted"] = True

    def resume(self) -> None:
        self._preempted = False
        self._last_snapshot["preempted"] = False

    def snapshot(self) -> Dict[str, Any]:
        return dict(self._last_snapshot)

    def undo(self, run_id: str) -> Dict[str, Any]:
        handle = self._undo_registry.get(run_id)
        if handle is None:
            return {"ok": False, "reason": "unknown_or_non_reversible_run_id", "run_id": run_id}
        return handle.rollback()

    def _record_proof(self, run_id: str, surface: str, kind: str, verdict: str, reason: str, target_ref: str) -> Optional[str]:
        if self.proof_chain is None:
            return None
        rec = self.proof_chain.append(
            event_type=f"heliox_hybrid_{surface}",
            actor_id=run_id,
            intent={"surface": surface, "kind": kind},
            verdict=verdict,
            reason_codes=[reason],
            target_ref=target_ref,
            outcome_status=verdict,
        )
        return (
            getattr(rec, "leaf_hash", None)
            or getattr(rec, "entry_hash", None)
            or (rec.get("leaf_hash") or rec.get("entry_hash") if isinstance(rec, dict) else str(rec))
        )

    def run(self, goal: str) -> HybridRunResult:
        t0 = time.perf_counter()
        run_id = f"hybrid-{int(time.time() * 1000)}"
        history: List[Dict[str, Any]] = []
        traces: List[HybridStepTrace] = []
        undo_handles: List[Any] = []
        surfaces_touched: List[str] = []

        self._last_snapshot = {"run_id": run_id, "goal": goal, "status": "running", "preempted": self._preempted, "steps": []}

        if self.memory:
            recalled = self.memory.recall(goal, namespace="heliox:hybrid", limit=3)
            if recalled:
                history.append({"step": 0, "memory_hints": [r["content"] for r in recalled]})

        for step_num in range(1, self.budget.max_steps + 1):
            if self._preempted:
                return self._finish(run_id, goal, "human_preempted", "Paused on human preemption.", surfaces_touched, traces, undo_handles, t0)

            ok_b, b_reason = self.budget.check()
            if not ok_b:
                return self._finish(run_id, goal, "budget_exceeded", b_reason, surfaces_touched, traces, undo_handles, t0)

            st_t0 = time.perf_counter()
            desktop_state: Optional[ScreenState] = None
            obs_blocks: List[str] = []
            if self.desktop_observer is not None:
                desktop_state = self.desktop_observer()
                blocked_w, w_reason = NeverWindowGuard.is_blocked(desktop_state.window_title, desktop_state.process_name)
                if blocked_w:
                    sig = self._record_proof(run_id, "desktop", "observe", "deny", w_reason, desktop_state.window_title)
                    traces.append(HybridStepTrace(step_num, "desktop", "observe", False, w_reason, "", round((time.perf_counter() - st_t0) * 1000.0, 2), sig))
                    return self._finish(run_id, goal, "blocked", f"Blocked by Haris Never-List: {w_reason}", surfaces_touched, traces, undo_handles, t0)
                obs_blocks.append("DESKTOP:\n" + format_compact_screen_map(desktop_state))

            if self.phone_hand is not None:
                obs_blocks.append("PHONE: attached (ADB ready)")
            obs_blocks.append(f"WORKSPACE: {self.workspace_root.name}")

            comp = self.compactor.compact(history)
            if comp.compacted_count > 0:
                history = comp.observations

            decision = self.decider(goal, "\n\n".join(obs_blocks), history)
            surface = str(decision.get("surface", "done")).lower().strip()
            kind = str(decision.get("kind", "done")).lower().strip()

            if surface == "done" or kind == "done":
                summary = str(decision.get("summary") or "Hybrid cross-device goal completed.")
                if self.memory:
                    self.memory.put(
                        f"hybrid/{run_id}",
                        f"Goal: {goal} | Surfaces: {','.join(surfaces_touched)} | Outcome: {summary}",
                        namespace="heliox:hybrid",
                        tags=["hybrid", *surfaces_touched],
                    )
                return self._finish(run_id, goal, "completed", summary, surfaces_touched, traces, undo_handles, t0)

            ok_step = False
            reason = "unsupported_action"
            out_preview = ""
            file_touched: Optional[str] = None

            if surface == "phone" and self.phone_hand is not None:
                text_arg = str(decision.get("text", ""))
                if kind == "notifications":
                    hr = self.phone_hand.list_notifications()
                elif kind == "tap_text":
                    hr = self.phone_hand.tap_text(text_arg)
                elif kind == "type_text":
                    hr = self.phone_hand.type_text(text_arg)
                elif kind == "scroll":
                    hr = self.phone_hand.scroll(text_arg or "down")
                elif kind == "press_key":
                    hr = self.phone_hand.press_key(text_arg or "BACK")
                elif kind == "tree":
                    hr = self.phone_hand.dump_ui_tree()
                else:
                    hr = None
                if hr is not None:
                    ok_step = hr.ok
                    reason = hr.reason
                    out_preview = json.dumps(hr.data, ensure_ascii=False, default=str)[:300]

            elif surface == "desktop" and self.desktop_executor is not None and desktop_state is not None:
                el_id = decision.get("element_id")
                text_arg = str(decision.get("text", ""))
                if kind in ("type", "paste") and text_arg:
                    ok_c, c_reason = self.clipboard_fw.check_paste(text_arg, window_title=desktop_state.window_title, process_name=desktop_state.process_name)
                    if not ok_c:
                        sig = self._record_proof(run_id, "desktop", kind, "deny", c_reason, desktop_state.window_title)
                        traces.append(HybridStepTrace(step_num, "desktop", kind, False, c_reason, "", round((time.perf_counter() - st_t0) * 1000.0, 2), sig))
                        return self._finish(run_id, goal, "blocked", f"Blocked by ClipboardFirewall: {c_reason}", surfaces_touched, traces, undo_handles, t0)
                xy: Optional[Tuple[int, int]] = None
                if el_id:
                    for el in desktop_state.elements:
                        if el.element_id == el_id:
                            ncx, ncy = el.center_norm()
                            xy = (int(round(ncx * desktop_state.viewport_w)), int(round(ncy * desktop_state.viewport_h)))
                            break
                if self.dry_run:
                    ok_step, reason = True, "dry_run_ok"
                else:
                    ok_step, reason = self.desktop_executor(kind, xy, text_arg, desktop_state)
                out_preview = f"el={el_id} xy={xy}"

            elif surface == "workspace":
                args = decision.get("args") if isinstance(decision.get("args"), dict) else {}
                if kind == "read_lines":
                    hr = self.ws_hand.read_lines(str(args.get("path", "")), start_line=int(args.get("start_line", 1)), end_line=int(args.get("end_line", 100)))
                elif kind == "search_grep":
                    hr = self.ws_hand.search_grep(str(args.get("pattern", "")), rel_dir=str(args.get("rel_dir", ".")), glob_filter=str(args.get("glob_filter", "*")))
                elif kind == "edit_file_patch":
                    file_touched = str(args.get("path", ""))
                    hr = self.ws_hand.edit_file_patch(file_touched, str(args.get("old_text", "")), str(args.get("new_text", "")), dry_run=self.dry_run)
                elif kind == "write_report":
                    file_touched = str(args.get("path", "report.md"))
                    hr = self.ws_hand.write_report(file_touched, args.get("content", ""), fmt=str(args.get("fmt", "md")), dry_run=self.dry_run)
                else:
                    hr = None
                if hr is not None:
                    ok_step = hr.ok
                    reason = hr.reason
                    out_preview = json.dumps(hr.data, ensure_ascii=False, default=str)[:300]
                    if hr.rollback_handle is not None:
                        undo_handles.append(hr.rollback_handle)

            if surface not in surfaces_touched:
                surfaces_touched.append(surface)

            sig = self._record_proof(run_id, surface, kind, "allow" if ok_step else "error", reason, out_preview[:80])
            self.budget.record_step(file_touched=file_touched)
            trace = HybridStepTrace(step_num, surface, kind, ok_step, reason, out_preview, round((time.perf_counter() - st_t0) * 1000.0, 2), sig)
            traces.append(trace)
            history.append({"step": step_num, "surface": surface, "kind": kind, "ok": ok_step, "reason": reason, "output": out_preview})
            self._last_snapshot["steps"].append({"step": step_num, "surface": surface, "kind": kind, "ok": ok_step, "reason": reason})

            lg = self.loop_guard.record(f"{surface}.{kind}", decision, ok=ok_step)
            if lg.tripped:
                return self._finish(run_id, goal, "loop_broken", lg.recommendation, surfaces_touched, traces, undo_handles, t0)

        return self._finish(run_id, goal, "max_steps", f"Reached max_steps ({self.budget.max_steps}).", surfaces_touched, traces, undo_handles, t0)

    def _finish(
        self,
        run_id: str,
        goal: str,
        status: str,
        message: str,
        surfaces_touched: List[str],
        traces: List[HybridStepTrace],
        undo_handles: List[Any],
        t0: float,
    ) -> HybridRunResult:
        if undo_handles:
            self._undo_registry[run_id] = CompositeRollbackHandle(tx_id=run_id, handles=undo_handles)
        elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
        self._last_snapshot["status"] = status
        self._last_snapshot["final_message"] = message
        return HybridRunResult(
            run_id=run_id,
            goal=goal,
            status=status,
            final_message=message,
            surfaces_touched=surfaces_touched,
            steps=traces,
            reversible=bool(undo_handles),
            elapsed_ms=elapsed,
        )
