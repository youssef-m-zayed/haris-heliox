# SPDX-License-Identifier: MIT
"""Haris ONE + Heliox v6.4 — Open-Source Local Computer & Android Phone Operator.

The open-source, $0/mo, any-LLM (Ollama / Gemini / Claude / OpenAI / DeepSeek)
alternative to cloud-locked computer/phone operators (Skydive / SkyPhone):
- Uses compact AX-Tree (Windows UIA / Linux AT-SPI / macOS AX) and Android
  uiautomator XML element maps (~90% fewer tokens than raw 4K screenshots).
- Runs a full closed-loop Observe -> Decide (any LLM) -> Haris Gate -> Execute
  -> Screen-Diff Verify -> Merkle Receipt cycle.
- Integrates ContextCompactor, LoopGuard, RunBudget, PersistentBM25Memory,
  NeverWindowGuard, ClipboardFirewall, and instant human preemption.
- Exposes MCP-compatible tool descriptors so Claude Code / Cursor / Codex can
  drive desktop + Android safely through Haris.
"""
from __future__ import annotations

import re
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from core.agent_runtime_v61 import (
    ContextCompactor,
    LoopGuard,
    PersistentBM25Memory,
    RunBudget,
)
from core.proof_chain import ProofChain
from core.vision_loop import (
    ClipboardFirewall,
    NeverWindowGuard,
    ScreenState,
    ThreeTierLoopBreaker,
    UIElement,
    VisionAction,
)

_BOUNDS_RE = re.compile(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]")
_ANDROID_PKG_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+$")


def parse_android_uiautomator_xml(
    xml_text: str,
    *,
    screen_w: int = 1080,
    screen_h: int = 2400,
    active_package: str = "",
    max_elements: int = 80,
) -> ScreenState:
    """Parse Android `uiautomator dump` XML into a normalized Haris ScreenState."""
    elements: List[UIElement] = []
    if not xml_text or not xml_text.strip():
        return ScreenState(
            window_title=active_package,
            process_name=active_package,
            viewport_w=screen_w,
            viewport_h=screen_h,
            elements=(),
        )

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return ScreenState(
            window_title=active_package,
            process_name=active_package,
            viewport_w=screen_w,
            viewport_h=screen_h,
            elements=(),
        )

    detected_pkg = active_package
    idx = 0
    for node in root.iter("node"):
        if len(elements) >= max_elements:
            break
        pkg = node.attrib.get("package", "")
        if pkg and not detected_pkg:
            detected_pkg = pkg
        text = (node.attrib.get("text") or "").strip()
        desc = (node.attrib.get("content-desc") or "").strip()
        res_id = (node.attrib.get("resource-id") or "").strip()
        cls_name = (node.attrib.get("class") or "").split(".")[-1]
        clickable = node.attrib.get("clickable", "false").lower() == "true"
        enabled = node.attrib.get("enabled", "true").lower() == "true"
        bounds_str = node.attrib.get("bounds", "")

        label = text or desc or (res_id.split("/")[-1] if "/" in res_id else res_id)
        if not label and not clickable:
            continue

        m = _BOUNDS_RE.match(bounds_str)
        if not m:
            continue
        x1, y1, x2, y2 = int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4))
        nx1 = max(0.0, min(1.0, x1 / max(1, screen_w)))
        ny1 = max(0.0, min(1.0, y1 / max(1, screen_h)))
        nx2 = max(0.0, min(1.0, x2 / max(1, screen_w)))
        ny2 = max(0.0, min(1.0, y2 / max(1, screen_h)))
        idx += 1
        elements.append(
            UIElement(
                element_id=f"e{idx}",
                role=cls_name or "node",
                name=label[:120],
                norm_box=(nx1, ny1, nx2, ny2),
                enabled=enabled,
                source="android_uiautomator",
            )
        )

    return ScreenState(
        window_title=detected_pkg,
        process_name=detected_pkg,
        viewport_w=screen_w,
        viewport_h=screen_h,
        elements=tuple(elements),
    )


def format_compact_screen_map(state: ScreenState, *, max_elements: int = 50) -> str:
    """Render a ScreenState into a compact numbered element map (~90% fewer tokens than screenshots)."""
    header = f"WINDOW: {state.window_title or 'unknown'} | PROCESS: {state.process_name or 'unknown'} | SIZE: {state.viewport_w}x{state.viewport_h}"
    lines = [header, "ELEMENTS:"]
    for el in state.elements[:max_elements]:
        ncx, ncy = el.center_norm()
        cx = int(round(ncx * state.viewport_w))
        cy = int(round(ncy * state.viewport_h))
        state_flag = "" if el.enabled else " [disabled]"
        lines.append(f"  [{el.element_id}] {el.role} \"{el.name}\" @({cx},{cy}){state_flag}")
    return "\n".join(lines)


@dataclass
class HelioxStepRecord:
    step: int
    target: str
    action_kind: str
    element_id: Optional[str]
    xy: Optional[Tuple[int, int]]
    text: str
    allowed: bool
    reason: str
    screen_changed: bool
    elapsed_ms: float
    receipt_sig: Optional[str] = None


@dataclass
class HelioxRunResult:
    run_id: str
    goal: str
    target: str
    status: str  # completed | blocked | budget_exceeded | loop_broken | human_preempted | max_steps
    final_message: str
    steps: List[HelioxStepRecord] = field(default_factory=list)
    elapsed_ms: float = 0.0
    compactions: int = 0


class HelioxOperator:
    """Unified closed-loop Desktop + Android Phone Operator governed by Haris ONE.

    Accepts any `decider(goal, screen_map, history) -> dict` callback (which can
    wrap local Ollama, Gemini, Claude, OpenAI, or DeepSeek via `HarisLlmGateway`).
    """

    def __init__(
        self,
        *,
        target: str = "desktop",
        observer: Callable[[], ScreenState],
        executor: Callable[[VisionAction, Optional[Tuple[int, int]], ScreenState], Tuple[bool, str]],
        decider: Callable[[str, str, List[Dict[str, Any]]], Dict[str, Any]],
        proof_chain: Optional[ProofChain] = None,
        memory: Optional[PersistentBM25Memory] = None,
        budget: Optional[RunBudget] = None,
        compactor: Optional[ContextCompactor] = None,
        loop_guard: Optional[LoopGuard] = None,
        dry_run: bool = False,
    ) -> None:
        if target not in ("desktop", "phone", "hybrid"):
            raise ValueError(f"unsupported target: {target!r}")
        self.target = target
        self.observer = observer
        self.executor = executor
        self.decider = decider
        self.proof_chain = proof_chain
        self.memory = memory
        self.budget = budget or RunBudget(max_steps=12, max_wall_sec=120.0)
        self.compactor = compactor or ContextCompactor(max_tokens=8000, keep_recent=5)
        self.loop_guard = loop_guard or LoopGuard(max_repeats=2)
        self.clipboard_fw = ClipboardFirewall()
        self.screen_breaker = ThreeTierLoopBreaker()
        self.dry_run = dry_run
        self._human_preempted = False

    def preempt_by_human(self) -> None:
        """Immediate kill-switch: yields control to the human without fighting for the pointer."""
        self._human_preempted = True

    def resume_after_human(self) -> None:
        self._human_preempted = False

    @staticmethod
    def _resolve_element_xy(state: ScreenState, element_id: Optional[str], raw_xy: Optional[Tuple[int, int]]) -> Optional[Tuple[int, int]]:
        if element_id:
            for el in state.elements:
                if el.element_id == element_id:
                    ncx, ncy = el.center_norm()
                    return (int(round(ncx * state.viewport_w)), int(round(ncy * state.viewport_h)))
        return raw_xy

    def run(self, goal: str) -> HelioxRunResult:
        t0 = time.perf_counter()
        run_id = f"heliox-{int(time.time() * 1000)}"
        history: List[Dict[str, Any]] = []
        records: List[HelioxStepRecord] = []
        total_compactions = 0

        recalled = self.memory.recall(goal, namespace=f"heliox:{self.target}", limit=3) if self.memory else []
        if recalled:
            history.append({"step": 0, "memory_hints": [r["content"] for r in recalled]})

        for step_num in range(1, self.budget.max_steps + 1):
            if self._human_preempted:
                return HelioxRunResult(
                    run_id=run_id, goal=goal, target=self.target, status="human_preempted",
                    final_message="Paused immediately on human preemption.",
                    steps=records, elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    compactions=total_compactions,
                )

            ok_budget, budget_reason = self.budget.check()
            if not ok_budget:
                return HelioxRunResult(
                    run_id=run_id, goal=goal, target=self.target, status="budget_exceeded",
                    final_message=budget_reason,
                    steps=records, elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    compactions=total_compactions,
                )

            st_t0 = time.perf_counter()
            pre_state = self.observer()
            pre_hash = pre_state.structural_hash()

            # 1. Haris Never-List Window Gate BEFORE even sending screen to LLM!
            blocked_win, win_reason = NeverWindowGuard.is_blocked(
                pre_state.window_title, pre_state.process_name
            )
            if blocked_win:
                sig = self._record_proof(run_id, "observe", "deny", win_reason, pre_state.window_title)
                records.append(HelioxStepRecord(
                    step=step_num, target=self.target, action_kind="observe", element_id=None, xy=None,
                    text="", allowed=False, reason=win_reason, screen_changed=False,
                    elapsed_ms=round((time.perf_counter() - st_t0) * 1000.0, 2), receipt_sig=sig,
                ))
                return HelioxRunResult(
                    run_id=run_id, goal=goal, target=self.target, status="blocked",
                    final_message=f"Blocked by Haris Never-List: {win_reason}",
                    steps=records, elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    compactions=total_compactions,
                )

            # 2. Compact history & ask LLM decider for next structured action
            comp = self.compactor.compact(history)
            if comp.compacted_count > 0:
                history = comp.observations
                total_compactions += comp.compacted_count

            screen_map = format_compact_screen_map(pre_state)
            decision = self.decider(goal, screen_map, history)
            kind = str(decision.get("kind", "done")).lower().strip()
            el_id = decision.get("element_id")
            text_arg = str(decision.get("text", ""))
            raw_xy = tuple(decision["xy"]) if isinstance(decision.get("xy"), (list, tuple)) and len(decision["xy"]) == 2 else None

            if kind == "done":
                summary = str(decision.get("summary") or "Goal completed.")
                if self.memory:
                    self.memory.put(
                        f"run/{run_id}",
                        f"Goal: {goal} | Steps: {len(records)} | Outcome: {summary}",
                        namespace=f"heliox:{self.target}",
                        tags=[self.target, "completed"],
                    )
                return HelioxRunResult(
                    run_id=run_id, goal=goal, target=self.target, status="completed",
                    final_message=summary, steps=records,
                    elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    compactions=total_compactions,
                )

            # 3. Clipboard / ClickFix guard on type/paste actions
            if kind in ("type", "paste") and text_arg:
                ok_clip, clip_reason = self.clipboard_fw.check_paste(
                    text_arg, window_title=pre_state.window_title, process_name=pre_state.process_name
                )
                if not ok_clip:
                    sig = self._record_proof(run_id, kind, "deny", clip_reason, pre_state.window_title)
                    records.append(HelioxStepRecord(
                        step=step_num, target=self.target, action_kind=kind, element_id=el_id, xy=raw_xy,
                        text="[REDACTED]", allowed=False, reason=clip_reason, screen_changed=False,
                        elapsed_ms=round((time.perf_counter() - st_t0) * 1000.0, 2), receipt_sig=sig,
                    ))
                    return HelioxRunResult(
                        run_id=run_id, goal=goal, target=self.target, status="blocked",
                        final_message=f"Blocked by ClipboardFirewall: {clip_reason}",
                        steps=records, elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                        compactions=total_compactions,
                    )

            # 4. Resolve element_id -> exact coordinates & execute (or dry-run)
            xy = self._resolve_element_xy(pre_state, el_id, raw_xy)
            action = VisionAction(kind=kind, element_id=el_id, text=text_arg)
            if self.dry_run:
                exec_ok, exec_reason = True, "dry_run_ok"
                post_hash = pre_hash
            else:
                exec_ok, exec_reason = self.executor(action, xy, pre_state)
                post_state = self.observer()
                post_hash = post_state.structural_hash()

            screen_changed = (post_hash != pre_hash) if not self.dry_run else True
            sig = self._record_proof(run_id, kind, "allow" if exec_ok else "error", exec_reason, str(el_id or xy or ""))
            self.budget.record_step()

            rec = HelioxStepRecord(
                step=step_num, target=self.target, action_kind=kind, element_id=el_id, xy=xy,
                text=text_arg[:60], allowed=exec_ok, reason=exec_reason, screen_changed=screen_changed,
                elapsed_ms=round((time.perf_counter() - st_t0) * 1000.0, 2), receipt_sig=sig,
            )
            records.append(rec)
            history.append({
                "step": step_num, "kind": kind, "element_id": el_id, "xy": xy,
                "ok": exec_ok, "reason": exec_reason, "screen_changed": screen_changed,
            })

            # 5. LoopGuard + Screen-Diff ThreeTierLoopBreaker
            lg = self.loop_guard.record(kind, {"element_id": el_id, "xy": xy, "text": text_arg}, ok=exec_ok and screen_changed)
            if lg.tripped:
                return HelioxRunResult(
                    run_id=run_id, goal=goal, target=self.target, status="loop_broken",
                    final_message=lg.recommendation, steps=records,
                    elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    compactions=total_compactions,
                )

            if not self.dry_run:
                lb = self.screen_breaker.observe(action.signature(), pre_hash, post_hash)
                if lb.tier >= 3:
                    return HelioxRunResult(
                        run_id=run_id, goal=goal, target=self.target, status="loop_broken",
                        final_message=f"Screen unchanged after repeated actions: {lb.directive}",
                        steps=records, elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                        compactions=total_compactions,
                    )

        return HelioxRunResult(
            run_id=run_id, goal=goal, target=self.target, status="max_steps",
            final_message=f"Reached max_steps ({self.budget.max_steps}).",
            steps=records, elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            compactions=total_compactions,
        )

    def _record_proof(self, run_id: str, action: str, verdict: str, reason: str, target_ref: str) -> Optional[str]:
        if self.proof_chain is None:
            return None
        rec = self.proof_chain.append(
            event_type=f"heliox_{self.target}",
            actor_id=run_id,
            intent={"action": action, "target": self.target},
            verdict=verdict,
            reason_codes=[reason],
            target_ref=target_ref,
            outcome_status=verdict,
        )
        return getattr(rec, "leaf_hash", None) or getattr(rec, "entry_hash", None) or (rec.get("leaf_hash") or rec.get("entry_hash") if isinstance(rec, dict) else str(rec))

    @staticmethod
    def as_mcp_tools() -> List[Dict[str, Any]]:
        """Expose Heliox Desktop + Phone operator as MCP-compatible tool definitions."""
        return [
            {
                "name": "heliox_observe_screen",
                "description": "Observe current desktop AX-tree or Android UI tree as a compact numbered element map (Haris Never-List enforced).",
                "inputSchema": {"type": "object", "properties": {"target": {"type": "string", "enum": ["desktop", "phone"]}}, "required": ["target"]},
            },
            {
                "name": "heliox_tap_element",
                "description": "Tap or click a UI element by element_id or visible text label on desktop or Android phone.",
                "inputSchema": {"type": "object", "properties": {"target": {"type": "string", "enum": ["desktop", "phone"]}, "element_id": {"type": "string"}, "text": {"type": "string"}}, "required": ["target"]},
            },
            {
                "name": "heliox_type_text",
                "description": "Type text into the active desktop or Android field (ClipboardFirewall & Never-List enforced).",
                "inputSchema": {"type": "object", "properties": {"target": {"type": "string", "enum": ["desktop", "phone"]}, "text": {"type": "string"}}, "required": ["target", "text"]},
            },
            {
                "name": "heliox_phone_notifications",
                "description": "Read active Android notifications with automatic OTP/secret redaction.",
                "inputSchema": {"type": "object", "properties": {}},
            },
        ]
