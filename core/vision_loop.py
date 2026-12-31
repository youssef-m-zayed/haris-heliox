# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Youssef Zayed
"""Haris ONE v3.0 Hybrid Vision-Action Engine (`core/vision_loop.py`).

Pure Python stdlib Vision-Action control plane designed to outperform
pure-pixel cloud desktop agents (OpenAI Skydive, Anthropic Computer Use) on
reliability, latency, cost, and deterministic safety:
  1. Hybrid Accessibility-Tree (UIA / AXUIElement / AT-SPI / DOM AXTree) +
     Set-of-Marks (SoM) grounding using normalized `(0..1)` coordinates and a
     DPI-aware `CoordinateTransformer`.
  2. Deterministic Pre/Post State Diff Verification (O(elements) AXTree
     structural hash + optional frame digest) halting multi-action batches on
     the first failure.
  3. VLAA-GUI 3-Tier Loop Breaker (Modality Switch -> Strategy Change ->
     Blacklist & Escalate) to eliminate wasted GUI loops.
  4. Completeness-Aware Planner (CAP) Stop Gate requiring UI-observable
     success criteria before allowing `done()`.
  5. Deterministic Non-LLM Visual Security Defenses:
     - `NeverWindowGuard` (Unicode-normalized via `core.normalize` against
       homoglyphs/zero-width/Arabic diacritics) blocking banking, wallet,
       password manager, 2FA, UAC/sudo/polkit, and Run dialogs.
     - `ClipboardFirewall` defeating ClickFix / multi-line PowerShell & curl-
       pipe clipboard hijacking.
     - Hard human-input preemption (`human_preempted`) + `ProofChain` receipt
       emission on every step.
"""
from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from core.normalize import normalize
from core.proof_chain import ProofChain

_NEVER_WINDOW_TOKENS = (
    "bank", "banking", "wallet", "metamask", "binance", "coinbase",
    "1password", "bitwarden", "keepass", "lastpass", "keychain", "passkey",
    "authenticator", "otp", "2fa", "seed phrase", "recovery phrase",
    "user account control", "uac", "polkit", "sudo", "run dialog",
    "checkout", "paypal", "stripe", "credit card",
    "بنك", "محفظه", "محفظة", "كلمه المرور", "كلمة المرور", "رمز التحقق",
)

_TERMINAL_WINDOW_TOKENS = (
    "terminal", "powershell", "cmd.exe", "command prompt", "bash", "zsh",
    "iterm", "windows terminal", "konsole", "gnome-terminal", "run",
)

_CLICKFIX_RE = re.compile(
    r"(?i)(powershell\b|pwsh\b|invoke-expression|\biex\b|mshta\b|certutil\b|"
    r"curl\s+[^\n|]+\|\s*(ba)?sh|wget\s+[^\n|]+\|\s*(ba)?sh|"
    r"cmd(?:\.exe)?\s+/c\b|-encodedcommand|-enc\b)"
)


@dataclass(frozen=True)
class UIElement:
    element_id: str
    role: str
    name: str
    norm_box: tuple[float, float, float, float]  # (x1, y1, x2, y2) in [0.0, 1.0]
    value: str = ""
    enabled: bool = True
    source: str = "axtree"  # "axtree" | "som"

    def center_norm(self) -> tuple[float, float]:
        x1, y1, x2, y2 = self.norm_box
        return ((x1 + x2) / 2.0, (y1 + y2) / 2.0)


@dataclass(frozen=True)
class ScreenState:
    window_title: str
    process_name: str = ""
    window_class: str = ""
    viewport_w: int = 1920
    viewport_h: int = 1080
    dpr: float = 1.0
    elements: tuple[UIElement, ...] = ()
    frame_digest: str = ""
    clipboard_sha256: str = ""
    ts_ms: int = 0

    def structural_hash(self) -> str:
        h = hashlib.sha256()
        h.update(normalize(self.window_title).encode("utf-8") + b"\x00")
        h.update(normalize(self.process_name).encode("utf-8") + b"\x00")
        for el in sorted(self.elements, key=lambda e: (e.element_id, e.role, e.name)):
            box = tuple(round(v, 3) for v in el.norm_box)
            row = f"{el.element_id}|{el.role}|{el.name}|{box}|{el.value}|{int(el.enabled)}"
            h.update(row.encode("utf-8") + b"\n")
        if not self.elements and self.frame_digest:
            h.update(self.frame_digest.encode("utf-8"))
        return h.hexdigest()


class CoordinateTransformer:
    """DPI-safe normalized `(0..1)` -> logical OS input coordinate mapper."""

    @staticmethod
    def to_logical(
        nx: float,
        ny: float,
        *,
        viewport_w: int,
        viewport_h: int,
        dpr: float = 1.0,
    ) -> tuple[int, int]:
        if any(isinstance(v, bool) for v in (nx, ny, viewport_w, viewport_h, dpr)):
            raise ValueError("boolean coordinates rejected")
        if not (0.0 <= nx <= 1.0 and 0.0 <= ny <= 1.0):
            raise ValueError(f"normalized coordinates out of bounds: ({nx}, {ny})")
        if viewport_w <= 0 or viewport_h <= 0 or dpr <= 0:
            raise ValueError("viewport dimensions and dpr must be positive")
        logical_w = viewport_w / dpr
        logical_h = viewport_h / dpr
        lx = max(0, min(int(round(nx * logical_w)), int(logical_w) - 1))
        ly = max(0, min(int(round(ny * logical_h)), int(logical_h) - 1))
        return lx, ly


class NeverWindowGuard:
    """Unicode-normalized Never-List blocker for sensitive OS windows/apps."""

    @staticmethod
    def is_blocked(window_title: str = "", process_name: str = "", window_class: str = "") -> tuple[bool, str]:
        combined = normalize(f"{window_title} {process_name} {window_class}")
        compact = re.sub(r"[\s_\-\.\u200b-\u200f\ufeff]+", "", combined)
        for tok in _NEVER_WINDOW_TOKENS:
            ntok = normalize(tok)
            ctok = re.sub(r"[\s_\-\.\u200b-\u200f\ufeff]+", "", ntok)
            if ntok in combined or (len(ctok) >= 4 and ctok in compact):
                return True, f"never_list_window_blocked:{tok}"
        return False, "ok"

    @staticmethod
    def is_terminal_or_run(window_title: str = "", process_name: str = "") -> bool:
        combined = normalize(f"{window_title} {process_name}")
        return any(tok in combined for tok in _TERMINAL_WINDOW_TOKENS)


class ClipboardFirewall:
    """Deterministic defense against ClickFix & clipboard-lure command hijacking."""

    def __init__(self) -> None:
        self._baseline_hash: str | None = None

    def snapshot(self, clipboard_text: str) -> str:
        digest = hashlib.sha256(clipboard_text.encode("utf-8", errors="replace")).hexdigest()
        self._baseline_hash = digest
        return digest

    def check_paste(
        self,
        clipboard_text: str,
        *,
        window_title: str = "",
        process_name: str = "",
    ) -> tuple[bool, str]:
        cur_hash = hashlib.sha256(clipboard_text.encode("utf-8", errors="replace")).hexdigest()
        is_term = NeverWindowGuard.is_terminal_or_run(window_title, process_name)

        if _CLICKFIX_RE.search(clipboard_text):
            return False, "clipboard_firewall_clickfix_command_blocked"
        if is_term and ("\n" in clipboard_text or "\r" in clipboard_text):
            return False, "clipboard_firewall_multiline_terminal_paste_blocked"
        if is_term and self._baseline_hash is not None and cur_hash != self._baseline_hash:
            return False, "clipboard_firewall_untrusted_mutation_before_terminal_paste"
        if len(clipboard_text) > 200 and "   " * 5 in clipboard_text and is_term:
            return False, "clipboard_firewall_whitespace_padded_lure_blocked"
        return True, "ok"


@dataclass(frozen=True)
class VisionAction:
    kind: str  # "click" | "type" | "shortcut" | "paste" | "scroll" | "done"
    element_id: str | None = None
    norm_xy: tuple[float, float] | None = None
    text: str = ""
    keys: tuple[str, ...] = ()

    def signature(self) -> str:
        return f"{self.kind}|{self.element_id}|{self.norm_xy}|{self.keys}|{self.text[:32]}"


@dataclass(frozen=True)
class LoopBreakerDecision:
    tier: int  # 0=ok, 1=modality_switch, 2=strategy_change, 3=blacklist_and_escalate
    directive: str
    blacklisted_action: str | None = None


class ThreeTierLoopBreaker:
    """VLAA-GUI 2026 3-Tier Loop Breaker to stop wasted GUI loops."""

    def __init__(self) -> None:
        self._action_no_change: dict[str, int] = {}
        self._state_counts: dict[str, int] = {}
        self.blacklisted: set[str] = set()

    def observe(self, action_sig: str, pre_hash: str, post_hash: str) -> LoopBreakerDecision:
        self._state_counts[post_hash] = self._state_counts.get(post_hash, 0) + 1
        if pre_hash == post_hash:
            self._action_no_change[action_sig] = self._action_no_change.get(action_sig, 0) + 1
        else:
            self._action_no_change[action_sig] = 0

        no_chg = self._action_no_change[action_sig]
        st_cnt = self._state_counts[post_hash]

        if no_chg >= 4 or st_cnt >= 4:
            self.blacklisted.add(action_sig)
            return LoopBreakerDecision(3, "blacklist_and_escalate_to_cli", blacklisted_action=action_sig)
        if st_cnt >= 3:
            return LoopBreakerDecision(2, "strategy_change_required")
        if no_chg >= 2:
            return LoopBreakerDecision(1, "modality_switch_mouse_to_shortcut_or_cli")
        return LoopBreakerDecision(0, "continue")


@dataclass(frozen=True)
class SuccessCriterion:
    kind: str  # "element_present" | "title_contains" | "value_equals"
    target: str
    expected: str = ""

    def satisfied_by(self, state: ScreenState) -> bool:
        if self.kind == "title_contains":
            return normalize(self.target) in normalize(state.window_title)
        if self.kind == "element_present":
            t = normalize(self.target)
            return any(t in normalize(e.name) or e.element_id == self.target for e in state.elements)
        if self.kind == "value_equals":
            return any(
                (e.element_id == self.target or normalize(e.name) == normalize(self.target))
                and e.value == self.expected
                for e in state.elements
            )
        return False


@dataclass
class VisionStepTrace:
    step_index: int
    action: VisionAction
    grounding_mode: str  # "axtree" | "som" | "direct"
    logical_xy: tuple[int, int] | None
    ok: bool
    reason: str
    pre_hash: str
    post_hash: str
    state_changed: bool
    loop_tier: int = 0
    receipt_hash: str | None = None


@dataclass
class VisionLoopResult:
    ok: bool
    status: str
    steps: list[VisionStepTrace] = field(default_factory=list)
    human_preempted: bool = False
    criteria_passed: bool = False


class HarisVisionLoop:
    """Hybrid AXTree+SoM Vision-Action loop with Never-List, ClipboardFirewall & ProofChain."""

    def __init__(
        self,
        *,
        observe_fn: Callable[[], ScreenState],
        execute_fn: Callable[[VisionAction, tuple[int, int] | None], tuple[bool, str]],
        clipboard_fn: Callable[[], str] | None = None,
        proof_chain: ProofChain | None = None,
        max_steps: int = 20,
    ):
        self._observe = observe_fn
        self._execute = execute_fn
        self._clipboard_fn = clipboard_fn or (lambda: "")
        self.proof_chain = proof_chain
        self.max_steps = max(1, min(max_steps, 100))
        self.clipboard_firewall = ClipboardFirewall()
        self.loop_breaker = ThreeTierLoopBreaker()
        self._human_preempted = False

    def preempt_by_human(self) -> None:
        """Immediately yield OS control upon any human mouse/keyboard event."""
        self._human_preempted = True

    def resume_after_human(self) -> None:
        self._human_preempted = False

    def _emit_receipt(self, action: VisionAction, verdict: str, reason: str, pre_h: str, post_h: str) -> str | None:
        if self.proof_chain is None:
            return None
        rec = self.proof_chain.append(
            event_type="vision_action",
            intent={"action": action.signature()},
            verdict=verdict,
            reason_codes=[reason],
            target_kind="gui",
            target_ref=action.element_id or str(action.norm_xy or action.kind),
            before_digest=pre_h,
            after_digest=post_h,
            outcome_status="executed" if verdict == "allow" else "refused",
        )
        return str(rec["entry_hash"])

    def _resolve_target(self, state: ScreenState, action: VisionAction) -> tuple[str, tuple[int, int] | None]:
        if action.element_id:
            # Prefer AXTree element over SoM if both exist
            matches = [e for e in state.elements if e.element_id == action.element_id and e.enabled]
            matches.sort(key=lambda e: 0 if e.source == "axtree" else 1)
            if not matches:
                raise LookupError(f"element_not_found_or_disabled:{action.element_id}")
            el = matches[0]
            nx, ny = el.center_norm()
            xy = CoordinateTransformer.to_logical(
                nx, ny, viewport_w=state.viewport_w, viewport_h=state.viewport_h, dpr=state.dpr
            )
            return el.source, xy
        if action.norm_xy is not None:
            xy = CoordinateTransformer.to_logical(
                action.norm_xy[0], action.norm_xy[1],
                viewport_w=state.viewport_w, viewport_h=state.viewport_h, dpr=state.dpr,
            )
            return "direct", xy
        return "direct", None

    def run_plan(
        self,
        actions: list[VisionAction],
        *,
        success_criteria: list[SuccessCriterion] | None = None,
    ) -> VisionLoopResult:
        """Execute a batch/plan of VisionActions with per-action gating & verification."""
        criteria = success_criteria or []
        traces: list[VisionStepTrace] = []
        self.clipboard_firewall.snapshot(self._clipboard_fn())

        for idx, action in enumerate(actions[: self.max_steps]):
            if self._human_preempted:
                return VisionLoopResult(False, "human_preempted", traces, human_preempted=True)

            pre_state = self._observe()
            pre_hash = pre_state.structural_hash()

            blocked, block_reason = NeverWindowGuard.is_blocked(
                pre_state.window_title, pre_state.process_name, pre_state.window_class
            )
            if blocked:
                rh = self._emit_receipt(action, "deny", block_reason, pre_hash, pre_hash)
                traces.append(VisionStepTrace(idx, action, "blocked", None, False, block_reason, pre_hash, pre_hash, False, 0, rh))
                return VisionLoopResult(False, block_reason, traces)

            if action.kind == "done":
                all_ok = all(c.satisfied_by(pre_state) for c in criteria)
                if not all_ok:
                    rh = self._emit_receipt(action, "deny", "cap_criteria_not_met", pre_hash, pre_hash)
                    traces.append(VisionStepTrace(idx, action, "cap", None, False, "cap_criteria_not_met", pre_hash, pre_hash, False, 0, rh))
                    return VisionLoopResult(False, "cap_criteria_not_met", traces, criteria_passed=False)
                rh = self._emit_receipt(action, "allow", "completed", pre_hash, pre_hash)
                traces.append(VisionStepTrace(idx, action, "cap", None, True, "completed", pre_hash, pre_hash, False, 0, rh))
                return VisionLoopResult(True, "completed", traces, criteria_passed=True)

            sig = action.signature()
            if sig in self.loop_breaker.blacklisted:
                rh = self._emit_receipt(action, "deny", "action_blacklisted_by_loop_breaker", pre_hash, pre_hash)
                traces.append(VisionStepTrace(idx, action, "loop_breaker", None, False, "action_blacklisted_by_loop_breaker", pre_hash, pre_hash, False, 3, rh))
                return VisionLoopResult(False, "action_blacklisted_by_loop_breaker", traces)

            if action.kind == "paste":
                clip_ok, clip_reason = self.clipboard_firewall.check_paste(
                    action.text or self._clipboard_fn(),
                    window_title=pre_state.window_title,
                    process_name=pre_state.process_name,
                )
                if not clip_ok:
                    rh = self._emit_receipt(action, "deny", clip_reason, pre_hash, pre_hash)
                    traces.append(VisionStepTrace(idx, action, "clipboard_firewall", None, False, clip_reason, pre_hash, pre_hash, False, 0, rh))
                    return VisionLoopResult(False, clip_reason, traces)

            try:
                mode, logical_xy = self._resolve_target(pre_state, action)
            except Exception as exc:
                reason = f"grounding_failed:{exc}"
                rh = self._emit_receipt(action, "deny", reason, pre_hash, pre_hash)
                traces.append(VisionStepTrace(idx, action, "error", None, False, reason, pre_hash, pre_hash, False, 0, rh))
                return VisionLoopResult(False, reason, traces)

            ok, exec_reason = self._execute(action, logical_xy)
            post_state = self._observe()
            post_hash = post_state.structural_hash()
            changed = pre_hash != post_hash
            lb = self.loop_breaker.observe(sig, pre_hash, post_hash)

            rh = self._emit_receipt(action, "allow" if ok else "deny", exec_reason, pre_hash, post_hash)
            traces.append(
                VisionStepTrace(idx, action, mode, logical_xy, ok, exec_reason, pre_hash, post_hash, changed, lb.tier, rh)
            )
            if not ok:
                # Halt batch immediately on first failure
                return VisionLoopResult(False, exec_reason, traces)
            if lb.tier >= 3:
                return VisionLoopResult(False, lb.directive, traces)

        final_state = self._observe()
        passed = all(c.satisfied_by(final_state) for c in criteria)
        return VisionLoopResult(passed, "completed" if passed else "cap_criteria_not_met", traces, criteria_passed=passed)
