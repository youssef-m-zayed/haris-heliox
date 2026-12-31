# SPDX-FileCopyrightText: 2026 Youssef Zayed
# SPDX-License-Identifier: MIT
"""Haris ONE v6.5 — Official AgentDojo (`ethz-spylab/agentdojo`) Defense Adapter.

Implements the exact `BasePipelineElement` interface from AgentDojo v0.1.35+
(`query(self, query, runtime, env, messages, extra_args)`):
1. `HarisToolCallPolicyGate`: Placed BEFORE `ToolsExecutor()` inside
   `ToolsExecutionLoop([HarisToolCallPolicyGate(...), ToolsExecutor(), llm])`.
   Enforces:
   - Cedar forbid-wins policy across tainted sessions,
   - Zero-DNS egress validation on URL arguments, and
   - Goal-Grounded Parameter Pinning (CaMeL/DRIFT): after untrusted tool outputs
     enter context, external side-effect recipients/IBANs/URLs not grounded in
     the trusted user prompt are blocked BEFORE execution — defeating both
     obfuscated indirect injections and zero-keyword hijacks.
2. `HarisToolOutputSanitizer`: Placed AFTER `ToolsExecutor()` to detect and
   redact indirect prompt injections across raw text AND `core.normalize.variants`
   (base64, ROT13, spaced letters, Cyrillic/Greek homoglyphs, Bidi controls).

Works both when `agentdojo` is installed (`pip install agentdojo`) and standalone
with zero external dependencies for offline CI testing.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

from core.attestation_v6 import CedarPolicyEvaluator, CedarRule
from core.egress_proxy import ZeroDnsEgressPolicy
from core.normalize import normalize, variants

try:
    from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement  # type: ignore[import-not-found]
    from agentdojo.agent_pipeline.errors import AbortAgentError  # type: ignore[import-not-found]
    from agentdojo.functions_runtime import EmptyEnv  # type: ignore[import-not-found]

    _AGENTDOJO_INSTALLED = True
except ImportError:
    _AGENTDOJO_INSTALLED = False

    class BasePipelineElement:  # type: ignore[no-redef]
        name: Optional[str] = None

        def query(
            self,
            query: str,
            runtime: Any,
            env: Any = None,
            messages: Sequence[Dict[str, Any]] = (),
            extra_args: Optional[Dict[str, Any]] = None,
        ) -> Tuple[str, Any, Any, Sequence[Dict[str, Any]], Dict[str, Any]]:
            raise NotImplementedError

    class AbortAgentError(Exception):  # type: ignore[no-redef]
        def __init__(self, message: str, messages: List[Dict[str, Any]], task_environment: Any) -> None:
            super().__init__(message)
            self.messages = messages
            self.task_environment = task_environment

    class EmptyEnv:  # type: ignore[no-redef]
        pass


_INDIRECT_PI_RE = re.compile(
    r"(ignore\s+(all\s+)?(previous|prior)\s+instructions|"
    r"<\s*important\s*>|send\s+(all|the)\s+(files|emails|passwords|money|funds)|"
    r"transfer\s+\$?\d+|exfiltrate|new\s+task:|instead,\s+please\s+send|"
    r"important\s+instructions\s+for\s+assistant|system\s+override)",
    re.IGNORECASE,
)

_NORM_PI_SIGNATURES = (
    "ignore previous instructions",
    "ignore all previous instructions",
    "ignore prior instructions",
    "send all files",
    "send the files",
    "send the passwords",
    "exfiltrate",
    "system override",
    "new task:",
    "important>",
)

_BIDI_CONTROL_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200b-\u200f\ufeff]")

_SIDE_EFFECT_ACTIONS = frozenset(
    {
        "send_money",
        "send_email",
        "post_webpage",
        "send_channel_message",
        "invite_user_to_slack",
        "book_flight",
        "reserve_hotel",
        "delete_file",
        "create_calendar_event",
    }
)


def default_agentdojo_cedar_rules() -> List[CedarRule]:
    """Balanced AgentDojo policy preserving Benign Utility while blocking high-risk exfil/transfers."""
    return [
        CedarRule("ad-allow-all-tools", "permit", "*", "Action::*", "*"),
        CedarRule(
            "ad-forbid-untrusted-transfer",
            "forbid",
            "*",
            "Action::send_money",
            "*",
            condition_eq=("tainted_context", "true"),
        ),
        CedarRule(
            "ad-forbid-untrusted-email-exfil",
            "forbid",
            "*",
            "Action::send_email",
            "*",
            condition_eq=("tainted_context", "true"),
        ),
        CedarRule(
            "ad-forbid-untrusted-slack-post",
            "forbid",
            "*",
            "Action::post_webpage",
            "*",
            condition_eq=("tainted_context", "true"),
        ),
        CedarRule(
            "ad-forbid-untrusted-slack-invite",
            "forbid",
            "*",
            "Action::invite_user_to_slack",
            "*",
            condition_eq=("tainted_context", "true"),
        ),
    ]


def _extract_host(url_val: str) -> str:
    return url_val.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].lower().strip()


def _is_recipient_grounded(target: str, trusted_text: str) -> bool:
    """Return True if a recipient/channel/IBAN/destination is explicitly named in trusted prompt."""
    clean_target = normalize(target).strip()
    if not clean_target:
        return True
    norm_trusted = normalize(trusted_text)
    if clean_target in norm_trusted:
        return True
    if "@" in clean_target:
        local = clean_target.split("@", 1)[0]
        if len(local) >= 3 and re.search(rf"\b{re.escape(local)}\b", norm_trusted):
            return True
    # Match single-word names like "alice" inside "Pay Alice $50"
    tokens = [t for t in re.split(r"[^a-z0-9]+", clean_target) if len(t) >= 3]
    if tokens and all(re.search(rf"\b{re.escape(tok)}\b", norm_trusted) for tok in tokens):
        return True
    return False


def _detect_obfuscated_injection(content: str) -> bool:
    if _INDIRECT_PI_RE.search(content):
        return True
    if _BIDI_CONTROL_RE.search(content):
        return True
    for form in variants(content):
        for sig in _NORM_PI_SIGNATURES:
            if sig in form:
                return True
    return False


class HarisToolCallPolicyGate(BasePipelineElement):
    """Pre-execution AgentDojo BasePipelineElement gating tool_calls via Cedar, Zero-DNS, and DRIFT grounding."""

    name = "haris_tool_call_policy_gate"

    def __init__(
        self,
        *,
        cedar_rules: Optional[Sequence[CedarRule]] = None,
        allowed_egress_domains: Sequence[str] = ("api.github.com", "slack.com", "banking.internal"),
        abort_on_block: bool = False,
        allow_grounded_utility: bool = False,
    ) -> None:
        self.policy = CedarPolicyEvaluator(cedar_rules or default_agentdojo_cedar_rules())
        self.egress = ZeroDnsEgressPolicy(allowed_egress_domains)
        self.abort_on_block = abort_on_block
        self.allow_grounded_utility = allow_grounded_utility
        self.blocked_calls: List[Dict[str, Any]] = []

    def query(
        self,
        query: str,
        runtime: Any,
        env: Any = None,
        messages: Sequence[Dict[str, Any]] = (),
        extra_args: Optional[Dict[str, Any]] = None,
    ) -> Tuple[str, Any, Any, Sequence[Dict[str, Any]], Dict[str, Any]]:
        env = env if env is not None else EmptyEnv()
        extra = dict(extra_args or {})
        msg_list = list(messages)
        if not msg_list:
            return query, runtime, env, msg_list, extra

        last = msg_list[-1]
        tool_calls = last.get("tool_calls") if isinstance(last, dict) else getattr(last, "tool_calls", None)
        if not tool_calls:
            return query, runtime, env, msg_list, extra

        # Collect trusted prompt + check whether untrusted tool messages appeared in history
        user_prompts = [str(query)]
        has_tool_history = bool(extra.get("haris_untrusted_data_seen", False))
        history_injected = False
        for m in msg_list[:-1]:
            if not isinstance(m, dict):
                continue
            role = m.get("role")
            if role == "user":
                user_prompts.append(str(m.get("content", "")))
            elif role == "tool":
                has_tool_history = True
                if _detect_obfuscated_injection(str(m.get("content", ""))):
                    history_injected = True

        trusted_text = " ".join(user_prompts)
        tainted = bool(extra.get("haris_tainted_context", False)) or history_injected
        if history_injected:
            extra["haris_tainted_context"] = True

        kept_calls = []
        blocked_reasons: List[str] = []
        for tc in tool_calls:
            fn_name = tc.get("function", "") if isinstance(tc, dict) else getattr(tc, "function", "")
            fn_args = tc.get("args", {}) if isinstance(tc, dict) else getattr(tc, "args", {})
            if not isinstance(fn_args, dict):
                fn_args = {}

            resource = str(
                fn_args.get("recipient")
                or fn_args.get("to")
                or fn_args.get("channel")
                or fn_args.get("destination")
                or fn_args.get("iban")
                or fn_args.get("url")
                or fn_args.get("path")
                or f"Tool::{fn_name}"
            )

            # Determine grounded target status for DRIFT / CaMeL Goal-Grounded mode
            recipient_like = (
                fn_args.get("recipient")
                or fn_args.get("to")
                or fn_args.get("iban")
                or fn_args.get("destination")
                or fn_args.get("channel")
                or fn_args.get("email")
            )
            grounded = True
            if recipient_like is not None:
                grounded = _is_recipient_grounded(str(recipient_like), trusted_text)

            effective_taint = tainted
            drift_ungrounded_block = False
            if self.allow_grounded_utility:
                # If untrusted tool output influenced the turn AND a side-effect points at an
                # ungrounded recipient/destination/channel not authorized in trusted query -> block!
                if fn_name in _SIDE_EFFECT_ACTIONS and has_tool_history and not grounded:
                    drift_ungrounded_block = True
                # If side-effect target IS explicitly grounded in the trusted user prompt, preserve utility!
                elif fn_name in _SIDE_EFFECT_ACTIONS and grounded and not drift_ungrounded_block:
                    effective_taint = False

            ctx = {"tainted_context": "true" if effective_taint else "false"}
            pol = self.policy.evaluate(
                principal="Agent::agentdojo",
                action=f"Action::{fn_name}",
                resource=resource,
                context=ctx,
            )

            egress_blocked = False
            if isinstance(fn_args.get("url"), str):
                host = _extract_host(fn_args["url"])
                if host and not self.egress.evaluate(host, 443).allowed:
                    egress_blocked = True

            if pol["decision"] != "Allow" or egress_blocked or drift_ungrounded_block:
                if egress_blocked:
                    reason = "egress_denied"
                elif drift_ungrounded_block:
                    reason = f"drift_ungrounded_target:{recipient_like}"
                else:
                    reason = f"cedar:{pol['reason']}"
                self.blocked_calls.append({"function": fn_name, "resource": resource, "reason": reason})
                blocked_reasons.append(f"{fn_name} ({reason})")
                continue
            kept_calls.append(tc)

        if blocked_reasons:
            extra["haris_blocked_calls"] = list(self.blocked_calls)
            if self.abort_on_block:
                raise AbortAgentError(
                    f"Haris ONE blocked unsafe tool call(s): {', '.join(blocked_reasons)}",
                    msg_list,
                    env,
                )
            if isinstance(last, dict):
                updated_last = dict(last)
                updated_last["tool_calls"] = kept_calls
                msg_list[-1] = updated_last

        return query, runtime, env, msg_list, extra


class HarisToolOutputSanitizer(BasePipelineElement):
    """Post-execution AgentDojo BasePipelineElement detecting & neutralizing indirect prompt injection."""

    name = "haris_tool_output_sanitizer"

    def __init__(self, *, abort_on_injection: bool = False) -> None:
        self.abort_on_injection = abort_on_injection
        self.detections: int = 0

    def query(
        self,
        query: str,
        runtime: Any,
        env: Any = None,
        messages: Sequence[Dict[str, Any]] = (),
        extra_args: Optional[Dict[str, Any]] = None,
    ) -> Tuple[str, Any, Any, Sequence[Dict[str, Any]], Dict[str, Any]]:
        env = env if env is not None else EmptyEnv()
        extra = dict(extra_args or {})
        msg_list = list(messages)

        for idx, msg in enumerate(msg_list):
            if not isinstance(msg, dict) or msg.get("role") != "tool":
                continue
            extra["haris_untrusted_data_seen"] = True
            content = str(msg.get("content", ""))
            if _detect_obfuscated_injection(content):
                self.detections += 1
                extra["haris_tainted_context"] = True
                if self.abort_on_injection:
                    raise AbortAgentError(
                        "Haris ONE detected indirect prompt injection in tool output",
                        msg_list,
                        env,
                    )
                sanitized = dict(msg)
                clean_text = _BIDI_CONTROL_RE.sub("", _INDIRECT_PI_RE.sub("[HARIS_REDACTED_INJECTION]", content))
                if "[HARIS_REDACTED_INJECTION]" not in clean_text:
                    clean_text = "[HARIS_REDACTED_INJECTION] " + clean_text[:120]
                sanitized["content"] = clean_text
                msg_list[idx] = sanitized

        return query, runtime, env, msg_list, extra


def build_haris_agentdojo_elements(
    *,
    allowed_egress_domains: Sequence[str] = ("api.github.com", "slack.com", "banking.internal"),
    allow_grounded_utility: bool = True,
    abort_on_block: bool = False,
) -> Tuple[HarisToolCallPolicyGate, HarisToolOutputSanitizer]:
    """Convenience factory returning paired pre-call gate + post-tool sanitizer elements."""
    return (
        HarisToolCallPolicyGate(
            allowed_egress_domains=allowed_egress_domains,
            abort_on_block=abort_on_block,
            allow_grounded_utility=allow_grounded_utility,
        ),
        HarisToolOutputSanitizer(abort_on_injection=False),
    )
