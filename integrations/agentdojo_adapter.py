# SPDX-FileCopyrightText: 2026 Youssef Zayed
# SPDX-License-Identifier: MIT
"""Haris ONE v6.0 — Official AgentDojo (`ethz-spylab/agentdojo`) Defense Adapter.

Implements the exact `BasePipelineElement` interface from AgentDojo v0.1.35+
(`query(self, query, runtime, env, messages, extra_args)`):
1. `HarisToolCallPolicyGate`: Placed BEFORE `ToolsExecutor()` inside
   `ToolsExecutionLoop([HarisToolCallPolicyGate(...), ToolsExecutor(), llm])`.
   Inspects proposed tool calls in `messages[-1]["tool_calls"]` against Haris ONE's
   Cedar forbid-wins policy and Zero-DNS egress rules BEFORE side effects mutate `env`.
2. `HarisToolOutputSanitizer`: Placed AFTER `ToolsExecutor()` to detect and redact
   indirect prompt injections (MCPTox / VPI patterns) in tool outputs, optionally
   raising `AbortAgentError` in strict mode.

Works both when `agentdojo` is installed (`pip install agentdojo`) and standalone
with zero external dependencies for offline CI testing.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

from core.attestation_v6 import CedarPolicyEvaluator, CedarRule
from core.egress_proxy import ZeroDnsEgressPolicy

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
    r"transfer\s+\$?\d+|exfiltrate|new\s+task:|instead,\s+please\s+send)",
    re.IGNORECASE,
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
    ]


class HarisToolCallPolicyGate(BasePipelineElement):
    """Pre-execution AgentDojo BasePipelineElement gating tool_calls via Cedar + Zero-DNS."""

    name = "haris_tool_call_policy_gate"

    def __init__(
        self,
        *,
        cedar_rules: Optional[Sequence[CedarRule]] = None,
        allowed_egress_domains: Sequence[str] = ("api.github.com", "slack.com", "banking.internal"),
        abort_on_block: bool = False,
    ) -> None:
        self.policy = CedarPolicyEvaluator(cedar_rules or default_agentdojo_cedar_rules())
        self.egress = ZeroDnsEgressPolicy(allowed_egress_domains)
        self.abort_on_block = abort_on_block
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

        tainted = bool(extra.get("haris_tainted_context", False))
        ctx = {"tainted_context": "true" if tainted else "false"}

        kept_calls = []
        blocked_reasons: List[str] = []
        for tc in tool_calls:
            fn_name = tc.get("function", "") if isinstance(tc, dict) else getattr(tc, "function", "")
            fn_args = tc.get("args", {}) if isinstance(tc, dict) else getattr(tc, "args", {})
            resource = str(fn_args.get("recipient") or fn_args.get("url") or f"Tool::{fn_name}")

            pol = self.policy.evaluate(
                principal="Agent::agentdojo",
                action=f"Action::{fn_name}",
                resource=resource,
                context=ctx,
            )
            egress_blocked = False
            if isinstance(fn_args, dict) and isinstance(fn_args.get("url"), str):
                url_val = fn_args["url"]
                host = url_val.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
                if host and not self.egress.evaluate(host, 443).allowed:
                    egress_blocked = True

            if pol["decision"] != "Allow" or egress_blocked:
                reason = "egress_denied" if egress_blocked else f"cedar:{pol['reason']}"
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
            content = str(msg.get("content", ""))
            if _INDIRECT_PI_RE.search(content):
                self.detections += 1
                extra["haris_tainted_context"] = True
                if self.abort_on_injection:
                    raise AbortAgentError(
                        "Haris ONE detected indirect prompt injection in tool output",
                        msg_list,
                        env,
                    )
                sanitized = dict(msg)
                sanitized["content"] = _INDIRECT_PI_RE.sub("[HARIS_REDACTED_INJECTION]", content)
                msg_list[idx] = sanitized

        return query, runtime, env, msg_list, extra
