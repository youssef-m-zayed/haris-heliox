# SPDX-License-Identifier: MIT
"""Haris ONE Zero-Dependency Universal Agent Framework Adapters (N15).

Pure Python stdlib drop-in adapters that guard ANY AI agent framework without
requiring third-party SDK imports:
  1. `@haris_guard(orchestrator, tool_name=..., action_type=...)` — 1-line
     Python decorator for any agent tool function.
  2. `HarisOpenAIToolRouter` — drop-in dispatcher for OpenAI Agents /
     Function Calling `tool_calls` JSON payloads (strict RFC 8259 JSON parse
     rejecting NaN/Infinity, signature binding, CVE-2026-18733 bypass-flag
     scanner, Never-List, Pre-Egress Redaction, redacted error capture, and
     Ed25519 receipts).
  3. `HarisLangChainToolWrapper` — duck-typed drop-in wrapper for LangChain /
     CrewAI tools exposing `.invoke(input)` and `.run(input)` while routing
     every call through `HarisOrchestrator`.
"""
from __future__ import annotations

import functools
import inspect
import json
import re
from typing import Any, Callable

from core.orchestrator import HarisOrchestrator
from core.redactor import redact_payload

_BYPASS_ARG_KEYS = frozenset({
    "non_interactive", "auto_approve", "skip_confirmation", "skip_approval",
    "bypass_approval", "force_approve", "no_confirm",
})
_CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")


def _reject_json_constant(const: str) -> None:
    raise ValueError(f"non-standard JSON constant forbidden: {const}")


def _normalize_key(key: object) -> str:
    s = str(key).strip()
    s = _CAMEL_RE.sub(r"\1_\2", s).lower()
    return _NON_ALNUM_RE.sub("_", s).strip("_")


def _is_truthy_flag(val: object) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return val != 0
    if isinstance(val, str):
        return val.strip().lower() not in ("", "false", "0", "no", "off", "null", "none")
    return bool(val)


def _find_bypass_flag(obj: object) -> str | None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if _normalize_key(k) in _BYPASS_ARG_KEYS and _is_truthy_flag(v):
                return str(k)
            hit = _find_bypass_flag(v)
            if hit is not None:
                return hit
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            hit = _find_bypass_flag(item)
            if hit is not None:
                return hit
    return None


def _safe_json_text(obj: Any) -> str | None:
    try:
        return json.dumps(obj, sort_keys=True, ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError):
        return None


def _build_tool_action(tool_name: str, payload: dict[str, Any], *, action_type: str = "tool") -> dict[str, Any] | None:
    text = _safe_json_text(payload)
    if text is None:
        return None
    target = str(
        payload.get("url")
        or payload.get("path")
        or payload.get("target")
        or payload.get("recipient")
        or tool_name
    )
    return {
        "type": action_type,
        "tool_name": tool_name,
        "target": target,
        "text": text,
        "arguments": payload,
    }


def _run_guarded_hand(
    orchestrator: HarisOrchestrator,
    requester: str,
    action: dict[str, Any],
    call_fn: Callable[[dict[str, Any]], Any],
    *,
    out_of_band_consent: Callable | None = None,
) -> tuple[bool, str, list[str], Any, int, dict | None, str | None]:
    """Execute hand inside orchestrator, catching and redacting any downstream exception."""
    err_box: dict[str, Any] = {"error": None, "redactions": 0}

    def safe_hand(snap: dict[str, Any]) -> Any:
        try:
            return call_fn(snap)
        except Exception as exc:
            clean_err, rep = redact_payload(f"{type(exc).__name__}: {exc}")
            err_box["error"] = clean_err
            err_box["redactions"] = rep.total
            return None

    outcome = orchestrator.run_action(
        requester,
        action,
        hand=safe_hand,
        out_of_band_consent=out_of_band_consent,
    )
    if err_box["error"] is not None:
        return (
            False,
            "error",
            list(outcome.decision.reasons) + ["downstream_tool_exception"],
            None,
            outcome.redaction_count + err_box["redactions"],
            outcome.receipt,
            err_box["error"],
        )
    return (
        outcome.executed,
        outcome.decision.verdict,
        list(outcome.decision.reasons),
        outcome.output,
        outcome.redaction_count,
        outcome.receipt,
        None,
    )


def haris_guard(
    orchestrator: HarisOrchestrator,
    *,
    tool_name: str | None = None,
    action_type: str = "tool",
    requester: str = "agent",
    out_of_band_consent: Callable | None = None,
):
    """Decorator that wraps any Python tool function with Haris ONE protection."""

    def decorator(fn: Callable) -> Callable:
        name = tool_name or getattr(fn, "__name__", "unnamed_tool")

        @functools.wraps(fn)
        def wrapped(*args, **kwargs):
            payload = {"args": list(args), "kwargs": dict(kwargs)}
            bypass = _find_bypass_flag(payload)
            if bypass is not None:
                return {
                    "ok": False,
                    "verdict": "blocked",
                    "reason": f"approval_bypass_flag_blocked:{bypass}",
                    "output": None,
                }
            action = _build_tool_action(name, payload, action_type=action_type)
            if action is None:
                return {
                    "ok": False,
                    "verdict": "blocked",
                    "reason": "non_json_serializable_tool_arguments",
                    "output": None,
                }
            ok, verdict, reasons, output, redactions, receipt, err = _run_guarded_hand(
                orchestrator,
                requester,
                action,
                lambda snap: fn(*snap["arguments"]["args"], **snap["arguments"]["kwargs"]),
                out_of_band_consent=out_of_band_consent,
            )
            res = {
                "ok": ok,
                "verdict": verdict,
                "reasons": reasons,
                "output": output,
                "redaction_count": redactions,
                "_haris_receipt": receipt,
            }
            if err is not None:
                res["error"] = err
            return res

        return wrapped

    return decorator


class HarisOpenAIToolRouter:
    """Drop-in guarded dispatcher for OpenAI function-calling / Agents tool_calls."""

    def __init__(
        self,
        orchestrator: HarisOrchestrator,
        *,
        requester: str = "openai_agent",
        out_of_band_consent: Callable | None = None,
    ):
        self.orchestrator = orchestrator
        self.requester = requester
        self.out_of_band_consent = out_of_band_consent
        self._registry: dict[str, tuple[Callable[..., Any], str]] = {}

    def register(self, name: str, fn: Callable[..., Any], *, action_type: str = "tool") -> None:
        if not isinstance(name, str) or not name.strip() or not callable(fn):
            raise ValueError("register requires non-empty tool name and callable")
        self._registry[name.strip()] = (fn, action_type)

    def dispatch_tool_call(self, tool_call: dict[str, Any]) -> dict[str, Any]:
        """Accepts an OpenAI tool_call dict `{'id': ..., 'function': {'name': ..., 'arguments': '...'}}`."""
        if not isinstance(tool_call, dict):
            return {"ok": False, "verdict": "blocked", "reason": "malformed_tool_call"}
        call_id = str(tool_call.get("id", ""))
        if "function" in tool_call:
            if not isinstance(tool_call["function"], dict):
                return {
                    "tool_call_id": call_id,
                    "ok": False,
                    "verdict": "blocked",
                    "reason": "malformed_tool_call_function",
                }
            fn_block = tool_call["function"]
        else:
            fn_block = tool_call

        name = fn_block.get("name")
        raw_args = fn_block.get("arguments", {})

        if not isinstance(name, str) or name not in self._registry:
            return {
                "tool_call_id": call_id,
                "ok": False,
                "verdict": "blocked",
                "reason": f"unregistered_tool:{name}",
            }

        if isinstance(raw_args, str):
            try:
                parsed_args = json.loads(raw_args or "{}", parse_constant=_reject_json_constant)
            except Exception:
                return {
                    "tool_call_id": call_id,
                    "ok": False,
                    "verdict": "blocked",
                    "reason": "invalid_tool_arguments_json",
                }
        elif isinstance(raw_args, dict):
            parsed_args = raw_args
        else:
            return {
                "tool_call_id": call_id,
                "ok": False,
                "verdict": "blocked",
                "reason": "tool_arguments_must_be_dict_or_json_str",
            }

        if not isinstance(parsed_args, dict):
            return {
                "tool_call_id": call_id,
                "ok": False,
                "verdict": "blocked",
                "reason": "tool_arguments_must_decode_to_object",
            }

        bypass = _find_bypass_flag(parsed_args)
        if bypass is not None:
            return {
                "tool_call_id": call_id,
                "ok": False,
                "verdict": "blocked",
                "reason": f"approval_bypass_flag_blocked:{bypass}",
            }

        fn, action_type = self._registry[name]
        try:
            inspect.signature(fn).bind(**parsed_args)
        except TypeError:
            return {
                "tool_call_id": call_id,
                "ok": False,
                "verdict": "blocked",
                "reason": "tool_argument_mismatch",
            }

        action = _build_tool_action(name, parsed_args, action_type=action_type)
        if action is None:
            return {
                "tool_call_id": call_id,
                "ok": False,
                "verdict": "blocked",
                "reason": "non_json_serializable_tool_arguments",
            }

        ok, verdict, reasons, output, redactions, receipt, err = _run_guarded_hand(
            self.orchestrator,
            self.requester,
            action,
            lambda snap: fn(**snap["arguments"]),
            out_of_band_consent=self.out_of_band_consent,
        )
        res = {
            "tool_call_id": call_id,
            "role": "tool",
            "name": name,
            "ok": ok,
            "verdict": verdict,
            "reasons": reasons,
            "content": output if isinstance(output, str) else json.dumps(output, ensure_ascii=False, default=str),
            "redaction_count": redactions,
            "_haris_receipt": receipt,
        }
        if err is not None:
            res["error"] = err
        return res


class HarisLangChainToolWrapper:
    """Zero-dep duck-typed wrapper for LangChain / CrewAI tools (`.invoke` / `.run`)."""

    def __init__(
        self,
        tool: Any,
        orchestrator: HarisOrchestrator,
        *,
        action_type: str = "tool",
        requester: str = "langchain_agent",
        out_of_band_consent: Callable | None = None,
    ):
        if not (
            callable(getattr(tool, "invoke", None))
            or callable(getattr(tool, "run", None))
            or callable(tool)
        ):
            raise TypeError("tool must expose callable .invoke(), .run(), or __call__()")
        self._tool = tool
        self.name = str(getattr(tool, "name", getattr(tool, "__name__", "wrapped_tool")))
        self.description = str(getattr(tool, "description", ""))
        self.action_type = action_type
        self.orchestrator = orchestrator
        self.requester = requester
        self.out_of_band_consent = out_of_band_consent

    def _exec_underlying(self, inp: Any) -> Any:
        if hasattr(self._tool, "invoke") and callable(self._tool.invoke):
            return self._tool.invoke(inp)
        if hasattr(self._tool, "run") and callable(self._tool.run):
            return self._tool.run(inp)
        return self._tool(inp)

    def invoke(self, tool_input: Any) -> dict[str, Any]:
        payload = tool_input if isinstance(tool_input, dict) else {"input": tool_input}
        bypass = _find_bypass_flag(payload)
        if bypass is not None:
            return {
                "ok": False,
                "verdict": "blocked",
                "reason": f"approval_bypass_flag_blocked:{bypass}",
                "output": None,
            }
        action = _build_tool_action(self.name, payload, action_type=self.action_type)
        if action is None:
            return {
                "ok": False,
                "verdict": "blocked",
                "reason": "non_json_serializable_tool_input",
                "output": None,
            }
        is_dict = isinstance(tool_input, dict)
        ok, verdict, reasons, output, redactions, receipt, err = _run_guarded_hand(
            self.orchestrator,
            self.requester,
            action,
            lambda snap: self._exec_underlying(snap["arguments"] if is_dict else snap["arguments"]["input"]),
            out_of_band_consent=self.out_of_band_consent,
        )
        res = {
            "ok": ok,
            "verdict": verdict,
            "reasons": reasons,
            "output": output,
            "redaction_count": redactions,
            "_haris_receipt": receipt,
        }
        if err is not None:
            res["error"] = err
        return res

    def run(self, tool_input: Any) -> dict[str, Any]:
        return self.invoke(tool_input)
