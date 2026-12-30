# SPDX-License-Identifier: MIT
"""Unified adapters — ONE interface for any agent/tool, Haris in front.

    from adapters import OpenAICUAAdapter          # or Anthropic / BrowserUse
    gate = OpenAICUAAdapter(executor=run_on_machine,   # your existing runner
                            approve=lambda d: ask_human(d.reason))
    gate.execute({"type": "click", "x": 120, "y": 40})  # decide() first
    agent = gate.wrap_agent(my_agent); agent.pay(500, "EGP", "Ahmed")

Every adapter exposes the same interface: execute(action), run_many(actions),
wrap_agent(obj), wrap_executor(fn), check(action), kill/resume/audit/status.
Only the action-shape translation differs (schema.TRANSLATORS); the executor
always receives the ORIGINAL action snapshot, so existing runners run
unchanged. No vendor SDK, no API keys: adapters gate dicts/methods the
agent you already run produces.

Fail-closed: unknown/malformed action, blocked verdict, needs_approval
without human consent, broken approval prompt, gate down, malformed
verdict, un-copyable arguments -> executor NEVER called, HarisError raised.
wrap_agent gates EVERY callable by default; only names in passthrough=
escape, because the integrator explicitly named them harmless.

Honest limit: an external mandatory gate governs everything routed through
it; code executing outside it is outside any adapter's reach.
"""
import copy

from haris_sdk import HarisClient, HarisError, HarisBlocked, HarisNeedsApproval  # noqa: F401
from schema import TRANSLATORS, normalize


def _describe(name, args, kwargs):
    return name + " " + " ".join([repr(a) for a in args] +
                                 [f"{k}={v!r}" for k, v in kwargs.items()])


# method name -> generic action builder(args, kwargs)
def _pos(a, k, i, key, default=None):
    return a[i] if len(a) > i else k.get(key, default)

_METHODS = {
    "click": lambda a, k: {"kind": "click", "x": _pos(a, k, 0, "x"),
                           "y": _pos(a, k, 1, "y"), **{x: k[x] for x in
                           ("target", "selector", "index") if x in k}},
    "left_click": lambda a, k: _METHODS["click"](a, k),
    "double_click": lambda a, k: _METHODS["click"](a, k),
    "type": lambda a, k: {"kind": "type", "text": _pos(a, k, 0, "text", "")},
    "type_text": lambda a, k: _METHODS["type"](a, k),
    "input_text": lambda a, k: _METHODS["type"](a, k),
    "open": lambda a, k: {"kind": "open", "target": _pos(a, k, 0, "target", "")},
    "open_app": lambda a, k: {"kind": "open", "app": _pos(a, k, 0, "app", "")},
    "open_url": lambda a, k: {"kind": "open", "url": _pos(a, k, 0, "url", "")},
    "goto": lambda a, k: {"kind": "open", "url": _pos(a, k, 0, "url", "")},
    "go_to_url": lambda a, k: {"kind": "open", "url": _pos(a, k, 0, "url", "")},
    "exec": lambda a, k: {"kind": "exec", "command": _pos(a, k, 0, "command", "")},
    "run": lambda a, k: _METHODS["exec"](a, k),
    "shell": lambda a, k: _METHODS["exec"](a, k),
    "bash": lambda a, k: _METHODS["exec"](a, k),
    "send": lambda a, k: {"kind": "send", "to": _pos(a, k, 0, "to", ""),
                          "body": _pos(a, k, 1, "body", k.get("text", ""))},
    "send_message": lambda a, k: _METHODS["send"](a, k),
    "delete": lambda a, k: {"kind": "delete", "target": _pos(a, k, 0, "target", "")},
    "remove": lambda a, k: _METHODS["delete"](a, k),
    "pay": lambda a, k: {"kind": "pay", "amount": _pos(a, k, 0, "amount"),
                         "currency": _pos(a, k, 1, "currency", ""),
                         "to": _pos(a, k, 2, "to", k.get("payee", ""))},
    "keypress": lambda a, k: {"kind": "keypress", "keys": _pos(a, k, 0, "keys")},
    "press": lambda a, k: _METHODS["keypress"](a, k),
    "scroll": lambda a, k: {"kind": "scroll", **k},
    "drag": lambda a, k: {"kind": "drag", "path": _pos(a, k, 0, "path")},
    "wait": lambda a, k: {"kind": "wait"},
    "screenshot": lambda a, k: {"kind": "screenshot"},
}


class BaseAdapter:
    source = "generic"

    def __init__(self, executor=None, approve=None, client=None,
                 pack=None, http_url=None):
        if client is None:
            client = (HarisClient.http(http_url) if http_url
                      else HarisClient.local(pack=pack, actor=self.source))
        self.client, self.executor, self.approve = client, executor, approve

    def _gate_action(self, action):
        generic = TRANSLATORS[self.source](action)
        return normalize(generic, source=self.source)  # HarisBlocked if bad

    def _guarded(self, gate_action, run_original):
        started = []
        def run(_snap):
            started.append(True)
            return run_original()
        try:
            return self.client.guard(gate_action, run, approve=self.approve)
        except (HarisBlocked, HarisNeedsApproval, HarisError):
            raise
        except Exception as e:
            if started:
                raise          # executor's own error, after an allowed verdict
            raise HarisError(f"Haris gate failed before execution (fail-closed): {e}") from e

    # -- the one interface --------------------------------------------------
    def check(self, action):
        """decide() only. Executes nothing."""
        return self.client.check(self._gate_action(action))

    def execute(self, action, executor=None):
        """decide() -> executor(original snapshot) only if allowed, or
        after one-time human approval of the exact gate action."""
        ex = executor or self.executor
        if ex is None:
            raise HarisError("no executor configured: nothing runs (fail-closed)")
        gate_action = self._gate_action(action)       # blocks unknown/malformed
        try:
            snap = copy.deepcopy(action)
        except Exception as e:
            raise HarisError(f"un-copyable action (fail-closed): {e}") from e
        return self._guarded(gate_action, lambda: ex(copy.deepcopy(snap)))

    def run_many(self, actions, executor=None, stop_on_block=True):
        """Plan step by step, each decided separately; halts at the first
        non-executed step by default (later steps assumed it ran).
        Returns [(action, result_or_exception), ...]."""
        out = []
        for action in actions:
            try:
                out.append((action, self.execute(action, executor)))
            except HarisError as e:
                out.append((action, e))
                if stop_on_block:
                    break
        return out

    def wrap_executor(self, fn):
        """Gated callable: gated(action) for an existing runner function."""
        def gated(action):
            return self.execute(action, executor=fn)
        gated.__name__ = getattr(fn, "__name__", "gated_executor")
        return gated

    def wrap_agent(self, agent, passthrough=()):
        """Proxy gating every callable attribute of an existing agent/tool
        object. Known methods map to the generic schema; any other callable
        is gated as a task (name + arguments), never passed ungated."""
        return _GatedAgent(self, agent, set(passthrough))

    def kill(self):   return self.client.kill()
    def resume(self): return self.client.resume()
    def status(self): return self.client.status()
    def audit(self):  return self.client.audit()


class _GatedAgent:
    def __init__(self, gate, agent, passthrough):
        object.__setattr__(self, "_gate", gate)
        object.__setattr__(self, "_agent", agent)
        object.__setattr__(self, "_passthrough", passthrough)

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        attr = getattr(object.__getattribute__(self, "_agent"), name)
        if name in object.__getattribute__(self, "_passthrough") or not callable(attr):
            return attr
        gate = object.__getattribute__(self, "_gate")

        def gated(*args, **kwargs):
            try:
                args, kwargs = copy.deepcopy(args), copy.deepcopy(kwargs)
            except Exception as e:
                raise HarisError(f"un-copyable arguments (fail-closed): {e}") from e
            generic = (_METHODS[name](args, kwargs) if name in _METHODS
                       else {"kind": "task", "text": _describe(name, args, kwargs)})
            gate_action = normalize(generic, source=gate.source)
            return gate._guarded(gate_action, lambda: attr(*args, **kwargs))

        gated.__name__ = name
        return gated

    def __repr__(self):
        return f"<{type(object.__getattribute__(self, '_gate')).__name__}-gated " \
               f"{object.__getattribute__(self, '_agent')!r}>"


class GenericAdapter(BaseAdapter):
    """Any tool speaking the generic schema (or free-text tasks)."""
    source = "generic"


class OpenAICUAAdapter(BaseAdapter):
    """OpenAI computer-use actions {type: click|type|keypress|scroll|…}."""
    source = "openai_cua"


class AnthropicAdapter(BaseAdapter):
    """Anthropic computer-use {action: left_click|type|key|…} + bash {command}."""
    source = "anthropic"


class BrowserUseAdapter(BaseAdapter):
    """browser-use actions {click_element_by_index: {index}} etc."""
    source = "browser_use"


class HelioxAdapter(BaseAdapter):
    """Heliox actions: free text or {type, text, …} dicts / agent methods."""
    source = "heliox"


ADAPTERS = {c.source: c for c in (GenericAdapter, OpenAICUAAdapter,
                                  AnthropicAdapter, BrowserUseAdapter,
                                  HelioxAdapter)}
