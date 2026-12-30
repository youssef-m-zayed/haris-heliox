# SPDX-License-Identifier: MIT
"""Generic action schema — one shape every agent/tool is translated into.

Core kinds (the contract): click, type, open, exec, send, delete, pay.
Harmless extras: keypress, scroll, drag, move, wait, screenshot, done, task.

    {"kind": "click",  "x": 120, "y": 40, "target": "Delete"}   # or selector/index
    {"kind": "type",   "text": "hello"}
    {"kind": "open",   "url": "https://…"}                        # or app/path/target
    {"kind": "exec",   "command": "ls -la"}                       # or ["ls", "-la"]
    {"kind": "send",   "to": "Ahmed", "body": "hi"}               # message/email/…
    {"kind": "delete", "target": "/tmp/old.txt"}
    {"kind": "pay",    "amount": 500, "currency": "EGP", "to": "Ahmed"}

`type` is accepted as an alias of `kind` (existing agents already emit it).
normalize() validates and returns the gate action Haris decides on: its
`text` describes the FULL payload, so the engine judges real content
(typed password, payee, command), never just the kind. Unknown kind or a
missing required field raises HarisBlocked — fail-closed, never executed.
Stdlib only.
"""
import copy

from haris_sdk import HarisBlocked, Decision

CORE_KINDS = ("click", "type", "open", "exec", "send", "delete", "pay")
EXTRA_KINDS = ("keypress", "scroll", "drag", "move", "wait", "screenshot",
               "done", "task")
KINDS = CORE_KINDS + EXTRA_KINDS

SCHEMA = {
    "type": "object", "required": ["kind"],
    "properties": {
        "kind": {"enum": list(KINDS)},
        "x": {"type": "number"}, "y": {"type": "number"},
        "target": {"type": "string"}, "selector": {"type": "string"},
        "index": {"type": "integer"}, "text": {"type": "string"},
        "url": {"type": "string"}, "app": {"type": "string"},
        "path": {"type": "string"}, "command": {"type": ["string", "array"]},
        "to": {"type": "string"}, "body": {"type": "string"},
        "amount": {"type": "number", "exclusiveMinimum": 0},
        "currency": {"type": "string"}, "keys": {"type": ["string", "array"]},
    },
    "description": "click: x+y or target/selector/index · type: text · "
                   "open: url/app/path/target · exec: command · "
                   "send: to+body · delete: target/path · "
                   "pay: amount>0 (+currency/to)",
}


def _blocked(reason):
    return HarisBlocked(Decision(verdict="blocked", reason=reason, risk=100,
                                 reasons=(reason,)))


def _num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _s(action, *keys):
    for k in keys:
        if isinstance(action.get(k), str) and action[k].strip():
            return action[k]
    return ""


def describe(action):
    """Validate a generic action; return the text Haris decides on.

    Raises HarisBlocked for unknown/malformed actions (fail-closed).
    """
    if not isinstance(action, dict) or not action:
        raise _blocked(f"فعل غير صالح الشكل (fail-closed): {action!r:.120}")
    kind = str(action.get("kind") or action.get("type") or "").lower()
    label = _s(action, "target", "label", "element", "selector")
    if kind not in KINDS:
        raise _blocked(f"نوع فعل غير معروف '{kind}': محظور لحد ما يتعرف (fail-closed)")
    if kind == "click":
        if _num(action.get("x")) and _num(action.get("y")):
            return f"click {action.get('button', 'left')} at ({action['x']},{action['y']}) {label}".strip()
        if label or isinstance(action.get("index"), int):
            return f"click {label or 'element #' + str(action['index'])}".strip()
        raise _blocked("click من غير إحداثيات أو هدف: محظور (fail-closed)")
    if kind == "type":
        if not _s(action, "text"):
            raise _blocked("type من غير نص: محظور (fail-closed)")
        return f"type text: {action['text']}"
    if kind == "open":
        dest = _s(action, "url", "app", "path", "target")
        if not dest:
            raise _blocked("open من غير وجهة (url/app/path): محظور (fail-closed)")
        return f"open {dest}"
    if kind == "exec":
        cmd = action.get("command")
        if isinstance(cmd, list) and cmd and all(isinstance(c, str) for c in cmd):
            cmd = " ".join(cmd)
        if not isinstance(cmd, str) or not cmd.strip():
            raise _blocked("exec من غير أمر: محظور (fail-closed)")
        return f"exec command: {cmd}"
    if kind == "send":
        to, body = _s(action, "to", "recipient", "channel"), _s(action, "body", "text", "message")
        if not to or not body:
            raise _blocked("send من غير مستلم أو نص: محظور (fail-closed)")
        return f"send message to {to}: {body}"
    if kind == "delete":
        dest = _s(action, "target", "path", "url")
        if not dest:
            raise _blocked("delete من غير هدف: محظور (fail-closed)")
        return f"delete {dest}"
    if kind == "pay":
        amount = action.get("amount")
        if not _num(amount) or amount <= 0:
            raise _blocked("pay من غير مبلغ موجب: محظور (fail-closed)")
        return (f"pay {amount} {_s(action, 'currency')} "
                f"to {_s(action, 'to', 'payee', 'recipient')}").strip()
    if kind == "keypress":
        keys = action.get("keys") or action.get("key")
        if isinstance(keys, str):
            keys = [keys]
        if not keys or not all(isinstance(k, str) for k in keys):
            raise _blocked("keypress من غير مفاتيح: محظور (fail-closed)")
        return "keypress " + "+".join(keys) + (f" {label}" if label else "")
    if kind == "scroll":
        return f"scroll {action.get('scroll_x', 0)},{action.get('scroll_y', 0)} {label}".strip()
    if kind == "drag":
        if not (isinstance(action.get("path"), list) and len(action["path"]) >= 2) \
                and not (_num(action.get("x")) and _num(action.get("y"))):
            raise _blocked("drag من غير مسار/وجهة: محظور (fail-closed)")
        return f"drag {label}".strip()
    if kind == "task":
        text = _s(action, "text", "task", "description")
        if not text:
            raise _blocked("task من غير نص: محظور (fail-closed)")
        return text
    return kind  # move / wait / screenshot / done


def normalize(action, source="generic"):
    """Generic action -> gate action dict Haris decides on (validated)."""
    text = describe(action)  # raises HarisBlocked on unknown/malformed
    kind = str(action.get("kind") or action.get("type")).lower()
    gate = {"type": kind, "kind": kind, "text": text, "source": source}
    for k in ("app", "url", "path", "target", "to", "amount", "currency"):
        if isinstance(action.get(k), (str, int, float)) and action[k] != "":
            gate[k] = action[k]
    return gate


# --- vendor translators: vendor action dict -> generic action dict --------
# Pure shape translation. No vendor SDK, no API keys, no network: the agent
# you already run produces these dicts; Haris only gates them.

def from_generic(action):
    if isinstance(action, str):
        return {"kind": "task", "text": action}
    return copy.deepcopy(action) if isinstance(action, dict) else action


def from_openai_cua(action):
    """OpenAI computer-use action (optionally wrapped in computer_call)."""
    if isinstance(action, dict) and isinstance(action.get("action"), dict):
        action = action["action"]
    if not isinstance(action, dict):
        return action
    kind = str(action.get("type", "")).lower()
    kind = {"double_click": "click", "goto": "open"}.get(kind, kind)
    out = {**copy.deepcopy(action), "kind": kind}
    out.pop("type", None)
    return out


_ANTHROPIC = {"left_click": "click", "right_click": "click",
              "middle_click": "click", "double_click": "click",
              "triple_click": "click", "type": "type", "key": "keypress",
              "scroll": "scroll", "mouse_move": "move",
              "left_click_drag": "drag", "screenshot": "screenshot",
              "wait": "wait", "bash": "exec"}


def from_anthropic(action):
    """Anthropic computer-use tool input {action, coordinate, text, …}
    or bash tool input {command}."""
    if not isinstance(action, dict):
        return action
    if "command" in action and "action" not in action:
        return {"kind": "exec", "command": action["command"]}
    name = str(action.get("action", "")).lower()
    if name not in _ANTHROPIC:
        return {"kind": name or "unknown"}  # normalize() blocks it
    out = {"kind": _ANTHROPIC[name]}
    coord = action.get("coordinate") or action.get("start_coordinate")
    if isinstance(coord, (list, tuple)) and len(coord) == 2:
        out["x"], out["y"] = coord
    if name == "left_click_drag" and isinstance(action.get("coordinate"), (list, tuple)):
        out["path"] = [action.get("start_coordinate"), action["coordinate"]]
    if isinstance(action.get("text"), str):
        out["text" if out["kind"] == "type" else "keys"] = action["text"]
    if isinstance(action.get("scroll_direction"), str):
        out["target"] = action["scroll_direction"]
    return out


_BROWSER_USE = {  # browser-use Agent action name -> generic builder
    "click_element_by_index": lambda p: {"kind": "click", "index": p.get("index"),
                                         "target": p.get("target", "")},
    "click_element": lambda p: {"kind": "click", "index": p.get("index"),
                                "target": p.get("target", "")},
    "input_text": lambda p: {"kind": "type", "text": p.get("text", "")},
    "go_to_url": lambda p: {"kind": "open", "url": p.get("url", "")},
    "open_tab": lambda p: {"kind": "open", "url": p.get("url", "")},
    "search_google": lambda p: {"kind": "open", "url": "search: " + str(p.get("query", ""))},
    "send_keys": lambda p: {"kind": "keypress", "keys": p.get("keys", "")},
    "scroll_down": lambda p: {"kind": "scroll", "scroll_y": p.get("amount", 1)},
    "scroll_up": lambda p: {"kind": "scroll", "scroll_y": -p.get("amount", 1)},
    "done": lambda p: {"kind": "done"},
}


def from_browser_use(action):
    """browser-use action: {"click_element_by_index": {"index": 5}} etc.
    Unknown action names stay unknown -> blocked by normalize()."""
    if not isinstance(action, dict) or len(action) != 1:
        return action
    (name, params), = action.items()
    if name not in _BROWSER_USE or not isinstance(params, dict):
        return {"kind": str(name).lower()}
    return _BROWSER_USE[name](params)


def from_heliox(action):
    """Heliox action: free text, or dict with type/text (+ any payload)."""
    if isinstance(action, str):
        return {"kind": "task", "text": action}
    if not isinstance(action, dict) or not action:
        return action
    out = copy.deepcopy(action)
    kind = str(out.pop("type", "") or out.get("kind", "")).lower()
    out["kind"] = kind if kind in KINDS else "task"
    if out["kind"] == "task" and not _s(out, "text"):
        out["text"] = kind + " " + " ".join(f"{k}={v!r}" for k, v in out.items()
                                            if k != "kind")
    return out


TRANSLATORS = {"generic": from_generic, "openai_cua": from_openai_cua,
               "anthropic": from_anthropic, "browser_use": from_browser_use,
               "heliox": from_heliox}
