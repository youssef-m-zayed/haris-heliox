# SPDX-License-Identifier: MIT
"""Haris ONE SDK — the fail-closed gate every agent action passes.

    from haris_sdk import HarisClient
    client = HarisClient.local()                 # in-process Haris engine
    # or: HarisClient.http("http://127.0.0.1:8765")   # running Haris app
    result = client.guard({"kind": "delete", "target": "/tmp/old.txt",
                           "text": "delete /tmp/old.txt"},
                          executor=lambda action: run_it(action),
                          approve=lambda d: ask_user(d.reason))

Guarantees (fail-closed):
  * executor runs ONLY on verdict "allowed", or after a one-time approval
    bound to the exact same action snapshot AND actor.
  * blocked / needs_approval without consent / transport error / timeout /
    malformed or unknown verdict  ->  executor is NEVER called.
  * the action is deep-copied at check time; mutating the original dict
    afterwards cannot change what was approved/executed.
  * HTTP transport refuses non-loopback hosts: Haris stays on this machine.
  * engine missing/unloadable -> HarisError at construction, nothing runs.

Engine: the existing HarisV2 (haris-heliox-project/haris_v2.py), reused,
not reinvented. Located via $HARIS_ENGINE_DIR, else relative to this file
(../../haris-heliox-project, ../, .). Stdlib only, no keys, no network
except the loopback Haris server you name.
"""
import copy, json, os, sys, urllib.request
from dataclasses import dataclass, field
from functools import wraps
from urllib.parse import urlparse

MAX_ACTION_BYTES = 16_384
LOOPBACK = {"127.0.0.1", "localhost", "::1"}
VERDICTS = {"allowed", "needs_approval", "blocked"}


class HarisError(Exception):
    """Base: the gate did not say yes. Executor must not run."""


class HarisBlocked(HarisError):
    def __init__(self, decision): self.decision = decision; super().__init__(decision.reason)


class HarisNeedsApproval(HarisError):
    def __init__(self, decision): self.decision = decision; super().__init__(decision.reason)


@dataclass(frozen=True)
class Decision:
    verdict: str                      # allowed | needs_approval | blocked
    reason: str = ""
    risk: int = 0
    reasons: tuple = ()
    approval_token: str = ""
    expires_in: int = 0
    raw: dict = field(default_factory=dict, compare=False)

    @property
    def allowed(self): return self.verdict == "allowed"


def _snapshot(action) -> dict:
    if not isinstance(action, dict) or not action:
        raise HarisError("action must be a non-empty dict, e.g. {'kind':'open','url':'…'}")
    try:
        blob = json.dumps(action, ensure_ascii=False, sort_keys=True).encode()
    except (TypeError, ValueError) as e:
        raise HarisError(f"action is not JSON-serializable: {e}") from e
    if len(blob) > MAX_ACTION_BYTES:
        raise HarisError(f"action too large: {len(blob)} > {MAX_ACTION_BYTES} bytes")
    return copy.deepcopy(action)


def _decision(payload) -> Decision:
    if not isinstance(payload, dict) or payload.get("verdict") not in VERDICTS:
        raise HarisError(f"malformed/unknown verdict from Haris (fail-closed): {payload!r:.200}")
    return Decision(verdict=payload["verdict"], reason=str(payload.get("reason", "")),
                    risk=int(payload.get("risk", 0) or 0),
                    reasons=tuple(payload.get("reasons") or ()),
                    approval_token=str(payload.get("approval_token", "") or ""),
                    expires_in=int(payload.get("expires_in", 0) or 0), raw=payload)


def load_engine(pack=None, engine=None):
    """Load Haris ONE core.Gate engine directly (S1), or explicit HARIS_ENGINE_DIR override."""
    if engine is not None:
        return engine
    here = os.path.dirname(os.path.abspath(__file__))
    repo_root = os.path.abspath(os.path.join(here, ".."))
    # Primary path (S1): bind directly to Haris ONE core/
    if os.path.isfile(os.path.join(repo_root, "core", "engine_compat.py")):
        if repo_root not in sys.path:
            sys.path.insert(0, repo_root)
        try:
            from core.engine_compat import CoreGateEngine
            return CoreGateEngine(pack=pack)
        except Exception as e:
            raise HarisError(f"Haris core engine failed to load (fail-closed): {e}") from e
    # Optional legacy fallback if explicitly configured via HARIS_ENGINE_DIR
    candidates = [os.environ.get("HARIS_ENGINE_DIR", ""),
                  os.path.join(here, "..", "..", "haris-heliox-project"),
                  repo_root, here]
    for d in candidates:
        if d and os.path.isfile(os.path.join(d, "haris_v2.py")):
            if os.path.abspath(d) not in sys.path:
                sys.path.insert(0, os.path.abspath(d))
            try:
                from haris_v2 import HarisV2
                return HarisV2(pack=pack)
            except Exception as e:
                raise HarisError(f"Haris engine failed to load (fail-closed): {e}") from e
    raise HarisError("Haris engine not found (set HARIS_ENGINE_DIR); "
                     "nothing runs without the gate (fail-closed)")


class _LocalTransport:
    """In-process HarisV2; actor binds approval tokens to this caller."""
    def __init__(self, engine=None, pack=None, actor="agent"):
        self.engine, self.actor = load_engine(pack, engine), actor
    def post(self, path, body):
        e, a = self.engine, self.actor
        return {"/api/action": lambda: e.decide(body, actor=a),
                "/api/approve": lambda: e.approve(body.get("token", ""),
                                                  body.get("action", {}), actor=a),
                "/api/kill": e.kill, "/api/resume": e.resume,
                "/api/audit": lambda: {"valid": e.verify_audit(),
                                       "rows": e.audit[-50:]}}[path]()
    def status(self):
        return {"live": False, "killed": self.engine.killed,
                "transport": "local", "actor": self.actor}


class _HttpTransport:
    """Loopback-only HTTP to a running Haris app."""
    def __init__(self, base_url="http://127.0.0.1:8765", timeout=5.0):
        u = urlparse(base_url)
        if u.scheme != "http" or u.hostname not in LOOPBACK:
            raise HarisError(f"Haris HTTP must be loopback http://127.0.0.1:PORT, got {base_url!r}")
        self.base, self.timeout = base_url.rstrip("/"), timeout
    def _call(self, method, path, body=None):
        req = urllib.request.Request(self.base + path, method=method,
            data=json.dumps(body or {}, ensure_ascii=False).encode() if method == "POST" else None,
            headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.loads(r.read().decode("utf-8"))
        except Exception as e:                      # timeout/refused/bad JSON
            raise HarisError(f"Haris unreachable at {self.base}{path} (fail-closed): {e}") from e
    def post(self, path, body): return self._call("POST", path, body)
    def status(self): return self._call("GET", "/api/status")


class HarisClient:
    def __init__(self, transport): self._t = transport

    def _post(self, path, body):
        try:
            return self._t.post(path, body)
        except HarisError:
            raise
        except Exception as e:      # engine/transport crash: fail closed
            raise HarisError(f"Haris gate failed (fail-closed): {e}") from e

    @classmethod
    def local(cls, engine=None, pack=None, actor="agent"):
        return cls(_LocalTransport(engine, pack, actor))

    @classmethod
    def http(cls, base_url="http://127.0.0.1:8765", timeout=5.0):
        return cls(_HttpTransport(base_url, timeout))

    # --- raw gate -------------------------------------------------------
    def check(self, action) -> Decision:
        """Ask Haris. Never executes anything."""
        return _decision(self._post("/api/action", _snapshot(action)))

    def approve(self, token: str, action) -> Decision:
        """Redeem a one-time token against the exact same action."""
        if not token: raise HarisError("empty approval token (fail-closed)")
        return _decision(self._post("/api/approve",
                                      {"token": token, "action": _snapshot(action)}))

    def kill(self):   return self._post("/api/kill", {})
    def resume(self): return self._post("/api/resume", {})
    def status(self): return self._t.status()
    def audit(self):  return self._post("/api/audit", {})

    # --- the gate agents actually use ------------------------------------
    def guard(self, action, executor, approve=None):
        """Run executor(action_snapshot) only if Haris allows it.

        approve: optional callable(Decision) -> bool, asked ONLY on
        needs_approval. Absent/False/exception -> HarisNeedsApproval,
        executor untouched. Blocked -> HarisBlocked. Returns executor's
        result; executor receives the frozen snapshot that was checked.
        """
        snap = _snapshot(action)
        d = _decision(self._post("/api/action", snap))
        if d.verdict == "blocked":
            raise HarisBlocked(d)
        if d.verdict == "needs_approval":
            consent = False
            if approve is not None:
                try: consent = bool(approve(d))
                except Exception: consent = False     # a broken prompt is a "no"
            if not consent or not d.approval_token:
                raise HarisNeedsApproval(d)
            if not self.approve(d.approval_token, snap).allowed:
                raise HarisBlocked(d)
        return executor(copy.deepcopy(snap))

    def guarded(self, action_of, approve=None):
        """Decorator: @client.guarded(lambda cmd: {'kind':'exec','command':cmd,
        'text':'exec command: '+cmd}) above any executor function."""
        def deco(fn):
            @wraps(fn)
            def wrapper(*a, **kw):
                return self.guard(action_of(*a, **kw), lambda _s: fn(*a, **kw), approve)
            return wrapper
        return deco
