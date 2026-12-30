"""S1 Core-to-Surface Engine Adapter: binds core.Gate + AuditLog directly to SDK/MCP/Adapters.

Pure Python stdlib, fail-closed, zero legacy haris_v2.py dependency.
Preserves:
  - AgentGateway / HumanGateway trust-boundary separation
  - Cryptographic one-time approval binding (action hash + actor + TTL + TOCTOU)
  - Never-list & catastrophic destruction absolute hard-block
  - Signed, hash-chained audit log verification
  - Emergency kill switch (blocks every action while active)
"""
from __future__ import annotations

import copy
import secrets
import threading
import time

from .audit import AuditLog
from .gate import AgentGateway, Decision, Gate, HumanGateway

_KIND_TO_TYPE = {
    "exec": "shell",
    "task": "run",
}


def _to_core_action(action: dict) -> dict:
    """Translate integrations schema (`kind`) into core.Gate schema (`type`) without losing fields."""
    if not isinstance(action, dict):
        return action
    out = copy.deepcopy(action)
    # Remove adapter provenance tag (`source: browser_use`) so adapter name isn't misread as an external target
    out.pop("source", None)
    raw_t = out.get("type") if isinstance(out.get("type"), str) else out.get("kind")
    if isinstance(raw_t, str):
        k = raw_t.strip().lower()
        out["type"] = _KIND_TO_TYPE.get(k, k)
    return out


def _decision_to_dict(d: Decision) -> dict:
    res = {
        "verdict": d.verdict,
        "risk": d.score,
        "level": "critical" if d.score >= 90 else ("high" if d.score >= 70 else ("medium" if d.score >= 40 else "low")),
        "reasons": list(d.reasons),
        "reason": "; ".join(d.reasons) if d.reasons else d.verdict,
        "stages": list(d.stages),
        "effects": list(d.effects),
        "blast_radius": d.blast_radius,
        "intent": d.intent,
        "intent_confidence": d.intent_confidence,
    }
    if d.verdict == "needs_approval" and d.approval_id:
        res["approval_token"] = d.approval_id
        if d.expires_at is not None:
            res["expires_in"] = max(1, int(d.expires_at - time.time()))
    return res


class CoreGateEngine:
    """Drop-in local engine backed directly by Haris ONE core.Gate + AuditLog."""

    def __init__(self, pack: str | None = None):
        self.pack = pack
        self._lock = threading.RLock()
        self.killed = False
        self._audit_key = secrets.token_bytes(32)
        self._human_key = secrets.token_bytes(32)
        self._token_key = secrets.token_bytes(32)
        self._keyring = {"k1": self._audit_key}
        self._audit = AuditLog(self._keyring, "k1")
        self._gate = Gate(
            audit=self._audit,
            approvers={"haris_human_channel": self._human_key},
            token_key=self._token_key,
        )
        self._agent = AgentGateway(self._gate)
        self._human = HumanGateway(self._gate, "haris_human_channel", self._human_key)

    def decide(self, action: dict, actor: str = "agent") -> dict:
        with self._lock:
            if self.killed:
                self._audit.append("decide", actor, "blocked", reasons=["kill_switch_active"])
                return {
                    "verdict": "blocked",
                    "risk": 100,
                    "level": "critical",
                    "reasons": ["kill_switch_active"],
                    "reason": "kill_switch_active",
                }
            core_act = _to_core_action(action)
            d = self._agent.submit(actor, core_act)
            return _decision_to_dict(d)

    def approve(self, token: str, action: dict, actor: str = "agent") -> dict:
        """Human approves a pending approval_id, then redeems one-time HMAC token against exact action+actor."""
        with self._lock:
            if self.killed:
                return {
                    "verdict": "blocked",
                    "risk": 100,
                    "level": "critical",
                    "reasons": ["kill_switch_active"],
                    "reason": "kill_switch_active",
                }
            if not isinstance(token, str) or not token.strip():
                return {
                    "verdict": "blocked",
                    "risk": 100,
                    "level": "critical",
                    "reasons": ["empty_approval_token"],
                    "reason": "empty_approval_token",
                }
            ok, hmac_or_err = self._human.approve(token)
            if not ok:
                return {
                    "verdict": "blocked",
                    "risk": 100,
                    "level": "critical",
                    "reasons": [str(hmac_or_err)],
                    "reason": str(hmac_or_err),
                }
            core_act = _to_core_action(action)
            d = self._agent.execute(actor, token, hmac_or_err, core_act)
            return _decision_to_dict(d)

    def kill(self) -> dict:
        with self._lock:
            self.killed = True
            self._audit.append("kill", "operator", "blocked", reasons=["kill_switch_enabled"])
            return {"killed": True}

    def resume(self) -> dict:
        with self._lock:
            self.killed = False
            self._audit.append("resume", "operator", "allowed", reasons=["kill_switch_disabled"])
            return {"killed": False}

    @property
    def audit(self) -> list[dict]:
        rows, _cp = self._audit.export()
        return rows

    def verify_audit(self) -> bool:
        rows, cp = self._audit.export()
        return bool(AuditLog.verify(rows, cp, self._keyring)["valid"])
