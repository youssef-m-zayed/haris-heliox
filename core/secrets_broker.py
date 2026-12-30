# SPDX-License-Identifier: MIT
"""Secret-injection broker (Neon Phase-1 suggestion), stdlib only.

The agent never sees the secret. It asks for a named credential for a
specific approved action; the broker hands the value only to the
executor callback (env/header injection at execution time), bound to
the action hash, one-time, short TTL, and redacts the value from any
string that comes back (logs/results) before the agent can read it.

Limits, honestly: in-process broker = same trust boundary as the
executor. Production: separate process/OS keychain, executor sandbox.
This module proves the protocol and its invariants, not OS isolation.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets as _secrets
import time


class BrokerError(Exception):
    pass


class SecretBroker:
    def __init__(self, store: dict[str, str], *, ttl_seconds: float = 60):
        # store: name -> value, supplied by the human/OS keychain, never
        # by the agent. Values are kept only in memory.
        self._store = dict(store)
        self._ttl = ttl_seconds
        self._grants: dict[str, dict] = {}   # grant_id -> grant
        self._used: set[str] = set()

    def request_grant(self, *, name: str, action_hash: str,
                      approved: bool) -> str:
        """Agent-facing: returns an opaque grant id, never the value.
        Requires a prior human approval for exactly this action_hash."""
        if not approved:
            raise BrokerError("secret grant requires human approval")
        if name not in self._store:
            raise BrokerError(f"unknown secret {name!r}")
        gid = _secrets.token_hex(16)
        self._grants[gid] = {"name": name, "action_hash": action_hash,
                             "exp": time.time() + self._ttl}
        return gid

    def execute_with_secret(self, grant_id: str, *, action_hash: str,
                            executor) -> str:
        """Executor-facing: injects the value into executor(value) once,
        then redacts it from the returned text. Wrong action_hash,
        expired, or reused grant -> BrokerError, executor never runs."""
        g = self._grants.get(grant_id)
        if g is None or grant_id in self._used:
            raise BrokerError("grant unknown or already used")
        self._used.add(grant_id)  # burn even on failure (no probing)
        if time.time() > g["exp"]:
            raise BrokerError("grant expired")
        if not hmac.compare_digest(g["action_hash"], action_hash):
            raise BrokerError("grant bound to a different action")
        value = self._store[g["name"]]
        try:
            out = executor(value)
        except Exception as e:  # Gemini review P0: traceback/exception
            # text is an exfiltration channel -- scrub before it can
            # reach the agent, never propagate the raw exception.
            raise BrokerError(
                f"executor failed: {self.redact(str(e))}") from None
        return self.redact(str(out))

    def redact(self, text: str) -> str:
        for value in self._store.values():
            if value and value in text:
                text = text.replace(value, "[REDACTED]")
        return text

    @staticmethod
    def fingerprint(value: str) -> str:
        """Safe-to-log identifier for a secret (never the value)."""
        return hashlib.sha256(value.encode()).hexdigest()[:12]
