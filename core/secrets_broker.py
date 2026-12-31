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


class DomainSecretInjector:
    """Egress-boundary secret injector (agents only ever hold {{HARIS_SECRET:NAME}}).

    Prevents prompt-injection secret exfiltration: real API keys never enter agent
    memory or env vars. Placeholders are resolved ONLY if the target URL's host
    matches that secret's exact allowed_domains set and uses HTTPS (or explicit loopback).
    """

    _PLACEHOLDER_RE = __import__("re").compile(r"\{\{HARIS_SECRET:([A-Z0-9_]{1,64})\}\}")

    def __init__(self, secrets_policy: dict[str, dict[str, object]]) -> None:
        # secrets_policy: {"OPENAI_API_KEY": {"value": "sk-...", "allowed_domains": ["api.openai.com"]}}
        self._policy: dict[str, tuple[str, frozenset[str]]] = {}
        for name, cfg in secrets_policy.items():
            val = str(cfg.get("value", ""))
            domains = frozenset(str(d).lower().strip() for d in (cfg.get("allowed_domains") or ()) if str(d).strip())
            if not val or not domains:
                raise BrokerError(f"secret {name!r} must define non-empty value and allowed_domains")
            self._policy[name] = (val, domains)

    def inject_headers(self, url: str, headers: dict[str, str], *, allow_loopback_http: bool = False) -> dict[str, str]:
        from urllib.parse import urlparse
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        scheme = (parsed.scheme or "").lower()
        is_loopback = host in ("127.0.0.1", "localhost", "::1")
        if scheme != "https" and not (allow_loopback_http and scheme == "http" and is_loopback):
            raise BrokerError(f"secret_injection_refused_insecure_scheme:{scheme}")
        if not host:
            raise BrokerError("secret_injection_refused_missing_host")

        resolved: dict[str, str] = {}
        for k, v in headers.items():
            def _sub(match):
                sname = match.group(1)
                entry = self._policy.get(sname)
                if entry is None:
                    raise BrokerError(f"unknown_secret_placeholder:{sname}")
                secret_val, allowed = entry
                if host not in allowed:
                    raise BrokerError(f"secret_domain_mismatch:{sname}->{host}")
                return secret_val
            resolved[k] = self._PLACEHOLDER_RE.sub(_sub, str(v))
        return resolved

    def redact_output(self, text: str) -> str:
        out = str(text)
        for secret_val, _ in self._policy.values():
            if secret_val and secret_val in out:
                out = out.replace(secret_val, "[HARIS_SECRET_REDACTED]")
        return out
