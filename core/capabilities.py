# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Youssef Zayed
"""Haris ONE v5.0 Object-Capability (OCAP) Macaroon Tokens (`core/capabilities.py`).

Hardened in Red-Team Round 8 (RT8-03):
  - Domain-separated HMAC chain (`b"root|..."` -> `b"fp|..."`) preventing
    cross-step ambiguity
  - Strict `os.path.commonpath([realpath(base), realpath(target)]) == realpath(base)`
    with null-byte rejection (defeats `/tmp/safe_evil` prefix bugs & Windows drives)
  - Strict TTL inequality `nbf <= now < exp` (equality on `exp` is expired)
  - Optional authenticated `expected_holder` check defeating stolen-bearer reuse
  - Atomic thread-safe `max_uses` accounting + revocation
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any

from core.proof_chain import jcs_bytes


def _is_path_within_strict(allowed_dir: str, candidate: str) -> bool:
    if "\x00" in allowed_dir or "\x00" in candidate:
        return False
    base = os.path.realpath(allowed_dir)
    target = os.path.realpath(candidate)
    try:
        return os.path.commonpath([base, target]) == base
    except ValueError:
        return False


@dataclass(frozen=True)
class Caveat:
    kind: str  # "allow_tools" | "path_prefix" | "max_uses" | "expires_at_ms" | "nbf_ms" | "read_only"
    value: Any

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "value": self.value}


@dataclass(frozen=True)
class CapabilityToken:
    token_id: str
    holder: str
    caveats: tuple[Caveat, ...]
    signature: str

    def attenuate(self, caveat: Caveat) -> CapabilityToken:
        """Append a stricter first-party caveat offline without root secret."""
        prev_sig = bytes.fromhex(self.signature)
        new_sig = hmac.new(prev_sig, b"fp|" + jcs_bytes(caveat.to_dict()), hashlib.sha256).hexdigest()
        return CapabilityToken(
            token_id=self.token_id,
            holder=self.holder,
            caveats=self.caveats + (caveat,),
            signature=new_sig,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "token_id": self.token_id,
            "holder": self.holder,
            "caveats": [c.to_dict() for c in self.caveats],
            "signature": self.signature,
        }


@dataclass(frozen=True)
class CapabilityDecision:
    allowed: bool
    reason: str
    remaining_uses: int | None = None


class CapabilityAuthority:
    """Root OCAP authority minting, verifying, revoking, and accounting for tokens."""

    def __init__(self, root_secret: bytes | str | None = None):
        raw = root_secret if root_secret is not None else secrets.token_bytes(32)
        self._secret = raw.encode("utf-8") if isinstance(raw, str) else bytes(raw)
        if len(self._secret) < 16:
            raise ValueError("root_secret must be at least 16 bytes")
        self._lock = threading.Lock()
        self._uses: dict[str, int] = {}
        self._revoked: set[str] = set()

    def _root_sig(self, token_id: str, holder: str) -> bytes:
        msg = b"root|" + jcs_bytes({"v": 5, "tid": token_id, "holder": holder})
        return hmac.new(self._secret, msg, hashlib.sha256).digest()

    def mint(
        self,
        *,
        holder: str,
        allowed_tools: list[str],
        path_prefix: str | None = None,
        max_uses: int = 10,
        ttl_sec: float = 300.0,
        read_only: bool = False,
        now_ms: int | None = None,
    ) -> CapabilityToken:
        tid = secrets.token_hex(12)
        ts_ms = int(now_ms) if now_ms is not None else int(time.time() * 1000)
        sig = self._root_sig(tid, holder).hex()
        tok = CapabilityToken(token_id=tid, holder=holder, caveats=(), signature=sig)
        tok = tok.attenuate(Caveat("allow_tools", sorted(set(allowed_tools))))
        if path_prefix is not None:
            tok = tok.attenuate(Caveat("path_prefix", os.path.realpath(path_prefix)))
        tok = tok.attenuate(Caveat("max_uses", max(1, int(max_uses))))
        tok = tok.attenuate(Caveat("nbf_ms", ts_ms))
        tok = tok.attenuate(Caveat("expires_at_ms", ts_ms + int(max(1.0, ttl_sec) * 1000)))
        if read_only:
            tok = tok.attenuate(Caveat("read_only", True))
        return tok

    def revoke(self, token_id: str) -> None:
        with self._lock:
            self._revoked.add(token_id)

    def _verify_chain(self, token: CapabilityToken) -> bool:
        try:
            sig = self._root_sig(token.token_id, token.holder)
            for cav in token.caveats:
                sig = hmac.new(sig, b"fp|" + jcs_bytes(cav.to_dict()), hashlib.sha256).digest()
            return hmac.compare_digest(sig.hex(), token.signature)
        except Exception:
            return False

    def verify_and_consume(
        self,
        token: CapabilityToken,
        *,
        tool_name: str,
        target_path: str | None = None,
        is_mutating: bool = False,
        expected_holder: str | None = None,
        now_ms: int | None = None,
    ) -> CapabilityDecision:
        if not self._verify_chain(token):
            return CapabilityDecision(False, "ocap_invalid_or_forged_signature")
        if expected_holder is not None and not hmac.compare_digest(token.holder, expected_holder):
            return CapabilityDecision(False, "ocap_holder_mismatch")

        ts_ms = int(now_ms) if now_ms is not None else int(time.time() * 1000)

        with self._lock:
            if token.token_id in self._revoked:
                return CapabilityDecision(False, "ocap_token_revoked")

            current_uses = self._uses.get(token.token_id, 0)
            min_max_uses: int | None = None

            for cav in token.caveats:
                if cav.kind == "allow_tools":
                    if not isinstance(cav.value, list) or tool_name not in cav.value:
                        return CapabilityDecision(False, f"ocap_tool_not_allowed:{tool_name}")
                elif cav.kind == "nbf_ms":
                    if ts_ms < int(cav.value):
                        return CapabilityDecision(False, "ocap_token_not_yet_valid")
                elif cav.kind == "expires_at_ms":
                    if ts_ms >= int(cav.value):
                        return CapabilityDecision(False, "ocap_token_expired")
                elif cav.kind == "max_uses":
                    limit = int(cav.value)
                    min_max_uses = limit if min_max_uses is None else min(min_max_uses, limit)
                    if current_uses >= limit:
                        return CapabilityDecision(False, "ocap_max_uses_exhausted")
                elif cav.kind == "read_only":
                    if cav.value is True and is_mutating:
                        return CapabilityDecision(False, "ocap_read_only_violation")
                elif cav.kind == "path_prefix":
                    if target_path is not None:
                        if not _is_path_within_strict(str(cav.value), target_path):
                            return CapabilityDecision(False, "ocap_path_prefix_escape")
                else:
                    return CapabilityDecision(False, f"ocap_unknown_caveat_fail_closed:{cav.kind}")

            self._uses[token.token_id] = current_uses + 1
            remaining = (min_max_uses - (current_uses + 1)) if min_max_uses is not None else None
            return CapabilityDecision(True, "ocap_authorized", remaining_uses=remaining)
