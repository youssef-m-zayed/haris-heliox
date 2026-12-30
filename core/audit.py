# SPDX-License-Identifier: MIT
"""HMAC-chained audit log with signed checkpoints. Stdlib only.

Fixes court P0-4 / P1-9:
- verify() REQUIRES a signed checkpoint; a truncated log whose checkpoint
  was deleted is invalid, and an empty log is invalid.
- Truncation keeping the checkpoint fails count/head checks.
- The MAC covers the WHOLE row (canonical JSON of every field), so adding
  e.g. verdict_note="HUMAN APPROVED" invalidates the row.
- Rollback to an older snapshot+its old checkpoint is only detectable
  against an externally pinned head: pass expected_head/expected_count
  (pin the latest checkpoint outside the attacker's reach). This limit is
  stated, not hidden.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time

_ROW_DOMAIN = b"haris-audit-row-v1\x00"
_CKPT_DOMAIN = b"haris-checkpoint-v1\x00"
GENESIS = "0" * 64


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def _mac(key: bytes, domain: bytes, obj) -> str:
    return hmac.new(key, domain + canonical(obj), hashlib.sha256).hexdigest()


class AuditLog:
    def __init__(self, keyring: dict[str, bytes], active_key_id: str,
                 clock=time.time):
        if not keyring or active_key_id not in keyring:
            raise ValueError("audit keyring/active key required (fail-closed)")
        for kid, k in keyring.items():
            if not isinstance(k, (bytes, bytearray)) or len(k) < 16:
                raise ValueError(f"audit key {kid!r} must be >=16 bytes")
        self._keys = {k: bytes(v) for k, v in keyring.items()}
        self._active = active_key_id
        self._clock = clock
        self._rows: list[dict] = []
        self._lock = threading.Lock()

    # -- writing ---------------------------------------------------------
    def append(self, event: str, actor: str, verdict: str,
               action_hash: str = "", stages=(), reasons=()) -> dict:
        with self._lock:
            row = {
                "seq": len(self._rows),
                "ts": self._clock(),
                "event": str(event),
                "actor": str(actor),
                "verdict": str(verdict),
                "action_hash": str(action_hash),
                "stages": sorted(stages),
                "reasons": [str(r) for r in reasons],
                "key_id": self._active,
                "prev": self._rows[-1]["mac"] if self._rows else GENESIS,
            }
            row["mac"] = _mac(self._keys[self._active], _ROW_DOMAIN, row)
            self._rows.append(row)
            return dict(row)

    def checkpoint(self) -> dict:
        with self._lock:
            return self._checkpoint_locked()

    def _checkpoint_locked(self) -> dict:
        ck = {
            "count": len(self._rows),
            "head": self._rows[-1]["mac"] if self._rows else GENESIS,
            "ts": self._clock(),
            "key_id": self._active,
        }
        ck["mac"] = _mac(self._keys[self._active], _CKPT_DOMAIN, ck)
        return ck

    def rotate(self, new_key_id: str, new_key: bytes) -> dict:
        """Add a key and make it active; history stays verifiable."""
        if not isinstance(new_key, (bytes, bytearray)) or len(new_key) < 16:
            raise ValueError("new audit key must be >=16 bytes")
        with self._lock:
            self._keys[new_key_id] = bytes(new_key)
            self._active = new_key_id
        self.append("key_rotated", "system", "info", reasons=[new_key_id])
        return self.checkpoint()

    def export(self) -> tuple[list[dict], dict]:
        with self._lock:
            return [dict(r) for r in self._rows], self._checkpoint_locked()

    # -- verification ----------------------------------------------------
    @staticmethod
    def verify(rows, checkpoint, keyring: dict[str, bytes],
               expected_head: str | None = None,
               expected_count: int | None = None) -> dict:
        def bad(reason):
            return {"valid": False, "rows": len(rows) if isinstance(rows, list) else 0,
                    "reason": reason}

        if not isinstance(rows, list) or not rows:
            return bad("empty_or_missing_log")
        if not isinstance(checkpoint, dict):
            return bad("checkpoint_required")          # P0-4: deletion of ckpt
        if not keyring:
            return bad("no_keys")
        keys = {k: bytes(v) for k, v in keyring.items()
                if isinstance(v, (bytes, bytearray)) and len(v) >= 16}
        ck = dict(checkpoint)
        ck_mac = ck.pop("mac", None)
        ck_key = keys.get(ck.get("key_id"))
        if ck_key is None or not isinstance(ck_mac, str):
            return bad("checkpoint_unknown_key")
        if not hmac.compare_digest(ck_mac, _mac(ck_key, _CKPT_DOMAIN, ck)):
            return bad("checkpoint_mac_mismatch")
        if ck.get("count") != len(rows):
            return bad("count_mismatch_tail_truncation_or_extension")
        if expected_count is not None and ck["count"] != expected_count:
            return bad("expected_count_mismatch_rollback")
        if expected_head is not None and ck.get("head") != expected_head:
            return bad("expected_head_mismatch_rollback")

        prev = GENESIS
        for i, row in enumerate(rows):
            if not isinstance(row, dict):
                return bad(f"row_{i}_not_object")
            r = dict(row)
            mac = r.pop("mac", None)
            key = keys.get(r.get("key_id"))
            if key is None or not isinstance(mac, str):
                return bad(f"row_{i}_unknown_key")
            if r.get("seq") != i:
                return bad(f"row_{i}_seq_gap_or_reorder")
            if r.get("prev") != prev:
                return bad(f"row_{i}_chain_break")
            try:
                expect = _mac(key, _ROW_DOMAIN, r)
            except (TypeError, ValueError):
                return bad(f"row_{i}_uncanonical")
            if not hmac.compare_digest(mac, expect):
                return bad(f"row_{i}_mac_mismatch_tampered_or_extra_field")
            prev = mac
        if ck.get("head") != prev:
            return bad("head_mismatch")
        return {"valid": True, "rows": len(rows), "reason": "ok"}
