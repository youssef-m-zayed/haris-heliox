# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Youssef Zayed
"""Haris ONE v5.0 Checksummed Crash-Safe Write-Ahead Transaction Journal (`core/tx_journal.py`).

Hardened in Red-Team Round 8 (RT8-04):
  - Every WAL line carries a `frame_sha256` integrity checksum over its JCS
    body so torn mid-writes and single-byte flips are deterministically
    detected and never silently applied.
  - Prefix-atomic crash recovery (`recover()`) compensates uncommitted
    transactions in LIFO order and attests each recovery in `ProofChain`.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from core.proof_chain import ProofChain, jcs_bytes, strict_json_loads


@dataclass
class RecoveryReport:
    uncommitted_found: int
    compensated: int
    failed: int
    corrupted_frames: int = 0
    tx_ids: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


class TxJournal:
    """Checksummed, fsync'd Write-Ahead Log (WAL) for crash-safe autonomous transactions."""

    def __init__(self, wal_path: str | os.PathLike, *, proof_chain: ProofChain | None = None):
        self.wal_path = Path(wal_path)
        self.proof_chain = proof_chain
        self._lock = threading.Lock()
        self._compensators: dict[str, Callable[[dict[str, Any]], bool]] = {}

    def register_compensator(self, op_kind: str, fn: Callable[[dict[str, Any]], bool]) -> None:
        self._compensators[op_kind] = fn

    def _append(self, body: dict[str, Any]) -> None:
        self.wal_path.parent.mkdir(parents=True, exist_ok=True)
        if self.wal_path.is_symlink():
            raise PermissionError(f"refusing to write WAL through symlink: {self.wal_path}")
        frame_sha = hashlib.sha256(b"haris-wal-v5\x00" + jcs_bytes(body)).hexdigest()
        envelope = dict(body)
        envelope["frame_sha256"] = frame_sha
        line = jcs_bytes(envelope) + b"\n"
        with open(self.wal_path, "ab") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())

    def begin(self, op_kind: str, metadata: dict[str, Any]) -> str:
        tx_id = f"tx-{secrets.token_hex(8)}"
        rec = {
            "tx_id": tx_id,
            "phase": "PREPARE",
            "op_kind": str(op_kind),
            "metadata": metadata,
            "ts_ms": int(time.time() * 1000),
        }
        with self._lock:
            self._append(rec)
        return tx_id

    def commit(self, tx_id: str) -> None:
        with self._lock:
            self._append({"tx_id": tx_id, "phase": "COMMIT", "ts_ms": int(time.time() * 1000)})

    def abort(self, tx_id: str, reason: str = "") -> None:
        with self._lock:
            self._append({"tx_id": tx_id, "phase": "ABORT", "reason": reason, "ts_ms": int(time.time() * 1000)})

    def _load_records(self, *, repair_torn_tail: bool = False) -> tuple[list[dict[str, Any]], int]:
        if not self.wal_path.exists() or self.wal_path.is_symlink():
            return [], 0
        out: list[dict[str, Any]] = []
        corrupted = 0
        valid_bytes = bytearray()
        for raw in self.wal_path.read_bytes().splitlines(keepends=True):
            if not raw.strip():
                continue
            if not raw.endswith(b"\n"):
                corrupted += 1
                break
            try:
                rec = strict_json_loads(raw)
                if not isinstance(rec, dict) or not rec.get("tx_id"):
                    corrupted += 1
                    break
                recorded_sha = str(rec.get("frame_sha256", ""))
                body = {k: v for k, v in rec.items() if k != "frame_sha256"}
                expected_sha = hashlib.sha256(b"haris-wal-v5\x00" + jcs_bytes(body)).hexdigest()
                if not hmac.compare_digest(recorded_sha, expected_sha):
                    corrupted += 1
                    break
                out.append(body)
                valid_bytes.extend(raw)
            except Exception:
                corrupted += 1
                break
        if repair_torn_tail and corrupted > 0:
            # Truncate torn/corrupted tail back to last valid checksummed frame (prefix-atomic WAL recovery)
            with open(self.wal_path, "wb") as fh:
                fh.write(bytes(valid_bytes))
                fh.flush()
                os.fsync(fh.fileno())
        return out, corrupted

    def pending_transactions(self, *, repair_torn_tail: bool = False) -> tuple[list[dict[str, Any]], int]:
        with self._lock:
            recs, corrupted = self._load_records(repair_torn_tail=repair_torn_tail)
        prepared: dict[str, dict[str, Any]] = {}
        closed: set[str] = set()
        for r in recs:
            tid = str(r["tx_id"])
            phase = r.get("phase")
            if phase == "PREPARE":
                prepared[tid] = r
            elif phase in ("COMMIT", "COMPENSATED"):
                closed.add(tid)
        return [r for tid, r in prepared.items() if tid not in closed], corrupted

    def recover(self) -> RecoveryReport:
        """Scan WAL for uncommitted/crashed transactions and run compensating rollbacks."""
        pending, corrupted = self.pending_transactions(repair_torn_tail=True)
        compensated = 0
        failed = 0
        errors: list[str] = []
        tx_ids: list[str] = []

        for rec in reversed(pending):
            tid = str(rec["tx_id"])
            op_kind = str(rec.get("op_kind", ""))
            meta = rec.get("metadata", {})
            tx_ids.append(tid)
            comp_fn = self._compensators.get(op_kind)
            if comp_fn is None:
                failed += 1
                errors.append(f"no_compensator:{op_kind}:{tid}")
                continue
            try:
                ok = bool(comp_fn(meta))
            except Exception as exc:
                ok = False
                errors.append(f"compensator_error:{tid}:{exc}")
            if ok:
                compensated += 1
                with self._lock:
                    self._append({"tx_id": tid, "phase": "COMPENSATED", "ts_ms": int(time.time() * 1000)})
                if self.proof_chain is not None:
                    self.proof_chain.append(
                        event_type="rollback",
                        intent={"tx_id": tid, "op_kind": op_kind},
                        verdict="allow",
                        reason_codes=["wal_crash_recovery"],
                        target_kind="state",
                        target_ref=tid,
                        outcome_status="rolled_back",
                        rollback_handle_id=tid,
                    )
            else:
                failed += 1
                errors.append(f"compensator_returned_false:{tid}")

        return RecoveryReport(
            uncommitted_found=len(pending),
            compensated=compensated,
            failed=failed,
            corrupted_frames=corrupted,
            tx_ids=tx_ids,
            errors=errors,
        )
