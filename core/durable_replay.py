"""Haris ONE v6.0 — Deterministic Durable Execution & Time-Travel Replay Engine.

Inspired by Temporal / DBOS / Restate durable execution models:
- Every side-effecting step (tool call, API mutation, LLM call) is recorded in an
  append-only JSONL journal keyed by `(run_id, step_index, idempotency_key)`.
- On crash recovery or `replay(from_step=k)`, already-committed steps return their
  recorded deterministic output WITHOUT re-executing external side effects.
- Supports time-travel `fork_from_step(step_index)` so engineers can inspect,
  patch inputs, or re-run an agent from any exact historical checkpoint.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import asdict, dataclass

from core.redactor import redact_payload
from typing import Any, Callable, Dict, List, Optional


@dataclass
class JournalEntry:
    run_id: str
    step_index: int
    step_name: str
    idempotency_key: str
    side_effect_class: str  # "pure" | "read" | "write" | "external_api"
    input_hash: str
    output: Any
    status: str  # "completed" | "failed"
    timestamp: float
    duration_ms: float


def _hash_payload(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:24]


class DurableJournal:
    """Append-only deterministic step journal with crash-safe fsync writes."""

    def __init__(self, journal_path: Optional[str] = None) -> None:
        self.journal_path = journal_path
        self._entries: Dict[str, List[JournalEntry]] = {}
        if journal_path and os.path.exists(journal_path):
            self._load()

    def _load(self) -> None:
        assert self.journal_path is not None
        with open(self.journal_path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                data = json.loads(line)
                entry = JournalEntry(**data)
                self._entries.setdefault(entry.run_id, []).append(entry)

    def append(self, entry: JournalEntry) -> None:
        self._entries.setdefault(entry.run_id, []).append(entry)
        if self.journal_path:
            os.makedirs(os.path.dirname(os.path.abspath(self.journal_path)), exist_ok=True)
            with open(self.journal_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(asdict(entry), separators=(",", ":"), default=str) + "\n")
                fh.flush()
                os.fsync(fh.fileno())

    def get_run(self, run_id: str) -> List[JournalEntry]:
        return list(self._entries.get(run_id, []))

    def fork_run(self, source_run_id: str, new_run_id: str, up_to_step: int) -> List[JournalEntry]:
        """Time-travel fork: copy committed entries [0..up_to_step] into a new branch."""
        src = self.get_run(source_run_id)
        copied: List[JournalEntry] = []
        for e in src:
            if e.step_index <= up_to_step and e.status == "completed":
                cloned = JournalEntry(
                    run_id=new_run_id,
                    step_index=e.step_index,
                    step_name=e.step_name,
                    idempotency_key=e.idempotency_key,
                    side_effect_class=e.side_effect_class,
                    input_hash=e.input_hash,
                    output=e.output,
                    status=e.status,
                    timestamp=e.timestamp,
                    duration_ms=e.duration_ms,
                )
                self.append(cloned)
                copied.append(cloned)
        return copied


class DurableRunner:
    """Executes workflow steps with deterministic replay & zero duplicate side effects."""

    def __init__(self, run_id: str, journal: DurableJournal) -> None:
        self.run_id = run_id
        self.journal = journal
        self._step_cursor = 0
        self.replayed_steps = 0
        self.executed_steps = 0

    def _find_recorded(self, step_index: int, idempotency_key: str) -> Optional[JournalEntry]:
        for e in self.journal.get_run(self.run_id):
            if (
                e.step_index == step_index
                and e.idempotency_key == idempotency_key
                and e.status == "completed"
            ):
                return e
        return None

    def step(
        self,
        step_name: str,
        fn: Callable[..., Any],
        *args: Any,
        side_effect_class: str = "write",
        idempotency_key: Optional[str] = None,
        **kwargs: Any,
    ) -> Any:
        idx = self._step_cursor
        self._step_cursor += 1
        in_hash = _hash_payload({"args": args, "kwargs": kwargs})
        idem = idempotency_key or f"{step_name}:{idx}:{in_hash}"

        recorded = self._find_recorded(idx, idem)
        if recorded is not None:
            if recorded.input_hash != in_hash:
                raise RuntimeError(
                    f"Determinism violation at step {idx} ({step_name}): "
                    f"expected input_hash={recorded.input_hash}, got {in_hash}"
                )
            self.replayed_steps += 1
            return recorded.output

        t0 = time.perf_counter()
        try:
            result = fn(*args, **kwargs)
            dur_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            self.journal.append(
                JournalEntry(
                    run_id=self.run_id,
                    step_index=idx,
                    step_name=step_name,
                    idempotency_key=idem,
                    side_effect_class=side_effect_class,
                    input_hash=in_hash,
                    output=redact_payload(result)[0],
                    status="completed",
                    timestamp=time.time(),
                    duration_ms=dur_ms,
                )
            )
            self.executed_steps += 1
            return result
        except Exception as exc:
            dur_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            self.journal.append(
                JournalEntry(
                    run_id=self.run_id,
                    step_index=idx,
                    step_name=step_name,
                    idempotency_key=idem,
                    side_effect_class=side_effect_class,
                    input_hash=in_hash,
                    output=redact_payload({"error": repr(exc)})[0],
                    status="failed",
                    timestamp=time.time(),
                    duration_ms=dur_ms,
                )
            )
            raise
