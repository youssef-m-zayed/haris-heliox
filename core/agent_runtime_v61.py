# SPDX-License-Identifier: MIT
"""Haris ONE v6.1 — Agent Runtime Engine Upgrades (Zero-Pip Stdlib).

Upgrades the agent engine itself (not just the firewall around it):
1. ContextCompactor: prompt-cache-friendly observation compaction with SHA-256
   digests of evicted tool outputs so long coding/ops runs never blow context.
2. LoopGuard: canonical (tool_name, args_hash) failing-call cycle detector that
   stops infinite retry loops and signals model escalation.
3. RunBudget: deterministic operational stop rules (max_steps, max_files_touched,
   max_cost_usd, max_wall_sec).
4. PersistentBM25Memory: SQLite WAL-backed episodic memory with IDF-weighted
   BM25 + recency decay so the agent remembers repo conventions across restarts.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sqlite3
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

_TOKEN_RE = re.compile(r"[a-zA-Z0-9_\u0600-\u06FF]+")


def estimate_tokens(obj: Any) -> int:
    """Fast deterministic token estimator (~4 chars/token)."""
    if isinstance(obj, str):
        return max(1, len(obj) // 4)
    try:
        raw = json.dumps(obj, ensure_ascii=False, sort_keys=True, default=str)
    except Exception:
        raw = str(obj)
    return max(1, len(raw) // 4)


def canonical_args_hash(tool_name: str, args: Dict[str, Any]) -> str:
    payload = json.dumps({"tool": tool_name, "args": args}, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(payload.encode("utf-8", errors="replace")).hexdigest()


@dataclass
class CompactionResult:
    observations: List[Dict[str, Any]]
    before_tokens: int
    after_tokens: int
    compacted_count: int


class ContextCompactor:
    """Prompt-cache-friendly deterministic context compactor.

    Keeps the most recent `keep_recent` observations verbatim and compacts older
    large observations down to a bounded head/tail summary + SHA-256 digest so
    the prefix remains stable and total observation tokens stay within budget.
    """

    def __init__(
        self,
        *,
        max_tokens: int = 12000,
        keep_recent: int = 6,
        max_evicted_chars: int = 280,
    ) -> None:
        self.max_tokens = max(512, int(max_tokens))
        self.keep_recent = max(1, int(keep_recent))
        self.max_evicted_chars = max(80, int(max_evicted_chars))

    def compact(self, observations: Sequence[Dict[str, Any]]) -> CompactionResult:
        obs_list = [dict(o) for o in observations]
        before = sum(estimate_tokens(o) for o in obs_list)
        if before <= self.max_tokens or len(obs_list) <= self.keep_recent:
            return CompactionResult(obs_list, before, before, 0)

        cutoff = len(obs_list) - self.keep_recent
        compacted = 0
        for idx in range(cutoff):
            item = obs_list[idx]
            if item.get("_compacted"):
                continue
            raw_out = json.dumps(item.get("output"), ensure_ascii=False, sort_keys=True, default=str)
            if len(raw_out) <= self.max_evicted_chars:
                continue
            digest = hashlib.sha256(raw_out.encode("utf-8", errors="replace")).hexdigest()[:16]
            half = self.max_evicted_chars // 2
            snippet = f"{raw_out[:half]} ... [compacted {len(raw_out)} chars, sha256:{digest}] ... {raw_out[-half:]}"
            item["output"] = snippet
            item["_compacted"] = True
            compacted += 1
            if sum(estimate_tokens(o) for o in obs_list) <= self.max_tokens:
                break

        after = sum(estimate_tokens(o) for o in obs_list)
        return CompactionResult(obs_list, before, after, compacted)


@dataclass
class LoopCheck:
    tripped: bool
    repeat_count: int
    signature: str
    recommendation: str


class LoopGuard:
    """Detects repeated identical failing tool calls to break infinite agent loops."""

    def __init__(self, *, max_repeats: int = 2) -> None:
        self.max_repeats = max(1, int(max_repeats))
        self._failure_counts: Dict[str, int] = {}

    def record(self, tool_name: str, args: Dict[str, Any], *, ok: bool) -> LoopCheck:
        sig = canonical_args_hash(tool_name, args)
        if ok:
            self._failure_counts.pop(sig, None)
            return LoopCheck(False, 0, sig, "ok")
        count = self._failure_counts.get(sig, 0) + 1
        self._failure_counts[sig] = count
        if count >= self.max_repeats:
            return LoopCheck(
                True,
                count,
                sig,
                f"LOOP_GUARD_TRIPPED: tool '{tool_name}' failed {count} times with identical args; change strategy or escalate model.",
            )
        return LoopCheck(False, count, sig, "retry_allowed")


@dataclass
class RunBudget:
    """Deterministic operational stop rules enforced before every agent step."""

    max_steps: int = 16
    max_files_touched: int = 20
    max_cost_usd: float = 2.0
    max_wall_sec: float = 120.0

    steps_used: int = 0
    files_touched: set[str] = field(default_factory=set)
    cost_usd: float = 0.0
    started_at: float = field(default_factory=time.monotonic)

    def check(self, *, next_file: Optional[str] = None, estimated_step_cost: float = 0.0) -> Tuple[bool, str]:
        if self.steps_used >= self.max_steps:
            return False, f"budget_exceeded:max_steps({self.max_steps})"
        elapsed = time.monotonic() - self.started_at
        if elapsed > self.max_wall_sec:
            return False, f"budget_exceeded:max_wall_sec({self.max_wall_sec:.1f}s)"
        if self.cost_usd + estimated_step_cost > self.max_cost_usd:
            return False, f"budget_exceeded:max_cost_usd(${self.max_cost_usd:.2f})"
        if next_file and next_file not in self.files_touched and len(self.files_touched) >= self.max_files_touched:
            return False, f"budget_exceeded:max_files_touched({self.max_files_touched})"
        return True, "ok"

    def record_step(self, *, file_touched: Optional[str] = None, step_cost_usd: float = 0.0) -> None:
        self.steps_used += 1
        self.cost_usd += max(0.0, float(step_cost_usd))
        if file_touched:
            self.files_touched.add(str(file_touched))


class PersistentBM25Memory:
    """SQLite WAL-backed episodic memory with IDF-weighted BM25 + recency decay.

    Gives Haris agents genuine cross-session recall (codebase conventions, past
    bug fixes, architectural notes) using 100% Python stdlib (zero vector-DB bloat).
    """

    def __init__(self, db_path: str | Path, *, k1: float = 1.5, b: float = 0.75) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.k1 = k1
        self.b = b
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS memories (
                key TEXT PRIMARY KEY,
                namespace TEXT NOT NULL,
                content TEXT NOT NULL,
                tags TEXT NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def put(self, key: str, content: str, *, namespace: str = "default", tags: Sequence[str] = ()) -> None:
        now = time.time()
        tags_str = ",".join(sorted({t.strip().lower() for t in tags if t.strip()}))
        self._conn.execute(
            """
            INSERT INTO memories (key, namespace, content, tags, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET
                namespace=excluded.namespace,
                content=excluded.content,
                tags=excluded.tags,
                updated_at=excluded.updated_at
            """,
            (key, namespace, content, tags_str, now),
        )
        self._conn.commit()

    def recall(
        self,
        query: str,
        *,
        namespace: Optional[str] = None,
        limit: int = 5,
        recency_half_life_days: float = 30.0,
    ) -> List[Dict[str, Any]]:
        q_terms = [t.lower() for t in _TOKEN_RE.findall(query)]
        if not q_terms:
            return []
        if namespace:
            rows = self._conn.execute(
                "SELECT key, namespace, content, tags, updated_at FROM memories WHERE namespace = ?",
                (namespace,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT key, namespace, content, tags, updated_at FROM memories"
            ).fetchall()
        if not rows:
            return []

        docs: List[Tuple[Tuple[str, str, str, str, float], List[str]]] = []
        df: Dict[str, int] = {}
        total_len = 0
        for row in rows:
            tokens = [t.lower() for t in _TOKEN_RE.findall(f"{row[0]} {row[2]} {row[3]}")]
            docs.append((row, tokens))
            total_len += len(tokens)
            for term in set(tokens):
                df[term] = df.get(term, 0) + 1

        n_docs = len(docs)
        avgdl = max(1.0, total_len / n_docs)
        now = time.time()
        scored: List[Tuple[float, Dict[str, Any]]] = []

        for row, tokens in docs:
            dl = len(tokens)
            tf_map: Dict[str, int] = {}
            for tok in tokens:
                tf_map[tok] = tf_map.get(tok, 0) + 1

            bm25 = 0.0
            for q in q_terms:
                tf = tf_map.get(q, 0)
                if tf == 0:
                    continue
                n_q = df.get(q, 0)
                idf = math.log(1.0 + (n_docs - n_q + 0.5) / (n_q + 0.5))
                denom = tf + self.k1 * (1.0 - self.b + self.b * (dl / avgdl))
                bm25 += idf * ((tf * (self.k1 + 1.0)) / max(1e-9, denom))

            if bm25 <= 0.0:
                continue
            age_days = max(0.0, (now - float(row[4])) / 86400.0)
            recency_boost = 0.85 + 0.15 * math.exp(-math.log(2.0) * age_days / max(1.0, recency_half_life_days))
            score = round(bm25 * recency_boost, 4)
            scored.append(
                (
                    score,
                    {
                        "key": row[0],
                        "namespace": row[1],
                        "content": row[2],
                        "tags": [t for t in row[3].split(",") if t],
                        "updated_at": row[4],
                        "score": score,
                    },
                )
            )

        scored.sort(key=lambda x: x[0], reverse=True)
        return [item for _, item in scored[: max(1, int(limit))]]
