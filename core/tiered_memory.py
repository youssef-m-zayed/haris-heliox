"""Haris ONE v6.0 — Bi-Temporal Tiered Memory & Verified Procedural Skill Library.

Solves Naive RAG failure modes identified in 2026 agent memory benchmarks:
- Tier 1 (Core): Pinned, compact identity/environment facts always in context.
- Tier 2 (Episodic Bi-Temporal): Tracks valid_from, valid_to, recorded_at, and
  supersedes_id so updated facts automatically invalidate stale ones, plus 90-day TTL.
- Tier 3 (Procedural Skills / SKILL.md): Voyager-style reusable workflows that
  enforce a strict self-verification gate (requiring a verified execution receipt)
  before any skill can be promoted to the library.
- Hybrid Retrieval: Combines lexical BM25-like TF-IDF scoring with character-trigram
  overlap and recency boost, plus token-budget context compaction.
"""

from __future__ import annotations

import hashlib
import math
import re
import time
from dataclasses import dataclass

from core.redactor import redact_text
from typing import Any, Dict, List, Optional, Sequence, Tuple


_TOKEN_RE = re.compile(r"[a-zA-Z0-9_\u0600-\u06FF]+")


def _tokenize(text: str) -> List[str]:
    return [t.lower() for t in _TOKEN_RE.findall(text)]


def _trigrams(text: str) -> set[str]:
    s = re.sub(r"\s+", " ", text.lower().strip())
    if len(s) < 3:
        return {s} if s else set()
    return {s[i : i + 3] for i in range(len(s) - 2)}


@dataclass
class MemoryRecord:
    record_id: str
    tier: str  # "core" | "episodic"
    entity_key: str
    content: str
    recorded_at: float
    valid_from: float
    valid_to: Optional[float] = None
    ttl_seconds: Optional[float] = 90 * 86400.0
    supersedes_id: Optional[str] = None
    tags: Tuple[str, ...] = ()

    def is_active(self, now: Optional[float] = None) -> bool:
        ts = now if now is not None else time.time()
        if self.valid_to is not None and ts >= self.valid_to:
            return False
        if self.tier == "episodic" and self.ttl_seconds is not None:
            if (ts - self.recorded_at) > self.ttl_seconds:
                return False
        return True


@dataclass
class ProceduralSkill:
    skill_id: str
    name: str
    description: str
    steps_markdown: str
    verification_receipt_id: str
    created_at: float
    success_count: int = 1
    tags: Tuple[str, ...] = ()

    def to_skill_md(self) -> str:
        tags_str = ", ".join(self.tags)
        return (
            f"---\n"
            f"name: {self.name}\n"
            f"description: {self.description}\n"
            f"verification_receipt: {self.verification_receipt_id}\n"
            f"tags: [{tags_str}]\n"
            f"---\n\n"
            f"{self.steps_markdown.strip()}\n"
        )


class TieredBiTemporalMemory:
    """Bi-temporal tiered memory with hybrid retrieval and verified skill promotion."""

    def __init__(self, default_episodic_ttl_days: int = 90) -> None:
        self.default_episodic_ttl_seconds = float(default_episodic_ttl_days * 86400)
        self._records: Dict[str, MemoryRecord] = {}
        self._active_by_entity: Dict[str, str] = {}
        self._skills: Dict[str, ProceduralSkill] = {}

    def _make_id(self, prefix: str, key: str, content: str, ts: float) -> str:
        h = hashlib.sha256(f"{prefix}:{key}:{content}:{ts}".encode("utf-8")).hexdigest()[:16]
        return f"{prefix}_{h}"

    def put_core(
        self,
        entity_key: str,
        content: str,
        *,
        tags: Sequence[str] = (),
        now: Optional[float] = None,
    ) -> MemoryRecord:
        return self._put("core", entity_key, content, tags=tags, ttl_seconds=None, now=now)

    def put_episodic(
        self,
        entity_key: str,
        content: str,
        *,
        tags: Sequence[str] = (),
        ttl_seconds: Optional[float] = None,
        now: Optional[float] = None,
    ) -> MemoryRecord:
        ttl = self.default_episodic_ttl_seconds if ttl_seconds is None else ttl_seconds
        return self._put("episodic", entity_key, content, tags=tags, ttl_seconds=ttl, now=now)

    def _put(
        self,
        tier: str,
        entity_key: str,
        content: str,
        *,
        tags: Sequence[str],
        ttl_seconds: Optional[float],
        now: Optional[float],
    ) -> MemoryRecord:
        ts = now if now is not None else time.time()
        supersedes_id: Optional[str] = None
        prev_id = self._active_by_entity.get(entity_key)
        if prev_id and prev_id in self._records:
            prev = self._records[prev_id]
            if prev.valid_to is None:
                prev.valid_to = ts
                supersedes_id = prev.record_id

        rec_id = self._make_id(tier[:3], entity_key, content, ts)
        rec = MemoryRecord(
            record_id=rec_id,
            tier=tier,
            entity_key=entity_key,
            content=redact_text(content.strip()),
            recorded_at=ts,
            valid_from=ts,
            valid_to=None,
            ttl_seconds=ttl_seconds,
            supersedes_id=supersedes_id,
            tags=tuple(redact_text(str(t)) for t in tags),
        )
        self._records[rec_id] = rec
        self._active_by_entity[entity_key] = rec_id
        return rec

    def register_skill(
        self,
        name: str,
        description: str,
        steps_markdown: str,
        *,
        verification_receipt_id: Optional[str],
        verified: bool,
        tags: Sequence[str] = (),
        now: Optional[float] = None,
    ) -> ProceduralSkill:
        """Voyager-style verification gate: unverified skills are strictly rejected."""
        if not verified or not verification_receipt_id or len(verification_receipt_id.strip()) < 6:
            raise ValueError(
                "Skill promotion rejected: self-verification failed or missing verification_receipt_id."
            )
        ts = now if now is not None else time.time()
        skill_id = self._make_id("skl", name, steps_markdown, ts)
        skill = ProceduralSkill(
            skill_id=skill_id,
            name=name.strip(),
            description=redact_text(description.strip()),
            steps_markdown=redact_text(steps_markdown.strip()),
            verification_receipt_id=verification_receipt_id.strip(),
            created_at=ts,
            tags=tuple(redact_text(str(t)) for t in tags),
        )
        self._skills[name.strip()] = skill
        return skill

    def get_skill(self, name: str) -> Optional[ProceduralSkill]:
        return self._skills.get(name.strip())

    def hybrid_search(
        self,
        query: str,
        *,
        top_k: int = 5,
        include_superseded: bool = False,
        as_of: Optional[float] = None,
    ) -> List[Tuple[MemoryRecord, float]]:
        """Hybrid lexical + trigram + recency reranker over active bi-temporal records."""
        ts = as_of if as_of is not None else time.time()
        candidates = [
            r
            for r in self._records.values()
            if include_superseded or r.is_active(now=ts)
        ]
        if not candidates:
            return []

        q_tokens = _tokenize(query)
        q_set = set(q_tokens)
        q_tri = _trigrams(query)

        # Document frequency for IDF weighting
        df: Dict[str, int] = {}
        doc_tokens: Dict[str, List[str]] = {}
        for rec in candidates:
            toks = _tokenize(f"{rec.entity_key} {rec.content} {' '.join(rec.tags)}")
            doc_tokens[rec.record_id] = toks
            for t in set(toks):
                df[t] = df.get(t, 0) + 1

        n_docs = len(candidates)
        scored: List[Tuple[MemoryRecord, float]] = []
        for rec in candidates:
            toks = doc_tokens[rec.record_id]
            if not toks:
                continue
            tf_counts: Dict[str, int] = {}
            for t in toks:
                tf_counts[t] = tf_counts.get(t, 0) + 1

            bm25 = 0.0
            for qt in q_set:
                if qt in tf_counts:
                    idf = math.log(1.0 + (n_docs - df.get(qt, 0) + 0.5) / (df.get(qt, 0) + 0.5))
                    tf = tf_counts[qt]
                    bm25 += idf * ((tf * 2.2) / (tf + 1.2))

            rec_tri = _trigrams(f"{rec.entity_key} {rec.content}")
            tri_sim = (len(q_tri & rec_tri) / max(1, len(q_tri | rec_tri))) if q_tri else 0.0

            age_days = max(0.0, (ts - rec.recorded_at) / 86400.0)
            recency = 1.0 / (1.0 + age_days / 30.0)
            tier_bonus = 0.15 if rec.tier == "core" else 0.0

            final_score = round(0.60 * bm25 + 0.30 * tri_sim + 0.10 * recency + tier_bonus, 4)
            if final_score > 0.05:
                scored.append((rec, final_score))

        scored.sort(key=lambda pair: pair[1], reverse=True)
        return scored[:top_k]

    def build_compacted_context(
        self,
        query: str,
        *,
        max_tokens: int = 800,
        as_of: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Assemble core + top-ranked episodic memories within a strict token budget."""
        ts = as_of if as_of is not None else time.time()
        core_recs = [r for r in self._records.values() if r.tier == "core" and r.is_active(ts)]
        ranked_ep = [
            (r, s)
            for r, s in self.hybrid_search(query, top_k=12, as_of=ts)
            if r.tier == "episodic"
        ]

        selected: List[Dict[str, Any]] = []
        used_tokens = 0

        for r in core_recs:
            tok = max(1, (len(r.content) + len(r.entity_key) + 12) // 4)
            if used_tokens + tok <= max_tokens:
                selected.append({"tier": "core", "key": r.entity_key, "content": r.content})
                used_tokens += tok

        for r, score in ranked_ep:
            tok = max(1, (len(r.content) + len(r.entity_key) + 12) // 4)
            if used_tokens + tok <= max_tokens:
                selected.append(
                    {"tier": "episodic", "key": r.entity_key, "content": r.content, "score": score}
                )
                used_tokens += tok

        raw_total_tokens = sum(
            max(1, (len(r.content) + len(r.entity_key) + 12) // 4)
            for r in self._records.values()
        )
        reduction_pct = (
            round((1.0 - used_tokens / raw_total_tokens) * 100.0, 2) if raw_total_tokens > 0 else 0.0
        )
        return {
            "items": selected,
            "used_tokens": used_tokens,
            "raw_total_tokens": raw_total_tokens,
            "context_reduction_pct": max(0.0, reduction_pct),
        }
