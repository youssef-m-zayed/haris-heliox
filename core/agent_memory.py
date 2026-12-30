"""Haris ONE v2.0 Persistent Agent Memory & $0 Auto-Compiled Skills (`core/agent_memory.py`).

Beats ephemeral cloud sessions (like Skydive) by:
  1. Remembering user facts, projects, and preferences in `~/.haris/memory.json`
     with fast pure-stdlib token-overlap recall (AR + EN via `core.normalize`).
  2. Automatically compiling ANY successful multi-step `AgentLoopResult` into a
     reusable parameterized Skill JSON (`~/.haris/skills/<name>.json`) that
     replays deterministically in milliseconds for **$0 LLM tokens**!
"""
from __future__ import annotations

import json
import os
import re
import secrets
import threading
import time
from pathlib import Path
from typing import Any

from core.normalize import normalize
from core.redactor import redact_payload

_TOKEN_RE = re.compile(r"[a-z0-9\u0600-\u06ff]+", re.IGNORECASE)
_SKILL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_\-]{1,63}$")


def _haris_home() -> Path:
    return Path(os.environ.get("HARIS_HOME", str(Path.home() / ".haris"))).expanduser()


def _tokenize(text: str) -> set[str]:
    return set(_TOKEN_RE.findall(normalize(text)))


class AgentMemoryStore:
    """Thread-safe atomic persistent memory store with AR/EN lexical recall."""

    def __init__(self, path: Path | None = None, *, max_facts: int = 500):
        self.path = path or (_haris_home() / "memory.json")
        self.max_facts = max_facts
        self._lock = threading.Lock()

    def _load(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def _save(self, facts: list[dict[str, Any]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.parent / f".mem.{secrets.token_hex(6)}.tmp"
        tmp.write_text(json.dumps(facts[-self.max_facts :], indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self.path)

    def remember(self, text: str, *, tags: list[str] | None = None) -> dict[str, Any]:
        clean_text, rep = redact_payload(text)
        # Court fix (v2): tags were stored raw — a secret in a tag leaked
        # to disk even though the text was redacted.
        clean_tags, tag_rep = redact_payload([str(t) for t in (tags or [])])
        entry = {
            "id": secrets.token_hex(6),
            "text": str(clean_text),
            "tags": list(clean_tags),
            "ts": time.time(),
            "redacted": rep.total + tag_rep.total,
        }
        with self._lock:
            facts = self._load()
            facts.append(entry)
            self._save(facts)
        return entry

    def recall(self, query: str, *, top_k: int = 5) -> list[dict[str, Any]]:
        q_toks = _tokenize(query)
        if not q_toks:
            return []
        with self._lock:
            facts = self._load()
        scored: list[tuple[float, dict[str, Any]]] = []
        for f in facts:
            f_toks = _tokenize(f.get("text", "") + " " + " ".join(f.get("tags", [])))
            overlap = len(q_toks & f_toks)
            if overlap > 0:
                score = overlap / max(1, len(q_toks))
                scored.append((score, f))
        scored.sort(key=lambda pair: (pair[0], pair[1].get("ts", 0.0)), reverse=True)
        return [item for _, item in scored[:top_k]]


class SkillCompiler:
    """Compile any successful multi-step agent trace into a reusable $0 Skill."""

    def __init__(self, skills_dir: Path | None = None):
        self.skills_dir = skills_dir or (_haris_home() / "skills")

    def compile_from_trace(self, skill_name: str, goal: str, steps: list[dict[str, Any]]) -> dict[str, Any]:
        norm_name = skill_name.strip().lower()
        if not _SKILL_NAME_RE.fullmatch(norm_name):
            raise ValueError("skill_name must match ^[a-z0-9][a-z0-9_-]{1,63}$")
        ok_steps = [
            {"tool_name": s["tool_name"], "tool_args": s["tool_args"], "thought": s.get("thought", "")}
            for s in steps
            if s.get("ok") is True and s.get("tool_name")
        ]
        if not ok_steps:
            raise ValueError("cannot compile skill from trace with zero successful steps")
        skill_doc = {
            "version": 1,
            "name": norm_name,
            "source_goal": goal,
            "compiled_at": time.time(),
            "steps": ok_steps,
        }
        clean_doc, _ = redact_payload(skill_doc)
        self.skills_dir.mkdir(parents=True, exist_ok=True)
        target = self.skills_dir / f"{norm_name}.json"
        tmp = self.skills_dir / f".skill.{secrets.token_hex(6)}.tmp"
        tmp.write_text(json.dumps(clean_doc, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, target)
        return clean_doc

    def load_skill(self, skill_name: str) -> dict[str, Any] | None:
        norm_name = skill_name.strip().lower()
        if not _SKILL_NAME_RE.fullmatch(norm_name):
            return None
        p = self.skills_dir / f"{norm_name}.json"
        if not p.exists():
            return None
        return json.loads(p.read_text(encoding="utf-8"))

    def list_skills(self) -> list[str]:
        if not self.skills_dir.exists():
            return []
        return sorted(p.stem for p in self.skills_dir.glob("*.json"))
