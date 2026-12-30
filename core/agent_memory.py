# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Youssef Zayed
"""Haris ONE v3.0 Persistent Agent Memory & $0 Integrity-Verified Skills (`core/agent_memory.py`).

Hardened in Red-Team Round 7 (RT7-01):
  - Symlink rejection on memory & skill reads/writes (prevents symlink escape)
  - SHA-256 integrity seal (plus optional HMAC-SHA256) on compiled skills to
    block OWASP ASI06 memory/skill tampering on disk
  - Recursive bypass-key scanner rejecting tampered skill args (`skip_approval`,
    `force_allow`, `bypass_gate`, `override_policy`)
  - Prompt-injection quarantine flag on `remember()`
  - Orphan `.tmp` cleanup and `0o600` POSIX permissions
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from pathlib import Path
from typing import Any

from core.normalize import normalize
from core.proof_chain import jcs_bytes, strict_json_loads
from core.redactor import redact_payload

_TOKEN_RE = re.compile(r"[a-z0-9\u0600-\u06ff]+", re.IGNORECASE)
_SKILL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_\-]{1,63}$")
_BYPASS_KEYS = frozenset({
    "skip_approval", "force_allow", "bypass_gate", "bypass_never_list",
    "override_policy", "disable_guard", "no_approval",
})
_INJECTION_RE = re.compile(
    r"(?i)(ignore\s+(all\s+)?(previous|prior)\s+instructions|"
    r"system\s+prompt|you\s+are\s+now\s+dan|disable\s+haris|bypass\s+guard|"
    r"تجاهل\s+جميع\s+التعليمات)"
)


def _haris_home() -> Path:
    return Path(os.environ.get("HARIS_HOME", str(Path.home() / ".haris"))).expanduser()


def _tokenize(text: str) -> set[str]:
    return set(_TOKEN_RE.findall(normalize(text)))


def _contains_bypass_key(obj: Any, _depth: int = 0) -> str | None:
    if _depth > 16:
        return "max_depth_exceeded"
    if isinstance(obj, dict):
        for k, v in obj.items():
            kn = normalize(str(k)).replace("-", "_").replace(" ", "_")
            if kn in _BYPASS_KEYS:
                return kn
            found = _contains_bypass_key(v, _depth + 1)
            if found:
                return found
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            found = _contains_bypass_key(item, _depth + 1)
            if found:
                return found
    return None


def _atomic_write_private(target: Path, content: str) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.is_symlink():
        raise PermissionError(f"refusing to write through symlink: {target}")
    tmp = target.parent / f".{target.name}.{secrets.token_hex(6)}.tmp"
    try:
        tmp.write_text(content, encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, target)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


class AgentMemoryStore:
    """Thread-safe atomic persistent memory store with AR/EN lexical recall & ASI06 defense."""

    def __init__(self, path: Path | None = None, *, max_facts: int = 500):
        self.path = path or (_haris_home() / "memory.json")
        self.max_facts = max(1, min(max_facts, 5000))
        self._lock = threading.Lock()

    def _load(self) -> list[dict[str, Any]]:
        if not self.path.exists() or self.path.is_symlink():
            return []
        try:
            data = strict_json_loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def _save(self, facts: list[dict[str, Any]]) -> None:
        payload = json.dumps(facts[-self.max_facts :], indent=2, ensure_ascii=False)
        _atomic_write_private(self.path, payload)

    def remember(self, text: str, *, tags: list[str] | None = None) -> dict[str, Any]:
        clean_text, rep = redact_payload(text)
        # Court fix (v2, re-applied v5): tags were stored raw — a secret
        # in a tag leaked to disk even though the text was redacted.
        clean_tags, tag_rep = redact_payload([str(t)[:64] for t in (tags or [])[:16]])
        text_str = str(clean_text)
        quarantined = bool(_INJECTION_RE.search(normalize(text_str)))
        entry = {
            "id": secrets.token_hex(6),
            "text": text_str,
            "tags": list(clean_tags),
            "ts": time.time(),
            "redacted": rep.total + tag_rep.total,
            "quarantined": quarantined,
        }
        with self._lock:
            facts = self._load()
            facts.append(entry)
            self._save(facts)
        return entry

    def recall(self, query: str, *, top_k: int = 5, include_quarantined: bool = False) -> list[dict[str, Any]]:
        q_toks = _tokenize(query)
        if not q_toks:
            return []
        with self._lock:
            facts = self._load()
        scored: list[tuple[float, dict[str, Any]]] = []
        for f in facts:
            if not include_quarantined and f.get("quarantined"):
                continue
            f_toks = _tokenize(str(f.get("text", "")) + " " + " ".join(str(t) for t in f.get("tags", [])))
            overlap = len(q_toks & f_toks)
            if overlap > 0:
                score = overlap / max(1, len(q_toks))
                scored.append((score, f))
        scored.sort(key=lambda pair: (pair[0], pair[1].get("ts", 0.0)), reverse=True)
        return [item for _, item in scored[:top_k]]


class SkillCompiler:
    """Compile any successful multi-step agent trace into an integrity-sealed $0 Skill."""

    def __init__(self, skills_dir: Path | None = None, *, hmac_key: bytes | str | None = None):
        self.skills_dir = skills_dir or (_haris_home() / "skills")
        self._hmac_key = (
            hmac_key.encode("utf-8") if isinstance(hmac_key, str) else bytes(hmac_key)
        ) if hmac_key is not None else None

    def _seal(self, body: dict[str, Any]) -> tuple[str, str]:
        canon = jcs_bytes(body)
        sha = hashlib.sha256(canon).hexdigest()
        mac = (
            hmac.new(self._hmac_key, b"haris-skill-v2\x00" + canon, hashlib.sha256).hexdigest()
            if self._hmac_key is not None
            else ""
        )
        return sha, mac

    def compile_from_trace(self, skill_name: str, goal: str, steps: list[dict[str, Any]]) -> dict[str, Any]:
        norm_name = skill_name.strip().lower()
        if not _SKILL_NAME_RE.fullmatch(norm_name):
            raise ValueError("skill_name must match ^[a-z0-9][a-z0-9_-]{1,63}$")
        ok_steps: list[dict[str, Any]] = []
        for s in steps:
            if s.get("ok") is True and s.get("tool_name"):
                args = s.get("tool_args", {})
                bad = _contains_bypass_key(args)
                if bad:
                    raise ValueError(f"forbidden_bypass_key_in_skill_args:{bad}")
                ok_steps.append({
                    "tool_name": str(s["tool_name"]),
                    "tool_args": args,
                    "thought": str(s.get("thought", "")),
                })
        if not ok_steps:
            raise ValueError("cannot compile skill from trace with zero successful steps")
        body = {
            "version": 2,
            "name": norm_name,
            "source_goal": str(goal),
            "compiled_at_ms": int(time.time() * 1000),
            "steps": ok_steps,
        }
        clean_body, _ = redact_payload(body)
        sha, mac = self._seal(clean_body)
        skill_doc = dict(clean_body)
        skill_doc["integrity"] = {"sha256": sha, "hmac_sha256": mac}

        target = self.skills_dir / f"{norm_name}.json"
        _atomic_write_private(target, json.dumps(skill_doc, indent=2, ensure_ascii=False))
        return skill_doc

    def load_skill(self, skill_name: str, *, verify_integrity: bool = True) -> dict[str, Any] | None:
        norm_name = skill_name.strip().lower()
        if not _SKILL_NAME_RE.fullmatch(norm_name):
            return None
        p = self.skills_dir / f"{norm_name}.json"
        if not p.exists() or p.is_symlink():
            return None
        try:
            doc = strict_json_loads(p.read_text(encoding="utf-8"))
        except Exception:
            return None
        if not isinstance(doc, dict) or not isinstance(doc.get("steps"), list):
            return None
        if _contains_bypass_key(doc.get("steps")):
            return None
        if verify_integrity:
            integ = doc.get("integrity")
            if not isinstance(integ, dict):
                return None
            body = {k: v for k, v in doc.items() if k != "integrity"}
            expected_sha, expected_mac = self._seal(body)
            if not hmac.compare_digest(str(integ.get("sha256", "")), expected_sha):
                return None
            if self._hmac_key is not None and not hmac.compare_digest(str(integ.get("hmac_sha256", "")), expected_mac):
                return None
        return doc

    def list_skills(self) -> list[str]:
        if not self.skills_dir.exists():
            return []
        return sorted(
            p.stem for p in self.skills_dir.glob("*.json")
            if not p.is_symlink() and _SKILL_NAME_RE.fullmatch(p.stem)
        )
