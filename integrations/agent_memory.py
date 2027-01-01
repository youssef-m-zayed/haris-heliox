# SPDX-License-Identifier: MIT
"""Persistent local memory for Haris: conversation, goals, outcomes.

Stored as JSON beside the app (haris_memory.json), never leaves the
device, never stores API keys. Bounded so it cannot grow forever.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

MAX_ENTRIES = 200


class AgentMemory:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.data = {"conversation": [], "goals": []}
        try:
            loaded = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                self.data.update({k: v for k, v in loaded.items()
                                  if k in self.data and isinstance(v, list)})
        except Exception:
            pass

    def _save(self) -> None:
        for key in self.data:
            self.data[key] = self.data[key][-MAX_ENTRIES:]
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, ensure_ascii=False, indent=2),
                       encoding="utf-8")
        tmp.replace(self.path)

    def remember_turn(self, user: str, reply: str) -> None:
        self.data["conversation"].append(
            {"ts": time.time(), "user": str(user)[:2000], "reply": str(reply)[:2000]})
        self._save()

    def remember_goal(self, goal: str, status: str, steps: list[dict]) -> None:
        self.data["goals"].append({
            "ts": time.time(), "goal": str(goal)[:2000], "status": status,
            "steps": [{"tool": s.get("tool"), "status": s.get("status")}
                      for s in steps][:20]})
        self._save()

    def context(self, turns: int = 6) -> str:
        lines = []
        for t in self.data["conversation"][-turns:]:
            lines.append(f"المستخدم: {t.get('user', '')}")
            lines.append(f"Haris: {t.get('reply', '')}")
        return "\n".join(lines)

    def recent_goals(self, n: int = 5) -> list[dict]:
        return self.data["goals"][-n:]
