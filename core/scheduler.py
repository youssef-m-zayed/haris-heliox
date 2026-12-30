# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Youssef Zayed
"""Haris ONE v3.0 Background Autonomous Job Scheduler (`core/scheduler.py`).

Hardened in Red-Team Round 7 (RT7-02):
  - Bounded `max_jobs` cap (prevents disk/CPU DoS)
  - Finite `interval_sec` validation (`1.0 <= interval_sec <= 31_536_000.0`)
  - Never-List goal blocking before scheduling or execution
  - Mandatory `redact_payload()` on all job exceptions and outcomes
  - Full job lifecycle (`add_job`, `pause_job`, `resume_job`, `remove_job`, `list_jobs`)
  - Symlink protection + orphan `.tmp` cleanup on atomic save
"""
from __future__ import annotations

import json
import math
import os
import secrets
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from core.orchestrator import HarisOrchestrator
from core.proof_chain import strict_json_loads
from core.redactor import redact_payload
from core.vision_loop import NeverWindowGuard


def _haris_home() -> Path:
    return Path(os.environ.get("HARIS_HOME", str(Path.home() / ".haris"))).expanduser()


@dataclass
class ScheduledJob:
    job_id: str
    name: str
    goal: str
    interval_sec: float
    enabled: bool = True
    last_run_at: float = 0.0
    run_count: int = 0
    last_status: str = "pending"

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "name": self.name,
            "goal": self.goal,
            "interval_sec": self.interval_sec,
            "enabled": self.enabled,
            "last_run_at": self.last_run_at,
            "run_count": self.run_count,
            "last_status": self.last_status,
        }


class HarisScheduler:
    """Thread-safe persistent background job scheduler for autonomous Haris goals."""

    def __init__(
        self,
        executor: Callable[[str], dict[str, Any]],
        *,
        jobs_path: Path | None = None,
        is_killed: Callable[[], bool] | None = None,
        orchestrator: HarisOrchestrator | None = None,
        max_jobs: int = 100,
    ):
        self._executor = executor
        self._orchestrator = orchestrator or HarisOrchestrator()
        self.jobs_path = jobs_path or (_haris_home() / "jobs.json")
        self._is_killed = is_killed or (lambda: False)
        self.max_jobs = max(1, min(max_jobs, 500))
        self._lock = threading.Lock()
        self._jobs: dict[str, ScheduledJob] = {}
        self._load()

    def _load(self) -> None:
        if not self.jobs_path.exists() or self.jobs_path.is_symlink():
            return
        try:
            raw = strict_json_loads(self.jobs_path.read_text(encoding="utf-8"))
            if isinstance(raw, list):
                for item in raw[: self.max_jobs]:
                    if isinstance(item, dict) and item.get("job_id"):
                        goal = str(item.get("goal", ""))
                        blocked, _ = NeverWindowGuard.is_blocked(goal)
                        if blocked:
                            continue
                        iv = float(item.get("interval_sec", 3600.0))
                        if not math.isfinite(iv) or iv < 1.0:
                            iv = 3600.0
                        self._jobs[str(item["job_id"])] = ScheduledJob(
                            job_id=str(item["job_id"]),
                            name=str(item.get("name", ""))[:120],
                            goal=goal[:2000],
                            interval_sec=min(iv, 31_536_000.0),
                            enabled=bool(item.get("enabled", True)),
                            last_run_at=float(item.get("last_run_at", 0.0)),
                            run_count=int(item.get("run_count", 0)),
                            last_status=str(item.get("last_status", "pending")),
                        )
        except Exception:
            pass

    def _save(self) -> None:
        self.jobs_path.parent.mkdir(parents=True, exist_ok=True)
        if self.jobs_path.is_symlink():
            raise PermissionError(f"refusing to write through symlink: {self.jobs_path}")
        tmp = self.jobs_path.parent / f".jobs.{secrets.token_hex(6)}.tmp"
        try:
            tmp.write_text(
                json.dumps([j.to_dict() for j in self._jobs.values()], indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            os.replace(tmp, self.jobs_path)
        except Exception:
            tmp.unlink(missing_ok=True)
            raise

    def add_job(self, name: str, goal: str, *, interval_sec: float = 3600.0) -> ScheduledJob:
        if not isinstance(name, str) or not name.strip() or not isinstance(goal, str) or not goal.strip():
            raise ValueError("name and goal must be non-empty strings")
        if isinstance(interval_sec, bool) or not isinstance(interval_sec, (int, float)) or not math.isfinite(interval_sec):
            raise ValueError("interval_sec must be a finite number")
        if interval_sec < 1.0 or interval_sec > 31_536_000.0:
            raise ValueError("interval_sec must be between 1.0 and 31536000.0")
        blocked, reason = NeverWindowGuard.is_blocked(goal)
        if blocked:
            raise PermissionError(f"never_list_scheduled_goal_blocked:{reason}")
        with self._lock:
            if len(self._jobs) >= self.max_jobs:
                raise ValueError(f"max_jobs_limit_reached:{self.max_jobs}")
            clean_goal, _ = redact_payload(goal.strip())
            job = ScheduledJob(
                job_id=secrets.token_hex(6),
                name=name.strip()[:120],
                goal=str(clean_goal)[:2000],
                interval_sec=float(interval_sec),
            )
            self._jobs[job.job_id] = job
            self._save()
        return job

    def pause_job(self, job_id: str) -> bool:
        with self._lock:
            j = self._jobs.get(job_id)
            if not j:
                return False
            j.enabled = False
            self._save()
            return True

    def resume_job(self, job_id: str) -> bool:
        with self._lock:
            j = self._jobs.get(job_id)
            if not j:
                return False
            j.enabled = True
            self._save()
            return True

    def remove_job(self, job_id: str) -> bool:
        with self._lock:
            if job_id not in self._jobs:
                return False
            del self._jobs[job_id]
            self._save()
            return True

    def list_jobs(self) -> list[dict[str, Any]]:
        with self._lock:
            return [j.to_dict() for j in self._jobs.values()]

    def run_due(self, *, now: float | None = None) -> list[dict[str, Any]]:
        if self._is_killed():
            return [{"ok": False, "reason": "kill_switch_active"}]
        ts = now if now is not None else time.time()
        due: list[ScheduledJob] = []
        with self._lock:
            for j in self._jobs.values():
                if j.enabled and (ts - j.last_run_at >= j.interval_sec):
                    due.append(j)
        outcomes: list[dict[str, Any]] = []
        for j in due:
            if self._is_killed():
                break
            blocked, reason = NeverWindowGuard.is_blocked(j.goal)
            if blocked:
                res: Any = {"ok": False, "reason": reason}
                status = "blocked"
            else:
                # Court fix (v2, re-applied v5): a scheduled goal is an
                # execution surface; judge it through the Guardian before
                # the executor ever runs (bank/OTP goal ran unchecked).
                try:
                    decision = self._orchestrator._gate.submit(
                        "haris_scheduler",
                        {
                            "type": "read",
                            "tool": "scheduled_goal",
                            "target": j.name,
                            "text": j.goal,
                        },
                    )
                    if decision.verdict != "allowed":
                        res = {
                            "error": f"guardian_{decision.verdict}:"
                            + ",".join(decision.reasons)
                        }
                        status = decision.verdict
                    else:
                        raw_res = self._executor(j.goal)
                        res, _ = redact_payload(raw_res)
                        status = (
                            str(res.get("status", "completed"))
                            if isinstance(res, dict)
                            else "completed"
                        )
                except Exception as exc:
                    clean_err, _ = redact_payload(f"{type(exc).__name__}: {exc}")
                    res = {"error": clean_err}
                    status = "error"
            with self._lock:
                j.last_run_at = ts
                j.run_count += 1
                j.last_status = status
                self._save()
            outcomes.append({"job_id": j.job_id, "name": j.name, "status": status, "result": res})
        return outcomes
