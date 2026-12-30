"""Haris ONE v2.0 Background Autonomous Job Scheduler (`core/scheduler.py`).

Run autonomous goals on an interval in the background ($0/mo — vs OpenAI
Skydive's ~$43/hr foreground usage), with atomic JSON persistence
(`~/.haris/jobs.json`) and instant global kill-switch enforcement.
"""
from __future__ import annotations

import json
import os
import secrets
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from core.orchestrator import HarisOrchestrator
from core.redactor import redact_payload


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
    ):
        self._executor = executor
        self._orchestrator = orchestrator or HarisOrchestrator()
        self.jobs_path = jobs_path or (_haris_home() / "jobs.json")
        self._is_killed = is_killed or (lambda: False)
        self._lock = threading.Lock()
        self._jobs: dict[str, ScheduledJob] = {}
        self._load()

    def _load(self) -> None:
        if not self.jobs_path.exists():
            return
        try:
            raw = json.loads(self.jobs_path.read_text(encoding="utf-8"))
            if isinstance(raw, list):
                for item in raw:
                    if isinstance(item, dict) and item.get("job_id"):
                        self._jobs[item["job_id"]] = ScheduledJob(
                            job_id=str(item["job_id"]),
                            name=str(item.get("name", "")),
                            goal=str(item.get("goal", "")),
                            interval_sec=max(1.0, float(item.get("interval_sec", 3600.0))),
                            enabled=bool(item.get("enabled", True)),
                            last_run_at=float(item.get("last_run_at", 0.0)),
                            run_count=int(item.get("run_count", 0)),
                            last_status=str(item.get("last_status", "pending")),
                        )
        except Exception:
            pass

    def _save(self) -> None:
        self.jobs_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.jobs_path.parent / f".jobs.{secrets.token_hex(6)}.tmp"
        tmp.write_text(json.dumps([j.to_dict() for j in self._jobs.values()], indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self.jobs_path)

    def add_job(self, name: str, goal: str, *, interval_sec: float = 3600.0) -> ScheduledJob:
        if not isinstance(name, str) or not name.strip() or not isinstance(goal, str) or not goal.strip():
            raise ValueError("name and goal must be non-empty strings")
        if interval_sec < 1.0:
            raise ValueError("interval_sec must be >= 1.0")
        job = ScheduledJob(job_id=secrets.token_hex(6), name=name.strip(), goal=goal.strip(), interval_sec=float(interval_sec))
        with self._lock:
            self._jobs[job.job_id] = job
            self._save()
        return job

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
            # Court fix (v2): a scheduled goal is an execution surface;
            # judge it through the Guardian before the executor ever runs
            # (a bank/OTP goal previously executed unchecked), and never
            # surface a raw executor exception.
            box: dict[str, Any] = {"exc": None}

            def _exec(_snap: dict[str, Any], goal: str = j.goal) -> Any:
                try:
                    return self._executor(goal)
                except Exception as exc:
                    clean_exc, _ = redact_payload(f"{type(exc).__name__}: {exc}")
                    box["exc"] = clean_exc
                    return None

            try:
                outcome = self._orchestrator.run_action(
                    "haris_scheduler",
                    {
                        "type": "read",
                        "tool": "scheduled_goal",
                        "target": j.name,
                        "text": j.goal,
                    },
                    hand=_exec,
                )
                if not outcome.executed:
                    res = {
                        "error": f"guardian_{outcome.decision.verdict}:"
                        + ",".join(outcome.decision.reasons)
                    }
                    status = outcome.decision.verdict
                elif box["exc"] is not None:
                    res = {"error": box["exc"]}
                    status = "error"
                else:
                    res = outcome.output
                    status = (
                        str(res.get("status", "completed"))
                        if isinstance(res, dict)
                        else "completed"
                    )
            except Exception as exc:
                clean_exc, _ = redact_payload(f"{type(exc).__name__}: {exc}")
                res = {"error": clean_exc}
                status = "error"
            with self._lock:
                j.last_run_at = ts
                j.run_count += 1
                j.last_status = status
                self._save()
            outcomes.append({"job_id": j.job_id, "name": j.name, "status": status, "result": res})
        return outcomes
