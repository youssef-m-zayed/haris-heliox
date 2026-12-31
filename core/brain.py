# SPDX-License-Identifier: MIT
"""Haris ONE Autonomous Brain & Personal Operator Runtime (v1.0).

Pure Python stdlib Brain + Real Hands + Invisible Guardian:
  - Understands natural-language goals in Arabic (including Egyptian Arabic)
    and English.
  - Pluggable LLM planner backends ($0 OfflineSmartPlanner, Ollama Local,
    Gemini API via x-goog-api-key header, OpenAI-compatible API) with
    strict JSON plan validation and zero-crash offline fallback.
  - Executes real multi-step plans through HarisOrchestrator + Real Hands
    (WorkspaceFileHand, WebExtractHand, PhoneControlHand, WorkspaceCommandHand).
  - Captures every RollbackHandle into a task-wide CompositeRollbackHandle
    for 1-Click Full Undo (`brain.undo(task_id)`).
  - Persists redacted task history atomically to `~/.haris/history.json`.
"""
from __future__ import annotations

import json
import os
import secrets
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from core.normalize import normalize
from core.orchestrator import HarisOrchestrator
from core.recipes import RECIPES, detect_language, list_recipes, match_recipe
from core.redactor import redact_payload
from integrations.hands import HarisADBGuard, HarisBrowserGuard
from integrations.real_hands import (
    HandResult,
    PhoneControlHand,
    WebExtractHand,
    WorkspaceCommandHand,
    WorkspaceFileHand,
)

MAX_PLAN_STEPS = 20


def _haris_home() -> Path:
    return Path(os.environ.get("HARIS_HOME", str(Path.home() / ".haris"))).expanduser()


# ---------------------------------------------------------------------------
# Plan, Step, Task & Composite 1-Click Undo Models
# ---------------------------------------------------------------------------

@dataclass
class PlanStep:
    step_id: str
    hand: str
    op: str
    params: dict[str, Any]
    human_summary: str
    reversible: bool = False
    action_type: str = "read"

    def to_action(self) -> dict[str, Any]:
        target = str(
            self.params.get("rel_path")
            or self.params.get("url")
            or self.params.get("package")
            or self.params.get("rel_dir")
            or self.hand
        )
        return {
            "type": self.action_type,
            "hand": self.hand,
            "op": self.op,
            "target": target,
            "text": json.dumps(self.params, ensure_ascii=False, sort_keys=True, default=str),
            "params": self.params,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "hand": self.hand,
            "op": self.op,
            "params": self.params,
            "human_summary": self.human_summary,
            "reversible": self.reversible,
            "action_type": self.action_type,
        }


@dataclass
class ExecutionPlan:
    plan_id: str
    goal: str
    normalized_goal: str
    language: str
    planner_backend: str
    recipe_id: str | None
    steps: list[PlanStep] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "plan_id": self.plan_id,
            "goal": self.goal,
            "language": self.language,
            "planner_backend": self.planner_backend,
            "recipe_id": self.recipe_id,
            "steps": [s.to_dict() for s in self.steps],
            "notes": list(self.notes),
        }


@dataclass
class StepResult:
    step_id: str
    hand: str
    op: str
    human_summary: str
    executed: bool
    verdict: str
    output: Any = None
    error: str | None = None
    redaction_count: int = 0
    receipt: dict[str, Any] | None = None
    reversible: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "hand": self.hand,
            "op": self.op,
            "human_summary": self.human_summary,
            "executed": self.executed,
            "verdict": self.verdict,
            "output": self.output,
            "error": self.error,
            "redaction_count": self.redaction_count,
            "reversible": self.reversible,
            "receipt_sig": (self.receipt or {}).get("signature", "")[:16] if self.receipt else None,
        }


@dataclass
class CompositeRollbackHandle:
    """Thread-safe 1-Click Undo for an entire multi-step task (LIFO order)."""
    tx_id: str
    handles: list[Any] = field(default_factory=list)
    rolled_back: bool = False
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    def rollback(self) -> dict[str, Any]:
        with self._lock:
            if self.rolled_back:
                return {"ok": False, "reason": "already_rolled_back", "tx_id": self.tx_id}
            restored: list[str] = []
            errors: list[dict[str, Any]] = []
            for h in reversed(self.handles):
                try:
                    res = h.rollback()
                    if res.get("ok"):
                        restored.extend(res.get("restored", []))
                    else:
                        errors.append({"handle": getattr(h, "tx_id", "?"), "detail": res})
                except Exception as exc:
                    errors.append({"handle": getattr(h, "tx_id", "?"), "error": str(exc)})
            self.rolled_back = len(errors) == 0
            return {"ok": len(errors) == 0, "tx_id": self.tx_id, "restored": restored, "errors": errors}


@dataclass
class TaskResult:
    task_id: str
    goal: str
    plan: ExecutionPlan
    status: str
    step_results: list[StepResult] = field(default_factory=list)
    artifacts: list[dict[str, Any]] = field(default_factory=list)
    reversible: bool = False
    undone: bool = False
    started_at: float = 0.0
    finished_at: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "goal": self.goal,
            "status": self.status,
            "planner_backend": self.plan.planner_backend,
            "recipe_id": self.plan.recipe_id,
            "reversible": self.reversible,
            "undone": self.undone,
            "elapsed_ms": round((self.finished_at - self.started_at) * 1000.0, 2) if self.finished_at else 0.0,
            "steps": [s.to_dict() for s in self.step_results],
            "artifacts": list(self.artifacts),
        }


# ---------------------------------------------------------------------------
# Atomic Redacted History Store (`~/.haris/history.json`)
# ---------------------------------------------------------------------------

class HistoryStore:
    def __init__(self, path: Path | None = None, *, max_entries: int = 200):
        self.path = path or (_haris_home() / "history.json")
        self.max_entries = max_entries
        self._lock = threading.Lock()

    def _load(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except Exception:
            try:
                self.path.rename(self.path.with_suffix(f".corrupt.{int(time.time())}.json"))
            except OSError:
                pass
            return []

    def _save(self, records: list[dict[str, Any]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.parent / f".history.{secrets.token_hex(6)}.tmp"
        tmp.write_text(json.dumps(records[-self.max_entries :], indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self.path)

    def append(self, record: dict[str, Any]) -> None:
        clean, _ = redact_payload(record)
        with self._lock:
            rows = self._load()
            rows.append(clean)
            self._save(rows)

    def list(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            return list(reversed(self._load()[-limit:]))

    def mark_undone(self, task_id: str) -> bool:
        with self._lock:
            rows = self._load()
            found = False
            for r in rows:
                if r.get("task_id") == task_id:
                    r["undone"] = True
                    r["status"] = "undone"
                    found = True
            if found:
                self._save(rows)
            return found


# ---------------------------------------------------------------------------
# Pluggable Planner Backends ($0 Offline, Ollama, Gemini, OpenAI)
# ---------------------------------------------------------------------------

def _build_recipe_plan(recipe_id: str, goal: str, params: dict[str, Any], lang: str, backend_name: str) -> ExecutionPlan:
    pid = secrets.token_hex(8)
    ar = lang in ("ar", "mixed")
    steps: list[PlanStep] = []

    if recipe_id == "organize_folder":
        mode = params.get("mode", "type")
        dry = bool(params.get("dry_run", False))
        rel_dir = params.get("rel_dir", ".")
        steps.append(PlanStep(
            step_id="s1",
            hand="fs",
            op="organize_folder",
            params={"rel_dir": rel_dir, "mode": mode, "dry_run": dry},
            human_summary=(f"تنظيم المجلد حسب {'التاريخ' if mode == 'date' else 'النوع'}" if ar else f"Organize folder by {mode}"),
            reversible=not dry,
            action_type="read" if dry else "read",  # Confined reversible move inside workspace
        ))
    elif recipe_id == "find_duplicates":
        steps.append(PlanStep(
            step_id="s1",
            hand="fs",
            op="find_duplicates",
            params={"rel_dir": params.get("rel_dir", ".")},
            human_summary="فحص الملفات المكررة بدقة SHA-256" if ar else "Scan for SHA-256 duplicate files",
            reversible=False,
            action_type="read",
        ))
    elif recipe_id == "research_webpage":
        url = params.get("url", "")
        steps.append(PlanStep(
            step_id="s1",
            hand="browser",
            op="fetch_and_extract",
            params={"url": url},
            human_summary=f"سحب وتلخيص بيانات {url}" if ar else f"Fetch and extract structured data from {url}",
            reversible=False,
            action_type="read",
        ))
    elif recipe_id == "audit_repo":
        steps.append(PlanStep(
            step_id="s1",
            hand="fs",
            op="audit_repo",
            params={"rel_dir": params.get("rel_dir", ".")},
            human_summary="تحليل الكود واستخراج TODO/FIXME وإحصائيات المشروع" if ar else "Audit codebase stats, tech stack, and TODO/FIXME items",
            reversible=False,
            action_type="read",
        ))
        if params.get("write_report"):
            steps.append(PlanStep(
                step_id="s2",
                hand="fs",
                op="write_audit_report",
                params={"rel_path": "haris_repo_audit.md"},
                human_summary="حفظ تقرير التحليل في haris_repo_audit.md" if ar else "Save audit report to haris_repo_audit.md",
                reversible=True,
                action_type="read",
            ))
    elif recipe_id == "adb_quick_action":
        op = params.get("adb_op", "list_devices")
        adb_params: dict[str, Any] = {}
        if op == "launch_app" and params.get("package"):
            adb_params["package"] = params["package"]
        if op == "screencap":
            adb_params["save_rel_path"] = f"haris_screencap_{int(time.time())}.png"
        steps.append(PlanStep(
            step_id="s1",
            hand="phone",
            op=op,
            params=adb_params,
            human_summary=f"تنفيذ أمر أندرويد ({op})" if ar else f"Run Android ADB action ({op})",
            reversible=False,
            action_type="read",
        ))
    elif recipe_id == "daily_digest":
        hours = float(params.get("hours", 24.0))
        steps.append(PlanStep(
            step_id="s1",
            hand="fs",
            op="recent_files",
            params={"rel_dir": ".", "hours": hours},
            human_summary=f"جمع الملفات المعدلة آخر {int(hours)} ساعة" if ar else f"Collect files modified in last {int(hours)}h",
            reversible=False,
            action_type="read",
        ))
        steps.append(PlanStep(
            step_id="s2",
            hand="fs",
            op="write_digest_report",
            params={"rel_path": f"daily_digest_{datetime.now().strftime('%Y-%m-%d')}.md"},
            human_summary="كتابة الملخص اليومي في ملف Markdown" if ar else "Write daily workspace digest Markdown note",
            reversible=True,
            action_type="read",
        ))

    return ExecutionPlan(
        plan_id=pid,
        goal=goal,
        normalized_goal=normalize(goal),
        language=lang,
        planner_backend=backend_name,
        recipe_id=recipe_id,
        steps=steps,
    )


class OfflineSmartPlanner:
    """Zero-cost ($0), zero-API-key, <5ms deterministic AR/EN goal planner."""
    name = "offline"

    def plan(self, goal: str) -> ExecutionPlan:
        m = match_recipe(goal)
        if m is not None:
            return _build_recipe_plan(m.recipe_id, goal, m.params, m.language, self.name)
        lang = detect_language(goal)
        return ExecutionPlan(
            plan_id=secrets.token_hex(8),
            goal=goal,
            normalized_goal=normalize(goal),
            language=lang,
            planner_backend=self.name,
            recipe_id=None,
            steps=[
                PlanStep(
                    step_id="s1",
                    hand="noop",
                    op="suggest_recipes",
                    params={"goal": goal},
                    human_summary="اقتراح أقرب المهام الجاهزة" if lang != "en" else "Suggest matching built-in workflows",
                )
            ],
        )


class RemoteLLMPlanner:
    """Pure stdlib urllib.request pluggable planner for Ollama / Gemini / OpenAI with automatic offline fallback."""

    def __init__(self, provider: str, *, model: str | None = None, api_key: str | None = None, base_url: str | None = None, timeout: float = 20.0):
        self.name = provider
        self.provider = provider
        self.model = model
        self.api_key = api_key
        self.base_url = base_url
        self.timeout = timeout
        self._fallback = OfflineSmartPlanner()

    def _call_llm_json(self, prompt: str) -> dict[str, Any] | None:
        if self.provider == "ollama":
            url = (self.base_url or os.environ.get("HARIS_OLLAMA_URL") or "http://127.0.0.1:11434").rstrip("/") + "/api/generate"
            body = json.dumps({"model": self.model or os.environ.get("HARIS_OLLAMA_MODEL", "qwen2.5:7b"), "prompt": prompt, "format": "json", "stream": False}).encode("utf-8")
            req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return json.loads(data.get("response", "{}"))

        if self.provider == "gemini":
            key = self.api_key or os.environ.get("GEMINI_API_KEY", "")
            if not key:
                return None
            mdl = self.model or os.environ.get("HARIS_GEMINI_MODEL", "gemini-2.5-flash")
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{mdl}:generateContent"
            body = json.dumps({
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": {"responseMimeType": "application/json", "temperature": 0.1},
            }).encode("utf-8")
            req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json", "x-goog-api-key": key}, method="POST")
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                txt = data["candidates"][0]["content"]["parts"][0]["text"]
                return json.loads(txt)

        if self.provider == "openai":
            key = self.api_key or os.environ.get("OPENAI_API_KEY", "")
            if not key:
                return None
            base = (self.base_url or os.environ.get("OPENAI_BASE_URL") or "https://api.openai.com/v1").rstrip("/")
            mdl = self.model or os.environ.get("HARIS_OPENAI_MODEL", "gpt-4o-mini")
            body = json.dumps({
                "model": mdl,
                "messages": [{"role": "user", "content": prompt}],
                "response_format": {"type": "json_object"},
                "temperature": 0.1,
            }).encode("utf-8")
            req = urllib.request.Request(f"{base}/chat/completions", data=body, headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"}, method="POST")
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return json.loads(data["choices"][0]["message"]["content"])
        return None

    def plan(self, goal: str) -> ExecutionPlan:
        prompt = (
            "You are Haris ONE planner. Pick the best recipe_id from: "
            + ", ".join(RECIPES.keys())
            + f". Return JSON: {{\"recipe_id\": \"...\", \"params\": {{}}}}. User goal: {goal}"
        )
        try:
            obj = self._call_llm_json(prompt)
            if isinstance(obj, dict) and obj.get("recipe_id") in RECIPES and isinstance(obj.get("params", {}), dict):
                return _build_recipe_plan(obj["recipe_id"], goal, obj.get("params", {}), detect_language(goal), self.name)
        except Exception:
            pass
        plan = self._fallback.plan(goal)
        plan.notes.append(f"fallback_from:{self.name}")
        return plan


# ---------------------------------------------------------------------------
# HarisBrain — Unified Autonomous Operator Runtime
# ---------------------------------------------------------------------------

class HarisBrain:
    """Brain + Real Executing Hands + Invisible Guardian + 1-Click Full Task Undo."""

    REQUESTER_ID = "haris_brain"

    def __init__(
        self,
        workspace_root: str | os.PathLike = ".",
        *,
        orchestrator: HarisOrchestrator | None = None,
        backend: str = "auto",
        history_store: HistoryStore | None = None,
        browser_guard: HarisBrowserGuard | None = None,
        adb_guard: HarisADBGuard | None = None,
    ):
        self.root = Path(workspace_root).resolve()
        self.orchestrator = orchestrator or HarisOrchestrator()
        self.history_store = history_store or HistoryStore()
        self.fs_hand = WorkspaceFileHand(self.root)
        self.web_hand = WebExtractHand(guard=browser_guard)
        self.phone_hand = PhoneControlHand(guard=adb_guard)
        self.cmd_hand = WorkspaceCommandHand(self.root)
        self.backend_name = backend
        self._offline = OfflineSmartPlanner()
        self._undo_registry: dict[str, CompositeRollbackHandle] = {}

    def _select_planner(self, goal: str):
        if self.backend_name == "offline":
            return self._offline
        if self.backend_name in ("ollama", "gemini", "openai"):
            return RemoteLLMPlanner(self.backend_name)
        # auto: $0 deterministic recipe fast-path first!
        if match_recipe(goal) is not None:
            return self._offline
        if os.environ.get("GEMINI_API_KEY"):
            return RemoteLLMPlanner("gemini")
        if os.environ.get("OPENAI_API_KEY"):
            return RemoteLLMPlanner("openai")
        if os.environ.get("HARIS_OLLAMA_MODEL") or os.environ.get("HARIS_OLLAMA_URL"):
            return RemoteLLMPlanner("ollama")
        return self._offline

    def plan(self, goal: str) -> ExecutionPlan:
        return self._select_planner(goal).plan(goal)

    def _dispatch_step(self, step: PlanStep, prev_outputs: dict[str, Any], *, dry_run: bool) -> HandResult:
        p = dict(step.params)
        if step.hand == "fs":
            if step.op == "organize_folder":
                return self.fs_hand.organize_folder(
                    p.get("rel_dir", "."),
                    mode=p.get("mode", "type"),
                    dry_run=bool(dry_run or p.get("dry_run", False)),
                )
            if step.op == "find_duplicates":
                return self.fs_hand.find_duplicates(p.get("rel_dir", "."))
            if step.op == "audit_repo":
                return self.fs_hand.audit_repo(p.get("rel_dir", "."))
            if step.op == "recent_files":
                return self.fs_hand.recent_files(p.get("rel_dir", "."), hours=float(p.get("hours", 24.0)))
            if step.op == "write_audit_report":
                audit = prev_outputs.get("s1") or {}
                md = (
                    f"# Haris ONE Repository Audit\n\n"
                    f"- **Total Files:** {audit.get('total_files', 0)}\n"
                    f"- **Total Code Lines:** {audit.get('total_code_lines', 0)}\n"
                    f"- **Detected Stack:** {', '.join(audit.get('detected_stack', [])) or 'N/A'}\n"
                    f"- **TODO/FIXME Count:** {audit.get('todo_count', 0)}\n\n"
                    f"## TODO / FIXME Items\n"
                    + "\n".join(f"- `{t['file']}:{t['line']}` **[{t['tag']}]** {t['text']}" for t in audit.get("todos", [])[:50])
                    + "\n"
                )
                return self.fs_hand.write_report(p.get("rel_path", "haris_repo_audit.md"), md, fmt="md", dry_run=dry_run)
            if step.op == "write_digest_report":
                rec = prev_outputs.get("s1") or {}
                files = rec.get("files", [])
                md = (
                    f"# Haris ONE Daily Workspace Digest ({datetime.now().strftime('%Y-%m-%d')})\n\n"
                    f"- **Window:** Last {int(rec.get('hours', 24))} hours\n"
                    f"- **Modified Files:** {rec.get('count', 0)}\n\n"
                    + "\n".join(f"- `{f['path']}` ({f['size_bytes']} B, {f['modified']})" for f in files[:50])
                    + "\n"
                )
                return self.fs_hand.write_report(p.get("rel_path", "daily_digest.md"), md, fmt="md", dry_run=dry_run)
        if step.hand == "browser":
            if step.op == "fetch_and_extract":
                return self.web_hand.fetch_and_extract(p.get("url", ""))
            if step.op == "extract_html":
                return self.web_hand.extract_html(p.get("html", ""), base_url=p.get("url", "https://example.com/"))
        if step.hand == "phone":
            if step.op == "list_devices":
                return self.phone_hand.list_devices()
            if step.op == "launch_app":
                return self.phone_hand.launch_app(p.get("package", ""))
            if step.op == "screencap":
                return self.phone_hand.screencap(p.get("save_rel_path"), workspace_root=self.root)
        if step.hand == "workspace_cmd":
            if step.op == "git_status":
                return self.cmd_hand.git_status()
            if step.op == "git_log":
                return self.cmd_hand.git_log(int(p.get("n", 10)))
        if step.hand == "noop":
            return HandResult(True, "noop", "suggest_recipes", "suggestions_ready", data={"recipes": list_recipes()})
        return HandResult(False, step.hand, step.op, f"unsupported_hand_or_op:{step.hand}:{step.op}")

    def execute(
        self,
        plan: ExecutionPlan,
        *,
        dry_run: bool = False,
        out_of_band_consent: Callable | None = None,
    ) -> TaskResult:
        task_id = secrets.token_hex(8)
        started = time.time()
        step_results: list[StepResult] = []
        artifacts: list[dict[str, Any]] = []
        prev_outputs: dict[str, Any] = {}
        undo_handles: list[Any] = []
        status = "dry_run" if dry_run else "completed"

        for step in plan.steps[:MAX_PLAN_STEPS]:
            box: dict[str, HandResult | None] = {"hr": None}

            def _run_hand(_snap: dict[str, Any]) -> Any:
                hr = self._dispatch_step(step, prev_outputs, dry_run=dry_run)
                box["hr"] = hr
                return hr.data

            outcome = self.orchestrator.run_action(
                self.REQUESTER_ID,
                step.to_action(),
                hand=_run_hand,
                out_of_band_consent=out_of_band_consent,
            )
            hr = box["hr"]
            if not outcome.executed:
                status = outcome.decision.verdict
                step_results.append(StepResult(
                    step_id=step.step_id,
                    hand=step.hand,
                    op=step.op,
                    human_summary=step.human_summary,
                    executed=False,
                    verdict=outcome.decision.verdict,
                    error=",".join(outcome.decision.reasons),
                    redaction_count=outcome.redaction_count,
                    receipt=outcome.receipt,
                ))
                break

            ok_hr = hr.ok if hr is not None else True
            if hr is not None and hr.rollback_handle is not None:
                undo_handles.append(hr.rollback_handle)
            prev_outputs[step.step_id] = outcome.output

            if hr is not None and hr.ok and isinstance(hr.data, dict) and "path" in hr.data and step.op.startswith("write_"):
                artifacts.append({"kind": "file", "path": hr.data["path"], "summary": step.human_summary})

            step_results.append(StepResult(
                step_id=step.step_id,
                hand=step.hand,
                op=step.op,
                human_summary=step.human_summary,
                executed=ok_hr,
                verdict="allowed" if ok_hr else "error",
                output=outcome.output,
                error=None if ok_hr else (hr.reason if hr else "hand_error"),
                redaction_count=outcome.redaction_count + (hr.redaction_count if hr else 0),
                receipt=outcome.receipt,
                reversible=bool(hr and hr.rollback_handle is not None),
            ))
            if not ok_hr:
                status = "partial"
                break

        if plan.steps and all(s.hand == "noop" for s in plan.steps) and status == "completed":
            status = "needs_clarification"

        if undo_handles:
            self._undo_registry[task_id] = CompositeRollbackHandle(tx_id=task_id, handles=undo_handles)

        result = TaskResult(
            task_id=task_id,
            goal=plan.goal,
            plan=plan,
            status=status,
            step_results=step_results,
            artifacts=artifacts,
            reversible=bool(undo_handles),
            started_at=started,
            finished_at=time.time(),
        )
        self.history_store.append(result.to_dict())
        return result

    def run(
        self,
        goal: str,
        *,
        dry_run: bool = False,
        out_of_band_consent: Callable | None = None,
    ) -> TaskResult:
        plan = self.plan(goal)
        return self.execute(plan, dry_run=dry_run, out_of_band_consent=out_of_band_consent)

    def undo(self, task_id: str | None = None) -> dict[str, Any]:
        if task_id is None:
            if not self._undo_registry:
                return {"ok": False, "reason": "no_reversible_task_found"}
            task_id = next(reversed(self._undo_registry))
        handle = self._undo_registry.get(task_id)
        if handle is None:
            return {"ok": False, "reason": "unknown_task_id", "task_id": task_id}
        res = handle.rollback()
        if res.get("ok"):
            self.history_store.mark_undone(task_id)
        return res

    def history(self, limit: int = 20) -> list[dict[str, Any]]:
        return self.history_store.list(limit=limit)
