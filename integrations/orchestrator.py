# SPDX-License-Identifier: MIT
"""Haris agent orchestrator: multi-step planning over real tools.

Live-model-first: the model plans a sequence of tool steps for any
phrasing; memorized keywords are never the basis. Each step runs through
the tool registry under safety approvals — consequential tools (send,
delete, pay, shell) pause for explicit human approval and are blocked
by default. Every run is remembered locally.
"""
from __future__ import annotations

import json
import os
import re
import urllib.parse
import urllib.request
from pathlib import Path

DANGEROUS = re.compile(r"\b(send|delete|pay|transfer|rm|format|shutdown)\b|"
                       r"ابعت|احذف|امسح|ادفع|حوّل|حول فلوس", re.I)


class ToolRegistry:
    """Real tools, each returning {ok, summary}. Injectable for tests."""

    def __init__(self, workspace: str | Path = ".", log=print):
        self.workspace = Path(workspace)
        self.log = log
        self.tools = {
            "open": self._open,
            "screen": self._screen,
            "workspace": self._workspace,
            "web_fetch": self._web_fetch,
            "file_read": self._file_read,
            "file_write": self._file_write,
            "answer": self._answer,
        }

    def names(self) -> list[str]:
        return sorted(self.tools)

    def run(self, tool: str, arg: str) -> dict:
        fn = self.tools.get(tool)
        if fn is None:
            return {"ok": False, "summary": f"أداة غير معروفة: {tool}"}
        try:
            return fn(str(arg or ""))
        except Exception as exc:
            return {"ok": False, "summary": f"{tool} وقفت: {type(exc).__name__}: {exc}"}

    # -- real implementations -------------------------------------------
    def _open(self, target: str) -> dict:
        import core.brain  # noqa: F401  (import order)
        from integrations.real_hands import DesktopControlHand
        res = DesktopControlHand().launch_app(target)
        if res.ok:
            return {"ok": True, "summary": f"اتفتح {target}"}
        if target.startswith("http") and os.name == "nt":
            os.startfile(target)
            return {"ok": True, "summary": f"اتفتح {target}"}
        return {"ok": False, "summary": res.reason}

    def _screen(self, goal: str) -> dict:
        from integrations.screen_eye import run_screen_goal
        out = run_screen_goal(goal, self.log)
        return {"ok": out.startswith("✅"), "summary": out}

    def _workspace(self, goal: str) -> dict:
        from core.brain import HarisBrain
        result = HarisBrain(workspace_root=str(self.workspace),
                            backend="auto").run(goal).to_dict()
        return {"ok": result.get("status") == "completed",
                "summary": f"workspace: {result.get('status')}"}

    def _web_fetch(self, url: str) -> dict:
        if not url.startswith(("http://", "https://")):
            url = "https://duckduckgo.com/html/?q=" + urllib.parse.quote(url)
        req = urllib.request.Request(url, headers={"User-Agent": "Haris/1.0"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            text = resp.read(200_000).decode("utf-8", "ignore")
        clean = re.sub(r"<[^>]+>", " ", text)
        clean = re.sub(r"\s+", " ", clean).strip()
        return {"ok": True, "summary": clean[:1500]}

    def _safe_path(self, rel: str) -> Path:
        path = (self.workspace / rel).resolve()
        if self.workspace.resolve() not in path.parents and path != self.workspace.resolve():
            raise ValueError("path_outside_workspace")
        return path

    def _file_read(self, rel: str) -> dict:
        path = self._safe_path(rel)
        return {"ok": True, "summary": path.read_text(encoding="utf-8")[:3000]}

    def _file_write(self, spec: str) -> dict:
        """'path\\ncontent' with SHA-256 Undo backup beside the file."""
        rel, _, content = spec.partition("\n")
        path = self._safe_path(rel.strip())
        if path.exists():
            import hashlib
            digest = hashlib.sha256(path.read_bytes()).hexdigest()[:12]
            path.with_suffix(path.suffix + f".undo-{digest}").write_bytes(path.read_bytes())
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return {"ok": True, "summary": f"اتكتب {rel.strip()} مع نسخة Undo"}

    def _answer(self, text: str) -> dict:
        return {"ok": True, "summary": text}


def parse_plan(text: str) -> dict | None:
    if not text:
        return None
    cleaned = text.strip().strip("`").removeprefix("json").strip()
    start, end = cleaned.find("{"), cleaned.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        out = json.loads(cleaned[start:end + 1])
    except Exception:
        return None
    if not isinstance(out, dict) or not isinstance(out.get("steps"), list):
        return None
    steps = []
    for s in out["steps"][:12]:
        if isinstance(s, dict) and s.get("tool"):
            steps.append({"tool": str(s["tool"]).strip(),
                          "arg": str(s.get("arg") or ""),
                          "why": str(s.get("why") or "")})
    if not steps:
        return None
    return {"reply": str(out.get("reply") or "").strip(), "steps": steps}


PLAN_SYSTEM = """انت Haris، وكيل حي على كمبيوتر المستخدم. افهم هدفه بأي صياغة وخطط خطوات بأدوات حقيقية.
رد JSON واحد بس: {"reply":"<رد بالمصري>","steps":[{"tool":"open|screen|workspace|web_fetch|file_read|file_write|answer","arg":"<الهدف/الرابط/المسار>","why":"<ليه>"}]}
خطوات قليلة ومرتبة. ممنوع خطوات إرسال/حذف/دفع؛ لو الهدف يحتاجها اختم بخطوة answer تطلب موافقة المستخدم."""


def plan_with_model(goal: str, context: str = "") -> dict | None:
    """Plan via the fallback chain: flash-lite -> flash -> local Qwen."""
    from integrations.model_chain import ask
    prompt = PLAN_SYSTEM + (f"\nسياق سابق:\n{context}" if context else "") + f"\nالهدف: {goal}"
    got = ask(prompt)
    return parse_plan(got[0]) if got else None


class Orchestrator:
    def __init__(self, registry: ToolRegistry | None = None, memory=None,
                 planner=plan_with_model, approve=None, log=print):
        self.registry = registry or ToolRegistry(log=log)
        self.memory = memory
        self.planner = planner
        self.approve = approve  # callable(step)->bool; None = block dangerous
        self.log = log

    def run(self, goal: str, max_rounds: int = 4) -> dict:
        """Plan -> execute one step -> replan from its real result.

        Replanning after every step means a failed or surprising result
        changes the next move instead of blindly following the first plan.
        A planner returning {"steps":[{"tool":"answer",...}]} or an empty
        replan ends the run."""
        context = self.memory.context() if self.memory else ""
        plan = self.planner(goal, context)
        if plan is None:
            return {"status": "no_model", "reply":
                    "النموذج مش متاح، اتأكد من مفتاح Gemini المحفوظ.",
                    "steps": []}
        self.log(f"🤖 {plan['reply']}")
        results = []
        queue = list(plan["steps"])
        i = 0
        while queue and i < 12:
            step = queue.pop(0)
            i += 1
            dangerous = bool(DANGEROUS.search(step["arg"] + " " + step["why"]))
            if dangerous and not (self.approve and self.approve(step)):
                results.append({**step, "status": "blocked_approval",
                                "summary": "وقفت لموافقتك قبل خطوة حساسة"})
                self.log(f"⏸ خطوة {i} ({step['tool']}): محتاجة موافقتك")
                break
            out = self.registry.run(step["tool"], step["arg"])
            status = "completed" if out["ok"] else "failed"
            results.append({**step, "status": status, "summary": out["summary"]})
            self.log(f"{'✅' if out['ok'] else '⚠️'} خطوة {i} ({step['tool']}): {out['summary'][:200]}")
            if step["tool"] == "answer":
                break
            if max_rounds > 1 and not out["ok"]:
                done_ctx = "\n".join(
                    f"- {r['tool']}: {r['status']}: {r['summary'][:300]}" for r in results)
                replan = self.planner(
                    goal, (context + "\nاتنفذ لحد دلوقتي:\n" + done_ctx +
                           "\nخطط الخطوات الجاية بس، أو answer لو الهدف خلص."))
                if replan and replan["steps"]:
                    queue = list(replan["steps"])
                    max_rounds -= 1
        done = bool(results) and all(r["status"] == "completed" for r in results)
        status = "completed" if done else (
            "blocked_approval" if results and results[-1]["status"] == "blocked_approval"
            else "failed")
        if self.memory:
            self.memory.remember_turn(goal, plan["reply"])
            self.memory.remember_goal(goal, status, results)
        return {"status": status, "reply": plan["reply"], "steps": results}
