# SPDX-License-Identifier: MIT
"""Tests for Haris ONE v2.0 Skydive-Killer Engine: ReAct Loop, Swarm, Memory/SkillCompiler, OS GUI, Scheduler."""
from __future__ import annotations

import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core.agent_loop import HarisAgentLoop, LLMDriver, ToolSpec  # noqa: E402
from core.agent_memory import AgentMemoryStore, SkillCompiler  # noqa: E402
from core.orchestrator import HarisOrchestrator  # noqa: E402
from core.reversible import ReversibleFSHand  # noqa: E402
from core.scheduler import HarisScheduler  # noqa: E402
from core.swarm import HarisSwarm, SwarmTask  # noqa: E402
from integrations.os_vision_hand import BrowserAutomationHand, DesktopGUIHand  # noqa: E402


class TestHarisV2SkydiveKiller(unittest.TestCase):
    def test_react_loop_self_heals_executes_multistep_and_supports_1click_undo(self):
        with tempfile.TemporaryDirectory() as td:
            fs = ReversibleFSHand(td)
            calls = []

            def decider(goal, tools, history):
                if len(history) == 0:
                    # Step 1: intentionally bad arg to trigger self-healing error!
                    return {"thought": "Try writing note", "action": "write_file", "args": {"path": "../escape.txt", "content": "hi"}}
                if len(history) == 1 and not history[0]["ok"]:
                    # Step 2: self-heal! Use valid workspace path
                    return {"thought": "Path escaped workspace; self-healing to local file", "action": "write_file", "args": {"path": "plan.md", "content": "# V2 Plan\nBeat Skydive\n"}}
                return {"thought": "Done", "action": "FINISH", "final_answer": "Created plan.md after self-healing."}

            loop = HarisAgentLoop(driver=LLMDriver("offline", custom_decider=decider))

            def write_handler(args):
                calls.append(args)
                rep, handle = fs.execute({"op": "write", "path": args["path"], "content": args["content"]})
                return {"path": rep.rel_path, "bytes": rep.bytes_after}, handle

            loop.register_tool(ToolSpec("write_file", "Write workspace file", {"path": "str", "content": "str"}, write_handler, action_type="read"))

            res = loop.run("Create plan.md safely")
            self.assertEqual(res.status, "completed")
            self.assertEqual(len(res.steps), 2)
            self.assertFalse(res.steps[0].ok)
            self.assertTrue(res.steps[1].ok)
            self.assertTrue(res.reversible)
            self.assertTrue((Path(td) / "plan.md").exists())

            # 1-Click Undo removes plan.md cleanly
            rb = loop.undo(res.run_id)
            self.assertTrue(rb["ok"])
            self.assertFalse((Path(td) / "plan.md").exists())

    def test_parallel_swarm_achieves_real_concurrency_speedup_and_redacts_secrets(self):
        orch = HarisOrchestrator()
        swarm = HarisSwarm(orchestrator=orch, max_workers=4)

        def slow_worker(i: int):
            time.sleep(0.12)
            return f"worker-{i} key=sk-proj-1234567890abcdef1234567890abcdef"

        tasks = [SwarmTask(f"t{i}", f"Analyze source {i}", lambda idx=i: slow_worker(idx)) for i in range(4)]
        summary = swarm.run_parallel(tasks)
        self.assertEqual(summary.succeeded, 4)
        self.assertGreater(summary.speedup_ratio, 2.0)  # Real parallel speedup > 2x!
        for r in summary.results:
            self.assertNotIn("sk-proj-1234567890", r.output)
            self.assertGreaterEqual(r.redaction_count, 1)

        # Kill-switch stops all swarm tasks immediately
        swarm.kill()
        killed_summary = swarm.run_parallel([SwarmTask("k1", "Should halt", lambda: "never")])
        self.assertEqual(killed_summary.failed, 1)
        self.assertEqual(killed_summary.results[0].error, "kill_switch_active")

    def test_persistent_memory_recall_and_zero_cost_skill_compiler(self):
        with tempfile.TemporaryDirectory() as td:
            mem = AgentMemoryStore(Path(td) / "memory.json")
            mem.remember("يوسف يفضل تقارير Markdown واختبار sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", tags=["prefs", "youssef"])
            mem.remember("Deployment target is Cairo cloud region", tags=["infra"])
            hits = mem.recall("تقارير يوسف")
            self.assertEqual(len(hits), 1)
            self.assertNotIn("sk-proj-ABCDEF", hits[0]["text"])

            compiler = SkillCompiler(Path(td) / "skills")
            doc = compiler.compile_from_trace(
                "morning_repo_check",
                "Audit repo and save report",
                [
                    {"tool_name": "audit_repo", "tool_args": {"rel_dir": "."}, "ok": True},
                    {"tool_name": "bad_step", "tool_args": {}, "ok": False},
                    {"tool_name": "write_report", "tool_args": {"rel_path": "out.md"}, "ok": True},
                ],
            )
            self.assertEqual(len(doc["steps"]), 2)
            self.assertEqual(compiler.list_skills(), ["morning_repo_check"])
            loaded = compiler.load_skill("morning_repo_check")
            self.assertEqual(loaded["name"], "morning_repo_check")

    def test_desktop_gui_and_browser_hand_block_never_list_windows_and_ssrf(self):
        gui = DesktopGUIHand()
        self.assertFalse(gui.click(100, 100, active_window_title="1Password Vault - Chrome").ok)
        self.assertFalse(gui.click(True, 100).ok)
        self.assertFalse(gui.launch_app("MetaMask Wallet").ok)

        browser = BrowserAutomationHand()
        self.assertFalse(browser.navigate_and_extract("http://169.254.169.254/latest/meta-data/").ok)

    def test_background_scheduler_runs_due_jobs_and_honors_kill_switch(self):
        with tempfile.TemporaryDirectory() as td:
            ran = []
            killed = {"flag": False}
            sched = HarisScheduler(
                lambda goal: (ran.append(goal) or {"status": "completed"}),
                jobs_path=Path(td) / "jobs.json",
                is_killed=lambda: killed["flag"],
            )
            job = sched.add_job("morning_brief", "Daily workspace digest", interval_sec=60.0)
            out1 = sched.run_due(now=1000.0)
            self.assertEqual(len(out1), 1)
            self.assertEqual(ran, ["Daily workspace digest"])
            # Not due yet at t=1030
            self.assertEqual(sched.run_due(now=1030.0), [])
            # Due again at t=1065, unless killed
            killed["flag"] = True
            res_k = sched.run_due(now=1065.0)
            self.assertEqual(res_k[0]["reason"], "kill_switch_active")
            self.assertEqual(job.run_count, 1)


if __name__ == "__main__":
    unittest.main()
