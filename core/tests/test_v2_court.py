"""Court tests for v2.0.0 surfaces (local adversarial review, 2026-12-30).

Each test locks a bypass that was live-reproduced before the fix:
swarm/scheduler executing never-list work unchecked, memory tags leaking
secrets to disk, GUI click bypass by omitted window title, sensitive-window
spacing evasion, and LLM base_url key exfiltration to private hosts.
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core.agent_loop import LLMDriver, _validate_llm_base_url  # noqa: E402
from core.agent_memory import AgentMemoryStore  # noqa: E402
from core.scheduler import HarisScheduler  # noqa: E402
from core.swarm import HarisSwarm, SwarmTask  # noqa: E402
from integrations.os_vision_hand import DesktopGUIHand  # noqa: E402


class TestV2Court(unittest.TestCase):
    def test_swarm_never_list_task_blocked_before_fn_runs(self):
        ran = []
        swarm = HarisSwarm()
        summary = swarm.run_parallel([
            SwarmTask(
                "t1",
                "open bank app and transfer funds using otp",
                lambda: ran.append("bank") or "done",
            )
        ])
        self.assertEqual(ran, [])
        self.assertFalse(summary.results[0].ok)
        self.assertIn("guardian_", summary.results[0].error)

    def test_swarm_duplicate_task_ids_do_not_collapse(self):
        # v5/RT7 semantics: duplicate ids rejected fail-closed (stronger
        # than v2 index-keying; results can never collapse).
        swarm = HarisSwarm()
        with self.assertRaises(ValueError):
            swarm.run_parallel([
                SwarmTask("dup", "Analyze source A", lambda: "a"),
                SwarmTask("dup", "Analyze source B", lambda: "b"),
            ])

    def test_scheduler_never_list_goal_blocked_before_executor(self):
        ran = []
        with tempfile.TemporaryDirectory() as td:
            sched = HarisScheduler(
                lambda goal: ran.append(goal) or {"status": "completed"},
                jobs_path=Path(td) / "jobs.json",
            )
            try:
                sched.add_job(
                    "x",
                    "transfer funds from bank account with otp",
                    interval_sec=60,
                )
            except PermissionError:
                out = [{"status": "blocked_at_add"}]  # v5/RT7 fail-closed
            else:
                out = sched.run_due(now=1000.0)
        self.assertEqual(ran, [])
        self.assertNotEqual(out[0]["status"], "completed")

    def test_memory_tags_redacted_before_disk(self):
        secret = "sk-proj-" + "A" * 32
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "memory.json"
            mem = AgentMemoryStore(path)
            entry = mem.remember("hello", tags=[secret])
            self.assertNotIn(secret, str(entry["tags"]))
            self.assertNotIn(secret, path.read_text(encoding="utf-8"))

    def test_gui_click_omitted_title_fail_closed_with_driver(self):
        gui = DesktopGUIHand()
        # Pretend a real driver exists but the active window cannot be
        # verified: the click must not go through.
        gui.capabilities = lambda: type(
            "Caps", (), {"has_pyautogui": True, "has_xdotool": False}
        )()
        from integrations.real_hands import HandResult

        gui.get_active_window_title = lambda: HandResult(
            False, "desktop", "get_active_window", "no_gui_driver_available"
        )
        res = gui.click(100, 100)
        self.assertFalse(res.ok)
        self.assertEqual(res.reason, "active_window_unverifiable_fail_closed")

    def test_gui_sensitive_window_spacing_evasion_blocked(self):
        gui = DesktopGUIHand()
        self.assertFalse(gui.click(100, 100, active_window_title="B A N K - Chrome").ok)
        self.assertFalse(gui.launch_app("Meta Mask Wallet").ok)

    def test_llm_base_url_private_and_plain_http_blocked(self):
        for bad in (
            "http://169.254.169.254/latest",
            "https://10.0.0.5/v1",
            "http://evil.example.com/v1",
            "https://metadata.internal/v1",
        ):
            with self.assertRaises(ValueError):
                _validate_llm_base_url(bad)
        self.assertEqual(
            _validate_llm_base_url("https://api.openai.com/v1"),
            "https://api.openai.com/v1",
        )
        self.assertEqual(
            _validate_llm_base_url("http://127.0.0.1:11434"),
            "http://127.0.0.1:11434",
        )
        driver = LLMDriver("openai", base_url="http://169.254.169.254")
        with self.assertRaises(ValueError):
            driver.decide_next("goal", [], [])


if __name__ == "__main__":
    unittest.main()
