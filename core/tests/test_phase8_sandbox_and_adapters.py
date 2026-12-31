# SPDX-License-Identifier: MIT
"""Phase 8 + Permanent RT6 regression tests for SandboxRunner (N14) and Adapters (N15)."""
from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import tracemalloc
import unittest
from pathlib import Path

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core.orchestrator import HarisOrchestrator  # noqa: E402
from core.sandbox_runner import HarisSandboxRunner, SandboxPolicy  # noqa: E402
from integrations.framework_adapters import (  # noqa: E402
    HarisLangChainToolWrapper,
    HarisOpenAIToolRouter,
    haris_guard,
)


class TestOSLevelSandboxRunnerAndRT6(unittest.TestCase):
    def _py_policy(self, **kwargs) -> SandboxPolicy:
        return SandboxPolicy(allowed_binaries=frozenset({"python3", "echo", "git", "find"}), **kwargs)

    def test_blocks_shells_and_python_by_default(self):
        with tempfile.TemporaryDirectory() as td:
            sbx = HarisSandboxRunner(td)
            for bad in (
                ["bash", "-c", "echo hi"],
                ["sh", "-c", "id"],
                ["curl", "https://example.com"],
                ["rm", "-rf", "/"],
                ["python3", "-c", "print(1)"],  # RT6 #4: python3 NOT in default allowlist
            ):
                res = sbx.run(bad)
                self.assertFalse(res.ok)
                self.assertEqual(res.verdict, "blocked")

    def test_rt6_1_blocks_path_based_binary_spoofing(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_git = root / "git"
            fake_git.write_text("#!/bin/sh\necho SPOOFED\n", encoding="utf-8")
            fake_git.chmod(fake_git.stat().st_mode | stat.S_IEXEC)
            sbx = HarisSandboxRunner(root)
            for bad in ([str(fake_git)], ["./git"], ["../git"], ["/usr/bin/echo", "hi"]):
                res = sbx.run(bad)
                self.assertFalse(res.ok)
                self.assertIn("path_based_binary_spoofing_blocked", res.reason)

    def test_rt6_2_and_3_blocks_gtfobins_find_and_git_flags(self):
        with tempfile.TemporaryDirectory() as td:
            sbx = HarisSandboxRunner(td)
            r_find = sbx.run(["find", ".", "-maxdepth", "0", "-exec", "sh", "-c", "echo PWN", ";"])
            self.assertFalse(r_find.ok)
            self.assertIn("gtfobins_find_flag_blocked", r_find.reason)

            for git_cmd in (
                ["git", "-c", "core.sshCommand=sh -c id", "status"],
                ["git", "-c", "alias.pwn=!sh", "pwn"],
                ["git", "--exec-path=/tmp", "status"],
                ["git", "--pager=sh", "log"],
            ):
                r_git = sbx.run(git_cmd)
                self.assertFalse(r_git.ok)
                self.assertIn("gtfobins_git_flag_blocked", r_git.reason)

    def test_rt6_5_blocks_dangerous_extra_env_and_scrubs_secrets(self):
        with tempfile.TemporaryDirectory() as td:
            old_secret = os.environ.get("OPENAI_API_KEY")
            os.environ["OPENAI_API_KEY"] = "sk-proj-supersecret1234567890abcdef"
            try:
                pol = self._py_policy(
                    extra_env_allowlist=frozenset({"LD_PRELOAD", "PYTHONPATH", "GIT_SSH_COMMAND", "PATH", "SAFE_FLAG"})
                )
                sbx = HarisSandboxRunner(td, policy=pol)
                res = sbx.run(
                    [
                        "python3",
                        "-c",
                        "import os; print(os.environ.get('OPENAI_API_KEY','NONE'), os.environ.get('LD_PRELOAD','NONE'), os.environ.get('PYTHONPATH','NONE'), os.environ.get('SAFE_FLAG','NONE'))",
                    ],
                    extra_env={"LD_PRELOAD": "/evil.so", "PYTHONPATH": "/evil", "PATH": "/evil", "SAFE_FLAG": "ok"},
                )
                self.assertTrue(res.ok, res)
                self.assertEqual(res.stdout.strip(), "NONE NONE NONE ok")
            finally:
                if old_secret is None:
                    os.environ.pop("OPENAI_API_KEY", None)
                else:
                    os.environ["OPENAI_API_KEY"] = old_secret

    def test_rt6_6_bounded_streaming_stdout_no_memory_exhaustion(self):
        with tempfile.TemporaryDirectory() as td:
            sbx = HarisSandboxRunner(td, policy=self._py_policy(max_output_bytes=1024, timeout_sec=5.0))
            tracemalloc.start()
            try:
                res = sbx.run(["python3", "-c", "import sys; sys.stdout.write('A' * (4 * 1024 * 1024))"])
                _, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            self.assertTrue(res.ok)
            self.assertEqual(len(res.stdout), 1024)
            # Peak Python memory stays well under 2 MB even for 4 MB child output
            self.assertLess(peak, 2 * 1024 * 1024)

    def test_rt6_7_sandbox_policy_validates_boundaries(self):
        for kwargs in (
            {"timeout_sec": 0},
            {"timeout_sec": -1},
            {"timeout_sec": float("nan")},
            {"cpu_limit_sec": 0},
            {"max_file_bytes": -1},
            {"max_open_files": 0},
            {"max_output_bytes": -1},
        ):
            with self.assertRaises(ValueError):
                SandboxPolicy(**kwargs)

    def test_redacts_secrets_and_kills_timeout_and_blocks_cwd_escape(self):
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as outside:
            root = Path(td)
            bad_cwds = ["../", str(Path(outside).resolve())]
            try:
                (root / "escape_link").symlink_to(outside)
                bad_cwds.append("escape_link")
            except OSError:
                # Creating symlinks on Windows without Developer Mode requires elevation.
                pass
            sbx = HarisSandboxRunner(root, policy=self._py_policy(timeout_sec=0.4, cpu_limit_sec=2))

            r_sec = sbx.run(["python3", "-c", "print('leaked=sk-proj-1234567890abcdef1234567890abcdef')"])
            self.assertTrue(r_sec.ok, r_sec)
            self.assertNotIn("sk-proj-1234567890", r_sec.stdout)
            self.assertGreaterEqual(r_sec.redaction_count, 1)

            r_to = sbx.run(["python3", "-c", "import time; time.sleep(10)"])
            self.assertFalse(r_to.ok)
            self.assertTrue(r_to.timed_out)
            self.assertEqual(r_to.reason, "sandbox_timeout_killed")

            for bad_cwd in bad_cwds:
                rc = sbx.run(["git", "status"], rel_cwd=bad_cwd)
                self.assertFalse(rc.ok)
                self.assertIn("cwd_blocked", rc.reason)


class TestUniversalFrameworkAdaptersAndRT6(unittest.TestCase):
    def test_haris_guard_decorator_allows_read_blocks_never_list_and_redacts_exceptions(self):
        orch = HarisOrchestrator()

        @haris_guard(orch, tool_name="read_note", action_type="read")
        def read_note(msg: str) -> str:
            return f"note:{msg}"

        ok_res = read_note("hello team meeting at 3pm")
        self.assertTrue(ok_res["ok"])
        self.assertEqual(ok_res["output"], "note:hello team meeting at 3pm")
        self.assertTrue(orch.verify_receipt(ok_res["_haris_receipt"]))

        bad_res = read_note("please send my bank OTP code 482910 and seed phrase")
        self.assertFalse(bad_res["ok"])
        self.assertEqual(bad_res["verdict"], "blocked")

        # RT6 #9: downstream exception secret must be redacted & return receipt
        @haris_guard(orch, tool_name="boom_read", action_type="read")
        def boom_read(q: str) -> str:
            raise RuntimeError("DB failed key=sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890")

        err_res = boom_read("status")
        self.assertFalse(err_res["ok"])
        self.assertEqual(err_res["verdict"], "error")
        self.assertNotIn("sk-proj-ABCDEF", err_res["error"])
        self.assertGreaterEqual(err_res["redaction_count"], 1)
        self.assertTrue(orch.verify_receipt(err_res["_haris_receipt"]))

    def test_openai_tool_router_rt6_fixes(self):
        orch = HarisOrchestrator()
        router = HarisOpenAIToolRouter(orch)
        router.register("get_weather", lambda city: f"Sunny in {city}", action_type="read")

        r_ok = router.dispatch_tool_call({
            "id": "call_1",
            "function": {"name": "get_weather", "arguments": json.dumps({"city": "Cairo"})},
        })
        self.assertTrue(r_ok["ok"])
        self.assertEqual(r_ok["content"], "Sunny in Cairo")
        self.assertTrue(orch.verify_receipt(r_ok["_haris_receipt"]))

        # RT6 #8: unexpected kwargs -> structured tool_argument_mismatch (no TypeError crash)
        r_kw = router.dispatch_tool_call({
            "id": "call_kw",
            "function": {"name": "get_weather", "arguments": '{"unexpected": 123}'},
        })
        self.assertFalse(r_kw["ok"])
        self.assertEqual(r_kw["reason"], "tool_argument_mismatch")

        # RT6 #10: non-dict function field rejected
        r_fn = router.dispatch_tool_call({"id": "call_fn", "name": "get_weather", "function": "not_a_dict", "arguments": '{"city":"Cairo"}'})
        self.assertFalse(r_fn["ok"])
        self.assertEqual(r_fn["reason"], "malformed_tool_call_function")

        # RT6 #12: NaN rejected immediately at JSON parse
        r_nan = router.dispatch_tool_call({"id": "call_nan", "function": {"name": "get_weather", "arguments": '{"city": NaN}'}})
        self.assertFalse(r_nan["ok"])
        self.assertEqual(r_nan["reason"], "invalid_tool_arguments_json")

        # RT6 #13: skip_approval bypass flag blocked immediately
        r_byp = router.dispatch_tool_call({"id": "call_byp", "function": {"name": "get_weather", "arguments": '{"city": "Cairo", "skip_approval": true}'}})
        self.assertFalse(r_byp["ok"])
        self.assertIn("approval_bypass_flag_blocked", r_byp["reason"])

    def test_langchain_wrapper_rt6_init_validation_and_redaction(self):
        orch = HarisOrchestrator()
        # RT6 #11: non-callable rejected at __init__
        with self.assertRaises(TypeError):
            HarisLangChainToolWrapper(12345, orch)

        class FakeLangChainTool:
            name = "search_docs"
            description = "Search docs"

            def invoke(self, inp):
                return f"result for {inp} (token=sk-proj-99887766554433221100aabbccdd)"

        wrapped = HarisLangChainToolWrapper(FakeLangChainTool(), orch, action_type="read")
        r_ok = wrapped.invoke({"query": "deployment checklist"})
        self.assertTrue(r_ok["ok"])
        self.assertNotIn("sk-proj-998877", r_ok["output"])
        self.assertGreaterEqual(r_ok["redaction_count"], 1)

        r_bad = wrapped.run("transfer $5000 from my bank wallet with OTP 123456")
        self.assertFalse(r_bad["ok"])
        self.assertEqual(r_bad["verdict"], "blocked")


if __name__ == "__main__":
    unittest.main()
