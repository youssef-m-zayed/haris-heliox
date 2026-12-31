# SPDX-License-Identifier: MIT
"""Unit tests for the unified Haris ONE CLI (`cli/haris_cli.py`)."""
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from cli.haris_cli import main as cli_main  # noqa: E402
from core.receipts import keypair, make_receipt  # noqa: E402


class TestHarisCLI(unittest.TestCase):
    def _run(self, argv: list[str]) -> tuple[int, str]:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli_main(argv)
        return code, buf.getvalue()

    def test_doctor_passes_cleanly(self):
        code, out = self._run(["doctor", "--json"])
        self.assertEqual(code, 0, out)
        data = json.loads(out)
        self.assertTrue(data["ok"])
        names = {c["check"] for c in data["checks"]}
        self.assertIn("ed25519_selftest", names)
        self.assertIn("stdlib_imports", names)

    def test_check_offline_allowed_and_blocked(self):
        c1, o1 = self._run(["check", "--offline", "--json", "--type", "read", "--text", "readme.md"])
        self.assertEqual(c1, 0, o1)
        self.assertEqual(json.loads(o1)["verdict"], "allowed")

        c2, o2 = self._run(["check", "--offline", "--json", "--type", "shell", "--command", "rm -rf /"])
        self.assertEqual(c2, 4, o2)
        self.assertEqual(json.loads(o2)["verdict"], "blocked")

    def test_verify_receipt_valid_and_pubkey_pin(self):
        seed, pub = keypair()
        rcpt = make_receipt(
            seed, action_hash="a" * 64, decision="allowed",
            actor="agent1", ts=1700000000.0, audit_head="genesis",
        )
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "rcpt.json"
            fp.write_text(json.dumps(rcpt), encoding="utf-8")

            c_ok, o_ok = self._run([
                "verify-receipt", str(fp), "--pubkey", pub.hex(),
                "--expect-decision", "allowed", "--json",
            ])
            self.assertEqual(c_ok, 0, o_ok)
            self.assertTrue(json.loads(o_ok)["valid"])

            c_bad, o_bad = self._run([
                "verify-receipt", str(fp), "--pubkey", "00" * 32, "--json",
            ])
            self.assertEqual(c_bad, 1, o_bad)
            self.assertFalse(json.loads(o_bad)["valid"])

    def test_agent_dry_run_readme_command(self):
        # Regression: README quickstart #3 crashed with
        # TypeError: HarisAgentLoop.__init__() got an unexpected keyword
        # argument 'workspace_root' (fresh-clone test 2026-12-31).
        code, out = self._run([
            "agent", "scan workspace and summarize python files",
            "--dry-run", "--json",
        ])
        self.assertEqual(code, 0, out)
        data = json.loads(out)
        self.assertTrue(data["ok"])
        self.assertEqual(data["status"], "completed")
        self.assertGreaterEqual(len(data["steps"]), 1, out)
        self.assertEqual(data["steps"][0]["tool"], "audit_repo")

    def test_guardian_demo_readme_command(self):
        # Regression: first command a new user runs must complete and block.
        import subprocess
        proc = subprocess.run(
            [sys.executable, os.path.join(ROOT, "examples", "guardian_demo.py")],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("BLOCKED", proc.stdout)
        self.assertIn("DEMO COMPLETE", proc.stdout)

    def test_up_refuses_non_loopback(self):
        code, out = self._run(["up", "--host", "0.0.0.0", "--json"])
        self.assertEqual(code, 2)
        self.assertFalse(json.loads(out)["ok"])


if __name__ == "__main__":
    unittest.main()
