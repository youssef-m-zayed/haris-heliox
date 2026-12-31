# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Youssef Zayed
"""Tests for Haris + Heliox v6.5: Live Studio `/heliox` Console, ProofChain Tail, Preempt/Undo, and `heliox-doctor`."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from integrations.studio_app import make_studio_server
from scripts.heliox_smoke_check import run_smoke_checks


class TestHelioxV65StudioAndDoctor(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="heliox_v65_")
        self.ws = Path(self._tmp.name)
        self.srv, self.brain, self.op_key = make_studio_server(
            workspace_root=self.ws, host="127.0.0.1", port=0, backend="offline"
        )
        self.port = self.srv.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self._thread.start()

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self._tmp.cleanup()

    def _req(self, path: str, *, method: str = "GET", body: dict | None = None, auth: bool = True) -> tuple[int, dict]:
        headers = {"Content-Type": "application/json"}
        if auth:
            headers["X-Haris-Operator-Key"] = self.op_key
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(f"{self.base}{path}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_heliox_ui_serves_csp_nonce_html(self) -> None:
        with urllib.request.urlopen(f"{self.base}/heliox", timeout=5) as r:
            self.assertEqual(r.status, 200)
            csp = r.headers.get("Content-Security-Policy", "")
            self.assertIn("nonce-", csp)
            self.assertIn("frame-ancestors 'none'", csp)
            html = r.read().decode("utf-8")
            self.assertIn("Haris + Heliox v6.5", html)
            self.assertIn("Preempt", html)
            self.assertIn("ProofChain", html)

    def test_preempt_and_dry_run_append_verifiable_proof_chain(self) -> None:
        code, res = self._req("/api/heliox/preempt", method="POST", body={"preempted": True})
        self.assertEqual(code, 200)
        self.assertTrue(res["heliox"]["preempted"])
        self.assertTrue(res.get("proof_leaf"))

        # Spacing-evasion banking window MUST be blocked
        code2, res2 = self._req("/api/heliox/dry-run", method="POST", body={"query": "B A N K - Chrome"})
        self.assertEqual(code2, 200)
        self.assertFalse(res2["ok"])
        self.assertTrue(res2["blocked_never_window"])
        self.assertEqual(res2["verdict"], "block")

        # Benign workspace window MUST be allowed (verifies tuple unpacking of NeverWindowGuard.is_blocked)
        code2b, res2b = self._req("/api/heliox/dry-run", method="POST", body={"query": "Project Workspace"})
        self.assertEqual(code2b, 200)
        self.assertTrue(res2b["ok"])
        self.assertFalse(res2b["blocked_never_window"])
        self.assertEqual(res2b["verdict"], "allow")

        code3, tail = self._req("/api/heliox/proof-tail")
        self.assertEqual(code3, 200)
        self.assertTrue(tail["valid"])
        self.assertGreaterEqual(tail["count"], 3)
        self.assertTrue(tail["merkle_root"])

    def test_heliox_undo_endpoint_requires_operator_key_and_audits(self) -> None:
        code_unauth, _ = self._req("/api/heliox/undo", method="POST", body={}, auth=False)
        self.assertEqual(code_unauth, 403)

        code_ok, res = self._req("/api/heliox/undo", method="POST", body={}, auth=True)
        self.assertEqual(code_ok, 200)
        self.assertTrue(res["ok"])
        self.assertTrue(res.get("proof_leaf"))

    def test_smoke_check_runner_passes_end_to_end(self) -> None:
        report = run_smoke_checks(self.ws)
        self.assertTrue(report["ok"])
        self.assertEqual(report["failed"], 0)
        names = {c["name"]: c["status"] for c in report["checks"]}
        self.assertEqual(names["runtime_modules"], "PASS")
        self.assertEqual(names["mcp_stdio_roundtrip"], "PASS")
        self.assertEqual(names["studio_http_heliox"], "PASS")

    def test_cli_heliox_doctor_json_exits_zero(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "cli.haris_cli", "heliox-doctor", "--json"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=25,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["ok"])
        self.assertEqual(data["version"], "6.5.0")

    def test_readme_documents_twin_product_and_quickstart(self) -> None:
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("Haris ONE + Heliox", readme)
        self.assertIn("heliox-mcp", readme)
        self.assertIn("heliox-doctor", readme)
        self.assertIn("/heliox", readme)
        self.assertIn("CVE-2026-161875", readme)


if __name__ == "__main__":
    unittest.main()
