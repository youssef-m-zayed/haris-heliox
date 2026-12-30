# SPDX-License-Identifier: MIT
"""Tests for N13 Out-of-Band Loopback Approval & Ed25519 Receipt Console."""
import json
import os
import sys
import threading
import unittest
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from integrations.approval_console import make_console_server  # noqa: E402


def _req(url: str, *, method: str = "GET", payload: dict | None = None, headers: dict | None = None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    hdrs = dict(headers or {})
    if data is not None:
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=3.0) as r:
            return r.status, r.read().decode("utf-8"), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8"), dict(e.headers)


class TestApprovalConsole(unittest.TestCase):
    def setUp(self):
        self.op_key = "test-operator-secret-key-123"
        self.srv, self.state = make_console_server("127.0.0.1", 0, operator_key=self.op_key)
        self.port = self.srv.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.t = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.t.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.t.join(timeout=2.0)

    def test_refuses_non_loopback_bind(self):
        with self.assertRaises(ValueError):
            make_console_server("0.0.0.0", 0)

    def test_html_console_has_strict_csp_and_status(self):
        code, body, hdrs = _req(f"{self.base}/")
        self.assertEqual(code, 200)
        self.assertIn("HARIS ONE", body)
        self.assertIn("frame-ancestors 'none'", hdrs.get("Content-Security-Policy", ""))

        c2, b2, _ = _req(f"{self.base}/api/status")
        self.assertEqual(c2, 200)
        st = json.loads(b2)
        self.assertTrue(st["live"])
        self.assertEqual(len(st["receipt_public_key_hex"]), 64)

    def test_oob_approval_requires_operator_key_and_emits_verified_receipt(self):
        # 1. Agent submits a delete action -> needs_approval + diff_preview queued
        c1, b1, _ = _req(
            f"{self.base}/api/submit",
            method="POST",
            payload={
                "actor": "agent1",
                "action": {"type": "delete", "target": "draft.txt"},
                "diff_preview": "--- a/draft.txt\n+++ /dev/null\n-hello\n",
            },
        )
        self.assertEqual(c1, 200)
        d1 = json.loads(b1)
        self.assertEqual(d1["verdict"], "needs_approval")
        pid = d1["approval_token"]
        self.assertTrue(self.state.engine.verify_receipt(d1["receipt"]))

        # 2. Agent attempts self-approval WITHOUT operator key -> 403 Forbidden
        c_unauth, _, _ = _req(f"{self.base}/api/pending/{pid}/approve", method="POST", payload={})
        self.assertEqual(c_unauth, 403)

        # 3. Human approves WITH operator key -> allowed + signed Ed25519 receipt
        c_ok, b_ok, _ = _req(
            f"{self.base}/api/pending/{pid}/approve",
            method="POST",
            payload={},
            headers={"X-Haris-Operator-Key": self.op_key},
        )
        self.assertEqual(c_ok, 200)
        res = json.loads(b_ok)
        self.assertTrue(res["ok"])
        self.assertEqual(res["verdict"], "allowed")
        self.assertTrue(self.state.engine.verify_receipt(res["receipt"]))

        # 4. Replay of same approval_id is blocked
        c_rep, b_rep, _ = _req(
            f"{self.base}/api/pending/{pid}/approve",
            method="POST",
            payload={},
            headers={"X-Haris-Operator-Key": self.op_key},
        )
        self.assertEqual(c_rep, 200)
        self.assertFalse(json.loads(b_rep)["ok"])


    def test_dns_rebinding_host_rejected(self):
        # Muse court (v0.6.0): hostile Host must not read pending/receipts.
        code, _, _ = _req(f"{self.base}/api/pending", headers={"Host": "evil.example"})
        self.assertEqual(code, 403)
        code2, _, _ = _req(
            f"{self.base}/api/submit", method="POST",
            payload={"actor": "a", "action": {"type": "read", "target": "x"}},
            headers={"Origin": "https://evil.example"},
        )
        self.assertEqual(code2, 403)


if __name__ == "__main__":
    unittest.main()
