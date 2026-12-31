# SPDX-License-Identifier: MIT
"""Permanent Red-Team Round 5 (RT5) regression suite locking all 20 findings."""
from __future__ import annotations

import http.client
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core.orchestrator import HarisOrchestrator  # noqa: E402
from core.reversible import ReversibleFSHand  # noqa: E402
from integrations.approval_console import ApprovalConsoleState, make_console_server  # noqa: E402
from integrations.hands import HarisADBGuard, HarisBrowserGuard, HarisMCPProxy  # noqa: E402


def _raw_http(port: int, method: str, path: str, *, headers: dict | None = None, body: bytes = b""):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
    try:
        conn.putrequest(method, path, skip_host=bool(headers and "Host" in headers))
        for k, v in (headers or {}).items():
            conn.putheader(k, v)
        if body and (not headers or "Content-Length" not in headers):
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8", errors="replace"), dict(resp.getheaders())
    finally:
        conn.close()


class TestRT5ApprovalConsole(unittest.TestCase):
    def setUp(self):
        self.op_key = "rt5-operator-secret-key"
        self.srv, self.state = make_console_server("127.0.0.1", 0, operator_key=self.op_key)
        self.port = self.srv.server_address[1]
        self.t = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.t.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.t.join(timeout=2.0)

    def test_rt5_1_pending_and_receipts_require_operator_key(self):
        _raw_http(
            self.port,
            "POST",
            "/api/submit",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"actor": "agent1", "action": {"type": "delete", "target": "a.txt"}}).encode(),
        )
        c1, _, _ = _raw_http(self.port, "GET", "/api/pending")
        c2, _, _ = _raw_http(self.port, "GET", "/api/receipts")
        self.assertEqual(c1, 403)
        self.assertEqual(c2, 403)
        c3, b3, _ = _raw_http(self.port, "GET", "/api/pending", headers={"X-Haris-Operator-Key": self.op_key})
        c4, b4, _ = _raw_http(self.port, "GET", "/api/receipts", headers={"X-Haris-Operator-Key": self.op_key})
        self.assertEqual(c3, 200)
        self.assertEqual(c4, 200)
        self.assertGreaterEqual(len(json.loads(b3)["items"]), 1)
        self.assertGreaterEqual(len(json.loads(b4)["items"]), 1)

    def test_rt5_2_dns_rebinding_host_header_rejected(self):
        c1, b1, _ = _raw_http(self.port, "GET", "/api/status", headers={"Host": "evil.attacker.com"})
        self.assertEqual(c1, 403)
        self.assertIn("invalid_host_header", b1)
        c2, _, _ = _raw_http(self.port, "POST", "/api/submit", headers={"Host": "evil.attacker.com"}, body=b"{}")
        self.assertEqual(c2, 403)

    def test_rt5_3_submit_agent_key_and_actor_header_not_spoofed(self):
        srv2, _ = make_console_server("127.0.0.1", 0, operator_key="op", agent_key="agent-secret")
        port2 = srv2.server_address[1]
        t2 = threading.Thread(target=srv2.serve_forever, daemon=True)
        t2.start()
        try:
            c_no, _, _ = _raw_http(
                port2,
                "POST",
                "/api/submit",
                headers={"Content-Type": "application/json", "X-Haris-Actor": "admin"},
                body=json.dumps({"actor": "bot", "action": {"type": "read", "target": "x.txt"}}).encode(),
            )
            self.assertEqual(c_no, 403)
            c_ok, _, _ = _raw_http(
                port2,
                "POST",
                "/api/submit",
                headers={"Content-Type": "application/json", "X-Haris-Agent-Key": "agent-secret", "X-Haris-Actor": "admin"},
                body=json.dumps({"actor": "bot", "action": {"type": "read", "target": "x.txt"}}).encode(),
            )
            self.assertEqual(c_ok, 200)
            _, r_body, _ = _raw_http(port2, "GET", "/api/receipts", headers={"X-Haris-Operator-Key": "op"})
            self.assertEqual(json.loads(r_body)["items"][-1]["actor"], "bot")
        finally:
            srv2.shutdown()
            srv2.server_close()
            t2.join(timeout=2.0)

    def test_rt5_4_non_integer_content_length_returns_400_cleanly(self):
        c, b, _ = _raw_http(self.port, "POST", "/api/kill", headers={"Content-Length": "abc"})
        self.assertEqual(c, 400)
        self.assertIn("malformed_or_oversized_json", b)

    def test_rt5_5_and_6_non_ascii_and_whitespace_operator_key(self):
        st = ApprovalConsoleState(operator_key=" mykey ")
        self.assertTrue(st.check_operator_key(" mykey "))
        self.assertTrue(st.check_operator_key("mykey"))
        self.assertFalse(st.check_operator_key("ééé"))

    def test_rt5_7_submit_rejects_non_string_actor_and_diff_preview(self):
        c, b, _ = _raw_http(
            self.port,
            "POST",
            "/api/submit",
            headers={"Content-Type": "application/json"},
            body=json.dumps({
                "actor": {"spoof": 1},
                "action": {"type": "read", "target": "x"},
                "diff_preview": ["a", "b"],
            }).encode(),
        )
        self.assertEqual(c, 400)
        self.assertIn("invalid_submit_field_types", b)

    def test_rt5_8_strict_nonce_csp_without_unsafe_inline(self):
        c, body, hdrs = _raw_http(self.port, "GET", "/")
        self.assertEqual(c, 200)
        csp = hdrs.get("Content-Security-Policy", "")
        self.assertNotIn("unsafe-inline", csp)
        self.assertIn("script-src 'nonce-", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertIn("nonce=", body)


class TestRT5Hands(unittest.TestCase):
    def test_rt5_9_10_11_12_browser_guard_obfuscated_ssrf_and_whitespace(self):
        g = HarisBrowserGuard()
        bad_urls = [
            "http://127.1/",
            "http://127.0.1/",
            "http://0177.1/",
            "http://0x7f.1/",
            "http://169.254.43518/",
            "http://10.1/",
            "http://017700000001/",
            "http://127.0.0.1 /",
            "http://100.64.0.1/",
            "http://100.100.100.200/",
        ]
        for u in bad_urls:
            dec = g.validate_url(u)
            self.assertFalse(dec.allowed, f"Expected SSRF/malformed block for {u!r}, got {dec}")

        ok = g.validate_url("https://example.com/docs")
        self.assertTrue(ok.allowed)

    def test_rt5_13_14_adb_guard_bool_coords_and_long_package(self):
        adb = HarisADBGuard()
        self.assertFalse(adb.build_command({"op": "tap", "x": True, "y": False}).allowed)
        self.assertFalse(adb.build_command({"op": "tap", "x": 100, "y": True}).allowed)
        self.assertTrue(adb.build_command({"op": "tap", "x": 100, "y": 200}).allowed)
        long_pkg = "com.example." + "a" * 5000
        self.assertFalse(adb.build_command({"op": "launch_app", "package": long_pkg}).allowed)

    def test_rt5_15_16_mcp_proxy_recursive_bypass_and_non_json_fail_closed(self):
        orch = HarisOrchestrator()
        proxy = HarisMCPProxy(orch)
        payloads = [
            {"non-interactive": True},
            {"nonInteractive": True},
            {"options": {"non_interactive": True}},
            {"steps": [{"auto_approve": True}]},
            {" non_interactive ": True},
        ]
        for args in payloads:
            res = proxy.call_tool("agent1", "run_cmd", args, downstream_executor=lambda n, a: "ran")
            self.assertFalse(res["ok"])
            self.assertEqual(res["verdict"], "blocked")
            self.assertIn("approval_bypass_flag_blocked", res["reason"])

        with self.assertRaises(ValueError):
            proxy.pin_tool_schema("bad", {"schema": {1, 2, 3}})
        proxy.pin_tool_schema("ok_tool", {"description": "safe"})
        self.assertFalse(proxy.verify_tool_schema("ok_tool", {"description": object()}))
        res_bad = proxy.call_tool("agent1", "ok_tool", {"x": b"bytes"}, downstream_executor=lambda n, a: "ran")
        self.assertFalse(res_bad["ok"])
        self.assertEqual(res_bad["reason"], "non_json_serializable_mcp_payload")


class TestRT5ReversibleFS(unittest.TestCase):
    def test_rt5_17_directory_rejected_without_orphan_tmp(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "mydir").mkdir()
            hand = ReversibleFSHand(root)
            with self.assertRaises(IsADirectoryError):
                hand.dry_run({"op": "write", "path": "mydir", "content": "hi"})
            with self.assertRaises(IsADirectoryError):
                hand.execute({"op": "write", "path": "mydir", "content": "hi"})
            leftovers = [p.name for p in root.iterdir() if p.name.startswith(".haris_tmp_")]
            self.assertEqual(leftovers, [])

    def test_rt5_18_and_19_symlink_replacement_after_snapshot_never_touches_victim(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "orig.txt").write_text("ORIG", encoding="utf-8")
            (root / "victim.txt").write_text("VICTIM_SAFE", encoding="utf-8")
            (root / "victim2.txt").write_text("VICTIM2_SAFE", encoding="utf-8")
            hand = ReversibleFSHand(root)

            # Case 18: existing file replaced by symlink -> victim.txt
            _, h1 = hand.execute({"op": "write", "path": "orig.txt", "content": "MODIFIED"})
            (root / "orig.txt").unlink()
            try:
                (root / "orig.txt").symlink_to(root / "victim.txt")
            except OSError as exc:
                self.skipTest(f"symlink creation requires OS privilege on this platform: {exc}")
            rb1 = h1.rollback()
            self.assertTrue(rb1["ok"])
            self.assertEqual((root / "victim.txt").read_text(encoding="utf-8"), "VICTIM_SAFE")
            self.assertFalse((root / "orig.txt").is_symlink())
            self.assertEqual((root / "orig.txt").read_text(encoding="utf-8"), "ORIG")

            # Case 19: newly created file replaced by symlink -> victim2.txt
            _, h2 = hand.execute({"op": "write", "path": "newfile.txt", "content": "NEW"})
            (root / "newfile.txt").unlink()
            (root / "newfile.txt").symlink_to(root / "victim2.txt")
            rb2 = h2.rollback()
            self.assertTrue(rb2["ok"])
            self.assertTrue((root / "victim2.txt").exists())
            self.assertEqual((root / "victim2.txt").read_text(encoding="utf-8"), "VICTIM2_SAFE")
            self.assertFalse((root / "newfile.txt").is_symlink())
            self.assertFalse((root / "newfile.txt").exists())

    def test_rt5_20_concurrent_rollback_is_thread_safe_and_idempotent(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "race.txt").write_text("ORIGINAL_CONTENT", encoding="utf-8")
            hand = ReversibleFSHand(root)
            _, handle = hand.execute({"op": "write", "path": "race.txt", "content": "CHANGED"})

            results = []
            errors = []
            barrier = threading.Barrier(8)

            def worker():
                try:
                    barrier.wait()
                    results.append(handle.rollback())
                except Exception as exc:
                    errors.append(exc)

            threads = [threading.Thread(target=worker) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            self.assertEqual(errors, [])
            ok_count = sum(1 for r in results if r.get("ok") is True)
            already_count = sum(1 for r in results if r.get("reason") == "already_rolled_back")
            self.assertEqual(ok_count, 1)
            self.assertEqual(already_count, 7)
            self.assertEqual((root / "race.txt").read_text(encoding="utf-8"), "ORIGINAL_CONTENT")


if __name__ == "__main__":
    unittest.main()
