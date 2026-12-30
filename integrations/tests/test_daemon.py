# SPDX-License-Identifier: MIT
"""Tests for integrations/haris_daemon.py (N3): loopback HTTP security proxy."""
import json
import os
import sys
import threading
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from haris_daemon import MAX_BODY_BYTES, create_server  # noqa: E402
from haris_sdk import HarisBlocked, HarisClient, HarisNeedsApproval  # noqa: E402


class TestHarisDaemon(unittest.TestCase):
    def setUp(self):
        self.srv = create_server("127.0.0.1", 0)
        self.port = self.srv.server_port
        self.base = f"http://127.0.0.1:{self.port}"
        self.t = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.t.start()
        self.client = HarisClient.http(self.base, timeout=3.0)

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def test_refuses_non_loopback_bind(self):
        with self.assertRaises(ValueError):
            create_server("0.0.0.0", 0)
        with self.assertRaises(ValueError):
            create_server("192.168.1.10", 0)

    def test_status_and_allowed_action(self):
        st = self.client.status()
        self.assertTrue(st["live"])
        self.assertFalse(st["killed"])
        d = self.client.check({"kind": "open", "app": "Notepad", "text": "open Notepad"})
        self.assertTrue(d.allowed)

    def test_never_list_and_nuke_blocked_over_http(self):
        ran = []
        with self.assertRaises(HarisBlocked):
            self.client.guard({"kind": "type", "text": "my otp is 123456"}, lambda a: ran.append(a))
        with self.assertRaises(HarisBlocked):
            self.client.guard({"kind": "exec", "command": "rm -rf /"}, lambda a: ran.append(a))
        self.assertEqual(ran, [])

    def test_approval_flow_tamper_and_replay_over_http(self):
        pay = {"kind": "pay", "amount": 500, "currency": "EGP", "to": "Ahmed"}
        with self.assertRaises(HarisNeedsApproval):
            self.client.guard(pay, lambda a: "ran")
        res = self.client.guard(pay, lambda a: "paid", approve=lambda d: True)
        self.assertEqual(res, "paid")

        # Tamper check on direct token redemption
        d = self.client.check(pay)
        self.assertEqual(d.verdict, "needs_approval")
        tampered = dict(pay, amount=99999)
        self.assertEqual(self.client.approve(d.approval_token, tampered).verdict, "blocked")
        # Replay burned token
        self.assertEqual(self.client.approve(d.approval_token, pay).verdict, "blocked")

    def test_kill_resume_and_audit_verification(self):
        self.client.kill()
        self.assertTrue(self.client.status()["killed"])
        with self.assertRaises(HarisBlocked):
            self.client.guard({"kind": "open", "app": "Notepad"}, lambda a: "ran")
        self.client.resume()
        self.assertFalse(self.client.status()["killed"])
        audit = self.client.audit()
        self.assertTrue(audit["valid"])
        self.assertGreaterEqual(len(audit["rows"]), 2)

    def test_malformed_json_and_oversized_payload_fail_closed(self):
        req = urllib.request.Request(
            self.base + "/api/action",
            method="POST",
            data=b"{not valid json",
            headers={"Content-Type": "application/json"},
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req, timeout=2.0)
        self.assertEqual(ctx.exception.code, 400)
        body = json.loads(ctx.exception.read().decode("utf-8"))
        self.assertEqual(body["verdict"], "blocked")

        big = urllib.request.Request(
            self.base + "/api/action",
            method="POST",
            data=b"x" * (MAX_BODY_BYTES + 10),
            headers={"Content-Type": "application/json"},
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx2:
            urllib.request.urlopen(big, timeout=2.0)
        self.assertEqual(ctx2.exception.code, 413)

    def test_operator_key_guards_kill_switch(self):
        srv2 = create_server("127.0.0.1", 0, operator_key="secret-op-key")
        t2 = threading.Thread(target=srv2.serve_forever, daemon=True)
        t2.start()
        try:
            url = f"http://127.0.0.1:{srv2.server_port}/api/kill"
            req = urllib.request.Request(url, method="POST", data=b"{}")
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req, timeout=2.0)
            self.assertEqual(ctx.exception.code, 403)
            req_ok = urllib.request.Request(
                url, method="POST", data=b"{}",
                headers={"X-Haris-Operator-Key": "secret-op-key"},
            )
            with urllib.request.urlopen(req_ok, timeout=2.0) as r:
                self.assertTrue(json.loads(r.read().decode())["killed"])
        finally:
            srv2.shutdown()
            srv2.server_close()


if __name__ == "__main__":
    unittest.main()
