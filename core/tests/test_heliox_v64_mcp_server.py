# SPDX-License-Identifier: MIT
"""Tests for Haris + Heliox v6.4 Runnable Stdio JSON-RPC 2.0 MCP Server."""
from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from core.proof_chain import ProofChain
from integrations.heliox_mcp_server import HelioxMCPServer, build_heliox_mcp_tool_specs
from integrations.real_hands import PhoneControlHand


class TestHelioxMCPServer(unittest.TestCase):
    def test_stdio_roundtrip_initialize_tools_list_64bit_id_and_notifications(self):
        with tempfile.TemporaryDirectory() as td:
            srv = HelioxMCPServer(workspace_root=td)
            big_id = 9007199254740993
            lines = [
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2026-07-28"}}),
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                json.dumps({"jsonrpc": "2.0", "id": big_id, "method": "tools/list"}),
                json.dumps({"jsonrpc": "2.0", "id": 3, "method": "ping"}),
            ]
            inp = io.StringIO("\n".join(lines) + "\n")
            out = io.StringIO()
            rc = srv.serve_stdio(inp, out)
            self.assertEqual(rc, 0)

            responses = [json.loads(ln) for ln in out.getvalue().strip().splitlines()]
            self.assertEqual(len(responses), 3)
            self.assertEqual(responses[0]["result"]["protocolVersion"], "2026-07-28")
            self.assertEqual(responses[1]["id"], big_id)
            self.assertIsInstance(responses[1]["id"], int)
            self.assertEqual(len(responses[1]["result"]["tools"]), 12)
            self.assertEqual(len(responses[1]["result"]["tools"]), len(build_heliox_mcp_tool_specs()))
            self.assertEqual(responses[2]["result"], {})

    def test_workspace_grep_patch_and_sha256_undo_with_merkle_proof(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "main.py").write_text("VERSION = '1.0'\n", encoding="utf-8")
            chain = ProofChain(root / "mcp_proof.jsonl")
            srv = HelioxMCPServer(workspace_root=root, proof_chain=chain)

            r_grep = srv.handle_message({
                "jsonrpc": "2.0", "id": 10, "method": "tools/call",
                "params": {"name": "heliox_workspace_search_grep", "arguments": {"pattern": "VERSION"}},
            })
            grep_data = json.loads(r_grep["result"]["content"][0]["text"])
            self.assertTrue(grep_data["ok"])
            self.assertEqual(grep_data["data"]["count"], 1)
            self.assertIn("receipt_sig", grep_data)

            r_edit = srv.handle_message({
                "jsonrpc": "2.0", "id": 11, "method": "tools/call",
                "params": {
                    "name": "heliox_workspace_edit_patch",
                    "arguments": {"path": "main.py", "old_text": "'1.0'", "new_text": "'2.0'"},
                },
            })
            edit_data = json.loads(r_edit["result"]["content"][0]["text"])
            self.assertTrue(edit_data["ok"])
            self.assertIn("'2.0'", (root / "main.py").read_text(encoding="utf-8"))

            r_undo = srv.handle_message({
                "jsonrpc": "2.0", "id": 12, "method": "tools/call",
                "params": {"name": "heliox_workspace_undo", "arguments": {"tx_id": edit_data["tx_id"]}},
            })
            undo_data = json.loads(r_undo["result"]["content"][0]["text"])
            self.assertTrue(undo_data["ok"])
            self.assertEqual((root / "main.py").read_text(encoding="utf-8"), "VERSION = '1.0'\n")

    def test_phone_bank_blocked_policy_denied_and_notifications_redact_otp(self):
        bank_xml = b"<?xml version='1.0'?><hierarchy><node text='Send Money' class='Button' package='com.mybank.app' clickable='true' bounds='[0,0][200,100]'/></hierarchy>"
        notif_out = b"pkg=com.sms\n  android.text=Login OTP 559922\n"

        def _fake_adb(argv, **kwargs):
            s = " ".join(argv)
            if "uiautomator" in s:
                return subprocess.CompletedProcess(argv, 0, stdout=bank_xml, stderr=b"")
            if "dumpsys" in s:
                return subprocess.CompletedProcess(argv, 0, stdout=notif_out, stderr=b"")
            return subprocess.CompletedProcess(argv, 0, stdout=b"ok", stderr=b"")

        with tempfile.TemporaryDirectory() as td:
            srv = HelioxMCPServer(workspace_root=td, phone_hand=PhoneControlHand(adb_runner=_fake_adb))

            r_bank = srv.handle_message({
                "jsonrpc": "2.0", "id": 20, "method": "tools/call",
                "params": {"name": "heliox_phone_ui_tree", "arguments": {}},
            })
            self.assertIn("error", r_bank)
            self.assertEqual(r_bank["error"]["code"], -32003)
            self.assertIn("POLICY_DENIED_DO_NOT_RETRY", r_bank["error"]["message"])

            r_notif = srv.handle_message({
                "jsonrpc": "2.0", "id": 21, "method": "tools/call",
                "params": {"name": "heliox_phone_notifications", "arguments": {}},
            })
            txt = r_notif["result"]["content"][0]["text"]
            self.assertNotIn("559922", txt)
            self.assertIn("[OTP_REDACTED]", txt)

            r_probe = srv.handle_message({
                "jsonrpc": "2.0", "id": 22, "method": "tools/call",
                "params": {"name": "heliox_sandbox_probe", "arguments": {}},
            })
            probe_data = json.loads(r_probe["result"]["content"][0]["text"])
            self.assertTrue(probe_data["ok"])
            self.assertIn("status", probe_data["data"])

    def test_cli_print_client_config(self):
        repo_root = Path(__file__).resolve().parents[2]
        res = subprocess.run(
            [sys.executable, "-m", "cli.haris_cli", "heliox-mcp", "--print-client-config"],
            cwd=str(repo_root),
            capture_output=True, text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        cfg = json.loads(res.stdout)
        self.assertIn("haris-heliox", cfg["mcpServers"])


if __name__ == "__main__":
    unittest.main()
