# SPDX-License-Identifier: MIT
"""Tests for Haris + Heliox v6.3: Live Multi-LLM Decider, Hybrid Cross-Device Orchestrator & Studio API."""
from __future__ import annotations

import json
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from core.agent_runtime_v61 import PersistentBM25Memory, RunBudget
from core.heliox_hybrid import (
    HelioxLLMDecider,
    HybridCrossDeviceOrchestrator,
    parse_llm_action_json,
)
from core.llm_gateway import HarisLlmGateway
from core.proof_chain import ProofChain
from core.vision_loop import ScreenState, UIElement
from integrations.real_hands import PhoneControlHand
from integrations.studio_app import make_studio_server


class TestHelioxLLMDecider(unittest.TestCase):
    def test_parse_llm_action_json_handles_raw_fenced_and_fail_closed(self):
        raw = '{"surface": "desktop", "kind": "click", "element_id": "e1"}'
        self.assertEqual(parse_llm_action_json(raw)["element_id"], "e1")

        fenced = 'Sure!\n```json\n{"surface": "phone", "kind": "tap_text", "text": "Save"}\n```'
        self.assertEqual(parse_llm_action_json(fenced)["text"], "Save")

        garbage = "I cannot decide what to do right now"
        bad = parse_llm_action_json(garbage)
        self.assertEqual(bad["kind"], "done")
        self.assertTrue(bad["_parse_error"])

    def test_live_gateway_decider_and_fallback_escalation(self):
        calls: list[str] = []

        def _transport(url: str, headers: dict, body: bytes, timeout: float):
            calls.append(url)
            if len(calls) == 1:
                return 503, b'{"error": "primary overloaded"}'
            return 200, json.dumps({
                "choices": [{"message": {"content": '{"surface": "workspace", "kind": "search_grep", "args": {"pattern": "TODO"}}'}}],
                "candidates": [{"content": {"parts": [{"text": '{"surface": "workspace", "kind": "search_grep", "args": {"pattern": "TODO"}}'}]}}],
                "content": [{"text": '{"surface": "workspace", "kind": "search_grep", "args": {"pattern": "TODO"}}'}],
                "message": {"content": '{"surface": "workspace", "kind": "search_grep", "args": {"pattern": "TODO"}}'},
            }).encode("utf-8")

        gw = HarisLlmGateway(transport_fn=_transport)
        decider = HelioxLLMDecider(gateway=gw, provider="ollama", fallback_providers=["openai"])
        action = decider("find todos", "WORKSPACE: repo", [])
        self.assertEqual(action["surface"], "workspace")
        self.assertEqual(action["kind"], "search_grep")
        self.assertIsNotNone(decider.last_provider_used)
        self.assertEqual(len(calls), 2)


class TestHybridCrossDeviceOrchestrator(unittest.TestCase):
    def test_three_surface_workflow_phone_desktop_workspace_with_undo_and_proof(self):
        def _fake_adb(argv, **kwargs):
            return subprocess.CompletedProcess(
                argv, 0,
                stdout=b"pkg=com.courier\n  android.title=Parcel\n  android.text=Tracking ready, code 774411\n",
                stderr=b"",
            )

        desktop_clicks: list[tuple] = []

        def _desktop_obs() -> ScreenState:
            return ScreenState(
                window_title="Browser - Parcel Tracker",
                process_name="chrome.exe",
                viewport_w=1280,
                viewport_h=720,
                elements=(UIElement("e1", "Button", "Refresh", (0.1, 0.2, 0.2, 0.3)),),
            )

        def _desktop_exec(kind, xy, text, state):
            desktop_clicks.append((kind, xy))
            return True, "clicked"

        plan = [
            {"surface": "phone", "kind": "notifications"},
            {"surface": "desktop", "kind": "click", "element_id": "e1"},
            {"surface": "workspace", "kind": "edit_file_patch", "args": {"path": "status.txt", "old_text": "PENDING", "new_text": "CHECKED"}},
            {"surface": "done", "kind": "done", "summary": "Synced phone + desktop + workspace"},
        ]
        step_cursor = {"i": 0}

        def _decider(goal, obs, history):
            idx = step_cursor["i"]
            step_cursor["i"] += 1
            return plan[idx]

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "status.txt").write_text("STATUS=PENDING\n", encoding="utf-8")
            chain = ProofChain(root / "hybrid_proof.jsonl")
            mem = PersistentBM25Memory(root / "hybrid_mem.sqlite")

            orch = HybridCrossDeviceOrchestrator(
                workspace_root=root,
                decider=_decider,
                desktop_observer=_desktop_obs,
                desktop_executor=_desktop_exec,
                phone_hand=PhoneControlHand(adb_runner=_fake_adb),
                proof_chain=chain,
                memory=mem,
                budget=RunBudget(max_steps=8),
            )
            res = orch.run("Check parcel status across phone, PC, and workspace")
            self.assertEqual(res.status, "completed")
            self.assertEqual(res.surfaces_touched, ["phone", "desktop", "workspace"])
            self.assertTrue(res.reversible)
            self.assertNotIn("774411", res.steps[0].output_preview)
            self.assertIn("[OTP_REDACTED]", res.steps[0].output_preview)
            self.assertEqual(len(desktop_clicks), 1)
            self.assertIn("CHECKED", (root / "status.txt").read_text(encoding="utf-8"))
            undo_res = orch.undo(res.run_id)
            self.assertTrue(undo_res.get("ok", True))
            self.assertEqual((root / "status.txt").read_text(encoding="utf-8"), "STATUS=PENDING\n")
            self.assertTrue(all(s.receipt_sig for s in res.steps))
            recalled = mem.recall("parcel status", namespace="heliox:hybrid")
            mem.close()
            self.assertGreaterEqual(len(recalled), 1)

    def test_hybrid_blocks_bank_window_before_llm(self):
        llm_calls = {"n": 0}

        def _decider(goal, obs, hist):
            llm_calls["n"] += 1
            return {"surface": "done", "kind": "done"}

        with tempfile.TemporaryDirectory() as td:
            orch = HybridCrossDeviceOrchestrator(
                workspace_root=td,
                decider=_decider,
                desktop_observer=lambda: ScreenState("My B A N K Portal", "chrome.exe", viewport_w=1280, viewport_h=720, elements=()),
            )
            res = orch.run("do something")
            self.assertEqual(res.status, "blocked")
            self.assertEqual(llm_calls["n"], 0)


class TestStudioHelioxEndpoints(unittest.TestCase):
    def test_studio_heliox_status_mcp_tools_and_preempt_require_operator_key(self):
        with tempfile.TemporaryDirectory() as td:
            srv, _, op_key = make_studio_server(td, host="127.0.0.1", port=0)
            port = srv.server_port
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                base = f"http://127.0.0.1:{port}"
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(f"{base}/api/heliox/status", timeout=3)
                self.assertEqual(ctx.exception.code, 403)

                req1 = urllib.request.Request(f"{base}/api/heliox/status", headers={"X-Haris-Operator-Key": op_key})
                data1 = json.loads(urllib.request.urlopen(req1, timeout=3).read().decode())
                self.assertTrue(data1["ok"])
                self.assertIn("os_sandbox", data1)

                req2 = urllib.request.Request(f"{base}/api/heliox/mcp-tools", headers={"X-Haris-Operator-Key": op_key})
                data2 = json.loads(urllib.request.urlopen(req2, timeout=3).read().decode())
                self.assertGreaterEqual(len(data2["tools"]), 12)

                req3 = urllib.request.Request(
                    f"{base}/api/heliox/preempt",
                    data=json.dumps({"preempted": True}).encode("utf-8"),
                    headers={
                        "X-Haris-Operator-Key": op_key,
                        "Origin": base,
                        "Content-Type": "application/json",
                    },
                    method="POST",
                )
                data3 = json.loads(urllib.request.urlopen(req3, timeout=3).read().decode())
                self.assertTrue(data3["heliox"]["preempted"])
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
