# SPDX-License-Identifier: MIT
"""Tests for Heliox v6.2 Open-Source Local Desktop + Android Phone Operator governed by Haris ONE."""
from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from core.agent_runtime_v61 import PersistentBM25Memory, RunBudget
from core.heliox_operator import (
    HelioxOperator,
    format_compact_screen_map,
    parse_android_uiautomator_xml,
)
from core.proof_chain import ProofChain
from core.vision_loop import ScreenState, UIElement
from integrations.real_hands import PhoneControlHand

_SAMPLE_ANDROID_XML = """<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<hierarchy rotation="0">
  <node index="0" text="" resource-id="" class="android.widget.FrameLayout" package="com.example.notes" bounds="[0,0][1080,2400]">
    <node index="1" text="Search notes" resource-id="com.example.notes:id/search" class="android.widget.EditText" package="com.example.notes" clickable="true" enabled="true" bounds="[40,120][1040,220]" />
    <node index="2" text="Save" resource-id="com.example.notes:id/btn_save" class="android.widget.Button" package="com.example.notes" clickable="true" enabled="true" bounds="[800,2100][1040,2220]" />
  </node>
</hierarchy>"""

_BANK_ANDROID_XML = """<?xml version='1.0' encoding='UTF-8'?>
<hierarchy rotation="0">
  <node text="Transfer Funds" class="android.widget.Button" package="com.mybank.mobile" clickable="true" enabled="true" bounds="[100,500][980,620]" />
</hierarchy>"""


def _fake_adb_runner(xml_payload: str = _SAMPLE_ANDROID_XML, notif_payload: str = ""):
    calls: list[list[str]] = []

    def _run(argv, **kwargs):
        calls.append(list(argv))
        cmd_str = " ".join(argv)
        if "uiautomator" in cmd_str:
            return subprocess.CompletedProcess(argv, 0, stdout=f"UI hierchary dumped to: /dev/tty\n{xml_payload}".encode("utf-8"), stderr=b"")
        if "dumpsys" in cmd_str:
            return subprocess.CompletedProcess(argv, 0, stdout=notif_payload.encode("utf-8"), stderr=b"")
        return subprocess.CompletedProcess(argv, 0, stdout=b"ok", stderr=b"")

    return _run, calls


class TestHelioxPhoneOperator(unittest.TestCase):
    def test_android_xml_parser_and_compact_map(self):
        state = parse_android_uiautomator_xml(_SAMPLE_ANDROID_XML)
        self.assertEqual(state.process_name, "com.example.notes")
        self.assertEqual(len(state.elements), 2)
        cmap = format_compact_screen_map(state)
        self.assertIn('[e1] EditText "Search notes" @(540,170)', cmap)
        self.assertIn('[e2] Button "Save" @(920,2160)', cmap)

    def test_phone_tap_text_type_scroll_key_and_never_list(self):
        runner, calls = _fake_adb_runner(_SAMPLE_ANDROID_XML)
        phone = PhoneControlHand(adb_runner=runner)

        r_tap = phone.tap_text("Save")
        self.assertTrue(r_tap.ok)
        self.assertEqual(r_tap.data["xy"], [920, 2160])

        r_type = phone.type_text("hello haris")
        self.assertTrue(r_type.ok)
        self.assertEqual(calls[-1], ["adb", "shell", "input", "text", "hello%sharis"])

        r_clickfix = phone.type_text("powershell -enc AAAA")
        self.assertFalse(r_clickfix.ok)

        self.assertTrue(phone.scroll("down").ok)
        self.assertTrue(phone.press_key("BACK").ok)
        self.assertFalse(phone.press_key("POWER_OFF_EVIL").ok)

        bank_runner, _ = _fake_adb_runner(_BANK_ANDROID_XML)
        bank_phone = PhoneControlHand(adb_runner=bank_runner)
        r_bank = bank_phone.tap_text("Transfer")
        self.assertFalse(r_bank.ok)
        self.assertIn("never_list_window_blocked", r_bank.reason)

    def test_phone_notifications_redacts_otps_and_cve_2026_161875_blocked(self):
        notif = "pkg=com.messenger\n  android.title=Delivery\n  android.text=Your verification code is 849201\n"
        runner, _ = _fake_adb_runner(notif_payload=notif)
        phone = PhoneControlHand(adb_runner=runner)

        r_not = phone.list_notifications()
        self.assertTrue(r_not.ok)
        joined = str(r_not.data)
        self.assertNotIn("849201", joined)
        self.assertIn("[OTP_REDACTED]", joined)

        r_inj = phone.launch_app("com.app; id")
        self.assertFalse(r_inj.ok)


class TestHelioxClosedLoopOperator(unittest.TestCase):
    def test_closed_loop_completes_records_proof_and_saves_memory(self):
        step_idx = {"n": 0}

        def _observer() -> ScreenState:
            if step_idx["n"] == 0:
                return ScreenState(window_title="Notes", process_name="notes.exe", viewport_w=1280, viewport_h=720, elements=(UIElement("e1", "Button", "New Note", (100 / 1280, 100 / 720, 200 / 1280, 140 / 720)),))
            return ScreenState(window_title="Notes - Saved", process_name="notes.exe", viewport_w=1280, viewport_h=720, elements=(UIElement("e1", "Text", "Saved!", (100 / 1280, 100 / 720, 200 / 1280, 140 / 720)),))

        def _executor(action, xy, st):
            step_idx["n"] += 1
            return True, f"clicked@{xy}"

        def _decider(goal, screen_map, history):
            if not history or len([h for h in history if "kind" in h]) == 0:
                return {"kind": "click", "element_id": "e1"}
            return {"kind": "done", "summary": "Created new note safely"}

        with tempfile.TemporaryDirectory() as td:
            mem = PersistentBM25Memory(Path(td) / "heliox.sqlite")
            chain = ProofChain(Path(td) / "proof.jsonl")
            op = HelioxOperator(
                target="desktop",
                observer=_observer,
                executor=_executor,
                decider=_decider,
                proof_chain=chain,
                memory=mem,
                budget=RunBudget(max_steps=5),
            )
            res = op.run("Create a new note")
            self.assertEqual(res.status, "completed")
            self.assertEqual(len(res.steps), 1)
            self.assertEqual(res.steps[0].xy, (150, 120))
            self.assertTrue(res.steps[0].screen_changed)
            self.assertIsNotNone(res.steps[0].receipt_sig)
            recalled = mem.recall("new note", namespace="heliox:desktop")
            mem.close()
            self.assertGreaterEqual(len(recalled), 1)

    def test_closed_loop_blocks_bank_window_before_llm_and_honors_human_preempt(self):
        llm_called = {"count": 0}

        def _bank_obs():
            return ScreenState(window_title="CIB Online B A N K - Chrome", process_name="chrome.exe", viewport_w=1920, viewport_h=1080, elements=())

        def _decider(goal, smap, hist):
            llm_called["count"] += 1
            return {"kind": "done"}

        op = HelioxOperator(
            target="desktop",
            observer=_bank_obs,
            executor=lambda a, xy, st: (True, "ok"),
            decider=_decider,
        )
        res = op.run("click button")
        self.assertEqual(res.status, "blocked")
        self.assertEqual(llm_called["count"], 0)

        op2 = HelioxOperator(
            target="phone",
            observer=lambda: ScreenState(window_title="Home", process_name="launcher", viewport_w=1080, viewport_h=2400, elements=()),
            executor=lambda a, xy, st: (True, "ok"),
            decider=_decider,
        )
        op2.preempt_by_human()
        res2 = op2.run("open settings")
        self.assertEqual(res2.status, "human_preempted")

    def test_as_mcp_tools_exposes_desktop_and_phone_surface(self):
        tools = HelioxOperator.as_mcp_tools()
        names = {t["name"] for t in tools}
        self.assertIn("heliox_observe_screen", names)
        self.assertIn("heliox_tap_element", names)
        self.assertIn("heliox_phone_notifications", names)


if __name__ == "__main__":
    unittest.main()
