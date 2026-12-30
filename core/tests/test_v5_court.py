# SPDX-License-Identifier: MIT
"""Court tests for v5.0.0 surfaces (local adversarial review, 2026-12-30).

Locks a live-reproduced bypass: a SECRET-tainted value (even base64
laundered) was allowed into SHELL_EXEC / URL_NAVIGATE because those
sinks were integrity-only; a shell command or URL carrying a secret is
an exfiltration channel. Also locks OCAP widening/replay/wrong-tool.
"""
from __future__ import annotations

import os
import sys
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core.capabilities import CapabilityAuthority, Caveat  # noqa: E402
from core.taint_engine import (  # noqa: E402
    InformationFlowGuard,
    SinkKind,
    TaintLabel,
    TaintedValue,
)


class TestV5Court(unittest.TestCase):
    def test_secret_to_shell_and_url_blocked_even_base64(self):
        guard = InformationFlowGuard()
        enc = TaintedValue.secret("hunter2").encode_base64()
        self.assertFalse(guard.check_flow(enc, SinkKind.SHELL_EXEC).allowed)
        self.assertFalse(guard.check_flow(enc, SinkKind.URL_NAVIGATE).allowed)
        self.assertFalse(guard.check_flow(enc, SinkKind.SKILL_COMPILE).allowed)
        self.assertFalse(guard.check_flow(enc, SinkKind.NETWORK_EGRESS).allowed)

    def test_untrusted_to_shell_blocked_trusted_allowed(self):
        guard = InformationFlowGuard()
        un = TaintedValue.untrusted("rm -rf", TaintLabel.UNTRUSTED_WEB, "web")
        self.assertFalse(guard.check_flow(un, SinkKind.SHELL_EXEC).allowed)
        self.assertTrue(
            guard.check_flow(TaintedValue.trusted("ls"), SinkKind.SHELL_EXEC).allowed
        )

    def test_ocap_widening_replay_wrong_tool_blocked(self):
        auth = CapabilityAuthority()
        tok = auth.mint(
            holder="w1", allowed_tools=["read_file"], max_uses=1,
            ttl_sec=60, read_only=True,
        )
        widened = tok.attenuate(Caveat("read_only", False))
        self.assertFalse(
            auth.verify_and_consume(
                widened, tool_name="read_file", is_mutating=True,
                expected_holder="w1",
            ).allowed
        )
        tok2 = auth.mint(
            holder="w1", allowed_tools=["read_file"], max_uses=1, ttl_sec=60
        )
        self.assertTrue(
            auth.verify_and_consume(
                tok2, tool_name="read_file", expected_holder="w1"
            ).allowed
        )
        self.assertFalse(  # replay
            auth.verify_and_consume(
                tok2, tool_name="read_file", expected_holder="w1"
            ).allowed
        )
        self.assertFalse(  # wrong tool
            auth.verify_and_consume(
                tok2, tool_name="delete_file", expected_holder="w1"
            ).allowed
        )


if __name__ == "__main__":
    unittest.main()
