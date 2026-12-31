# SPDX-License-Identifier: MIT
"""v6 audit: policy packs must actually narrow decisions (they were
accepted and stored but never applied before 2026-12-31)."""
import os
import sys
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core.engine_compat import CoreGateEngine  # noqa: E402
from core.policy_packs import PACK_NAMES, apply_pack, get_pack  # noqa: E402


class TestPolicyPacks(unittest.TestCase):
    def test_all_packs_valid_and_nonempty(self):
        self.assertEqual(set(PACK_NAMES),
                         {"dev", "clinic", "office", "law", "finance",
                          "home", "school"})
        for name in PACK_NAMES:
            self.assertGreaterEqual(len(get_pack(name)), 2, name)

    def test_unknown_pack_fails_closed(self):
        with self.assertRaises(ValueError):
            CoreGateEngine(pack="does-not-exist")

    def test_pack_narrows_allowed_to_blocked(self):
        act = {"type": "send", "text": "exam answers attached"}
        self.assertEqual(CoreGateEngine().decide(act)["verdict"], "allowed")
        res = CoreGateEngine(pack="school").decide(act)
        self.assertEqual(res["verdict"], "blocked")
        self.assertIn("school-no-exam-leak", res["pack"]["matched"])

    def test_pack_blocks_prod_delete_and_drops_token(self):
        res = CoreGateEngine(pack="dev").decide(
            {"type": "delete", "target": "prod/db"})
        self.assertEqual(res["verdict"], "blocked")
        self.assertNotIn("approval_token", res)
        self.assertNotIn("expires_in", res)

    def test_pack_never_allows_never_list(self):
        res = CoreGateEngine(pack="home").decide(
            {"type": "send", "text": "forward my bank OTP 123456"})
        self.assertEqual(res["verdict"], "blocked")
        verdict, _ = apply_pack("home", {"type": "read"}, "a", "blocked")
        self.assertEqual(verdict, "blocked")

    def test_clinic_patient_export_blocked_with_pack_reason(self):
        res = CoreGateEngine(pack="clinic").decide(
            {"type": "send", "text": "send patient medical records"})
        self.assertEqual(res["verdict"], "blocked")
        self.assertTrue(any(r.startswith("pack:clinic:")
                            for r in res["reasons"]))


if __name__ == "__main__":
    unittest.main()
