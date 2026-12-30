# SPDX-License-Identifier: MIT
"""Neon Phase-1 slice tests: policy, Ed25519 receipts, secret broker,
kill-trigger metrics. Run: python3 -m unittest discover -s core/tests"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from core import metrics, policy, receipts  # noqa: E402
from core.secrets_broker import BrokerError, SecretBroker  # noqa: E402


class TestPolicy(unittest.TestCase):
    POL = policy.load_policies([
        {"id": "no-prod-delete", "effect": "forbid",
         "when": {"action_type": ["delete"], "target_contains": ["prod"]},
         "unless": {"actor_role": ["admin"]}},
        {"id": "send-needs-human", "effect": "require_approval",
         "when": {"action_type": ["send", "upload"]}},
    ])

    def test_forbid_and_unless(self):
        ctx = {"action_type": "delete", "target": "/prod/db", "actor_role": "agent"}
        self.assertEqual(policy.evaluate(self.POL, ctx)["effect"], "forbid")
        ctx["actor_role"] = "admin"
        self.assertEqual(policy.evaluate(self.POL, ctx)["effect"], "permit")

    def test_require_approval_narrows_allowed(self):
        eff = policy.evaluate(self.POL, {"action_type": "send"})["effect"]
        self.assertEqual(policy.apply_to_decision("allowed", eff), "needs_approval")

    def test_policy_can_never_unblock_never_list(self):
        # Even a permit-everything policy cannot lift a core block.
        pol = policy.load_policies([{"id": "allow-all", "effect": "permit", "when": {}}])
        eff = policy.evaluate(pol, {"action_type": "bank_transfer"})["effect"]
        self.assertEqual(policy.apply_to_decision("blocked", eff), "blocked")

    def test_unknown_condition_fails_closed(self):
        with self.assertRaises(policy.PolicyError):
            policy.load_policies([{"id": "x", "effect": "permit",
                                   "when": {"typo_key": ["a"]}}])


class TestReceipts(unittest.TestCase):
    def test_rfc8032_vector(self):
        # RFC 8032 TEST 1: empty message.
        seed = bytes.fromhex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        _, pk = receipts.keypair(seed)
        self.assertEqual(pk.hex(),
                         "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig = receipts.sign(seed, b"")
        self.assertTrue(receipts.verify(pk, b"", sig))
        self.assertFalse(receipts.verify(pk, b"tampered", sig))

    def test_receipt_roundtrip_and_tamper(self):
        seed, _ = receipts.keypair()
        r = receipts.make_receipt(seed, action_hash="ab" * 32,
                                  decision="blocked", actor="agent-1",
                                  ts=1_700_000_000.0, audit_head="cd" * 32)
        self.assertTrue(receipts.verify_receipt(r))
        r["decision"] = "allowed"
        self.assertFalse(receipts.verify_receipt(r))


class TestSecretBroker(unittest.TestCase):
    def setUp(self):
        self.b = SecretBroker({"api": "sk-live-SECRETVALUE"})

    def test_agent_gets_grant_not_value_and_output_redacted(self):
        gid = self.b.request_grant(name="api", action_hash="h1", approved=True)
        self.assertNotIn("SECRETVALUE", gid)
        out = self.b.execute_with_secret(
            gid, action_hash="h1",
            executor=lambda v: f"called api with {v}, ok")
        self.assertEqual(out, "called api with [REDACTED], ok")

    def test_unapproved_wrong_action_and_reuse_all_blocked(self):
        with self.assertRaises(BrokerError):
            self.b.request_grant(name="api", action_hash="h1", approved=False)
        gid = self.b.request_grant(name="api", action_hash="h1", approved=True)
        with self.assertRaises(BrokerError):
            self.b.execute_with_secret(gid, action_hash="OTHER",
                                       executor=lambda v: "ran")
        with self.assertRaises(BrokerError):  # burned even after failure
            self.b.execute_with_secret(gid, action_hash="h1",
                                       executor=lambda v: "ran")


class TestMetrics(unittest.TestCase):
    def test_kill_triggers(self):
        self.assertTrue(metrics.overhead_verdict(
            guard_ms_per_task=200, task_ms=1000)["pivot"])       # 20% > 15%
        self.assertFalse(metrics.overhead_verdict(
            guard_ms_per_task=12, task_ms=1000)["pivot"])        # 1.2%
        self.assertTrue(metrics.token_saving_verdict(
            baseline_tokens=1000, haris_tokens=700, customers=10)["pivot"])
        self.assertFalse(metrics.token_saving_verdict(
            baseline_tokens=1000, haris_tokens=400, customers=10)["pivot"])


if __name__ == "__main__":
    unittest.main()


class TestGeminiReviewFixes(unittest.TestCase):
    def test_executor_exception_is_scrubbed(self):
        b = SecretBroker({"api": "sk-live-SECRETVALUE"})
        gid = b.request_grant(name="api", action_hash="h1", approved=True)
        def boom(v):
            raise RuntimeError(f"failed with {v}")
        with self.assertRaises(BrokerError) as cm:
            b.execute_with_secret(gid, action_hash="h1", executor=boom)
        self.assertNotIn("SECRETVALUE", str(cm.exception))

    def test_mutation_after_policy_breaks_binding(self):
        from core import binding, receipts as R
        action = {"type": "send", "target": "a@example.com"}
        plan = binding.guarded_plan(action, {"action_type": "send"},
                                    TestPolicy.POL, "allowed")
        self.assertEqual(plan["decision"], "needs_approval")
        seed, _ = R.keypair()
        mutated = {"type": "send", "target": "evil@example.com"}
        with self.assertRaises(ValueError):
            binding.receipt_for_plan(seed, plan, mutated, actor="a",
                                     ts=1.0, audit_head="cd" * 32)
        r = binding.receipt_for_plan(seed, plan, action, actor="a",
                                     ts=1.0, audit_head="cd" * 32)
        self.assertTrue(R.verify_receipt(r))


class TestEngineReceiptCourt(unittest.TestCase):
    """Muse court (Phase 5): pinned Ed25519 receipts on CoreGateEngine."""

    def test_receipt_tamper_and_attacker_key_rejected(self):
        import copy

        from core.engine_compat import CoreGateEngine
        from core.receipts import keypair, make_receipt

        eng = CoreGateEngine(sign_receipts=True)
        res = eng.decide({"type": "read", "target": "README.md",
                          "text": "read README"})
        self.assertTrue(eng.verify_receipt(res["receipt"]))
        tampered = copy.deepcopy(res["receipt"])
        tampered["decision"] = "blocked"
        self.assertFalse(eng.verify_receipt(tampered))
        seed, _pub = keypair()
        fake = make_receipt(
            seed, action_hash=res["receipt"]["action_hash"],
            decision="allowed", actor="agent", ts=1.0, audit_head="x")
        self.assertFalse(eng.verify_receipt(fake))
        self.assertFalse(eng.verify_receipt("not-a-dict"))
        # Signing is opt-in: default engine attaches no receipt.
        plain = CoreGateEngine().decide({"type": "read", "text": "hi"})
        self.assertNotIn("receipt", plain)
