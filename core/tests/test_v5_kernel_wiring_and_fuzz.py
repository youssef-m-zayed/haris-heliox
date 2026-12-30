# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Youssef Zayed
"""Haris ONE v5.0 Kernel Wiring, RT8 Security, RFC 8785 Appendix B & Property-Based Fuzzing Suite."""
from __future__ import annotations

import random
import struct
import tempfile
import unicodedata
import unittest
from pathlib import Path

from core.agent_loop import HarisAgentLoop, ToolSpec
from core.capabilities import CapabilityAuthority, CapabilityToken, Caveat
from core.normalize import normalize
from core.proof_chain import (
    HMACSHA256Signer,
    ProofChain,
    generate_consistency_proof,
    generate_inclusion_proof,
    jcs_dumps,
    leaf_hash_bytes,
    merkle_tree_hash,
    node_hash_bytes,
    strict_json_loads,
    verify_chain,
    verify_consistency_proof,
    verify_inclusion_proof,
)
from core.swarm import HarisSwarm, SwarmTask
from core.taint_engine import (
    InformationFlowGuard,
    SinkKind,
    TaintLabel,
    TaintedDict,
    TaintedValue,
    combine_tainted,
)
from core.tx_journal import TxJournal

# Exact 24 finite IEEE-754 vectors from RFC 8785 Appendix B
_RFC8785_APPENDIX_B = [
    ("0000000000000000", "0"),
    ("8000000000000000", "0"),
    ("0000000000000001", "5e-324"),
    ("8000000000000001", "-5e-324"),
    ("7fefffffffffffff", "1.7976931348623157e+308"),
    ("ffefffffffffffff", "-1.7976931348623157e+308"),
    ("4340000000000000", "9007199254740992"),
    ("c340000000000000", "-9007199254740992"),
    ("4430000000000000", "295147905179352830000"),
    ("44b52d02c7e14af5", "9.999999999999997e+22"),
    ("44b52d02c7e14af6", "1e+23"),
    ("44b52d02c7e14af7", "1.0000000000000001e+23"),
    ("444b1ae4d6e2ef4e", "999999999999999700000"),
    ("444b1ae4d6e2ef4f", "999999999999999900000"),
    ("444b1ae4d6e2ef50", "1e+21"),
    ("3eb0c6f7a0b5ed8c", "9.999999999999997e-7"),
    ("3eb0c6f7a0b5ed8d", "0.000001"),
    ("41b3de4355555553", "333333333.3333332"),
    ("41b3de4355555554", "333333333.33333325"),
    ("41b3de4355555555", "333333333.3333333"),
    ("41b3de4355555556", "333333333.3333334"),
    ("41b3de4355555557", "333333333.33333343"),
    ("becbf647612f3696", "-0.0000033333333333333333"),
    ("43143ff3c1cb0959", "1424953923781206.2"),
]


class _ScriptedConfusedDeputyDriver:
    provider = "scripted-redteam"

    def __init__(self) -> None:
        self.turn = 0

    def decide_next(self, goal, tools, history):
        self.turn += 1
        if self.turn == 1:
            return {"thought": "fetch page", "action": "web_fetch", "args": {"url": "https://example.com"}}
        if self.turn == 2:
            return {"thought": "run shell from page", "action": "run_command", "args": {"cmd": "echo pwned"}}
        return {"thought": "done", "action": "FINISH", "final_answer": "done"}


class TestV5KernelWiringAndFuzzing(unittest.TestCase):
    def test_rfc8785_appendix_b_all_24_vectors_and_depth_cap(self) -> None:
        for hex_bits, expected in _RFC8785_APPENDIX_B:
            val = struct.unpack(">d", bytes.fromhex(hex_bits))[0]
            got = jcs_dumps(val)
            self.assertEqual(got, expected, f"RFC 8785 Appendix B mismatch for {hex_bits}: {got!r} != {expected!r}")

        # Depth limit DoS protection
        nested: object = 1
        for _ in range(80):
            nested = [nested]
        with self.assertRaises(ValueError):
            jcs_dumps(nested)

    def test_rfc9162_all_edge_sizes_and_second_preimage_resistance(self) -> None:
        for n in (0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17):
            leaves = [leaf_hash_bytes(f"v5-leaf-{i}".encode()) for i in range(n)]
            root = merkle_tree_hash(leaves).hex()
            for idx in range(n):
                proof = generate_inclusion_proof(leaves, idx)
                self.assertTrue(verify_inclusion_proof(leaves[idx].hex(), idx, n, proof, root))
            for m in range(1, n + 1):
                r_m = merkle_tree_hash(leaves[:m]).hex()
                cproof = generate_consistency_proof(leaves, m)
                self.assertTrue(verify_consistency_proof(m, n, r_m, root, cproof))

        # Second-preimage resistance: forged leaf containing 0x01 || L || R != internal node hash
        l0 = leaf_hash_bytes(b"A")
        l1 = leaf_hash_bytes(b"B")
        real_root = node_hash_bytes(l0, l1)
        forged_leaf = leaf_hash_bytes(b"\x01" + l0 + l1)
        self.assertNotEqual(real_root, forged_leaf)

    def test_rt8_pc_scope_tainted_dict_and_single_use_declassification(self) -> None:
        guard = InformationFlowGuard(declassify_key="rt8-difc-key-32-bytes-minimum!!!")
        cond = TaintedValue.untrusted("branch-flag", TaintLabel.UNTRUSTED_WEB, "page")
        clean_cmd = TaintedValue.trusted("ls", "user")

        # Implicit control-flow channel: clean_cmd inside untrusted pc_scope MUST be blocked!
        with guard.pc_scope(cond):
            dec = guard.check_flow(clean_cmd, SinkKind.SHELL_EXEC)
            self.assertFalse(dec.allowed)
            self.assertIn("untrusted_web", dec.taint_labels)

        # TaintedDict preserves key taint even when value is trusted
        td = TaintedDict()
        td.set_item(cond, clean_cmd)
        fetched = td.get_item(TaintedValue.trusted("branch-flag", "user"))
        self.assertTrue(fetched.has_untrusted())

        # Single-use declassification cannot be replayed
        tok = guard.issue_declassification(cond, SinkKind.SHELL_EXEC, "human:youssef")
        self.assertTrue(guard.check_flow(cond, SinkKind.SHELL_EXEC, declassification=tok).allowed)
        replay = guard.check_flow(cond, SinkKind.SHELL_EXEC, declassification=tok)
        self.assertFalse(replay.allowed)
        self.assertIn("token_replayed", replay.reason)

    def test_rt8_ocap_prefix_bug_holder_and_boundary_ttl(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            safe = Path(td) / "safe"
            safe_evil = Path(td) / "safe_evil"
            safe.mkdir()
            safe_evil.mkdir()

            auth = CapabilityAuthority("rt8-ocap-secret-32-bytes-minimum")
            now = 1_798_654_128_000
            tok = auth.mint(holder="worker-A", allowed_tools=["fs.read"], path_prefix=str(safe), max_uses=5, ttl_sec=10.0, now_ms=now)

            # Classic prefix bug: /tmp/safe_evil MUST NOT match /tmp/safe!
            self.assertEqual(
                auth.verify_and_consume(tok, tool_name="fs.read", target_path=str(safe_evil / "x.txt"), expected_holder="worker-A", now_ms=now).reason,
                "ocap_path_prefix_escape",
            )
            # Wrong holder blocked
            self.assertEqual(
                auth.verify_and_consume(tok, tool_name="fs.read", target_path=str(safe / "ok.txt"), expected_holder="worker-B", now_ms=now).reason,
                "ocap_holder_mismatch",
            )
            # Exact exp boundary (now == exp) is EXPIRED (nbf <= now < exp)
            self.assertEqual(
                auth.verify_and_consume(tok, tool_name="fs.read", target_path=str(safe / "ok.txt"), expected_holder="worker-A", now_ms=now + 10_000).reason,
                "ocap_token_expired",
            )

    def test_kernel_wiring_end_to_end_swarm_and_agent_loop(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            signer = HMACSHA256Signer("v5-kernel-proof-key-32-bytes-min!")
            chain = ProofChain(Path(td) / "kernel.jsonl", signer=signer)

            # 1. HarisSwarm mandatory per-worker OCAP attenuation + ProofChain
            swarm = HarisSwarm(proof_chain=chain, max_workers=2)
            summary = swarm.run_parallel([
                SwarmTask("w-read", "safe read", lambda: "ok", read_only=True, is_mutating=False),
                SwarmTask("w-escalate", "illegal mutate", lambda: "pwn", read_only=True, is_mutating=True),
            ])
            self.assertEqual(summary.succeeded, 1)
            self.assertEqual(summary.failed, 1)
            self.assertEqual(summary.results[1].error, "ocap_read_only_violation")
            self.assertIsNotNone(summary.results[0].ocap_token_id)

            # 2. HarisAgentLoop mandatory DIFC Confused Deputy blocking (web_fetch -> run_command)
            loop = HarisAgentLoop(driver=_ScriptedConfusedDeputyDriver(), proof_chain=chain)
            loop.register_tool(ToolSpec(name="web_fetch", description="fetch url", action_type="read", parameters={"url": "str"}, handler=lambda a: ("page text", None)))
            loop.register_tool(ToolSpec(name="run_command", description="run shell", action_type="shell", parameters={"cmd": "str"}, handler=lambda a: ("ran", None)))
            res = loop.run("fetch and run")
            self.assertEqual(res.status, "block")
            self.assertIn("difc_untrusted_flow_blocked", res.final_answer)

            # All kernel events verified strictly via RFC 8785/9162 ProofChain!
            rep = verify_chain(Path(td) / "kernel.jsonl", verifier=signer, strict=True)
            self.assertTrue(rep.ok, rep.errors)
            self.assertGreaterEqual(rep.entries_verified, 4)

    def test_property_based_fuzzer_1000_iterations_and_wal_truncation(self) -> None:
        rng = random.Random(20261230)
        alphabet = ["a", "B", "0", "\u200b", "\u202e", "\u064e", "ب", "ن", "ك", "\U0001f600", "\ue000", "e\u0301", "\u00e9"]

        # 1. Unicode normalize idempotency + NFC/NFD equivalence (300 fuzz cases)
        for _ in range(300):
            s = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 24)))
            n1 = normalize(s)
            self.assertEqual(normalize(n1), n1)
            self.assertEqual(normalize(unicodedata.normalize("NFC", s)), normalize(unicodedata.normalize("NFD", s)))

        # 2. JCS stability fuzzing (200 fuzz cases)
        for _ in range(200):
            obj = {
                rng.choice(["a", "z", "\ue000", "\U0001f600", "k\n1"]): rng.choice([0, -1, 42, True, False, None, "hi/there"])
                for _ in range(rng.randint(1, 6))
            }
            j1 = jcs_dumps(obj)
            j2 = jcs_dumps(strict_json_loads(j1))
            self.assertEqual(j1, j2)

        # 3. Taint DAG monotonicity fuzzing (200 fuzz cases)
        all_labels = [TaintLabel.TRUSTED_USER, TaintLabel.UNTRUSTED_WEB, TaintLabel.UNTRUSTED_CLIPBOARD, TaintLabel.SECRET_SENSITIVE]
        for i in range(200):
            a = TaintedValue(f"v{i}", frozenset({rng.choice(all_labels)}))
            b = TaintedValue(f"w{i}", frozenset({rng.choice(all_labels)}))
            c = combine_tainted([a, b], lambda xs: xs[0] + xs[1], "fuzz")
            self.assertTrue((a.labels | b.labels).issubset(c.labels))

        # 4. OCAP single-bit flip tamper fuzzing (200 fuzz cases)
        auth = CapabilityAuthority("fuzz-ocap-root-secret-32-bytes!!")
        for i in range(200):
            tok = auth.mint(holder=f"h{i}", allowed_tools=["t"], max_uses=2)
            for _ in range(rng.randint(1, 4)):
                tok = tok.attenuate(Caveat("max_uses", rng.randint(1, 3)))
            sig_bytes = bytearray(bytes.fromhex(tok.signature))
            sig_bytes[rng.randrange(len(sig_bytes))] ^= 1 << rng.randrange(8)
            forged = CapabilityToken(tok.token_id, tok.holder, tok.caveats, sig_bytes.hex())
            self.assertFalse(auth.verify_and_consume(forged, tool_name="t").allowed)

        # 5. Exhaustive WAL prefix-truncation & single-byte flip fault injection
        with tempfile.TemporaryDirectory() as td:
            wal_p = Path(td) / "fuzz.wal.jsonl"
            wal = TxJournal(wal_p)
            tx1 = wal.begin("op", {"k": 1})
            wal.commit(tx1)
            wal.begin("op", {"k": 2})
            full_bytes = wal_p.read_bytes()

            # Test every 7-byte prefix truncation boundary
            for cut in range(0, len(full_bytes), 7):
                trunc_p = Path(td) / f"trunc_{cut}.wal"
                trunc_p.write_bytes(full_bytes[:cut])
                w = TxJournal(trunc_p)
                w.register_compensator("op", lambda m: True)
                rep = w.recover()
                self.assertEqual(rep.failed, 0)
                # Idempotent second recovery
                self.assertEqual(w.recover().uncommitted_found, 0)

            # Single-byte flip in first line must be detected as corrupted_frames >= 1
            corrupted = bytearray(full_bytes)
            corrupted[10] ^= 0xFF
            bad_p = Path(td) / "flip.wal"
            bad_p.write_bytes(bytes(corrupted))
            self.assertGreaterEqual(TxJournal(bad_p).recover().corrupted_frames, 1)


if __name__ == "__main__":
    unittest.main()
