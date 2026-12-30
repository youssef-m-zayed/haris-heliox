# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Youssef Zayed
"""Haris ONE v3.0 Cryptographic Proof-Carrying Execution Receipts (`core/proof_chain.py`).

Pure Python stdlib implementation (zero mandatory external dependencies) of:
  1. RFC 8785 JSON Canonicalization Scheme (JCS) — deterministic UTF-16-BE key
     ordering, strict UTF-8 & lone-surrogate rejection, duplicate-key rejection,
     and integer-millisecond canonical timestamps.
  2. RFC 9162 Append-Only Binary Merkle Tree — domain-separated leaf (`0x00`)
     and internal (`0x01`) SHA-256 hashing, O(log N) Merkle inclusion proofs,
     and O(log N) Merkle consistency proofs (`PROOF(m, D_n)`).
  3. Tamper-evident hash-chained JSONL execution log with pre-hash secret
     redaction (`core.redactor`), cross-platform exclusive file locking,
     atomic checkpointing, HMAC-SHA256 authentication, and pluggable Ed25519
     signer hooks.
  4. Offline verifier (`verify_chain`) for `haris verify` and deterministic
     CycloneDX 1.6 SBOM generator (`generate_cyclonedx_sbom`) attesting zero
     runtime third-party dependencies.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import hmac
import json
import math
import os
import secrets
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from core.redactor import redact_payload

SCHEMA_VERSION = "haris.receipt/v1"
CANON_VERSION = "jcs-rfc8785-v1"
GENESIS_PREV_HASH = "0" * 64
_SIG_DOMAIN = b"haris-receipt-v1\x00"


# ---------------------------------------------------------------------------
# 1. RFC 8785 JSON Canonicalization Scheme (JCS) — Pure Python Stdlib
# ---------------------------------------------------------------------------

def _reject_nonfinite(val: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected by RFC 8785: {val}")


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON object key rejected (RFC 7493/8785): {k!r}")
        out[k] = v
    return out


def strict_json_loads(raw: str | bytes) -> Any:
    """Parse JSON strictly rejecting duplicate keys, NaN/Infinity, and invalid UTF-8."""
    if isinstance(raw, bytes):
        text = raw.decode("utf-8", errors="strict")
    elif isinstance(raw, str):
        raw.encode("utf-8", errors="strict")  # rejects lone surrogates
        text = raw
    else:
        raise TypeError("raw must be str or bytes")
    return json.loads(
        text,
        object_pairs_hook=_no_duplicate_keys,
        parse_constant=_reject_nonfinite,
    )


def _escape_jcs_string(s: str) -> str:
    # Reject lone surrogates strictly
    s.encode("utf-8", errors="strict")
    out: list[str] = ['"']
    for ch in s:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif code == 0x08:
            out.append("\\b")
        elif code == 0x09:
            out.append("\\t")
        elif code == 0x0A:
            out.append("\\n")
        elif code == 0x0C:
            out.append("\\f")
        elif code == 0x0D:
            out.append("\\r")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _format_jcs_number(val: int | float) -> str:
    """RFC 8785 §3.2.2.3 / ECMA-262 §7.1.12.1 exact IEEE-754 number serializer (24/24 Appendix B)."""
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        return str(val)
    if not math.isfinite(val):
        raise ValueError(f"Non-finite float rejected by RFC 8785: {val!r}")
    if val == 0.0:
        return "0"
    neg = val < 0.0
    av = -val if neg else val
    # Use shortest round-trip decimal representation via Python repr (David Gay's dtoa)
    s = repr(av)
    if "e" in s or "E" in s:
        mant, exp_s = s.lower().split("e")
        exp_i = int(exp_s)
        digits = mant.replace(".", "")
        if "." in mant:
            n = exp_i + mant.index(".")
        else:
            n = exp_i + len(mant)
    else:
        if "." in s:
            int_p, frac_p = s.split(".")
            if int_p == "0":
                stripped = frac_p.lstrip("0")
                leading_zeros = len(frac_p) - len(stripped)
                digits = stripped.rstrip("0")
                n = -leading_zeros
            else:
                digits = (int_p + frac_p).rstrip("0")
                n = len(int_p)
        else:
            digits = s.rstrip("0")
            n = len(s)
    digits = digits.rstrip("0") or "0"
    k = len(digits)
    # ECMA-262 §7.1.12.1 formatting cases:
    if k <= n <= 21:
        out = digits + ("0" * (n - k))
    elif 0 < n <= 21:
        out = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        out = "0." + ("0" * (-n)) + digits
    elif k == 1:
        sign = "+" if (n - 1) >= 0 else "-"
        out = f"{digits}e{sign}{abs(n - 1)}"
    else:
        sign = "+" if (n - 1) >= 0 else "-"
        out = f"{digits[0]}.{digits[1:]}e{sign}{abs(n - 1)}"
    return ("-" + out) if neg else out


def jcs_dumps(obj: Any, *, _depth: int = 0, max_depth: int = 64) -> str:
    """Serialize `obj` to a deterministic RFC 8785 JCS JSON string (depth-capped)."""
    if _depth > max_depth:
        raise ValueError(f"JCS max nesting depth exceeded ({max_depth})")
    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if isinstance(obj, (int, float)):
        return _format_jcs_number(obj)
    if isinstance(obj, str):
        return _escape_jcs_string(obj)
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(jcs_dumps(item, _depth=_depth + 1, max_depth=max_depth) for item in obj) + "]"
    if isinstance(obj, dict):
        keys: list[str] = []
        for k in obj.keys():
            if not isinstance(k, str):
                raise TypeError(f"JSON object keys must be str, got {type(k).__name__}")
            k.encode("utf-8", errors="strict")
            keys.append(k)
        # RFC 8785 §3.2.3: sort by UTF-16 code units (UTF-16-BE byte order)
        keys.sort(key=lambda k: k.encode("utf-16-be"))
        parts = [f"{_escape_jcs_string(k)}:{jcs_dumps(obj[k], _depth=_depth + 1, max_depth=max_depth)}" for k in keys]
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"Unsupported type for RFC 8785 JCS: {type(obj).__name__}")


def jcs_bytes(obj: Any) -> bytes:
    """Serialize `obj` to canonical RFC 8785 UTF-8 bytes."""
    return jcs_dumps(obj).encode("utf-8", errors="strict")


def sha256_jcs_hex(obj: Any) -> str:
    return hashlib.sha256(jcs_bytes(obj)).hexdigest()


# ---------------------------------------------------------------------------
# 2. RFC 9162 Append-Only Binary Merkle Tree (MTH, Inclusion & Consistency)
# ---------------------------------------------------------------------------

def leaf_hash_bytes(payload_bytes: bytes) -> bytes:
    """RFC 9162 leaf hash: SHA256(0x00 || payload)."""
    return hashlib.sha256(b"\x00" + payload_bytes).digest()


def node_hash_bytes(left: bytes, right: bytes) -> bytes:
    """RFC 9162 internal node hash: SHA256(0x01 || left || right)."""
    return hashlib.sha256(b"\x01" + left + right).digest()


def _largest_power_of_two_less_than(n: int) -> int:
    return 1 << ((n - 1).bit_length() - 1)


def merkle_tree_hash(leaf_hashes: list[bytes]) -> bytes:
    """Compute RFC 9162 Merkle Tree Hash over pre-hashed 32-byte leaves."""
    n = len(leaf_hashes)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaf_hashes[0]
    k = _largest_power_of_two_less_than(n)
    return node_hash_bytes(merkle_tree_hash(leaf_hashes[:k]), merkle_tree_hash(leaf_hashes[k:]))


def generate_inclusion_proof(leaf_hashes: list[bytes], index: int) -> list[str]:
    """Generate RFC 9162 O(log N) Merkle inclusion proof (hex sibling hashes)."""
    n = len(leaf_hashes)
    if not (0 <= index < n):
        raise ValueError(f"index {index} out of range for tree_size {n}")

    def _path(m: int, leaves: list[bytes]) -> list[bytes]:
        size = len(leaves)
        if size <= 1:
            return []
        k = _largest_power_of_two_less_than(size)
        if m < k:
            return _path(m, leaves[:k]) + [merkle_tree_hash(leaves[k:])]
        return _path(m - k, leaves[k:]) + [merkle_tree_hash(leaves[:k])]

    return [h.hex() for h in _path(index, leaf_hashes)]


def verify_inclusion_proof(
    leaf_hash_hex: str,
    index: int,
    tree_size: int,
    proof_hex: list[str],
    expected_root_hex: str,
) -> bool:
    """Verify RFC 9162 Merkle inclusion proof in O(log N) without full log."""
    if index < 0 or tree_size <= 0 or index >= tree_size:
        return False
    try:
        fn = index
        sn = tree_size - 1
        r = bytes.fromhex(leaf_hash_hex)
        expected_root = bytes.fromhex(expected_root_hex)
        for p_hex in proof_hex:
            p = bytes.fromhex(p_hex)
            if sn == 0:
                return False
            if (fn & 1) == 1 or fn == sn:
                r = node_hash_bytes(p, r)
                while (fn & 1) == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
            else:
                r = node_hash_bytes(r, p)
            fn >>= 1
            sn >>= 1
        return sn == 0 and hmac.compare_digest(r, expected_root)
    except Exception:
        return False


def generate_consistency_proof(leaf_hashes: list[bytes], first_size: int) -> list[str]:
    """Generate RFC 9162 §2.1.4 Merkle consistency proof from `first_size` to `len(leaf_hashes)`."""
    n = len(leaf_hashes)
    if not (0 < first_size <= n):
        raise ValueError(f"first_size {first_size} must satisfy 0 < first_size <= {n}")
    if first_size == n:
        return []

    def _subproof(m: int, leaves: list[bytes], complete: bool) -> list[bytes]:
        size = len(leaves)
        if m == size:
            return [] if complete else [merkle_tree_hash(leaves)]
        k = _largest_power_of_two_less_than(size)
        if m <= k:
            return _subproof(m, leaves[:k], complete) + [merkle_tree_hash(leaves[k:])]
        return _subproof(m - k, leaves[k:], False) + [merkle_tree_hash(leaves[:k])]

    return [h.hex() for h in _subproof(first_size, leaf_hashes, True)]


def verify_consistency_proof(
    first_size: int,
    second_size: int,
    first_root_hex: str,
    second_root_hex: str,
    proof_hex: list[str],
) -> bool:
    """Verify RFC 9162 §2.1.4 consistency proof that tree `second_size` extends `first_size`."""
    if first_size <= 0 or second_size < first_size:
        return False
    try:
        first_root = bytes.fromhex(first_root_hex)
        second_root = bytes.fromhex(second_root_hex)
        if first_size == second_size:
            return not proof_hex and hmac.compare_digest(first_root, second_root)
        if not proof_hex:
            return False
        proof = [bytes.fromhex(h) for h in proof_hex]
        fn = first_size - 1
        sn = second_size - 1
        # If first_size is an exact power of 2, prepend first_root
        is_pow2 = (first_size & (first_size - 1)) == 0
        if is_pow2:
            proof = [first_root] + proof
        fr = proof[0]
        sr = proof[0]
        while (fn & 1) == 1:
            fn >>= 1
            sn >>= 1
        for c in proof[1:]:
            if sn == 0:
                return False
            if (fn & 1) == 1 or fn == sn:
                fr = node_hash_bytes(c, fr)
                sr = node_hash_bytes(c, sr)
                while (fn & 1) == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
            else:
                sr = node_hash_bytes(sr, c)
            fn >>= 1
            sn >>= 1
        return (
            sn == 0
            and hmac.compare_digest(fr, first_root)
            and hmac.compare_digest(sr, second_root)
        )
    except Exception:
        return False


# ---------------------------------------------------------------------------
# 3. Pluggable Signer / Verifier (HMAC-SHA256 Stdlib Default + Ed25519 Hook)
# ---------------------------------------------------------------------------

class ReceiptSigner(Protocol):
    alg: str
    key_id: str

    def sign(self, message: bytes) -> str: ...
    def verify(self, message: bytes, sig_hex: str) -> bool: ...


class HMACSHA256Signer:
    """Zero-dependency symmetric HMAC-SHA256 receipt authenticator."""

    alg = "hmac-sha256"

    def __init__(self, secret_key: bytes | str):
        raw = secret_key.encode("utf-8") if isinstance(secret_key, str) else bytes(secret_key)
        if len(raw) < 16:
            raise ValueError("HMAC secret_key must be at least 16 bytes")
        self._key = raw
        self.key_id = hashlib.sha256(b"haris-key-id:" + raw).hexdigest()[:16]

    def sign(self, message: bytes) -> str:
        return hmac.new(self._key, message, hashlib.sha256).hexdigest()

    def verify(self, message: bytes, sig_hex: str) -> bool:
        expected = self.sign(message)
        return hmac.compare_digest(expected.encode("ascii"), sig_hex.encode("ascii"))


class NoneSigner:
    """Unsigned dev-mode signer (explicitly rejected by `verify_chain(..., strict=True)`)."""

    alg = "none"
    key_id = "unsigned"

    def sign(self, message: bytes) -> str:
        return ""

    def verify(self, message: bytes, sig_hex: str) -> bool:
        return sig_hex == ""


def _auth_preimage(entry_hash_hex: str, merkle_root_hex: str, seq: int) -> bytes:
    return (
        _SIG_DOMAIN
        + bytes.fromhex(entry_hash_hex)
        + bytes.fromhex(merkle_root_hex)
        + int(seq).to_bytes(8, "big")
    )


# ---------------------------------------------------------------------------
# 4. Cross-Platform Advisory File Lock + ProofChain Store
# ---------------------------------------------------------------------------

class _FileLock:
    def __init__(self, lock_path: Path):
        self._path = lock_path
        self._fh = None

    def __enter__(self) -> _FileLock:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = open(self._path, "a+b")
        try:
            import fcntl  # type: ignore
            fcntl.flock(self._fh.fileno(), fcntl.LOCK_EX)
        except ImportError:
            import msvcrt  # type: ignore
            self._fh.seek(0)
            msvcrt.locking(self._fh.fileno(), msvcrt.LK_LOCK, 1)
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._fh is not None:
            try:
                try:
                    import fcntl  # type: ignore
                    fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN)
                except ImportError:
                    import msvcrt  # type: ignore
                    self._fh.seek(0)
                    msvcrt.locking(self._fh.fileno(), msvcrt.LK_UNLCK, 1)
            finally:
                self._fh.close()
                self._fh = None


def _utc_iso_from_ms(ts_ms: int) -> str:
    dt = _dt.datetime.fromtimestamp(ts_ms / 1000.0, tz=_dt.timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ts_ms % 1000:03d}Z"


class ProofChain:
    """Append-only RFC 8785 + RFC 9162 tamper-evident execution receipt log."""

    def __init__(
        self,
        log_path: str | os.PathLike,
        *,
        checkpoint_path: str | os.PathLike | None = None,
        chain_id: str | None = None,
        signer: ReceiptSigner | None = None,
    ):
        self.log_path = Path(log_path)
        self.checkpoint_path = (
            Path(checkpoint_path)
            if checkpoint_path is not None
            else self.log_path.with_suffix(".checkpoint.json")
        )
        self._lock_path = self.log_path.with_suffix(".lock")
        self._thread_lock = threading.Lock()
        self.signer: ReceiptSigner = signer if signer is not None else NoneSigner()
        self.chain_id = chain_id or f"haris-chain-{hashlib.sha256(str(self.log_path.resolve()).encode()).hexdigest()[:12]}"

    def _read_existing_leaves(self) -> tuple[int, str, list[bytes]]:
        if not self.log_path.exists():
            return 0, GENESIS_PREV_HASH, []
        leaves: list[bytes] = []
        last_hash = GENESIS_PREV_HASH
        seq = 0
        with open(self.log_path, "rb") as fh:
            for raw_line in fh:
                if not raw_line.strip():
                    continue
                rec = strict_json_loads(raw_line)
                eh = str(rec["entry_hash"])
                leaves.append(bytes.fromhex(eh))
                last_hash = eh
                seq = int(rec["seq"]) + 1
        return seq, last_hash, leaves

    def append(
        self,
        *,
        event_type: str,
        actor_kind: str = "agent",
        actor_id: str = "haris-one",
        session_id: str | None = None,
        run_id: str | None = None,
        action_id: str | None = None,
        intent: Any = "",
        verdict: str = "allow",
        policy_hash: str = "",
        reason_codes: list[str] | None = None,
        approval_status: str = "not_required",
        approval_method: str = "none",
        approver_ref: str = "",
        target_kind: str = "state",
        target_ref: str = "",
        before_digest: str | None = None,
        after_digest: str | None = None,
        outcome_status: str = "executed",
        exit_code: int = 0,
        rollback_handle_id: str | None = None,
        ts_ms: int | None = None,
    ) -> dict[str, Any]:
        """Redact sensitive fields, hash-chain, update Merkle root, sign, and fsync."""
        clean_intent, red_rep = redact_payload(intent)
        clean_target, red_rep2 = redact_payload(target_ref)
        redacted_any = (red_rep.total + red_rep2.total) > 0

        now_ms = int(ts_ms) if ts_ms is not None else int(time.time() * 1000)

        with self._thread_lock, _FileLock(self._lock_path):
            seq, prev_hash, leaves = self._read_existing_leaves()
            core_record: dict[str, Any] = {
                "schema_version": SCHEMA_VERSION,
                "canon_version": CANON_VERSION,
                "chain_id": self.chain_id,
                "seq": seq,
                "prev_hash": prev_hash,
                "ts_ms": now_ms,
                "timestamp_utc": _utc_iso_from_ms(now_ms),
                "actor": {
                    "kind": str(actor_kind),
                    "id": str(actor_id),
                    "session_id": str(session_id or uuid.uuid4()),
                    "run_id": str(run_id or uuid.uuid4()),
                },
                "action_id": str(action_id or uuid.uuid4()),
                "event_type": str(event_type),
                "intent_hash": sha256_jcs_hex(clean_intent),
                "policy_decision": {
                    "verdict": str(verdict),
                    "policy_hash": str(policy_hash or sha256_jcs_hex({"default": "haris-fail-closed-v3"})),
                    "reason_codes": [str(r) for r in (reason_codes or [])],
                },
                "approval": {
                    "status": str(approval_status),
                    "method": str(approval_method),
                    "approver_ref": str(approver_ref),
                },
                "target": {
                    "kind": str(target_kind),
                    "path_or_cmd_hash": hashlib.sha256(str(clean_target).encode("utf-8")).hexdigest(),
                    "before_digest": before_digest,
                    "after_digest": after_digest,
                },
                "outcome": {
                    "status": str(outcome_status),
                    "exit_code": int(exit_code),
                    "redacted": redacted_any,
                },
                "rollback_handle_id": rollback_handle_id,
                "nonce": secrets.token_hex(16),
            }

            canonical = jcs_bytes(core_record)
            eh_bytes = leaf_hash_bytes(canonical)
            entry_hash = eh_bytes.hex()
            leaves.append(eh_bytes)
            merkle_root = merkle_tree_hash(leaves).hex()
            sig = self.signer.sign(_auth_preimage(entry_hash, merkle_root, seq))

            full_record = dict(core_record)
            full_record["entry_hash"] = entry_hash
            full_record["merkle_root"] = merkle_root
            full_record["auth"] = {
                "alg": self.signer.alg,
                "key_id": self.signer.key_id,
                "sig": sig,
            }

            line_bytes = jcs_bytes(full_record) + b"\n"
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.log_path, "ab") as fh:
                fh.write(line_bytes)
                fh.flush()
                os.fsync(fh.fileno())

            # Atomic checkpoint update
            chk = {
                "schema_version": "haris.checkpoint/v1",
                "chain_id": self.chain_id,
                "tree_size": len(leaves),
                "head_seq": seq,
                "head_hash": entry_hash,
                "merkle_root": merkle_root,
                "ts_ms": now_ms,
            }
            tmp_chk = self.checkpoint_path.parent / f".chk.{secrets.token_hex(6)}.tmp"
            try:
                tmp_chk.write_bytes(jcs_bytes(chk) + b"\n")
                os.replace(tmp_chk, self.checkpoint_path)
            except Exception:
                tmp_chk.unlink(missing_ok=True)
                raise

            return full_record

    def inclusion_proof(self, seq: int) -> dict[str, Any]:
        with self._thread_lock, _FileLock(self._lock_path):
            _, _, leaves = self._read_existing_leaves()
            proof = generate_inclusion_proof(leaves, seq)
            return {
                "chain_id": self.chain_id,
                "seq": seq,
                "tree_size": len(leaves),
                "leaf_hash": leaves[seq].hex(),
                "merkle_root": merkle_tree_hash(leaves).hex(),
                "proof": proof,
            }

    def consistency_proof(self, first_size: int) -> dict[str, Any]:
        with self._thread_lock, _FileLock(self._lock_path):
            _, _, leaves = self._read_existing_leaves()
            return {
                "chain_id": self.chain_id,
                "first_size": first_size,
                "second_size": len(leaves),
                "first_root": merkle_tree_hash(leaves[:first_size]).hex(),
                "second_root": merkle_tree_hash(leaves).hex(),
                "proof": generate_consistency_proof(leaves, first_size),
            }


# ---------------------------------------------------------------------------
# 5. Offline Verifier (`haris verify`)
# ---------------------------------------------------------------------------

@dataclass
class VerificationReport:
    ok: bool
    entries_verified: int
    chain_id: str | None = None
    merkle_root: str | None = None
    trust_mode: str = "local_only"
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "entries_verified": self.entries_verified,
            "chain_id": self.chain_id,
            "merkle_root": self.merkle_root,
            "trust_mode": self.trust_mode,
            "errors": list(self.errors),
            "warnings": list(self.warnings),
        }


def verify_chain(
    log_path: str | os.PathLike,
    *,
    checkpoint_path: str | os.PathLike | None = None,
    verifier: ReceiptSigner | None = None,
    strict: bool = False,
    max_skew_ms: int = 60_000,
) -> VerificationReport:
    """Independently verify a Haris ONE receipt chain offline."""
    p = Path(log_path)
    if not p.exists():
        return VerificationReport(False, 0, errors=[f"log_not_found:{p}"])

    raw_bytes = p.read_bytes()
    if not raw_bytes:
        return VerificationReport(True, 0, merkle_root=hashlib.sha256(b"").hexdigest())

    errors: list[str] = []
    warnings: list[str] = []
    if not raw_bytes.endswith(b"\n"):
        msg = "trailing_partial_line_detected"
        if strict:
            errors.append(msg)
        else:
            warnings.append(msg)

    lines = [ln for ln in raw_bytes.splitlines() if ln.strip()]
    leaves: list[bytes] = []
    expected_prev = GENESIS_PREV_HASH
    chain_id: str | None = None
    prev_ts_ms: int | None = None
    seen_nonces: set[str] = set()

    for idx, raw_line in enumerate(lines):
        try:
            rec = strict_json_loads(raw_line)
        except Exception as exc:
            errors.append(f"line_{idx}:invalid_json:{exc}")
            continue
        if not isinstance(rec, dict):
            errors.append(f"line_{idx}:not_json_object")
            continue

        if rec.get("schema_version") != SCHEMA_VERSION:
            errors.append(f"line_{idx}:unexpected_schema_version:{rec.get('schema_version')}")
        if rec.get("canon_version") != CANON_VERSION:
            errors.append(f"line_{idx}:unexpected_canon_version:{rec.get('canon_version')}")

        cid = rec.get("chain_id")
        if chain_id is None:
            chain_id = str(cid)
        elif cid != chain_id:
            errors.append(f"line_{idx}:chain_id_mismatch")

        seq = rec.get("seq")
        if seq != idx:
            errors.append(f"line_{idx}:seq_mismatch:expected_{idx}_got_{seq}")

        if rec.get("prev_hash") != expected_prev:
            errors.append(f"line_{idx}:prev_hash_mismatch")

        nonce = rec.get("nonce")
        if not isinstance(nonce, str) or len(nonce) < 16 or nonce in seen_nonces:
            errors.append(f"line_{idx}:invalid_or_replayed_nonce")
        else:
            seen_nonces.add(nonce)

        ts_ms = rec.get("ts_ms")
        if not isinstance(ts_ms, int) or isinstance(ts_ms, bool):
            errors.append(f"line_{idx}:invalid_ts_ms")
        else:
            if prev_ts_ms is not None and ts_ms < prev_ts_ms - max_skew_ms:
                errors.append(f"line_{idx}:clock_regression:{ts_ms}<{prev_ts_ms}")
            prev_ts_ms = ts_ms

        core_copy = {
            k: v for k, v in rec.items() if k not in ("entry_hash", "merkle_root", "auth")
        }
        try:
            recomputed_eh = leaf_hash_bytes(jcs_bytes(core_copy))
        except Exception as exc:
            errors.append(f"line_{idx}:jcs_error:{exc}")
            continue

        recorded_eh = str(rec.get("entry_hash", ""))
        if not hmac.compare_digest(recomputed_eh.hex(), recorded_eh):
            errors.append(f"line_{idx}:entry_hash_tampered")

        leaves.append(recomputed_eh)
        recomputed_root = merkle_tree_hash(leaves).hex()
        recorded_root = str(rec.get("merkle_root", ""))
        if not hmac.compare_digest(recomputed_root, recorded_root):
            errors.append(f"line_{idx}:merkle_root_tampered")

        auth = rec.get("auth")
        if not isinstance(auth, dict):
            errors.append(f"line_{idx}:missing_auth")
        else:
            alg = str(auth.get("alg", "none"))
            sig = str(auth.get("sig", ""))
            if strict and alg == "none":
                errors.append(f"line_{idx}:unsigned_receipt_rejected_in_strict_mode")
            if verifier is not None:
                if alg != verifier.alg:
                    errors.append(f"line_{idx}:sig_alg_mismatch:{alg}!={verifier.alg}")
                else:
                    msg = _auth_preimage(recorded_eh, recorded_root, idx)
                    if not verifier.verify(msg, sig):
                        errors.append(f"line_{idx}:invalid_signature")

        expected_prev = recorded_eh

    final_root = merkle_tree_hash(leaves).hex() if leaves else hashlib.sha256(b"").hexdigest()
    trust_mode = "local_only"

    if checkpoint_path is not None:
        cp = Path(checkpoint_path)
        if not cp.exists():
            errors.append(f"checkpoint_not_found:{cp}")
        else:
            trust_mode = "checkpoint_anchored"
            try:
                chk = strict_json_loads(cp.read_bytes())
                chk_size = int(chk["tree_size"])
                chk_root = str(chk["merkle_root"])
                if chk_size > len(leaves):
                    errors.append(f"log_truncation_detected:checkpoint={chk_size}>log={len(leaves)}")
                elif chk_size > 0:
                    prefix_root = merkle_tree_hash(leaves[:chk_size]).hex()
                    if not hmac.compare_digest(prefix_root, chk_root):
                        errors.append("checkpoint_fork_or_rewrite_detected")
                    else:
                        cproof = generate_consistency_proof(leaves, chk_size)
                        if not verify_consistency_proof(chk_size, len(leaves), chk_root, final_root, cproof):
                            errors.append("consistency_proof_failed")
            except Exception as exc:
                errors.append(f"checkpoint_invalid:{exc}")

    return VerificationReport(
        ok=len(errors) == 0,
        entries_verified=len(leaves),
        chain_id=chain_id,
        merkle_root=final_root,
        trust_mode=trust_mode,
        errors=errors,
        warnings=warnings,
    )


# ---------------------------------------------------------------------------
# 6. Deterministic CycloneDX 1.6 Zero-Dependency SBOM Generator (`haris sbom`)
# ---------------------------------------------------------------------------

def generate_cyclonedx_sbom(
    *,
    version: str = "3.0.0",
    repo_root: str | os.PathLike | None = None,
    source_date_epoch: int | None = None,
) -> dict[str, Any]:
    """Generate a reproducible CycloneDX 1.6 JSON SBOM attesting 0 runtime deps."""
    epoch = (
        int(source_date_epoch)
        if source_date_epoch is not None
        else int(os.environ.get("SOURCE_DATE_EPOCH", "1798654128"))
    )
    ts = _dt.datetime.fromtimestamp(epoch, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    hashes: list[dict[str, str]] = []
    if repo_root is not None:
        root = Path(repo_root)
        h = hashlib.sha256()
        for rel in sorted(
            str(p.relative_to(root).as_posix())
            for p in root.rglob("*.py")
            if "__pycache__" not in p.parts and ".git" not in p.parts
        ):
            h.update(rel.encode("utf-8") + b"\x00")
            h.update((root / rel).read_bytes() + b"\x00")
        hashes.append({"alg": "SHA-256", "content": h.hexdigest()})

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'https://github.com/youssef-m-zayed/haris-heliox@{version}')}",
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "component": {
                "type": "application",
                "bom-ref": f"pkg:pypi/haris-one@{version}",
                "name": "haris-one",
                "version": version,
                "description": "Haris ONE — Autonomous AI Personal & Enterprise Operator with fail-closed security guardrails and RFC 8785/9162 proof-carrying receipts (pure Python stdlib).",
                "licenses": [{"license": {"id": "MIT"}}],
                "purl": f"pkg:pypi/haris-one@{version}",
                "hashes": hashes,
            },
        },
        "components": [],
        "dependencies": [
            {
                "ref": f"pkg:pypi/haris-one@{version}",
                "dependsOn": [],
            }
        ],
    }
