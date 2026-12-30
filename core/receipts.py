# SPDX-License-Identifier: MIT
"""Ed25519 execution receipts (RFC 8032), pure stdlib.

Neon Phase-1 suggestion: every executed/blocked action leaves a
receipt a third party can verify with only the public key -- unlike
the HMAC audit log, which needs the shared secret to verify.
Pure-Python Ed25519 is slow (~ms) and NOT constant-time: sign only
receipts (low volume), never use for bulk/high-value signing, and
swap for a vetted library (PyNaCl/cryptography) in production builds.
Verified against the RFC 8032 test vector in tests.
"""
from __future__ import annotations

import hashlib
import json
import secrets

_b, _q = 256, 2**255 - 19
_l = 2**252 + 27742317777372353535851937790883648493
_d = (-121665 * pow(121666, _q - 2, _q)) % _q
_I = pow(2, (_q - 1) // 4, _q)


def _H(m: bytes) -> bytes:
    return hashlib.sha512(m).digest()


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_d * y * y + 1, _q - 2, _q) % _q
    x = pow(xx, (_q + 3) // 8, _q)
    if (x * x - xx) % _q != 0:
        x = (x * _I) % _q
    if x % 2 != 0:
        x = _q - x
    return x


_By = (4 * pow(5, _q - 2, _q)) % _q
_B = (_xrecover(_By), _By)


def _edwards(P, Q):
    x1, y1 = P
    x2, y2 = Q
    t = _d * x1 * x2 * y1 * y2 % _q
    return ((x1 * y2 + x2 * y1) * pow(1 + t, _q - 2, _q) % _q,
            (y1 * y2 + x1 * x2) * pow(1 - t, _q - 2, _q) % _q)


def _scalarmult(P, e: int):
    if e == 0:
        return (0, 1)
    Q = _scalarmult(P, e // 2)
    Q = _edwards(Q, Q)
    return _edwards(Q, P) if e & 1 else Q


def _encodeint(y: int) -> bytes:
    return y.to_bytes(32, "little")


def _encodepoint(P) -> bytes:
    x, y = P
    bits = [(y >> i) & 1 for i in range(_b - 1)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))


def _decodeint(s: bytes) -> int:
    return int.from_bytes(s, "little")


def _decodepoint(s: bytes):
    y = _decodeint(s) & (2**255 - 1)
    x = _xrecover(y)
    if x & 1 != (s[31] >> 7):
        x = _q - x
    return (x, y)


def _Hint(m: bytes) -> int:
    return int.from_bytes(_H(m), "little")


def keypair(seed: bytes | None = None) -> tuple[bytes, bytes]:
    """Return (seed, public_key). Seed is the private key material."""
    seed = seed or secrets.token_bytes(32)
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    h = _H(seed)
    a = 2**254 + sum(2**i * ((h[i // 8] >> (i % 8)) & 1) for i in range(3, 254))
    return seed, _encodepoint(_scalarmult(_B, a))


def sign(seed: bytes, msg: bytes) -> bytes:
    h = _H(seed)
    a = 2**254 + sum(2**i * ((h[i // 8] >> (i % 8)) & 1) for i in range(3, 254))
    pk = _encodepoint(_scalarmult(_B, a))
    r = _Hint(h[32:64] + msg) % _l
    R = _scalarmult(_B, r)
    S = (r + _Hint(_encodepoint(R) + pk + msg) * a) % _l
    return _encodepoint(R) + _encodeint(S)


def verify(public_key: bytes, msg: bytes, sig: bytes) -> bool:
    if len(public_key) != 32 or len(sig) != 64:
        return False
    try:
        R = _decodepoint(sig[:32])
        A = _decodepoint(public_key)
        S = _decodeint(sig[32:])
        if S >= _l:
            return False
        h = _Hint(sig[:32] + public_key + msg) % _l
        return _scalarmult(_B, S) == _edwards(R, _scalarmult(A, h))
    except Exception:
        return False


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode()


def make_receipt(seed: bytes, *, action_hash: str, decision: str,
                 actor: str, ts: float, audit_head: str) -> dict:
    body = {"v": 1, "action_hash": action_hash, "decision": decision,
            "actor": actor, "ts": ts, "audit_head": audit_head}
    _, pk = keypair(seed)
    return {**body, "public_key": pk.hex(),
            "signature": sign(seed, canonical(body)).hex()}


def verify_receipt(receipt: dict) -> bool:
    try:
        body = {k: receipt[k] for k in
                ("v", "action_hash", "decision", "actor", "ts", "audit_head")}
        return verify(bytes.fromhex(receipt["public_key"]), canonical(body),
                      bytes.fromhex(receipt["signature"]))
    except Exception:
        return False
