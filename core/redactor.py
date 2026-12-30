# SPDX-License-Identifier: MIT
"""Haris ONE Pre-Egress Local Redactor (N6 — Hardened RT4).

Pure Python stdlib secret & PII scrubber designed to run locally on the
Hand's output BEFORE any byte is returned to an untrusted Brain/LLM or
sent to a cloud API.

Closes RT4 findings R1–R7:
  - R1: Detects base64, URL-safe base64, hex, and URL-encoded secrets.
  - R2: Strips invisible Unicode/bidi controls; handles case-insensitive &
        whitespace/hyphen-padded AWS keys.
  - R3: Covers PGP private key blocks and truncated PEM headers (no END).
  - R4: Redacts BOTH dict keys and values in nested payloads.
  - R5: Handles JSON-quoted keys, URL-encoded & standalone Bearer tokens,
        and `token`/`auth_token`/`client_secret`/`access_token` KV pairs.
  - R6: Covers `npm_`, `pypi-`, `hf_`, and `xapp-` tokens.
  - R7: Enforces ISO 13616 mod-97 IBAN validation and avoids false-positive
        phone redaction on bare Unix timestamps (`ts=1700000000`).
"""
from __future__ import annotations

import base64
import re
import urllib.parse
from dataclasses import dataclass, field

_INVISIBLE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad]")

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("pem_private_key", re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
    )),
    ("pem_private_key_truncated", re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]{8,}"
    )),
    ("aws_access_key", re.compile(r"(?i)\b(?:AKIA|ASIA)(?:[\s-]?[0-9A-Z]{4}){4}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("openai_or_stripe_key", re.compile(r"\b(?:sk-(?:proj-|ant-api\d*-)?|sk_live_|rk_live_)[A-Za-z0-9_-]{16,}\b")),
    ("npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{20,}\b")),
    ("pypi_token", re.compile(r"\bpypi-[A-Za-z0-9_-]{20,}\b")),
    ("hf_token", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,40}\b")),
    ("slack_token", re.compile(r"\bx(?:ox[baprs]|app)-[0-9A-Za-z-]{16,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("eth_private_hex", re.compile(r"\b0x[a-fA-F0-9]{64}\b")),
    ("bearer_header", re.compile(r"(?i)(['\"]?authorization['\"]?\s*[:=]\s*['\"]?bearer\s+)([A-Za-z0-9._~+/=-]{12,})")),
    ("bearer_standalone", re.compile(r"(?i)(\bbearer\s+)([A-Za-z0-9._~+/=-]{12,})")),
    ("kv_secret", re.compile(
        r"(?i)(['\"]?(?:password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|seed[_-]?phrase|token)['\"]?\s*[:=]\s*['\"]?)([^\s'\",;}{]{6,})"
    )),
]

_PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    # Require explicit international prefix OR formatted separators (avoids bare unix timestamps like ts=1700000000)
    ("phone", re.compile(r"(?<!\w)(?:\+\d{1,3}[\s.-]?\(?\d{2,4}\)?[\s.-]?\d{3,4}[\s.-]?\d{3,4}|\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}|\b01[0125]\d{8}\b)")),
]

_CARD_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_IBAN_CANDIDATE_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
_B64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/_-]{20,}={0,2}")
_HEX_CANDIDATE_RE = re.compile(r"\b[0-9a-fA-F]{32,}\b")


def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    rev = digits[::-1]
    for i, ch in enumerate(rev):
        n = ord(ch) - 48
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _iban_valid(iban: str) -> bool:
    """ISO 13616 mod-97 checksum validation (eliminates R7 false positives)."""
    if not (15 <= len(iban) <= 34):
        return False
    rearranged = iban[4:] + iban[:4]
    expanded = []
    for ch in rearranged:
        if ch.isdigit():
            expanded.append(ch)
        elif "A" <= ch <= "Z":
            expanded.append(str(ord(ch) - 55))
        else:
            return False
    return int("".join(expanded)) % 97 == 1


def _matches_any_secret(text: str) -> str | None:
    for name, pat in _PATTERNS:
        if pat.search(text):
            return name
    for m in _IBAN_CANDIDATE_RE.finditer(text):
        if _iban_valid(m.group(0)):
            return "iban"
    return None


@dataclass
class RedactionReport:
    counts: dict[str, int] = field(default_factory=dict)
    captured_secrets: list[str] = field(default_factory=list)

    def record(self, kind: str, raw_value: str | None = None) -> None:
        self.counts[kind] = self.counts.get(kind, 0) + 1
        if raw_value and len(raw_value) >= 8 and raw_value not in self.captured_secrets:
            self.captured_secrets.append(raw_value)

    @property
    def total(self) -> int:
        return sum(self.counts.values())


def _redact_text(text: str, *, redact_pii: bool = False, report: RedactionReport | None = None) -> tuple[str, RedactionReport]:
    """Redact secrets (and optionally PII) from a string locally."""
    rep = report if report is not None else RedactionReport()
    if not isinstance(text, str) or not text:
        return text, rep

    # Strip invisible zero-width/bidi evasion characters before scanning (R2)
    out = _INVISIBLE_RE.sub("", text)

    # Check URL-encoded view first (R5): if unquoting reveals a secret, scan decoded text
    unq = out
    for _ in range(2):
        nxt = urllib.parse.unquote(unq)
        if nxt == unq:
            break
        unq = nxt
    if unq != out and _matches_any_secret(unq) is not None:
        out = unq

    for name, pat in _PATTERNS:
        if name in ("bearer_header", "bearer_standalone", "kv_secret"):
            def _repl_kv(m: re.Match[str], _name: str = name) -> str:
                rep.record(_name, m.group(2))
                return f"{m.group(1)}[REDACTED:{_name.upper()}]"
            out = pat.sub(_repl_kv, out)
        else:
            def _repl(m: re.Match[str], _name: str = name) -> str:
                rep.record(_name, m.group(0))
                return f"[REDACTED:{_name.upper()}]"
            out = pat.sub(_repl, out)

    # ISO 13616 mod-97 validated IBANs (R7)
    def _repl_iban(m: re.Match[str]) -> str:
        val = m.group(0)
        if _iban_valid(val):
            rep.record("iban", val)
            return "[REDACTED:IBAN]"
        return val
    out = _IBAN_CANDIDATE_RE.sub(_repl_iban, out)

    # Luhn-validated payment cards
    def _repl_card(m: re.Match[str]) -> str:
        raw = m.group(0)
        digits = re.sub(r"\D", "", raw)
        if _luhn_valid(digits):
            rep.record("payment_card", digits)
            return "[REDACTED:PAYMENT_CARD]"
        return raw
    out = _CARD_CANDIDATE_RE.sub(_repl_card, out)

    # Base64-encoded secrets (R1)
    def _repl_b64(m: re.Match[str]) -> str:
        tok = m.group(0)
        stripped = tok.rstrip("=")
        pad = "=" * ((4 - len(stripped) % 4) % 4)
        for dec_fn in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                dec = dec_fn((stripped + pad).encode("ascii")).decode("utf-8", errors="strict")
                hit = _matches_any_secret(dec)
                if hit is not None:
                    rep.record(f"encoded_b64_{hit}", dec)
                    return f"[REDACTED:ENCODED_{hit.upper()}]"
            except Exception:
                pass
        return tok
    out = _B64_CANDIDATE_RE.sub(_repl_b64, out)

    # Hex-encoded secrets (R1)
    def _repl_hex(m: re.Match[str]) -> str:
        tok = m.group(0)
        if len(tok) % 2 == 0:
            try:
                dec = bytes.fromhex(tok).decode("utf-8", errors="strict")
                hit = _matches_any_secret(dec)
                if hit is not None:
                    rep.record(f"encoded_hex_{hit}", dec)
                    return f"[REDACTED:ENCODED_{hit.upper()}]"
            except Exception:
                pass
        return tok
    out = _HEX_CANDIDATE_RE.sub(_repl_hex, out)

    if redact_pii:
        for name, pat in _PII_PATTERNS:
            def _repl_pii(m: re.Match[str], _name: str = name) -> str:
                rep.record(_name)
                return f"[REDACTED:{_name.upper()}]"
            out = pat.sub(_repl_pii, out)

    return out, rep


def redact_payload(obj, *, redact_pii: bool = False) -> tuple[object, RedactionReport]:
    """Recursively redact secrets across nested dicts (keys + values), lists, tuples, and strings (R4)."""
    rep = RedactionReport()

    def _walk(node):
        if isinstance(node, str):
            cleaned, _ = _redact_text(node, redact_pii=redact_pii, report=rep)
            return cleaned
        if isinstance(node, dict):
            return {
                (_walk(k) if isinstance(k, str) else k): _walk(v)
                for k, v in node.items()
            }
        if isinstance(node, list):
            return [_walk(v) for v in node]
        if isinstance(node, tuple):
            return tuple(_walk(v) for v in node)
        return node

    return _walk(obj), rep


def redact_text(text: str, *, redact_pii: bool = False) -> str:
    """Convenience wrapper returning only the redacted string."""
    cleaned, _ = _redact_text(text, redact_pii=redact_pii)
    return cleaned
