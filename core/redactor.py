"""Haris ONE Pre-Egress Local Redactor (N6). Pure Python stdlib, deterministic, zero network.

Scrubs secrets, credentials, financial identifiers, and optional PII from
strings and nested JSON structures BEFORE they leave the device or return
to an untrusted Brain/LLM.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("pem_private_key", re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY-----"
    )),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("openai_or_stripe_key", re.compile(r"\b(?:sk|rk)_(?:live|test|proj)?[A-Za-z0-9_-]{16,}\b|\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,26}\b")),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("crypto_eth_addr", re.compile(r"\b0x[a-fA-F0-9]{40}\b")),
    ("bearer_secret", re.compile(r"(?i)\b(authorization\s*:\s*bearer\s+)[A-Za-z0-9._~+/=-]{12,}")),
    ("kv_secret", re.compile(r"(?i)\b((?:password|passwd|api_key|apikey|secret|access_token|private_key)\s*[=:]\s*)[^\s,;\"']{4,}")),
]

_PII_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("phone", re.compile(r"(?<!\d)(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}|01[0125]\d{8})(?!\d)")),
]

_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")


def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    rev = digits[::-1]
    for i, ch in enumerate(rev):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


@dataclass
class RedactionReport:
    counts: dict[str, int] = field(default_factory=dict)

    @property
    def total(self) -> int:
        return sum(self.counts.values())

    def bump(self, kind: str, n: int = 1) -> None:
        if n > 0:
            self.counts[kind] = self.counts.get(kind, 0) + n


def redact_text(text: str, *, redact_pii: bool = False, report: RedactionReport | None = None) -> str:
    """Redact secrets (and optionally PII) from a string deterministically."""
    if not isinstance(text, str) or not text:
        return text
    rep = report if report is not None else RedactionReport()
    out = text

    for kind, pat in _PATTERNS:
        if kind in ("bearer_secret", "kv_secret"):
            def _sub_kv(m, k=kind):
                rep.bump(k)
                return f"{m.group(1)}[REDACTED:{k.upper()}]"
            out = pat.sub(_sub_kv, out)
        else:
            def _sub_plain(m, k=kind):
                rep.bump(k)
                return f"[REDACTED:{k.upper()}]"
            out = pat.sub(_sub_plain, out)

    def _sub_card(m):
        raw = m.group(0)
        digits = re.sub(r"[ -]", "", raw)
        if _luhn_valid(digits):
            rep.bump("payment_card")
            return "[REDACTED:PAYMENT_CARD]"
        return raw

    out = _CARD_CANDIDATE_RE.sub(_sub_card, out)

    if redact_pii:
        for kind, pat in _PII_PATTERNS:
            def _sub_pii(m, k=kind):
                rep.bump(k)
                return f"[REDACTED:{k.upper()}]"
            out = pat.sub(_sub_pii, out)

    return out


def redact_payload(obj, *, redact_pii: bool = False) -> tuple[object, RedactionReport]:
    """Recursively redact secrets/PII from nested dicts, lists, and strings."""
    rep = RedactionReport()

    def walk(node):
        if isinstance(node, str):
            return redact_text(node, redact_pii=redact_pii, report=rep)
        if isinstance(node, dict):
            return {k: walk(v) for k, v in node.items()}
        if isinstance(node, list):
            return [walk(v) for v in node]
        if isinstance(node, tuple):
            return tuple(walk(v) for v in node)
        return node

    return walk(obj), rep
