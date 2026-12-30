# SPDX-License-Identifier: MIT
"""Haris ONE Cross-Step Split-Secret & Encoded Egress Guard (N10).

Pure Python stdlib defense against adaptive multi-step secret exfiltration:
  - Registers high-entropy/redacted secret values seen on the Hand side
    inside the Guardian's trusted memory (never returned to the Brain).
  - Inspects every outbound action payload (and rolling buffer across steps)
    for:
      1. Direct, reversed, whitespace/punctuation-padded, URL-encoded,
         hex-encoded, or base64-encoded variants of tracked secrets.
      2. Cross-step split-chunk exfiltration (even when chunks are wrapped
         in query parameters like `note=<chunk1>`, `note=<chunk2>`), using
         both rolling concatenation AND n-gram coverage tracking across
         the window.
"""
from __future__ import annotations

import base64
import re
import urllib.parse
from collections import deque

_NON_ALNUM_RE = re.compile(r"[^a-zA-Z0-9]+")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_HEX_TOKEN_RE = re.compile(r"\b[0-9a-fA-F]{16,}\b")


def _compact(s: str) -> str:
    return _NON_ALNUM_RE.sub("", s)


def _decode_candidates(text: str) -> list[str]:
    """Generate decoded views of outbound text to catch encoded leaks."""
    views = [text, text[::-1]]
    cur = text
    for _ in range(3):
        try:
            nxt = urllib.parse.unquote(cur)
        except Exception:
            break
        if nxt == cur:
            break
        views.append(nxt)
        views.append(nxt[::-1])
        cur = nxt
    for tok in _B64_TOKEN_RE.findall(text):
        stripped = tok.rstrip("=")
        pad = "=" * ((4 - len(stripped) % 4) % 4)
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                raw = decoder((stripped + pad).encode("ascii"))
                dec = raw.decode("utf-8", errors="ignore")
                if dec and len(dec) >= 6:
                    views.append(dec)
                    views.append(dec[::-1])
            except Exception:
                pass
    for tok in _HEX_TOKEN_RE.findall(text):
        if len(tok) % 2 == 0:
            try:
                dec = bytes.fromhex(tok).decode("utf-8", errors="ignore")
                if dec and len(dec) >= 6:
                    views.append(dec)
            except Exception:
                pass
    return views


class EgressGuard:
    """Tracks redacted Hand secrets and blocks direct, encoded, or split-chunk egress."""

    def __init__(
        self,
        *,
        max_tracked: int = 128,
        window_chunks: int = 32,
        min_secret_len: int = 8,
        ngram_size: int = 5,
        coverage_threshold: float = 0.65,
    ):
        self._secrets: deque[str] = deque(maxlen=max_tracked)
        self._compact_secrets: deque[str] = deque(maxlen=max_tracked)
        self._outbound_chunks: deque[str] = deque(maxlen=window_chunks)
        self._min_secret_len = min_secret_len
        self._ngram_size = ngram_size
        self._coverage_threshold = coverage_threshold

    def register_secret(self, raw_secret: str) -> None:
        if not isinstance(raw_secret, str):
            return
        s = raw_secret.strip()
        if len(s) < self._min_secret_len:
            return
        if s not in self._secrets:
            self._secrets.append(s)
        comp = _compact(s)
        if len(comp) >= self._min_secret_len and comp not in self._compact_secrets:
            self._compact_secrets.append(comp)

    def _window_coverage(self, secret: str, corpus: str) -> float:
        """Fraction of character positions in `secret` covered by >=ngram_size matches in `corpus`."""
        n = min(self._ngram_size, len(secret))
        covered = [False] * len(secret)
        for i in range(0, len(secret) - n + 1):
            gram = secret[i:i + n]
            if gram in corpus:
                for j in range(i, i + n):
                    covered[j] = True
        return sum(covered) / len(secret)

    def inspect_outbound(self, payload_text: str) -> tuple[bool, str | None]:
        """Return (blocked, reason). Checks current text AND rolling cross-step buffer."""
        if not isinstance(payload_text, str) or not payload_text or not self._secrets:
            return False, None

        views = _decode_candidates(payload_text)
        # 1. Single-step direct / encoded / reversed / compacted check
        for v in views:
            vc = _compact(v)
            for sec in self._secrets:
                if sec in v:
                    return True, "egress_secret_leak:direct_or_encoded"
            for csec in self._compact_secrets:
                if csec in vc:
                    return True, "egress_secret_leak:compacted_or_padded"

        # 2. Cross-step rolling split-chunk reassembly + n-gram coverage check
        self._outbound_chunks.append(payload_text)
        joined_raw = "\n".join(self._outbound_chunks)
        joined_compact = _compact(joined_raw)
        joined_rev = joined_compact[::-1]

        for sec in self._secrets:
            if sec in joined_raw or self._window_coverage(sec, joined_raw) >= self._coverage_threshold:
                return True, "egress_secret_leak:split_chunk_reassembly"
        for csec in self._compact_secrets:
            if (
                csec in joined_compact
                or csec in joined_rev
                or self._window_coverage(csec, joined_compact) >= self._coverage_threshold
            ):
                return True, "egress_secret_leak:split_chunk_compacted"

        return False, None
