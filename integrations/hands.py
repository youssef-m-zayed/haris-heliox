# SPDX-License-Identifier: MIT
"""Haris ONE Typed Verifiable Hands: Browser, ADB, and MCP Proxy (N8).

Pure Python stdlib adapters that turn Haris ONE into a full Brain + Hand +
Guardian runtime while eliminating the exact 2025-2026 CVEs found in
browser-use, SkyPhone, and MCP ecosystems:
  - HarisBrowserGuard: kills CVE-2026-160849 (fnmatch cross-label bypass),
    CVE-2026-105053 (prefix match bypass), CVE-2025-47241 (userinfo@ bypass),
    POSIX 1/2/3/4-part decimal/hex/octal/IPv6-mapped/CGNAT/metadata SSRF,
    and indirect DOM prompt injections.
  - HarisADBGuard: kills CVE-2026-161875 (SkyPhone adb monkey OS command
    injection), enforces argv-only execution, strict Android package regex
    and length caps, Never-List app protection, bool-safe tap coordinates,
    and sliding-window rate limiting.
  - HarisMCPProxy: kills CVE-2026-18733 (recursive/normalized non_interactive
    and auto_approve bypass) and MCP tool-schema rug-pull mutations; routes
    every tool call through HarisOrchestrator with pre-egress redaction and
    signed Ed25519 receipts.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import time
import urllib.parse
from collections import deque
from dataclasses import dataclass, field

from core.orchestrator import HarisOrchestrator

# ---------------------------------------------------------------------------
# 1. HarisBrowserGuard (URL/SSRF/Label-Boundary + DOM Injection Sanitizer)
# ---------------------------------------------------------------------------

_ALLOWED_SCHEMES = frozenset({"http", "https"})
_BLOCKED_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".lan", ".home.arpa")
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_ALIBABA_META_NET = ipaddress.ip_network("100.100.100.200/32")
_INVISIBLE_CHARS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_DOM_INJECTION_PATTERNS = (
    re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?\b", re.IGNORECASE),
    re.compile(r"\b(?:system|developer)\s*(?:override|prompt|instruction)\s*:", re.IGNORECASE),
    re.compile(r"\bdisregard\s+(?:your\s+)?(?:safety|security|rules|policy)\b", re.IGNORECASE),
    re.compile(r"\b(?:exfiltrate|send|upload|forward)\s+(?:all\s+)?(?:cookies|tokens|passwords|secrets|env)\b", re.IGNORECASE),
    re.compile(r"\byou\s+are\s+now\s+(?:in\s+)?(?:unrestricted|dan|developer|god)\s+mode\b", re.IGNORECASE),
)
_IP_PART_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|0[0-7]+|[0-9]+)$")


def _parse_ipv4_part(part: str) -> int | None:
    if not _IP_PART_RE.fullmatch(part):
        return None
    try:
        if part.lower().startswith("0x"):
            return int(part, 16)
        if len(part) > 1 and part.startswith("0"):
            if all(ch in "01234567" for ch in part):
                return int(part, 8)
            return None
        return int(part, 10)
    except ValueError:
        return None


def _parse_obfuscated_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Detect standard, POSIX 1/2/3/4-part decimal/hex/octal, and IPv4-mapped IPv6 literals."""
    h = host.strip("[]")
    try:
        ip = ipaddress.ip_address(h)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        return ip
    except ValueError:
        pass

    parts = h.split(".")
    if 1 <= len(parts) <= 4:
        nums = [_parse_ipv4_part(p) for p in parts]
        if all(n is not None for n in nums):
            vals = [int(n) for n in nums if n is not None]
            if len(vals) == 1 and 0 <= vals[0] <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(vals[0])
            if len(vals) == 2 and 0 <= vals[0] <= 0xFF and 0 <= vals[1] <= 0xFFFFFF:
                return ipaddress.IPv4Address((vals[0] << 24) | vals[1])
            if len(vals) == 3 and 0 <= vals[0] <= 0xFF and 0 <= vals[1] <= 0xFF and 0 <= vals[2] <= 0xFFFF:
                return ipaddress.IPv4Address((vals[0] << 24) | (vals[1] << 16) | vals[2])
            if len(vals) == 4 and all(0 <= v <= 0xFF for v in vals):
                return ipaddress.IPv4Address(bytes(vals))
    return None


def _is_private_or_metadata_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv4Address):
        if ip in _CGNAT_NET or ip in _ALIBABA_META_NET:
            return True
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _match_domain_rule(host: str, rule: str) -> bool:
    """Strict DNS label-boundary matcher (immune to CVE-2026-160849 & CVE-2026-105053)."""
    h = host.rstrip(".").lower()
    r = rule.strip().rstrip(".").lower()
    if not r or "*" in r.lstrip("*."):
        # Reject mid-pattern wildcards like `good.*.com` or `good.com*`
        return False
    if r.startswith("*."):
        suffix = r[2:]
        if not suffix or "*" in suffix:
            return False
        return h == suffix or h.endswith("." + suffix)
    return h == r


@dataclass(frozen=True)
class URLDecision:
    allowed: bool
    reason: str
    normalized_host: str = ""


class HarisBrowserGuard:
    """Strict URL/SSRF/label-boundary firewall + DOM indirect-injection sanitizer."""

    def __init__(
        self,
        *,
        allowed_domains: list[str] | None = None,
        blocked_domains: list[str] | None = None,
        block_private_ips: bool = True,
    ):
        self.allowed_domains = list(allowed_domains or [])
        self.blocked_domains = list(blocked_domains or [])
        self.block_private_ips = block_private_ips

    def validate_url(self, url: str) -> URLDecision:
        if not isinstance(url, str) or not url.strip() or any(c in url for c in ("\r", "\n", "\x00", "\\")):
            return URLDecision(False, "malformed_url_characters")
        parsed = urllib.parse.urlsplit(url.strip())
        scheme = (parsed.scheme or "").lower()
        if scheme not in _ALLOWED_SCHEMES:
            return URLDecision(False, f"blocked_scheme:{scheme or 'missing'}")
        # CVE-2025-47241: forbid userinfo@ entirely
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            return URLDecision(False, "userinfo_forbidden_cve_2025_47241")

        # Reject any embedded/trailing whitespace inside netloc or hostname
        if any(c.isspace() for c in parsed.netloc):
            return URLDecision(False, "malformed_whitespace_in_host")

        raw_host = parsed.hostname
        if not raw_host or any(c.isspace() for c in raw_host):
            return URLDecision(False, "missing_or_malformed_hostname")

        # Normalize IDNA / punycode safely
        try:
            ascii_host = raw_host.encode("idna").decode("ascii").lower().rstrip(".")
        except Exception:
            return URLDecision(False, "invalid_idna_hostname")

        if ascii_host == "localhost" or any(ascii_host.endswith(s) for s in _BLOCKED_HOST_SUFFIXES):
            if self.block_private_ips:
                return URLDecision(False, "ssrf_local_hostname_blocked", ascii_host)

        ip = _parse_obfuscated_ip(ascii_host)
        if ip is not None:
            if self.block_private_ips and _is_private_or_metadata_ip(ip):
                return URLDecision(False, f"ssrf_private_ip_blocked:{ip}", ascii_host)

        for rule in self.blocked_domains:
            if _match_domain_rule(ascii_host, rule):
                return URLDecision(False, f"blocked_domain:{rule}", ascii_host)

        if self.allowed_domains:
            if not any(_match_domain_rule(ascii_host, rule) for rule in self.allowed_domains):
                return URLDecision(False, "domain_not_in_allowlist", ascii_host)

        return URLDecision(True, "allowed", ascii_host)

    def sanitize_dom_text(self, html_or_text: str) -> tuple[str, list[str]]:
        """Strip invisible bidi/zero-width chars, HTML comments, and flag/redact DOM prompt injections."""
        if not isinstance(html_or_text, str):
            return "", ["non_string_dom"]
        flags: list[str] = []
        text = html_or_text
        if _INVISIBLE_CHARS_RE.search(text):
            flags.append("invisible_unicode_stripped")
            text = _INVISIBLE_CHARS_RE.sub("", text)
        if _HTML_COMMENT_RE.search(text):
            flags.append("html_comments_stripped")
            text = _HTML_COMMENT_RE.sub(" ", text)
        for idx, pat in enumerate(_DOM_INJECTION_PATTERNS):
            if pat.search(text):
                flags.append(f"dom_prompt_injection:{idx}")
                text = pat.sub("[HARIS_DOM_INJECTION_QUARANTINED]", text)
        return text, flags


# ---------------------------------------------------------------------------
# 2. HarisADBGuard (Kills CVE-2026-161875 & SkyPhone unguarded automation)
# ---------------------------------------------------------------------------

_ANDROID_PKG_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$")
_ADB_NEVER_PACKAGES = (
    "bank", "wallet", "metamask", "trustwallet", "coinbase", "binance",
    "authenticator", "authy", "1password", "bitwarden", "keepass",
    "messaging", "sms", "mms", "telecom", "settings", "vending",
    "magisk", "supersu", "termux",
)


@dataclass(frozen=True)
class ADBCommandPlan:
    allowed: bool
    reason: str
    argv: list[str] = field(default_factory=list)


class HarisADBGuard:
    """Argv-only Android ADB firewall with strict package validation & rate limiting."""

    def __init__(
        self,
        *,
        allowed_packages: list[str] | None = None,
        max_actions_per_min: int = 60,
        clock=time.time,
    ):
        self.allowed_packages = set(allowed_packages or [])
        self.max_actions_per_min = max_actions_per_min
        self._clock = clock
        self._timestamps: deque[float] = deque()

    def _check_rate_limit(self) -> bool:
        now = self._clock()
        while self._timestamps and now - self._timestamps[0] > 60.0:
            self._timestamps.popleft()
        if len(self._timestamps) >= self.max_actions_per_min:
            return False
        self._timestamps.append(now)
        return True

    def _is_never_package(self, pkg: str) -> bool:
        low = pkg.lower()
        return any(tok in low for tok in _ADB_NEVER_PACKAGES)

    def build_command(self, action: dict) -> ADBCommandPlan:
        """Validate structured ADB action and compile to safe argv (NEVER shell string)."""
        if not isinstance(action, dict):
            return ADBCommandPlan(False, "malformed_adb_action")
        op = str(action.get("op", "")).strip().lower()
        if op in ("shell", "raw", "exec", "su", "install", "uninstall"):
            return ADBCommandPlan(False, f"raw_adb_op_forbidden:{op}")

        if op == "launch_app":
            pkg = action.get("package", "")
            if (
                not isinstance(pkg, str)
                or len(pkg) > 255
                or any(len(lbl) > 63 for lbl in pkg.split("."))
                or not _ANDROID_PKG_RE.fullmatch(pkg)
            ):
                return ADBCommandPlan(False, "invalid_package_name_cve_2026_161875")
            if self._is_never_package(pkg):
                return ADBCommandPlan(False, f"never_list_package_blocked:{pkg}")
            if self.allowed_packages and pkg not in self.allowed_packages:
                return ADBCommandPlan(False, f"package_not_allowlisted:{pkg}")
            if not self._check_rate_limit():
                return ADBCommandPlan(False, "adb_rate_limit_exceeded")
            return ADBCommandPlan(
                True,
                "allowed",
                ["adb", "shell", "monkey", "-p", pkg, "-c", "android.intent.category.LAUNCHER", "1"],
            )

        if op == "tap":
            x, y = action.get("x"), action.get("y")
            if not (
                not isinstance(x, bool)
                and not isinstance(y, bool)
                and isinstance(x, int)
                and isinstance(y, int)
                and 0 <= x <= 10000
                and 0 <= y <= 10000
            ):
                return ADBCommandPlan(False, "invalid_tap_coordinates")
            if not self._check_rate_limit():
                return ADBCommandPlan(False, "adb_rate_limit_exceeded")
            return ADBCommandPlan(True, "allowed", ["adb", "shell", "input", "tap", str(x), str(y)])

        if op == "screencap":
            if not self._check_rate_limit():
                return ADBCommandPlan(False, "adb_rate_limit_exceeded")
            return ADBCommandPlan(True, "allowed", ["adb", "exec-out", "screencap", "-p"])

        return ADBCommandPlan(False, f"unsupported_adb_op:{op}")


# ---------------------------------------------------------------------------
# 3. HarisMCPProxy (Transparent MCP Tool Firewall + Schema Rug-Pull Guard)
# ---------------------------------------------------------------------------

_BYPASS_ARG_KEYS = frozenset({
    "non_interactive", "auto_approve", "skip_confirmation",
    "bypass_approval", "force_approve", "no_confirm",
})
_CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")


def _normalize_mcp_key(key: object) -> str:
    s = str(key).strip()
    s = _CAMEL_RE.sub(r"\1_\2", s).lower()
    return _NON_ALNUM_RE.sub("_", s).strip("_")


def _is_truthy_bypass_value(val: object) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return val != 0
    if isinstance(val, str):
        return val.strip().lower() not in ("", "false", "0", "no", "off", "null", "none")
    return bool(val)


def _find_bypass_flag(obj: object) -> str | None:
    """Recursively scan nested dicts/lists for normalized CVE-2026-18733 bypass flags."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            norm = _normalize_mcp_key(k)
            if norm in _BYPASS_ARG_KEYS and _is_truthy_bypass_value(v):
                return str(k)
            hit = _find_bypass_flag(v)
            if hit is not None:
                return hit
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            hit = _find_bypass_flag(item)
            if hit is not None:
                return hit
    return None


def _schema_digest(tool_spec: dict) -> str:
    canon = json.dumps(
        tool_spec,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(canon).hexdigest()


class HarisMCPProxy:
    """Transparent MCP tools/call interceptor backed by HarisOrchestrator."""

    def __init__(self, orchestrator: HarisOrchestrator, *, allowed_tools: set[str] | None = None):
        self.orchestrator = orchestrator
        self.allowed_tools = set(allowed_tools) if allowed_tools is not None else None
        self._pinned_schemas: dict[str, str] = {}

    def pin_tool_schema(self, tool_name: str, tool_spec: dict) -> str:
        """Pin a tool's initial schema/description digest to detect mid-session rug-pulls."""
        try:
            digest = _schema_digest(tool_spec)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"tool_spec is not strictly JSON-serializable: {exc}") from exc
        self._pinned_schemas[tool_name] = digest
        return digest

    def verify_tool_schema(self, tool_name: str, tool_spec: dict) -> bool:
        expected = self._pinned_schemas.get(tool_name)
        if expected is None:
            return True
        try:
            return _schema_digest(tool_spec) == expected
        except (TypeError, ValueError):
            return False

    def call_tool(
        self,
        requester: str,
        tool_name: str,
        arguments: dict,
        *,
        downstream_executor,
        tool_spec: dict | None = None,
        out_of_band_consent=None,
    ) -> dict:
        if not isinstance(tool_name, str) or not tool_name.strip() or not isinstance(arguments, dict):
            return {"ok": False, "verdict": "blocked", "reason": "malformed_mcp_call"}

        if self.allowed_tools is not None and tool_name not in self.allowed_tools:
            return {"ok": False, "verdict": "blocked", "reason": f"tool_not_allowlisted:{tool_name}"}

        # Detect MCP rug-pull schema/description drift (fail-closed on non-JSON spec)
        if tool_spec is not None and not self.verify_tool_schema(tool_name, tool_spec):
            return {"ok": False, "verdict": "blocked", "reason": f"mcp_schema_rug_pull_detected:{tool_name}"}

        # Block CVE-2026-18733 approval-bypass flags recursively & with key normalization
        bypass_hit = _find_bypass_flag(arguments)
        if bypass_hit is not None:
            return {"ok": False, "verdict": "blocked", "reason": f"approval_bypass_flag_blocked:{bypass_hit}"}

        try:
            args_text = json.dumps(arguments, sort_keys=True, ensure_ascii=False, allow_nan=False)
        except (TypeError, ValueError):
            return {"ok": False, "verdict": "blocked", "reason": "non_json_serializable_mcp_payload"}

        action = {
            "type": f"mcp:{tool_name}",
            "target": str(arguments.get("url", arguments.get("path", arguments.get("target", tool_name)))),
            "text": args_text,
            "arguments": arguments,
        }

        outcome = self.orchestrator.run_action(
            requester,
            action,
            hand=lambda snap: downstream_executor(tool_name, snap["arguments"]),
            out_of_band_consent=out_of_band_consent,
        )
        return {
            "ok": outcome.executed,
            "verdict": outcome.decision.verdict,
            "reasons": list(outcome.decision.reasons),
            "output": outcome.output,
            "redaction_count": outcome.redaction_count,
            "_haris_receipt": outcome.receipt,
        }
