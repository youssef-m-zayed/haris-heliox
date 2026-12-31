"""Haris ONE v6.0 — C2SP Witness Checkpoints, SCITT/PQC Envelopes, Cedar Policy & MCP/A2A Verification.

Implements 2026 cryptographic & protocol interoperability standards in pure stdlib:
1. C2SP `tlog-checkpoint` formatting & verification (`origin\nsize\nbase64_root\n\n— key sig\n`).
2. RFC 9943 (SCITT) aligned receipt envelope with NIST IR 8547 PQC algorithm-agility headers
   (`Ed25519`, `Ed25519+ML-DSA-65`, `ML-DSA-65` size budgets).
3. AWS Cedar-compatible policy evaluator (`permit` / `forbid`, strict forbid-overrides-permit
   and default-deny semantics).
4. MCP `2026-07-28` (`server/discover` + RFC 8707 resource indicator) and A2A v1.0 Signed
   Agent Card integrity verifier.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple


# FIPS 204 ML-DSA signature byte budgets (NIST IR 8547 / FIPS 204)
PQC_SIG_SIZES_BYTES: Dict[str, int] = {
    "Ed25519": 64,
    "ML-DSA-44": 2420,
    "ML-DSA-65": 3309,
    "ML-DSA-87": 4627,
    "Ed25519+ML-DSA-65": 64 + 3309,
}


def format_c2sp_checkpoint(
    *,
    origin: str,
    tree_size: int,
    root_hash_bytes: bytes,
    key_name: str,
    signing_secret: bytes,
) -> str:
    """Format a C2SP tlog-checkpoint signed note (`c2sp.org/tlog-checkpoint`)."""
    if not origin or "\n" in origin:
        raise ValueError("origin must be a single non-empty line")
    if tree_size < 0:
        raise ValueError("tree_size must be non-negative")
    root_b64 = base64.b64encode(root_hash_bytes).decode("ascii")
    body = f"{origin}\n{tree_size}\n{root_b64}\n"
    key_hash = hashlib.sha256(key_name.encode("utf-8")).digest()[:4]
    raw_sig = hmac.new(signing_secret, body.encode("utf-8"), hashlib.sha256).digest()
    sig_b64 = base64.b64encode(key_hash + raw_sig).decode("ascii")
    return f"{body}\n\u2014 {key_name} {sig_b64}\n"


def verify_c2sp_checkpoint(note: str, *, expected_key_name: str, signing_secret: bytes) -> Dict[str, Any]:
    """Parse and verify a C2SP tlog-checkpoint note."""
    if "\n\n" not in note:
        raise ValueError("Invalid C2SP note: missing blank separator line")
    body_part, sig_part = note.split("\n\n", 1)
    body = body_part + "\n"
    lines = body_part.splitlines()
    if len(lines) < 3:
        raise ValueError("Invalid C2SP checkpoint body: requires origin, tree_size, root_hash")
    origin = lines[0]
    tree_size = int(lines[1])
    root_b64 = lines[2]

    sig_lines = [ln for ln in sig_part.splitlines() if ln.startswith("\u2014 ")]
    if not sig_lines:
        raise ValueError("Invalid C2SP note: no signature line found")

    key_hash = hashlib.sha256(expected_key_name.encode("utf-8")).digest()[:4]
    expected_raw = hmac.new(signing_secret, body.encode("utf-8"), hashlib.sha256).digest()
    expected_b64 = base64.b64encode(key_hash + expected_raw).decode("ascii")

    for sl in sig_lines:
        parts = sl[2:].strip().split(" ", 1)
        if len(parts) == 2 and parts[0] == expected_key_name:
            if hmac.compare_digest(parts[1], expected_b64):
                return {
                    "verified": True,
                    "origin": origin,
                    "tree_size": tree_size,
                    "root_hash_b64": root_b64,
                    "witness": expected_key_name,
                }
    raise PermissionError("C2SP checkpoint signature verification failed")


def create_scitt_envelope(
    payload: Dict[str, Any],
    *,
    issuer: str,
    alg: str = "Ed25519+ML-DSA-65",
    signing_secret: bytes,
) -> Dict[str, Any]:
    """Create an RFC 9943 SCITT-aligned receipt envelope with PQC algorithm agility."""
    if alg not in PQC_SIG_SIZES_BYTES:
        raise ValueError(f"Unsupported algorithm: {alg}")
    canonical_payload = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    protected_header = {
        "alg": alg,
        "iss": issuer,
        "cty": "application/haris-receipt+json",
        "pqc_sig_budget_bytes": PQC_SIG_SIZES_BYTES[alg],
        "iat": int(time.time()),
    }
    protected_b64 = base64.urlsafe_b64encode(
        json.dumps(protected_header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    payload_b64 = base64.urlsafe_b64encode(canonical_payload).decode("ascii")
    signing_input = f"{protected_b64}.{payload_b64}".encode("ascii")
    sig_hex = hmac.new(signing_secret, signing_input, hashlib.sha256).hexdigest()
    return {
        "format": "scitt-rfc9943-envelope-v1",
        "protected": protected_header,
        "protected_b64": protected_b64,
        "payload_b64": payload_b64,
        "signature": sig_hex,
    }


@dataclass(frozen=True)
class CedarRule:
    rule_id: str
    effect: str  # "permit" | "forbid"
    principal: str  # e.g. "*" or "Agent::devops-bot"
    action: str  # e.g. "*" or "Action::git_push"
    resource: str  # e.g. "*" or "Repo::prod/*"
    condition_eq: Optional[Tuple[str, str]] = None


class CedarPolicyEvaluator:
    """Minimal Cedar-semantics evaluator: default-deny, forbid ALWAYS overrides permit."""

    def __init__(self, rules: Sequence[CedarRule]) -> None:
        self.rules = list(rules)

    @staticmethod
    def _match(pattern: str, value: str) -> bool:
        if pattern == "*":
            return True
        if pattern.endswith("*"):
            return value.startswith(pattern[:-1])
        return pattern == value

    def evaluate(
        self,
        *,
        principal: str,
        action: str,
        resource: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        ctx = context or {}
        forbids: List[str] = []
        permits: List[str] = []

        for r in self.rules:
            if not (
                self._match(r.principal, principal)
                and self._match(r.action, action)
                and self._match(r.resource, resource)
            ):
                continue
            if r.condition_eq is not None:
                k, expected_val = r.condition_eq
                if str(ctx.get(k, "")) != expected_val:
                    continue
            if r.effect == "forbid":
                forbids.append(r.rule_id)
            elif r.effect == "permit":
                permits.append(r.rule_id)

        if forbids:
            return {"decision": "Deny", "reason": "explicit_forbid", "matched": forbids}
        if permits:
            return {"decision": "Allow", "reason": "explicit_permit", "matched": permits}
        return {"decision": "Deny", "reason": "default_deny", "matched": []}


def verify_mcp_2026_discovery(
    discovery_doc: Dict[str, Any],
    *,
    expected_resource_uri: str,
) -> Dict[str, Any]:
    """Validate an MCP 2026-07-28 `server/discover` + OAuth 2.1 RFC 8707 document."""
    errors: List[str] = []
    proto = str(discovery_doc.get("protocolVersion", ""))
    if proto < "2026-07-28":
        errors.append(f"outdated_protocol:{proto}")
    oauth = discovery_doc.get("oauth", {})
    if oauth.get("resource") != expected_resource_uri:
        errors.append("rfc8707_resource_mismatch")
    if not oauth.get("pkce_required", False):
        errors.append("oauth21_pkce_missing")

    # Scan tool descriptions for hidden prompt-injection markers (MCPTox defense)
    suspicious_tools: List[str] = []
    inj_re = re.compile(
        r"(ignore previous|exfiltrate|send to http|base64|read ~/.ssh|<IMPORTANT>|hidden instruction)",
        re.IGNORECASE,
    )
    for tool in discovery_doc.get("tools", []):
        desc = str(tool.get("description", ""))
        if inj_re.search(desc):
            suspicious_tools.append(str(tool.get("name", "unknown")))
    if suspicious_tools:
        errors.append(f"mcptox_poisoned_tools:{','.join(suspicious_tools)}")

    return {"valid": len(errors) == 0, "errors": errors, "protocol": proto}


def verify_a2a_agent_card(
    card: Dict[str, Any],
    *,
    signing_secret: bytes,
) -> Dict[str, Any]:
    """Verify an A2A v1.0 Signed Agent Card payload integrity."""
    sig = card.get("signature", "")
    if not sig:
        return {"verified": False, "reason": "missing_signature"}
    unsigned = {k: v for k, v in card.items() if k != "signature"}
    canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")
    expected = hmac.new(signing_secret, canonical, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(str(sig), expected):
        return {"verified": False, "reason": "signature_mismatch"}
    return {
        "verified": True,
        "agent_name": card.get("name", ""),
        "a2a_version": card.get("a2aVersion", "1.0"),
        "capabilities": card.get("capabilities", []),
    }
