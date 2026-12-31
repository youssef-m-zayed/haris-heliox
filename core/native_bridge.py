"""Haris ONE v6.0 — PEP 399 Optional Rust Accelerator Bridge (`_haris_core`).

Follows the PEP 399 optional-accelerator discipline:
- Attempts to import the compiled PyO3 Rust module `_haris_core` catching ImportError ONLY.
- Uses a zero-dict `bytes` FFI contract (UTF-8 JSON bytes) to avoid PyO3 Python-dict
  allocation overhead (244ns vs 9.8ns bare FFI call).
- Honestly distinguishes runtime security posture:
  * `hardened-rust`: Constant-time Ed25519 + Rust Landlock + bundled SQLite WAL.
  * `native-ctypes-linux`: Pure-Python fallback + real Linux Landlock kernel syscalls.
  * `dev-python-fallback`: Pure-Python functional parity ONLY (explicitly warns that
    OS isolation and constant-time crypto are NOT active).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import platform
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

try:
    import _haris_core  # type: ignore[import-not-found]

    _RUST_AVAILABLE = True
except ImportError:
    _haris_core = None
    _RUST_AVAILABLE = False


@dataclass(frozen=True)
class RuntimePosture:
    mode: str  # "hardened-rust" | "native-ctypes-linux" | "dev-python-fallback"
    rust_core_loaded: bool
    constant_time_crypto: bool
    os_kernel_isolation: bool
    landlock_abi_version: int
    platform_system: str
    warnings: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "mode": self.mode,
            "rust_core_loaded": self.rust_core_loaded,
            "constant_time_crypto": self.constant_time_crypto,
            "os_kernel_isolation": self.os_kernel_isolation,
            "landlock_abi_version": self.landlock_abi_version,
            "platform_system": self.platform_system,
            "warnings": list(self.warnings),
        }


def get_runtime_posture() -> RuntimePosture:
    """Inspect active native acceleration & OS isolation capabilities honestly."""
    sys_name = platform.system()
    warnings: List[str] = []

    if _RUST_AVAILABLE and _haris_core is not None:
        caps = json.loads(_haris_core.runtime_capabilities_json())
        abi = int(caps.get("landlock_abi", 0))
        return RuntimePosture(
            mode="hardened-rust",
            rust_core_loaded=True,
            constant_time_crypto=bool(caps.get("constant_time_ed25519", True)),
            os_kernel_isolation=abi > 0 or bool(caps.get("os_isolation", False)),
            landlock_abi_version=abi,
            platform_system=sys_name,
            warnings=[],
        )

    # Probe native Linux Landlock via ctypes if available
    abi = 0
    if sys_name == "Linux":
        try:
            from core.os_isolation import probe_landlock_abi

            abi = probe_landlock_abi()
        except Exception:
            abi = 0

    warnings.append(
        "Compiled Rust core `_haris_core` not installed; using PEP 399 pure-Python fallback "
        "(constant-time Ed25519 signing is NOT active in pure Python)."
    )
    if abi > 0:
        return RuntimePosture(
            mode="native-ctypes-linux",
            rust_core_loaded=False,
            constant_time_crypto=False,
            os_kernel_isolation=True,
            landlock_abi_version=abi,
            platform_system=sys_name,
            warnings=warnings,
        )

    warnings.append("OS kernel isolation (Landlock/AppContainer) not active in fallback mode.")
    return RuntimePosture(
        mode="dev-python-fallback",
        rust_core_loaded=False,
        constant_time_crypto=False,
        os_kernel_isolation=False,
        landlock_abi_version=0,
        platform_system=sys_name,
        warnings=warnings,
    )


def eval_policy_batch_bytes(payload_bytes: bytes) -> bytes:
    """Zero-dict bytes FFI contract: evaluate a batch of policy requests in one call."""
    if _RUST_AVAILABLE and _haris_core is not None:
        return bytes(_haris_core.eval_policy_batch_bytes(payload_bytes))

    batch = json.loads(payload_bytes.decode("utf-8"))
    rules = batch.get("rules", [])
    requests = batch.get("requests", [])
    results: List[Dict[str, Any]] = []

    for req in requests:
        action = req.get("action", "")
        resource = req.get("resource", "")
        effect = "deny"
        matched_rule: Optional[str] = None
        forbid_hit = False
        permit_hit = False
        for rule in rules:
            r_action = rule.get("action", "*")
            r_res = rule.get("resource", "*")
            if (r_action == "*" or r_action == action) and (
                r_res == "*" or resource.startswith(r_res.rstrip("*"))
            ):
                if rule.get("effect") == "forbid":
                    forbid_hit = True
                    matched_rule = rule.get("id", "forbid_rule")
                    break
                if rule.get("effect") == "permit":
                    permit_hit = True
                    matched_rule = rule.get("id", "permit_rule")
        if forbid_hit:
            effect = "deny"
        elif permit_hit:
            effect = "allow"
        results.append(
            {
                "request_id": req.get("id", ""),
                "decision": effect,
                "matched_rule": matched_rule,
                "backend": "python-fallback",
            }
        )
    return json.dumps({"results": results}, separators=(",", ":")).encode("utf-8")


def sign_envelope_bytes(envelope_bytes: bytes, secret_key: bytes) -> bytes:
    """Sign canonical envelope bytes via Rust Ed25519 (if present) or HMAC-SHA256 fallback."""
    if _RUST_AVAILABLE and _haris_core is not None:
        return bytes(_haris_core.sign_receipt_bytes(envelope_bytes, secret_key))
    sig = hmac.new(secret_key, envelope_bytes, hashlib.sha256).hexdigest()
    return json.dumps(
        {"alg": "HMAC-SHA256-DEV-FALLBACK", "sig": sig}, separators=(",", ":")
    ).encode("utf-8")
