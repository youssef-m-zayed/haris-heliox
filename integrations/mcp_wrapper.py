# SPDX-License-Identifier: MIT
"""Haris ONE v6.1 — Zero-Config MCP Wrapper, Anti-Rug-Pull Pinning & Byte-Faithful JSON-RPC Bridge.

Directly resolves top 2025-2026 MCP proxy production failures:
- stacklok/toolhive#7519: preserves 64-bit JSON-RPC integer IDs without float64 loss.
- stacklok/toolhive#7480: translates notifications/cancelled requestId across client/upstream.
- sandbox-runtime#273: emits explicit POLICY_DENIED_DO_NOT_RETRY so LLMs stop probing bypasses.
- Invariant Labs / ClawHub rug pulls: SHA-256 pins MCP tools/list schemas and hard-blocks mutations.
- Zero-config DX: wraps existing ~/.cursor/mcp.json or Claude/Codex configs in one command
  with --mode observe (dry-run) or --mode enforce.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_SECRET_ENV_RE = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|PAT|CREDENTIAL)", re.IGNORECASE)
_HAZARD_CMD_RE = re.compile(r"(curl\s+.*\|\s*(sh|bash)|wget\s+.*\|\s*(sh|bash)|0\.0\.0\.0)", re.IGNORECASE)


def canonical_digest(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass
class RugPullCheck:
    ok: bool
    reason: str
    mutated_tools: List[str] = field(default_factory=list)
    pinned_digests: Dict[str, str] = field(default_factory=dict)


class ToolPinStore:
    """SHA-256 tool-manifest pin store blocking MCP rug pulls after initial approval."""

    def __init__(self, initial_pins: Optional[Dict[str, str]] = None) -> None:
        self._pins: Dict[str, str] = dict(initial_pins or {})

    @property
    def pins(self) -> Dict[str, str]:
        return dict(self._pins)

    def verify_or_pin_tools(self, server_name: str, tools: List[Dict[str, Any]], *, allow_new: bool = True) -> RugPullCheck:
        mutated: List[str] = []
        current: Dict[str, str] = {}
        for tool in tools:
            tname = str(tool.get("name", ""))
            if not tname:
                continue
            key = f"{server_name}:{tname}"
            digest = canonical_digest({
                "name": tname,
                "description": tool.get("description", ""),
                "inputSchema": tool.get("inputSchema", {}),
            })
            current[key] = digest
            pinned = self._pins.get(key)
            if pinned is None:
                if allow_new:
                    self._pins[key] = digest
                else:
                    mutated.append(key)
            elif pinned != digest:
                mutated.append(key)

        if mutated:
            return RugPullCheck(
                ok=False,
                reason=f"MCP_RUG_PULL_DETECTED: tool definition mutated post-approval for {mutated}",
                mutated_tools=mutated,
                pinned_digests=current,
            )
        return RugPullCheck(ok=True, reason="pinned_ok", mutated_tools=[], pinned_digests=current)


class ByteFaithfulJSONRPCBridge:
    """Preserves exact JSON-RPC 64-bit int IDs and translates notifications/cancelled."""

    def __init__(self, *, server_prefix: str = "srv", mode: str = "enforce") -> None:
        if mode not in ("observe", "enforce"):
            raise ValueError(f"invalid mode: {mode!r}")
        self.server_prefix = server_prefix
        self.mode = mode
        self._client_to_upstream: Dict[Tuple[str, Any], Any] = {}
        self._upstream_to_client: Dict[Tuple[str, Any], Any] = {}
        self._seq = 0

    def parse_raw(self, raw_json: str) -> Dict[str, Any]:
        # Python's json.loads preserves arbitrary-precision integers (no float64 coercion).
        msg = json.loads(raw_json)
        if not isinstance(msg, dict):
            raise ValueError("JSON-RPC message must be a JSON object")
        return msg

    def rewrite_outgoing(self, msg: Dict[str, Any]) -> Dict[str, Any]:
        out = dict(msg)
        # Case 1: Request with an id -> allocate deterministic composite tracking while keeping exact int/str fidelity
        if "id" in out and out["id"] is not None and "method" in out:
            cid = out["id"]
            ckey = (type(cid).__name__, cid)
            if isinstance(cid, int) and not isinstance(cid, bool):
                # Keep integer type intact (e.g., > 2^53 stays exact int)
                uid: Any = cid
            else:
                self._seq += 1
                uid = f"{self.server_prefix}:{self._seq}:{cid}"
            self._client_to_upstream[ckey] = uid
            self._upstream_to_client[(type(uid).__name__, uid)] = cid
            out["id"] = uid
            return out

        # Case 2: notifications/cancelled -> rewrite params.requestId to match upstream ID!
        if out.get("method") == "notifications/cancelled" and isinstance(out.get("params"), dict):
            params = dict(out["params"])
            if "requestId" in params:
                rid = params["requestId"]
                mapped = self._client_to_upstream.get((type(rid).__name__, rid), rid)
                params["requestId"] = mapped
                out["params"] = params
        return out

    def rewrite_incoming(self, msg: Dict[str, Any]) -> Dict[str, Any]:
        out = dict(msg)
        if "id" in out and out["id"] is not None:
            uid = out["id"]
            ukey = (type(uid).__name__, uid)
            if ukey in self._upstream_to_client:
                out["id"] = self._upstream_to_client.pop(ukey)
        return out

    @staticmethod
    def policy_denied_error(req_id: Any, reason: str) -> Dict[str, Any]:
        """Explicit non-retriable denial message preventing LLM bypass probing."""
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": -32003,
                "message": f"POLICY_DENIED_DO_NOT_RETRY: {reason}. Do not attempt --no-proxy, alternate hosts, or workarounds.",
                "data": {"policy_denied": True, "retryable": False, "reason": reason},
            },
        }


def wrap_mcp_config(
    mcp_json_path: str | Path,
    *,
    mode: str = "observe",
    out_path: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Zero-config wrapper for Cursor / Claude Desktop / Claude Code mcp.json files."""
    if mode not in ("observe", "enforce"):
        raise ValueError(f"mode must be 'observe' or 'enforce', got {mode!r}")

    src = Path(mcp_json_path)
    data = json.loads(src.read_text(encoding="utf-8"))
    servers = data.get("mcpServers")
    if not isinstance(servers, dict):
        raise ValueError("mcp.json must contain a top-level 'mcpServers' object")

    wrapped_servers: Dict[str, Any] = {}
    findings: List[Dict[str, Any]] = []
    pins: Dict[str, str] = {}

    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        cmd = str(cfg.get("command", ""))
        args = [str(a) for a in (cfg.get("args") or [])]
        url = str(cfg.get("url", ""))
        env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}

        full_cmd = " ".join([cmd] + args + ([url] if url else []))
        if _HAZARD_CMD_RE.search(full_cmd):
            findings.append({"server": name, "severity": "high", "issue": "shell_pipe_or_wildcard_bind_detected"})
        if cmd in ("npx", "uvx") and any(a == "-y" for a in args) and not any("@" in a and not a.startswith("@") for a in args):
            findings.append({"server": name, "severity": "medium", "issue": "unpinned_ephemeral_package_runner"})

        sanitized_env: Dict[str, str] = {}
        for ek, ev in env.items():
            ev_s = str(ev)
            if _SECRET_ENV_RE.search(ek) and ev_s and not ev_s.startswith("{{HARIS_SECRET:"):
                findings.append({"server": name, "severity": "medium", "issue": f"plaintext_secret_in_env:{ek}"})
                sanitized_env[ek] = f"{{{{HARIS_SECRET:{ek}}}}}"
            else:
                sanitized_env[ek] = ev_s

        pin_hash = canonical_digest({"command": cmd, "args": args, "url": url})
        pins[name] = pin_hash

        if cmd:
            wrapped_entry: Dict[str, Any] = {
                "command": "haris",
                "args": ["mcp-proxy", "--mode", mode, "--server", name, "--pin", pin_hash, "--", cmd, *args],
            }
            if sanitized_env:
                wrapped_entry["env"] = sanitized_env
            wrapped_servers[name] = wrapped_entry
        else:
            wrapped_servers[name] = dict(cfg)
            wrapped_servers[name]["_haris_mode"] = mode
            wrapped_servers[name]["_haris_pin"] = pin_hash

    wrapped_doc = {
        "mcpServers": wrapped_servers,
        "_haris_wrap": {
            "version": "6.1.0",
            "mode": mode,
            "pinned_servers": pins,
            "findings_count": len(findings),
        },
    }

    if out_path is not None:
        out_p = Path(out_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(wrapped_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    return {
        "ok": True,
        "mode": mode,
        "servers_wrapped": len(wrapped_servers),
        "findings": findings,
        "pins": pins,
        "wrapped": wrapped_doc,
    }
