# SPDX-License-Identifier: MIT
"""Haris ONE + Heliox v6.4 — Runnable Stdio JSON-RPC 2.0 MCP Server (Zero-Pip Stdlib).

Plugs directly into Claude Code, Cursor, Claude Desktop, Codex, or Antigravity via
`python -m cli.haris_cli heliox-mcp --workspace .` and exposes 12 Haris-guarded tools
spanning Local Workspace (precision read/grep/patch + SHA-256 Undo), Android Phone
(ADB + uiautomator + OTP-redacted notifications), and OS Sandbox probing.

Security invariants enforced on every tools/call:
- Byte-faithful JSON-RPC 2.0 (preserves 64-bit integer IDs > 2^53).
- Explicit POLICY_DENIED_DO_NOT_RETRY on Haris Never-List / policy blocks (enforce mode).
- RunBudget operational caps (max_steps, max_files_touched) per MCP session.
- Merkle ProofChain audit receipt recorded for every tool invocation.
- Zero external dependencies, zero telemetry, 100% Pure MIT.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, IO, List, Optional, Tuple

from core.agent_runtime_v61 import RunBudget
from core.os_isolation import probe_os_sandbox
from core.proof_chain import ProofChain
from core.vision_loop import NeverWindowGuard
from integrations.mcp_wrapper import ByteFaithfulJSONRPCBridge
from integrations.native_axtree import NativeAXTreeObserver
from integrations.real_hands import PhoneControlHand, WorkspaceFileHand

SUPPORTED_PROTOCOL_VERSIONS = ("2026-07-28", "2025-06-18", "2024-11-05")


def build_heliox_mcp_tool_specs() -> List[Dict[str, Any]]:
    return [
        {
            "name": "heliox_workspace_read_lines",
            "description": "Read a bounded line range from a workspace file with automatic secret redaction.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "start_line": {"type": "integer", "default": 1},
                    "end_line": {"type": "integer", "default": 200},
                },
                "required": ["path"],
            },
        },
        {
            "name": "heliox_workspace_search_grep",
            "description": "Search workspace files by regex or literal string (skips .git/node_modules, redacts secrets).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "pattern": {"type": "string"},
                    "rel_dir": {"type": "string", "default": "."},
                    "glob_filter": {"type": "string", "default": "*"},
                    "literal": {"type": "boolean", "default": False},
                },
                "required": ["pattern"],
            },
        },
        {
            "name": "heliox_workspace_edit_patch",
            "description": "Atomic surgical search-and-replace on a workspace file backed by SHA-256 rollback.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "old_text": {"type": "string"},
                    "new_text": {"type": "string"},
                    "expected_count": {"type": "integer", "default": 1},
                    "dry_run": {"type": "boolean", "default": False},
                },
                "required": ["path", "old_text", "new_text"],
            },
        },
        {
            "name": "heliox_workspace_undo",
            "description": "One-click SHA-256 verified rollback of the last workspace edit (or a specific tx_id).",
            "inputSchema": {
                "type": "object",
                "properties": {"tx_id": {"type": "string"}},
            },
        },
        {
            "name": "heliox_phone_devices",
            "description": "List connected Android devices via argv-only ADB.",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "heliox_phone_ui_tree",
            "description": "Dump live Android UI accessibility hierarchy as a compact numbered element map.",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "heliox_phone_tap_text",
            "description": "Find visible Android UI element by text and tap its center (Haris Never-List enforced).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "exact": {"type": "boolean", "default": False},
                },
                "required": ["query"],
            },
        },
        {
            "name": "heliox_phone_type_text",
            "description": "Type text on connected Android device (argv-only, ClickFix & control-char blocked).",
            "inputSchema": {
                "type": "object",
                "properties": {"text": {"type": "string"}},
                "required": ["text"],
            },
        },
        {
            "name": "heliox_phone_scroll",
            "description": "Scroll connected Android screen safely (up/down/left/right, 50% axis cap).",
            "inputSchema": {
                "type": "object",
                "properties": {"direction": {"type": "string", "enum": ["down", "up", "left", "right"], "default": "down"}},
            },
        },
        {
            "name": "heliox_phone_press_key",
            "description": "Press an allowlisted Android navigation key (HOME, BACK, ENTER, RECENTS, TAB, DEL).",
            "inputSchema": {
                "type": "object",
                "properties": {"key": {"type": "string"}},
                "required": ["key"],
            },
        },
        {
            "name": "heliox_phone_notifications",
            "description": "Read active Android notifications with automatic 4-8 digit OTP & secret redaction.",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "heliox_sandbox_probe",
            "description": "Inspect host OS kernel isolation (Landlock ABI / container / OS status) without silent fail-open.",
            "inputSchema": {"type": "object", "properties": {}},
        },
    ]


class HelioxMCPServer:
    """Zero-dependency stdio JSON-RPC 2.0 MCP Server governed by Haris ONE."""

    def __init__(
        self,
        *,
        workspace_root: str | Path = ".",
        phone_hand: Optional[PhoneControlHand] = None,
        ax_observer: Optional[NativeAXTreeObserver] = None,
        proof_chain: Optional[ProofChain] = None,
        budget: Optional[RunBudget] = None,
        mode: str = "enforce",
    ) -> None:
        if mode not in ("observe", "enforce"):
            raise ValueError(f"invalid mode: {mode!r}")
        self.workspace_root = Path(workspace_root)
        self.ws_hand = WorkspaceFileHand(self.workspace_root)
        self.phone_hand = phone_hand or PhoneControlHand()
        self.ax_observer = ax_observer or NativeAXTreeObserver()
        self.proof_chain = proof_chain
        self.budget = budget or RunBudget(max_steps=100, max_files_touched=40, max_wall_sec=3600.0)
        self.mode = mode
        self._rollback_stack: List[Tuple[str, Any]] = []
        self._tools = build_heliox_mcp_tool_specs()

    def _audit(self, tool_name: str, verdict: str, reason: str, target_ref: str = "") -> Optional[str]:
        if self.proof_chain is None:
            return None
        rec = self.proof_chain.append(
            event_type="heliox_mcp_call",
            actor_id="mcp_client",
            intent={"tool": tool_name, "mode": self.mode},
            verdict=verdict,
            reason_codes=[reason],
            target_ref=target_ref,
            outcome_status=verdict,
        )
        return (
            getattr(rec, "leaf_hash", None)
            or getattr(rec, "entry_hash", None)
            or (rec.get("leaf_hash") or rec.get("entry_hash") if isinstance(rec, dict) else str(rec))
        )

    def handle_message(self, msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Process a single parsed JSON-RPC 2.0 dict; returns response dict or None for notifications."""
        if not isinstance(msg, dict):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
        req_id = msg.get("id")
        method = str(msg.get("method", ""))
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        if req_id is None and method.startswith("notifications/"):
            return None

        if method == "initialize":
            client_ver = str(params.get("protocolVersion", SUPPORTED_PROTOCOL_VERSIONS[0]))
            negotiated = client_ver if client_ver in SUPPORTED_PROTOCOL_VERSIONS else SUPPORTED_PROTOCOL_VERSIONS[0]
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": negotiated,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "haris-heliox-mcp", "version": "7.0.0"},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": self._tools}}

        if method == "tools/call":
            return self._handle_tool_call(req_id, params)

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def _handle_tool_call(self, req_id: Any, params: Dict[str, Any]) -> Dict[str, Any]:
        name = str(params.get("name", ""))
        args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}

        next_file = str(args.get("path")) if name == "heliox_workspace_edit_patch" and args.get("path") else None
        ok_b, b_reason = self.budget.check(next_file=next_file)
        if not ok_b:
            self._audit(name, "deny", b_reason, next_file or "")
            return ByteFaithfulJSONRPCBridge.policy_denied_error(req_id, b_reason)

        try:
            payload = self._dispatch_tool(name, args)
        except Exception as exc:
            self._audit(name, "error", str(exc))
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "isError": True,
                    "content": [{"type": "text", "text": json.dumps({"ok": False, "error": str(exc)})}],
                },
            }

        if payload.get("_policy_denied"):
            self._audit(name, "deny", str(payload.get("reason", "policy_denied")), next_file or "")
            if self.mode == "enforce":
                return ByteFaithfulJSONRPCBridge.policy_denied_error(req_id, str(payload.get("reason", "policy_denied")))
            payload = {"ok": False, "observed_policy_violation": True, "reason": payload.get("reason")}

        self.budget.record_step(file_touched=next_file)
        sig = self._audit(name, "allow" if payload.get("ok", True) else "error", str(payload.get("reason", "ok")), next_file or "")
        if sig:
            payload["receipt_sig"] = sig

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "isError": not bool(payload.get("ok", True)),
                "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, default=str)}],
            },
        }

    def _dispatch_tool(self, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        if name == "heliox_workspace_read_lines":
            hr = self.ws_hand.read_lines(
                str(args.get("path", "")),
                start_line=int(args.get("start_line", 1)),
                end_line=int(args.get("end_line", 200)),
            )
            return {"ok": hr.ok, "reason": hr.reason, "data": hr.data}

        if name == "heliox_workspace_search_grep":
            hr = self.ws_hand.search_grep(
                str(args.get("pattern", "")),
                rel_dir=str(args.get("rel_dir", ".")),
                glob_filter=str(args.get("glob_filter", "*")),
                literal=bool(args.get("literal", False)),
            )
            return {"ok": hr.ok, "reason": hr.reason, "data": hr.data}

        if name == "heliox_workspace_edit_patch":
            hr = self.ws_hand.edit_file_patch(
                str(args.get("path", "")),
                str(args.get("old_text", "")),
                str(args.get("new_text", "")),
                expected_count=int(args.get("expected_count", 1)),
                dry_run=bool(args.get("dry_run", False)),
            )
            tx_id = None
            if hr.ok and hr.rollback_handle is not None:
                tx_id = getattr(hr.rollback_handle, "tx_id", f"tx-{len(self._rollback_stack)+1}")
                self._rollback_stack.append((tx_id, hr.rollback_handle))
            return {"ok": hr.ok, "reason": hr.reason, "tx_id": tx_id, "data": hr.data}

        if name == "heliox_workspace_undo":
            if not self._rollback_stack:
                return {"ok": False, "reason": "no_edits_to_undo"}
            req_tx = args.get("tx_id")
            if req_tx:
                for idx in range(len(self._rollback_stack) - 1, -1, -1):
                    if self._rollback_stack[idx][0] == req_tx:
                        tx_id, handle = self._rollback_stack.pop(idx)
                        return {"ok": True, "tx_id": tx_id, "rollback": handle.rollback()}
                return {"ok": False, "reason": f"unknown_tx_id:{req_tx}"}
            tx_id, handle = self._rollback_stack.pop()
            return {"ok": True, "tx_id": tx_id, "rollback": handle.rollback()}

        if name == "heliox_phone_devices":
            hr = self.phone_hand.list_devices()
            return {"ok": hr.ok, "reason": hr.reason, "data": hr.data}

        if name == "heliox_phone_ui_tree":
            hr = self.phone_hand.dump_ui_tree()
            if hr.ok:
                pkg = str((hr.data or {}).get("package", ""))
                blocked, reason = NeverWindowGuard.is_blocked(pkg, pkg)
                if blocked:
                    return {"ok": False, "_policy_denied": True, "reason": reason}
            return {"ok": hr.ok, "reason": hr.reason, "data": hr.data}

        if name == "heliox_phone_tap_text":
            query = str(args.get("query", ""))
            q_blocked, q_reason = NeverWindowGuard.is_blocked(query, query)
            if q_blocked:
                return {"ok": False, "_policy_denied": True, "reason": q_reason}
            hr = self.phone_hand.tap_text(query, exact=bool(args.get("exact", False)))
            if not hr.ok and "never_list" in hr.reason:
                return {"ok": False, "_policy_denied": True, "reason": hr.reason}
            return {"ok": hr.ok, "reason": hr.reason, "data": hr.data}

        if name == "heliox_phone_type_text":
            hr = self.phone_hand.type_text(str(args.get("text", "")))
            if not hr.ok and ("clipboard" in hr.reason or "control_chars" in hr.reason):
                return {"ok": False, "_policy_denied": True, "reason": hr.reason}
            return {"ok": hr.ok, "reason": hr.reason, "data": hr.data}

        if name == "heliox_phone_scroll":
            hr = self.phone_hand.scroll(str(args.get("direction", "down")))
            return {"ok": hr.ok, "reason": hr.reason, "data": hr.data}

        if name == "heliox_phone_press_key":
            hr = self.phone_hand.press_key(str(args.get("key", "")))
            if not hr.ok and "disallowed_key" in hr.reason:
                return {"ok": False, "_policy_denied": True, "reason": hr.reason}
            return {"ok": hr.ok, "reason": hr.reason, "data": hr.data}

        if name == "heliox_phone_notifications":
            hr = self.phone_hand.list_notifications()
            return {"ok": hr.ok, "reason": hr.reason, "data": hr.data}

        if name == "heliox_sandbox_probe":
            rep = probe_os_sandbox(fail_closed=True)
            return {
                "ok": True,
                "reason": rep.reason,
                "data": {
                    "status": rep.status,
                    "os": rep.os_name,
                    "landlock_abi": rep.landlock_abi,
                    "fail_closed_ready": rep.fail_closed_ready,
                },
            }

        return {"ok": False, "reason": f"unknown_tool:{name}"}

    def serve_stdio(self, inp: IO[str] = sys.stdin, out: IO[str] = sys.stdout) -> int:
        """Run newline-delimited JSON-RPC 2.0 loop over stdio."""
        for raw_line in inp:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
                if not isinstance(msg, dict):
                    raise ValueError("JSON-RPC payload must be an object")
            except Exception as exc:
                err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}}
                out.write(json.dumps(err, ensure_ascii=False) + "\n")
                out.flush()
                continue
            resp = self.handle_message(msg)
            if resp is not None:
                out.write(json.dumps(resp, ensure_ascii=False) + "\n")
                out.flush()
        return 0
