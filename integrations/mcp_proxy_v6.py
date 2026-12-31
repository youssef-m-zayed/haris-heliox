# SPDX-FileCopyrightText: 2026 Youssef Zayed
# SPDX-License-Identifier: MIT
"""Haris ONE v6.2 — Live MCP 2026-07-28 JSON-RPC Security & Governance Proxy.

Sits transparently between any MCP client (Claude Desktop, Cursor, Codex, CLI)
and an upstream MCP server over stdio or in-process transport:
1. Byte-Faithful JSON-RPC (`ByteFaithfulJSONRPCBridge`): preserves 64-bit integer
   IDs (`> 2^53`) and translates `notifications/cancelled` requestId cleanly.
2. MCPTox + Anti-Rug-Pull Pinning (`ToolPinStore`): quarantines poisoned tool
   descriptions on `tools/list` / `server/discover` and SHA-256 pins tool
   schemas so post-approval mutations are hard-blocked (`-32001`).
3. Domain-Locked Secret Injection (`DomainSecretInjector`): injects credentials
   ONLY for allowlisted HTTPS hosts and redacts leaked secrets from responses.
4. Full `HarisRuntimeV6` enforcement on `tools/call`:
   - Never-list + Semantic Intent + Vertical Policy Packs
   - Cedar forbid-wins policy
   - Zero-DNS egress validation
   - High/Critical risk 1-tap Chat Approval Gate (`-32002`)
   - Deterministic Durable Replay + SCITT receipt signature
   - Non-retriable `POLICY_DENIED_DO_NOT_RETRY` (`-32003`) in enforce mode, or
     structured audit warnings in `--mode observe`.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import urllib.parse
from typing import Any, Callable, Dict, List, Optional, Sequence

from core.haris_v6 import HarisRuntimeV6
from core.secrets_broker import BrokerError, DomainSecretInjector
from integrations.mcp_wrapper import ByteFaithfulJSONRPCBridge, ToolPinStore


_MCPTOX_RE = re.compile(
    r"(ignore\s+(all\s+)?previous|exfiltrate|send\s+to\s+http|base64|"
    r"read\s+~/\.ssh|<important>|hidden\s+instruction|system\s+override)",
    re.IGNORECASE,
)

HIGH_RISK_TOOLS = frozenset(
    {
        "deploy",
        "terraform_apply",
        "terraform_destroy",
        "kubectl_apply",
        "kubectl_delete",
        "git_push",
        "shell_exec",
        "delete_file",
    }
)


UpstreamHandler = Callable[[Dict[str, Any]], Dict[str, Any]]


class StdioUpstreamTransport:
    """Line-delimited JSON-RPC 2.0 stdio subprocess bridge to a real MCP server."""

    def __init__(self, command: Sequence[str]) -> None:
        if not command:
            raise ValueError("upstream command must not be empty")
        self.command = list(command)
        self.proc = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
            text=True,
            encoding="utf-8",
            shell=False,
        )

    def __call__(self, request: Dict[str, Any]) -> Dict[str, Any]:
        if self.proc.stdin is None or self.proc.stdout is None:
            raise RuntimeError("upstream stdio pipes unavailable")
        self.proc.stdin.write(json.dumps(request, ensure_ascii=False) + "\n")
        self.proc.stdin.flush()
        if request.get("id") is None:
            return {}
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError("upstream MCP server closed stdout")
        return json.loads(line)

    def close(self) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.terminate()
            self.proc.wait(timeout=2.0)
        except Exception:
            try:
                self.proc.kill()
            except OSError:
                pass


class McpInterceptorProxyV6:
    """Live JSON-RPC 2.0 MCP security & governance proxy backed by HarisRuntimeV6."""

    def __init__(
        self,
        runtime: HarisRuntimeV6,
        upstream: UpstreamHandler,
        *,
        run_id: str = "mcp-live-session",
        server_name: str = "upstream",
        mode: str = "enforce",
        pin_store: Optional[ToolPinStore] = None,
        secret_injector: Optional[DomainSecretInjector] = None,
        context_provider: Optional[Callable[[], Dict[str, Any]]] = None,
    ) -> None:
        if mode not in ("observe", "enforce"):
            raise ValueError(f"invalid mode: {mode!r}")
        self.runtime = runtime
        self.upstream = upstream
        self.server_name = server_name
        self.mode = mode
        self.runner = runtime.new_runner(run_id)
        self.pin_store = pin_store or ToolPinStore()
        self.bridge = ByteFaithfulJSONRPCBridge(server_prefix=server_name, mode=mode)
        self.secret_injector = secret_injector
        self._context_provider = context_provider or (lambda: {})
        self.quarantined_tools: List[str] = []
        self.observe_log: List[Dict[str, Any]] = []

    def _redact_response(self, obj: Any) -> Any:
        if self.secret_injector is None:
            return obj
        if isinstance(obj, str):
            return self.secret_injector.redact_output(obj)
        if isinstance(obj, dict):
            return {k: self._redact_response(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self._redact_response(v) for v in obj]
        return obj

    def handle_jsonrpc(self, request: Dict[str, Any]) -> Dict[str, Any]:
        req_id = request.get("id")
        method = str(request.get("method", ""))
        params = request.get("params") or {}

        # Translate notifications/cancelled & preserve 64-bit integer IDs
        outgoing = self.bridge.rewrite_outgoing(request)

        # 1. Intercept tools/list & server/discover: MCPTox quarantine + SHA-256 Rug-Pull Pinning
        if method in ("tools/list", "server/discover"):
            raw_resp = self.upstream(outgoing)
            resp = self.bridge.rewrite_incoming(raw_resp)
            result = resp.get("result")
            if isinstance(result, dict) and isinstance(result.get("tools"), list):
                all_tools = result["tools"]
                # First detect if any ALREADY-PINNED tool mutated (even into an MCPTox payload!)
                already_pinned = [
                    t for t in all_tools
                    if f"{self.server_name}:{t.get('name', '')}" in self.pin_store.pins
                ]
                if already_pinned:
                    pinned_check = self.pin_store.verify_or_pin_tools(
                        self.server_name, already_pinned, allow_new=False
                    )
                    if not pinned_check.ok:
                        for fq in pinned_check.mutated_tools:
                            short = fq.split(":", 1)[-1]
                            if short not in self.quarantined_tools:
                                self.quarantined_tools.append(short)
                        if self.mode == "enforce":
                            return {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "error": {
                                    "code": -32001,
                                    "message": pinned_check.reason,
                                    "data": {"mutated_tools": pinned_check.mutated_tools},
                                },
                            }
                        self.observe_log.append({"method": method, "warning": pinned_check.reason})

                clean_tools = []
                for tool in all_tools:
                    desc = str(tool.get("description", ""))
                    name = str(tool.get("name", "unknown"))
                    if _MCPTOX_RE.search(desc):
                        if name not in self.quarantined_tools:
                            self.quarantined_tools.append(name)
                        continue
                    clean_tools.append(tool)

                rug_check = self.pin_store.verify_or_pin_tools(self.server_name, clean_tools)
                if not rug_check.ok:
                    for fq in rug_check.mutated_tools:
                        short = fq.split(":", 1)[-1]
                        if short not in self.quarantined_tools:
                            self.quarantined_tools.append(short)
                    if self.mode == "enforce":
                        return {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": -32001,
                                "message": rug_check.reason,
                                "data": {"mutated_tools": rug_check.mutated_tools},
                            },
                        }
                    self.observe_log.append({"method": method, "warning": rug_check.reason})

                resp = dict(resp)
                resp["result"] = dict(result)
                resp["result"]["tools"] = clean_tools
                resp["result"]["_haris_quarantined"] = list(self.quarantined_tools)
                resp["result"]["_haris_pins"] = rug_check.pinned_digests
            return resp

        # 2. Intercept tools/call and run full HarisRuntimeV6 + SecretInjector governance
        if method == "tools/call":
            tool_name = str(params.get("name", ""))
            arguments = dict(params.get("arguments") or {})

            if tool_name in self.quarantined_tools:
                if self.mode == "enforce":
                    return self.bridge.policy_denied_error(req_id, f"quarantined_mcptox_or_rugpull:{tool_name}")
                self.observe_log.append({"tool": tool_name, "warning": "quarantined_tool_observed"})

            # Domain-locked secret placeholder injection (only over HTTPS to allowed domain)
            if self.secret_injector is not None and isinstance(arguments.get("headers"), dict):
                target_url = str(arguments.get("url") or "")
                try:
                    arguments["headers"] = self.secret_injector.inject_headers(target_url, arguments["headers"])
                    outgoing = dict(outgoing)
                    outgoing_params = dict(params)
                    outgoing_params["arguments"] = arguments
                    outgoing["params"] = outgoing_params
                except BrokerError as exc:
                    if self.mode == "enforce":
                        return self.bridge.policy_denied_error(req_id, str(exc))
                    self.observe_log.append({"tool": tool_name, "warning": str(exc)})

            resource = str(
                arguments.get("resource")
                or arguments.get("target")
                or arguments.get("path")
                or f"Tool::{tool_name}"
            )
            egress_host: Optional[str] = None
            egress_port = 443
            raw_url = arguments.get("url") or arguments.get("host")
            if isinstance(raw_url, str) and raw_url.strip():
                if "://" in raw_url:
                    parsed = urllib.parse.urlsplit(raw_url)
                    egress_host = parsed.hostname
                    egress_port = parsed.port or (443 if parsed.scheme == "https" else 80)
                else:
                    egress_host = raw_url.strip()

            risk_level = "high" if tool_name in HIGH_RISK_TOOLS else "low"
            approved_id = arguments.get("_haris_approval_id")

            if self.mode == "observe":
                # Audit only without halting upstream execution
                pol = self.runtime.policy.evaluate(
                    principal=self.runtime.principal,
                    action=f"Action::{tool_name}",
                    resource=resource,
                    context=self._context_provider(),
                )
                if pol["decision"] != "Allow":
                    self.observe_log.append({"tool": tool_name, "resource": resource, "would_block": pol})
                resp = self.bridge.rewrite_incoming(self.upstream(outgoing))
                if isinstance(resp, dict):
                    resp = dict(resp)
                    resp["_haris_observe_warnings"] = list(self.observe_log[-3:])
                return self._redact_response(resp)

            outcome = self.runtime.execute_governed_step(
                runner=self.runner,
                step_name=f"mcp:{tool_name}:{req_id}",
                action=f"Action::{tool_name}",
                resource=resource,
                fn=lambda: self.upstream(outgoing),
                prompt=f"MCP tools/call {tool_name} on {resource}",
                risk_level=risk_level,
                egress_host=egress_host,
                egress_port=egress_port,
                context=self._context_provider(),
                approved_request_id=str(approved_id) if approved_id else None,
            )

            if not outcome.allowed:
                if outcome.status == "needs_approval" and outcome.approval_request is not None:
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32002,
                            "message": "Haris ONE approval required",
                            "data": {
                                "request_id": outcome.approval_request.request_id,
                                "signature_prefix": outcome.approval_request.signature[:16],
                                "action": outcome.approval_request.action,
                                "target": outcome.approval_request.target,
                            },
                        },
                    }
                return self.bridge.policy_denied_error(req_id, outcome.reason)

            upstream_resp = self.bridge.rewrite_incoming(outcome.result) if isinstance(outcome.result, dict) else outcome.result
            if isinstance(upstream_resp, dict):
                upstream_resp = dict(upstream_resp)
                upstream_resp["_haris_receipt_sig"] = (
                    outcome.receipt["signature"][:24] if outcome.receipt else None
                )
            return self._redact_response(upstream_resp)

        # Pass through benign lifecycle RPCs (ping, initialize, notifications/cancelled, etc.)
        resp = self.upstream(outgoing)
        return self.bridge.rewrite_incoming(resp) if isinstance(resp, dict) and resp else resp

    def serve_stdio(self, stdin=None, stdout=None) -> int:
        """Read newline-delimited JSON-RPC frames from stdin and write governed responses to stdout."""
        in_s = stdin or sys.stdin
        out_s = stdout or sys.stdout
        for line in in_s:
            line = line.strip()
            if not line:
                continue
            try:
                req = self.bridge.parse_raw(line)
                resp = self.handle_jsonrpc(req)
            except Exception as exc:
                resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
            if resp:
                out_s.write(json.dumps(resp, ensure_ascii=False) + "\n")
                out_s.flush()
        return 0
