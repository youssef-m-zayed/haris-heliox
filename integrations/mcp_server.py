# SPDX-License-Identifier: MIT
"""Haris ONE MCP server — decide / approve / audit / schema over stdio.

Any MCP client (agent host) asks Haris before acting; see MCP-SPEC.md.

    {"jsonrpc":"2.0","id":1,"method":"initialize","params":{...}}
    {"jsonrpc":"2.0","id":2,"method":"tools/list"}
    {"jsonrpc":"2.0","id":3,"method":"tools/call","params":{
        "name":"decide","arguments":{"action":{"kind":"pay","amount":500,
        "currency":"EGP","to":"Ahmed"}}}}     -> needs_approval + token
    {"jsonrpc":"2.0","id":4,"method":"tools/call","params":{
        "name":"approve","arguments":{"token":"...","action":{...same...}}}}

Run:  python mcp_server.py [--pack home|school|clinic|office]
Transport: newline-delimited JSON-RPC 2.0 on stdin/stdout (MCP stdio).
Stdout carries protocol ONLY; diagnostics go to stderr. Stdlib only.

Actions use the generic schema (schema.py); vendor shapes are accepted via
{"source":"openai_cua|anthropic|browser_use|heliox","action":{...}}.
Malformed/unknown actions return a "blocked" verdict payload (isError=false),
never an ambiguous error: only "allowed" means go. Approval tokens are
one-time, bound to the exact normalized action + actor "mcp".
"""
import argparse, json, sys

from haris_sdk import HarisError, load_engine
from schema import SCHEMA, TRANSLATORS, normalize

PROTOCOL_VERSION = "2024-11-05"
MAX_LINE_BYTES = 1_048_576
ACTOR = "mcp"

TOOLS = [
    {"name": "decide",
     "description": "Ask Haris before executing an agent action. Returns verdict "
                    "allowed | needs_approval (one-time approval_token) | blocked, "
                    "plus risk/reasons. Execute ONLY on allowed, or after approve().",
     "inputSchema": {"type": "object", "required": ["action"], "properties": {
         "action": SCHEMA,
         "source": {"type": "string", "enum": sorted(TRANSLATORS),
                    "description": "action shape; default generic"}}}},
    {"name": "approve",
     "description": "Redeem a one-time approval_token from decide() against the EXACT "
                    "same action (+source) after a human consented. Token is consumed "
                    "either way; changed action / wrong actor / expired -> blocked.",
     "inputSchema": {"type": "object", "required": ["token", "action"], "properties": {
         "token": {"type": "string"}, "action": SCHEMA,
         "source": {"type": "string", "enum": sorted(TRANSLATORS)}}}},
    {"name": "audit",
     "description": "Hash-chained, secret-redacted audit log + whether it verifies.",
     "inputSchema": {"type": "object", "properties": {
         "limit": {"type": "integer", "minimum": 1, "maximum": 500,
                   "description": "most recent N rows (default 50)"}}}},
    {"name": "schema",
     "description": "The generic action schema every adapter/tool speaks.",
     "inputSchema": {"type": "object", "properties": {}}},
]


def _blocked(reason):
    return {"verdict": "blocked", "risk": 100, "level": "critical",
            "categories": [], "reasons": [reason], "reason": reason}


class HarisMCPServer:
    def __init__(self, engine=None, pack=None):
        self.engine = load_engine(pack, engine)   # HarisError if absent

    def _gate_action(self, args):
        source = args.get("source", "generic")
        if source not in TRANSLATORS:
            raise HarisError(f"unknown source {source!r}")
        return normalize(TRANSLATORS[source](args.get("action")), source=source)

    def _call_tool(self, name, args):
        if not isinstance(args, dict):
            args = {}
        if name == "decide":
            try:
                gate = self._gate_action(args)
            except HarisError as e:      # malformed/unknown: blocked verdict
                return _blocked(str(e))
            return self.engine.decide(gate, actor=ACTOR)
        if name == "approve":
            token = args.get("token")
            if not isinstance(token, str) or not token:
                return _blocked("توكن غير صالح: رفض آمن (fail-closed)")
            try:
                gate = self._gate_action(args)
            except HarisError as e:
                return _blocked(str(e))
            return self.engine.approve(token, gate, actor=ACTOR)
        if name == "audit":
            limit = args.get("limit", 50)
            limit = limit if isinstance(limit, int) and not isinstance(limit, bool) else 50
            return {"valid": self.engine.verify_audit(),
                    "rows": self.engine.audit[-max(1, min(limit, 500)):]}
        if name == "schema":
            return {"schema": SCHEMA, "sources": sorted(TRANSLATORS)}
        return None  # unknown tool -> JSON-RPC error by caller

    def handle(self, msg):
        """One parsed message -> response dict, or None for notifications."""
        if not isinstance(msg, dict):
            return self._error(None, -32600, "invalid request: not an object")
        method, mid = msg.get("method"), msg.get("id")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        if mid is None:  # notification (e.g. notifications/initialized)
            return None
        if method == "initialize":
            return self._result(mid, {
                "protocolVersion": params.get("protocolVersion") or PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "haris-one", "version": "1.0"}})
        if method == "ping":
            return self._result(mid, {})
        if method == "tools/list":
            return self._result(mid, {"tools": TOOLS})
        if method in ("resources/list", "prompts/list"):
            return self._result(mid, {method.split("/")[0]: []})
        if method == "tools/call":
            try:
                payload = self._call_tool(params.get("name"), params.get("arguments"))
            except Exception as e:  # gate failure = blocked, never a go
                payload = _blocked(f"بوابة حارس وقعت: رفض آمن (fail-closed): {e}")
            if payload is None:
                return self._error(mid, -32602, f"unknown tool: {params.get('name')!r}")
            return self._result(mid, {
                "content": [{"type": "text",
                             "text": json.dumps(payload, ensure_ascii=False)}],
                "structuredContent": payload, "isError": False})
        return self._error(mid, -32601, f"method not found: {method!r}")

    @staticmethod
    def _result(mid, result):
        return {"jsonrpc": "2.0", "id": mid, "result": result}

    @staticmethod
    def _error(mid, code, message):
        return {"jsonrpc": "2.0", "id": mid,
                "error": {"code": code, "message": message}}

    def serve(self, stdin=None, stdout=None):
        stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
        for line in stdin:
            if not line.strip():
                continue
            if len(line.encode("utf-8", "ignore")) > MAX_LINE_BYTES:
                resp = self._error(None, -32600, "message too large (fail-closed)")
            else:
                try:
                    resp = self.handle(json.loads(line))
                except (ValueError, TypeError):
                    resp = self._error(None, -32700, "parse error")
            if resp is not None:
                stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                stdout.flush()


def main(argv=None):
    ap = argparse.ArgumentParser(description="Haris ONE MCP server (stdio)")
    ap.add_argument("--pack", choices=["dev", "clinic", "office", "law", "finance", "home", "school"],
                    default=None, help="policy pack (default: engine defaults)")
    args = ap.parse_args(argv)
    print("haris-one mcp: serving decide/approve/audit/schema on stdio",
          file=sys.stderr)
    HarisMCPServer(pack=args.pack).serve()


if __name__ == "__main__":
    main()
