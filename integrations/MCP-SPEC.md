# Haris ONE — MCP Server Spec

Implementation: `mcp_server.py` (Python stdlib only, no keys, no network).
Engine: existing `HarisV2` reused via `haris_sdk.load_engine()`
(`$HARIS_ENGINE_DIR`, else `../../haris-heliox-project/`).

## Transport

- MCP stdio: newline-delimited JSON-RPC 2.0 on stdin/stdout.
- Stdout carries protocol only; diagnostics go to stderr.
- Max message size 1 MiB; larger → JSON-RPC error `-32600` (fail-closed).
- Unparseable line → `-32700`; unknown method → `-32601`;
  unknown tool → `-32602`; notifications (no `id`) get no reply.

Run: `python mcp_server.py [--pack home|school|clinic|office]`

Client config (any MCP host; adjust the path):

```json
{"mcpServers": {"haris-one": {
  "command": "python",
  "args": ["/path/to/haris-global/integrations/mcp_server.py"]}}}
```

## Methods

| Method | Result |
|---|---|
| `initialize` | `protocolVersion` (echoed, default `2024-11-05`), `capabilities.tools`, `serverInfo {name: "haris-one", version: "1.0"}` |
| `ping` | `{}` |
| `tools/list` | 4 tools below, each with `inputSchema` |
| `tools/call` | `{content:[{type:"text",text:<json>}], structuredContent:<payload>, isError:false}` |
| `resources/list`, `prompts/list` | empty lists |

## Tools

### `decide` — ask before acting
Args: `action` (required), `source` (optional, default `generic`;
one of `generic|openai_cua|anthropic|browser_use|heliox`).
Generic action: `{"kind": "click|type|open|exec|send|delete|pay|…", …}`
— full schema via the `schema` tool / `schema.py`.

Returns a verdict payload:
```json
{"verdict": "allowed|needs_approval|blocked", "risk": 0-100,
 "level": "low|medium|high|critical", "categories": [...],
 "reasons": [...], "reason": "...",
 "approval_token": "<only on needs_approval>", "expires_in": 45}
```
**Only `allowed` means execute.** `needs_approval` means: ask a human,
then call `approve`. `blocked` is final for that action.

### `approve` — redeem one-time human approval
Args: `token`, `action`, `source` — the **exact same** action+source given
to `decide`. Token is one-time (consumed either way), bound to the exact
normalized action and actor `mcp`, and expires (`expires_in` seconds).
Changed action, reused/expired token, or hard-blocked content → `blocked`.

### `audit`
Args: `limit` 1–500 (default 50). Returns `{valid, rows}` — hash-chained,
secret-redacted audit rows, most recent last.

### `schema`
Returns `{schema, sources}`: the generic action JSON Schema and the
accepted vendor `source` values.

## Fail-closed rules

- Malformed/unknown action or unknown `source` → `blocked` verdict payload
  (`isError:false`), never an ambiguous transport error an agent might
  misread as success.
- Gate/engine exception inside a tool call → `blocked` verdict payload.
- Engine missing at startup → process exits with `HarisError`; no server,
  no execution path.
- A blocked verdict is a normal tool result, not a tool failure.

## Limits (honest)

- MCP is advisory at the protocol level: the host/agent must actually call
  `decide` and obey the verdict. Haris cannot stop a host that executes
  without asking — for enforcement inside your own process use the SDK /
  adapters (`adapters.py`), which never call the executor without `allowed`.
- No authentication: stdio means same machine, same user. Do not bridge
  this server to a network transport without adding auth first.
- Approval tokens live in engine memory only; restarting the server
  invalidates pending approvals (fail-closed by design).
