# Heliox + Haris ONE Quickstart (v7.0)

**Heliox** is the open-source local Desktop + Android Phone + Workspace Operator ($0/month, any-LLM, Pure MIT).
**Haris ONE** is the deterministic safety kernel wired underneath every Heliox action.

## 1. Verify your machine (Windows / macOS / Linux + Android ADB + MCP)

```bash
python -m cli.haris_cli heliox-doctor
```

Or run the standalone script directly:

```bash
python scripts/heliox_smoke_check.py --json
```

## 2. Connect Heliox to Cursor, Claude Desktop, or any MCP client

Print a ready-to-paste `mcp.json` block exposing all **12 Haris-guarded PC, Android Phone, and Workspace tools**:

```bash
python -m cli.haris_cli heliox-mcp --print-client-config
```

Or wrap an existing `mcp.json` with SHA-256 tool-definition pinning (`haris wrap`):

```bash
python -m cli.haris_cli wrap --mcp-json ~/.cursor/mcp.json --mode observe
```

## 3. Launch the Live Heliox Operator Console in Studio

```bash
python -m cli.haris_cli studio --workspace .
```

Then open:
- **Full Studio:** `http://127.0.0.1:8787/`
- **Dedicated Heliox Live Console (PC + Phone + ProofChain + Preempt + Undo):** `http://127.0.0.1:8787/heliox`

Paste the printed `Operator Key` into the top bar to view live status, the 12 MCP tools, the RFC 9162 Merkle ProofChain tail, and trigger instant **Preempt (Human Takeover)** or **SHA-256 Undo**.

## 4. Run a Hybrid Cross-Device Operator Task

```bash
# Dry-run across Desktop + Android Phone + Workspace
python -m cli.haris_cli heliox "check notifications and grep workspace for TODO" --target hybrid --dry-run

# Live closed-loop LLM decision with local Ollama or cloud Gemini/OpenAI/Anthropic
python -m cli.haris_cli heliox "inspect screen and summarize open project" --target desktop --provider ollama
```
