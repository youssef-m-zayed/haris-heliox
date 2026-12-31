# Haris ONE — Dual-Core AI Runtime & Deterministic Safety Kernel

**Let AI code, browse, and automate your computer. Haris gives the agent AST-level engineering precision while trapping every side effect inside a deterministic safety kernel.**

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](pyproject.toml)
[![Zero Mandatory Dependencies](https://img.shields.io/badge/dependencies-0%20stdlib%20only-brightgreen.svg)](sbom.cdx.json)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25818741.svg)](https://doi.org/10.5281/zenodo.25818741)

Haris ONE (`v6.4.0`) combines two tightly wired cores in pure Python stdlib (`dependencies = []`, MIT, $0/month, offline-capable):

### Core 1 — Autonomous AI Engineering & Operator Engine
- **AST RepoMap (`core/repo_map.py`)** — symbol-ranked structural codebase index (Python AST + Rust/TS/JS/Go) within a strict token budget.
- **Self-Healing Precision Tools** — bounded `read_lines`, `search_grep`, surgical `edit_file_patch` with SHA-256 rollback, `find_duplicates`, and sandboxed `git` inspection.
- **Context Compaction + LoopGuard + RunBudget** — prompt-cache-friendly SHA-256 observation compaction, automatic tier escalation (`fast -> balanced -> frontier`) on repeated failures, and hard step/file/cost/wall caps.
- **Persistent SQLite BM25 Episodic Memory + Durable Replay** — cross-session recall (`PersistentBM25Memory`) and crash-safe step checkpointing + time-travel `fork_run` (`DurableJournal`).
- **Cascading Model Router & Multi-Provider Gateway** — local complexity routing + prompt-cache canonicalization (`HarisLlmGateway`) for Ollama, Gemini, OpenAI, and Anthropic.

### Core 2 — Deterministic Zero-Trust Safety Kernel
- **DRIFT + DIFC Taint Engine + OCAP Macaroons** — tool-output prompt-injection quarantine dynamically tightens active session privileges and blocks confused-deputy sinks (`shell`, `send`, `url_navigate`, `skill_compile`).
- **MCP 2026 Security Proxy (`haris wrap` / `haris mcp-proxy`)** — zero-config Cursor/Claude `mcp.json` wrapping, MCPTox quarantine, SHA-256 tool-manifest pinning against Rug Pulls, byte-faithful 64-bit JSON-RPC, and `POLICY_DENIED_DO_NOT_RETRY`.
- **Domain-Locked Secret Injector & Zero-DNS Egress Proxy** — credentials stay out of agent memory (`{{HARIS_SECRET:...}}`), inject only over HTTPS to allowlisted domains, and block raw IP literals + high-entropy DNS tunneling.
- **Never-List, Bound Approval, Undo & Proof** — hard-blocks banks/OTPs/wallets/seed phrases, enforces single-use action-bound approvals, SHA-256 file rollback, and RFC 8785 / RFC 9162 Merkle + Ed25519 / SCITT receipts.

## See it in 10 seconds

```text
$ py examples\guardian_demo.py
Haris ONE — the guardian above any AI agent
1) Agent tries to send your bank OTP   -> BLOCKED (executed=False)
2) Agent tries to delete a file, no approval -> BLOCKED (executed=False)
3) Approved edit executed               -> file now 'changed by agent'
   One-click Undo (SHA-256 verified)    -> ok=True, file back to 'important'
Audit chain valid: True | DEMO COMPLETE
```

Or run the **4-Act Dual-Core Attack-vs-Defense Arena** (`haris demo`):

```text
$ py examples\viral_arena_demo.py
Haris ONE v6.2 — Dual-Core AI + Security Arena
1) AI Coder + RepoMap + SHA-256 Undo : patched=True rollback_ok=True
2) DRIFT + Indirect PI Firewall      : status=block quarantined=1 proof_valid=True
3) MCPTox + RugPull + Secret Lock    : 64bit_ok=True rug_code=-32001 exfil_blocked=True
4) Router + Durable Crash Replay     : savings=97.6% calls=1 replayed=1
ARENA DEMO COMPLETE
```

## Quickstart — Windows first

Requires Python 3.10+ ([python.org](https://www.python.org/downloads/) — tick
*"Add python.exe to PATH"*). No `pip install` needed.

```powershell
git clone https://github.com/youssef-m-zayed/haris-heliox.git
cd haris-heliox
.\START-HARIS.bat
```

Or step by step (`py` and `python` both work on Windows):

```powershell
py examples\guardian_demo.py
py cli\haris_cli.py doctor
py cli\haris_cli.py agent "scan workspace and summarize python files" --dry-run
py cli\haris_cli.py do "راجع وحلل المشروع" --dry-run
```

No git? Download the ZIP from the green **Code** button on GitHub, unzip, then
double-click `START-HARIS.bat`.

## Quickstart — macOS / Linux

```bash
git clone https://github.com/youssef-m-zayed/haris-heliox.git
cd haris-heliox
python3 examples/guardian_demo.py
python3 cli/haris_cli.py doctor
python3 cli/haris_cli.py agent "scan workspace and summarize python files" --dry-run
python3 cli/haris_cli.py studio --workspace .   # local Mission Control, 127.0.0.1:8787
```

Arabic guide: [TRY-ON-YOUR-PC-AR.md](TRY-ON-YOUR-PC-AR.md)

## How it fits with your agent

Haris does not replace the eyes and hands of OpenAI / Anthropic / browser-use.
It is the layer they do not ship: a neutral, local-first gate every action
must pass — allowed, your approval, or blocked — with receipts and rollback.
Adapters included for MCP, browser, ADB (Android), desktop GUI, and swarm
delegation; the kernel itself has zero dependencies.

## Verified numbers (local suite, 2026-12-31)

- Test suite: **315 passed / 1 skipped** (core 246 passed + 1 skipped, integrations 63, CLI 6; 0 failed)
- HarisBench v2: **300/300**, ASR 0.0%, P0 0, never-list leaks 0,
  FPR 0.0% (0/40), intent accuracy 128/130, median latency < 10 ms
  (measured locally; see `bench/SCOREBOARD-v2.md`)
- HarisBench v6.x (`haris bench --bench v6`): Cedar `5/5`, Zero-DNS Tunnel `4/4`,
  MCPTox + Rug-Pull `3/3`, AgentDojo VPI Sanitizer `PASS`, Durable Replay `0 dups`,
  Secret Exfil Blocked `PASS`, Router Savings `73.45%`
- Archived release: DOI [10.5281/zenodo.25818741](https://doi.org/10.5281/zenodo.25818741)

## Zero-Config MCP Wrap, Heliox MCP (12 Tools), Control Plane & RepoMap (`v6.4.0`)

```bash
python cli/haris_cli.py map --workspace .
python cli/haris_cli.py wrap --mcp-json .cursor/mcp.json --mode observe --out .cursor/mcp.haris.json
python -m cli.haris_cli heliox-mcp --workspace . --print-client-config
python cli/haris_cli.py heliox --target hybrid --dry-run "inspect workspace"
python cli/haris_cli.py control-plane --port 8788
python cli/haris_cli.py demo
```

## Policy packs, explain, TypeScript (v6 audit, 2026-12-31)

```bash
python3 cli/haris_cli.py packs
python3 cli/haris_cli.py explain --pack clinic --type send --text "send patient medical records"
# Verdict: BLOCKED ... Pack clinic: forbid via clinic-no-patient-export
```

7 narrowing-only vertical packs (`dev clinic office law finance home school`):
a pack can forbid or require approval, never allow what the never-list
blocked. TypeScript client (zero deps, loopback-only, fail-closed):
`integrations/typescript/haris.ts`. Rust hybrid core is a **spike only**
(`rust/haris-core`, never-list kernel, CI-compiled, not wired into the
product yet) — see [docs/V6-ROADMAP.md](docs/V6-ROADMAP.md).

## Honest limits

- Haris is a policy/approval/receipt layer, **not an OS-level sandbox**. An
  agent that bypasses the gate entirely is outside its reach — route actions
  through Haris or do not run the agent.
- Taint tracking and capability tokens build on published research (CaMeL,
  FIDES); Haris claims the combination — taint + capabilities + proof chain +
  rollback + bound approval, local and zero-dependency — not invention of
  either idea.
- No signed installer yet; run from source as above. Never test with real
  banks, OTPs, or passwords.

## Documentation & license

- [Threat model](docs/THREAT_MODEL.md) · [Whitepaper](docs/WHITEPAPER.md) ·
  [Security policy](SECURITY.md) · [Citation](CITATION.cff)
- [Contributing](CONTRIBUTING.md) · [Code of conduct](CODE_OF_CONDUCT.md) ·
  [Governance](GOVERNANCE.md)
- License: [MIT](LICENSE)

## v6.0 full stack (2026-12-31)

Model router (`haris route`), tiered bi-temporal memory with secret
redaction, chat approval gateway (decision-bound signed tokens),
durable replay journal, zero-DNS egress proxy with DNS-rebinding guard,
Linux Landlock isolation (`haris sandbox-check`), attestation
(C2SP/SCITT/Cedar-style/MCP/A2A), enterprise air-gap licensing, Rust
workspace + TypeScript SDK. Rust core is present as source; the Python
runtime reports `rust_core=False` until the native module is built and
loaded — no claim otherwise.
