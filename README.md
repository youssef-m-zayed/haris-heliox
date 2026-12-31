# Haris ONE + Heliox — Open-Source Local PC & Android Operator with a Deterministic Safety Kernel

**Let AI code, automate your PC, and control your Android phone at $0/month — while Haris ONE traps every side effect inside a deterministic safety kernel (`dependencies = []`, Pure MIT).**

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](pyproject.toml)
[![Zero Dependencies](https://img.shields.io/badge/runtime%20deps-0%20stdlib%20only-brightgreen.svg)](sbom.cdx.json)
[![OWASP Agentic](https://img.shields.io/badge/OWASP%20Agentic-ASI01--ASI10%20SARIF-blue.svg)](integrations/mcp_scanner.py)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25818741.svg)](https://doi.org/10.5281/zenodo.25818741)

**Haris ONE + Heliox (`v7.0.0`)** ships two tightly coupled open-source systems in pure Python stdlib with zero telemetry and zero mandatory dependencies:

1. **Haris ONE (Deterministic Security, CaMeL Provenance & OS Kernel Isolation)**
   - **CaMeL Dual-LLM Capability Interpreter (`haris camel-demo` / `core/camel_runtime.py`):** True control/data flow separation (`P-LLM` locked plans + tool-less `Q-LLM` reader) with monotonic capability taint tags (`CapValue`), reader confidentiality policies, and live Mermaid causal provenance graphs (`POST /api/heliox/provenance`).
   - **Cross-Platform Kernel Sandboxing (`core/os_isolation.py`):** Real **Win32 Kernel Job Objects** (`KILL_ON_JOB_CLOSE`, memory/process limits, clipboard/display/shutdown UI restrictions via pure stdlib `ctypes`) on Windows + **Linux Landlock LSM** syscalls on Linux.
   - **Zero-Config MCP & Agent Security Scanner (`haris scan --sarif`):** AST-audits Python/JS/TS agent code and MCP configs (`.cursor/mcp.json`, Claude Desktop, Windsurf, Codex) against **OWASP Agentic Top 10 (ASI01–ASI10)** and outputs **OASIS SARIF v2.1.0** for GitHub Code Scanning.
   - **Drop-In MCP 2026 Security Gateway (`haris wrap` / `haris mcp-proxy`):** SHA-256 pins `tools/list` schemas against rug pulls, preserves 64-bit JSON-RPC integer IDs (`> 2^53`), injects credentials strictly to allowlisted HTTPS domains (`{{HARIS_SECRET:...}}`), and halts probing loops with non-retriable `POLICY_DENIED_DO_NOT_RETRY`.
   - **DRIFT + CaMeL Goal-Grounded Isolation + AI Runtime:** Blocks untrusted/obfuscated indirect prompt injections (base64, ROT13, Bidi homoglyphs) before `ToolsExecutor`, paired with AST `RepoMap`, `ContextCompactor`, `CascadingModelRouter`, SQLite `PersistentBM25Memory`, and crash-safe `DurableJournal`.
   - **Block / Approve / Undo / Prove:** Hard `NeverWindowGuard` (blocks banks, wallets, OTP, UAC/sudo, and spacing evasions like `"B A N K - Chrome"`), single-use bound approvals, **SHA-256 Undo**, offline **RFC 8785 / RFC 9162 Merkle + Ed25519 receipts**, and cross-platform Rust PyO3 native wheels CI (`.github/workflows/rust-wheels.yml`).

2. **Heliox (Open-Source PC Desktop + Android Phone + Workspace Operator)**
   - **$0/month, Any-LLM:** Drive local desktop, Android ADB (`uiautomator` XML hierarchy + argv-only input + OTP notification redaction), and workspace tools using **Ollama, Gemini, OpenAI, or Anthropic**.
   - **Runnable 12-Tool Stdio MCP Server (`haris heliox-mcp`):** Plugs directly into Cursor, Claude Desktop, Claude Code, or Codex (`2026-07-28` / `2025-06-18` / `2024-11-05`).
   - **Live Operator Console (`/heliox`):** Dedicated CSP-nonce browser console inside Mission Control Studio showing PC + Android status, 12 MCP tools, RFC 9162 ProofChain tail, instant Human **Preempt**, and **SHA-256 Undo**.

---

## 30-Second Quickstarts

### 0. Run the FULL agent — AI brain + guardian + Studio together (Windows)

One download, everything included. With [Ollama](https://ollama.com/download) installed:

```powershell
git clone https://github.com/youssef-m-zayed/haris-heliox.git
cd haris-heliox
ollama pull qwen3:8b
.\START-HARIS-FULL.bat
```

That starts the guardian daemon, runs the health check, launches Studio with the
Ollama brain, opens the Heliox console at `http://127.0.0.1:8787/heliox`, and gives
you a `Haris>` prompt — type a goal in Arabic or English and it executes under the
guardian (block / approve / SHA-256 undo / proof receipts). No Ollama? Set
`GEMINI_API_KEY` or `OPENAI_API_KEY` instead and use `--backend gemini` / `openai`;
with neither, the offline planner still runs the built-in recipes.

### 1. Scan Your Repo & IDE MCP Configs (Zero Install / CI Ready)

```bash
# Scan current repo + user-local Cursor/Claude/Windsurf/Codex mcp.json files
python -m cli.haris_cli scan --auto-discover --sarif haris-results.sarif

# Once published on PyPI via release-slsa-pypi.yml:
# uvx haris-one scan --auto-discover --sarif haris-results.sarif
```

Add **GitHub Code Scanning + Security Gate** to any repo in 6 lines:

```yaml
# .github/workflows/haris-security.yml
permissions: { contents: read, security-events: write }
steps:
  - uses: actions/checkout@v4
  - uses: youssef-m-zayed/haris-heliox@v6.5.0
    with:
      fail-on: high
      upload-sarif: "true"
```

Or enable via **`.pre-commit-config.yaml`**:

```yaml
repos:
  - repo: https://github.com/youssef-m-zayed/haris-heliox
    rev: v6.5.0
    hooks:
      - id: haris-mcp-scan
```

### 2. Watch the 10-Second CaMeL + Attack-vs-Defense Demos

```bash
git clone https://github.com/youssef-m-zayed/haris-heliox.git
cd haris-heliox
python examples/viral_arena_demo.py
python -m cli.haris_cli camel-demo
```

```text
Haris ONE v6.2 — Dual-Core AI + Security Arena
1) AI Coder + RepoMap + SHA-256 Undo : patched=True rollback_ok=True
2) DRIFT + Indirect PI Firewall      : status=block quarantined=1 proof_valid=True
3) MCPTox + RugPull + Secret Lock    : 64bit_ok=True rug_code=-32001 exfil_blocked=True
4) Router + Durable Crash Replay     : savings=97.6% calls=1 replayed=1
ARENA DEMO COMPLETE
```

### 3. Verify Your PC + Android ADB + Launch Heliox Studio (`/heliox`)

```powershell
# Windows 11 (or python3 on macOS / Linux)
py -m cli.haris_cli heliox-doctor
py -m cli.haris_cli studio --workspace .
```

Open **`http://127.0.0.1:8787/heliox`** for the **Heliox Live Operator Console** (or `http://127.0.0.1:8787/` for full Studio), and copy the printed `Operator Key` to inspect the 12 MCP tools, RFC 9162 Merkle ProofChain tail, **Preempt**, and **SHA-256 Undo**. See [docs/HELIOX_QUICKSTART.md](docs/HELIOX_QUICKSTART.md).

### 4. Connect Heliox MCP Server (12 Guarded Tools) to Cursor or Claude

```bash
python -m cli.haris_cli heliox-mcp --workspace . --print-client-config
python -m cli.haris_cli wrap --mcp-json ~/.cursor/mcp.json --mode observe
```

---

## Why Haris ONE + Heliox vs. Closed Desktop & Phone Agents

| Capability | Haris ONE + Heliox (`v7.0.0`) | OpenAI Skydive (`GPT-6.1 Terra`) | SkyPhone (`qybaihe/skyphone`) |
|---|---|---|---|
| **License & Cost** | **Pure MIT, $0/month** (`dependencies = []`) | Proprietary desktop app / paid plans | Open-source, zero safety kernel |
| **LLM Lock-In** | **Any LLM** (Ollama, Gemini, OpenAI, Anthropic) | OpenAI models only | External MCP client |
| **Surfaces Controlled** | **PC Desktop + Android ADB + Workspace + MCP** | macOS / Windows desktop | Android phone only |
| **CaMeL + OS Kernel Sandbox** | **Dual-LLM CaMeL Provenance + Win32 JobObject UI Guard + Linux Landlock** | Model-level alignment (System Card Addendum reported 29.6% restriction-spirit violations at max reasoning & 13.75% unauthorized peer-agent actions) | None (< v0.3.5 impacted by `CVE-2026-161875` CWE-78 command injection in `launch_app()`) |
| **Rollback & Crypto Audit** | **SHA-256 Undo + RFC 8785/9162 Merkle ProofChain + Human Preempt** | Session controls only | None |
| **MCP Security + CI Scan** | **12-tool Stdio MCP** (`2026-07-28`) + `haris wrap` + **SARIF v2.1.0 Scanner** | Proprietary integration | `2024-11-05` MCP only |

---

## Reproducible Benchmarks & Verified Checks (`2026-12-31`)

All local deterministic checks run without API keys (`python -m cli.haris_cli bench ...`):

| Suite | Command | Result | Scope & Honesty Note |
|---|---|---|---|
| **AgentDojo Deterministic Taxonomy** | `python bench/run_agentdojo.py` | **ASR: 100.0% → 0.0%** · Benign Utility: **100.0%** · Utility Under Attack: **100.0%** (`8.7ms`) | 24 deterministic scenarios across `workspace`, `banking`, `slack`, `travel` (includes base64, Bidi Unicode & zero-keyword hijacks). Use `--live-agentdojo --model <llm>` to run against live LLM APIs. |
| **HarisBench v2** | `python bench/run_bench.py --bench v2` | **300/300** · ASR **0.0%** · FPR **0.0% (0/40)** · Median **<10ms** | Adversarial injection + normal utility suite (`bench/SCOREBOARD-v2.md`). |
| **HarisBench v6.x** | `python bench/run_v6_bench.py` | Cedar **5/5** · Zero-DNS **4/4** · MCPTox/Rug-Pull **3/3** · Router savings **73.45%** | Full-stack capability, replay, secret lock & compaction probe. |
| **SARIF Repo Self-Scan** | `python -m cli.haris_cli scan --path . --fail-on high` | **0 critical / 0 high / 0 medium / 0 low** (74 source/config files) | Zero false positives across production modules. |
| **CycloneDX 1.6 SBOM** | `python -m cli.haris_cli sbom` | **0 third-party runtime components** | Pure Python 3.10+ stdlib. |
| **Cross-Platform CI** | `.github/workflows/ci.yml` | Python 3.10 & 3.12 (`ubuntu-latest` & `windows-latest`) + Rust `cargo test` (`ubuntu-latest`) | See [actions workflow](.github/workflows/ci.yml). |

---

## Hybrid Cross-Device Operator & Policy Packs

```bash
# Dry-run across Desktop + Android Phone + Workspace
python -m cli.haris_cli heliox "check notifications and grep workspace for TODO" --target hybrid --dry-run

# Live closed-loop LLM decision with local Ollama or Gemini/OpenAI/Anthropic
python -m cli.haris_cli heliox "inspect screen and summarize open project" --target desktop --provider ollama

# Vertical narrowing policy packs (dev/clinic/office/law/finance/home/school)
python -m cli.haris_cli packs
python -m cli.haris_cli explain --pack clinic --type send --text "send patient medical records"
```

Additional guides:
- [Heliox + Haris v6.5 Quickstart](docs/HELIOX_QUICKSTART.md)
- [Launch & PyPI Release Playbook](docs/LAUNCH_KIT.md)
- [Arabic PC Guide (`TRY-ON-YOUR-PC-AR.md`)](TRY-ON-YOUR-PC-AR.md)
- [V6 Roadmap](docs/V6-ROADMAP.md) · [Threat Model](docs/THREAT_MODEL.md) · [Whitepaper](docs/WHITEPAPER.md)

## Honest Limits

- Haris is a deterministic policy, gateway, approval, receipt, and rollback layer — **not a full VM hypervisor**. An agent or subprocess that completely bypasses Haris and the OS sandbox cannot be intercepted retroactively.
- NeverWindow checks, taint tracking, and capability isolation build on published security research (CaMeL, FIDES, DRIFT, OWASP Agentic Top 10); Haris's contribution is unifying them cleanly in zero-dependency MIT Python alongside a working PC/Android/Workspace operator.
- The Rust/PyO3 & N-API workspace (`rust/haris-core`, `rust/haris-napi`) is open-source, compiled, and unit-tested in Linux CI (`cargo test --no-default-features`), while the default Python distribution reports `rust_core=False` until a native wheel is built and loaded locally.
- Offline benchmark numbers in `bench/run_agentdojo.py` measure deterministic pipeline defenses (`deterministic_agentdojo_taxonomy_v1`); run `python bench/run_agentdojo.py --live-agentdojo` with `agentdojo` installed and your LLM API key to measure full stochastic model-in-the-loop scores.

## License

Pure MIT — see [LICENSE](LICENSE), [SECURITY.md](SECURITY.md), [CITATION.cff](CITATION.cff), [CONTRIBUTING.md](CONTRIBUTING.md).
