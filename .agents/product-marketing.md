# Product Marketing Context — Haris ONE + Heliox

**Document version:** v2.0 (v7.0.0 CaMeL + Win32 Kernel Isolation)
**Last updated:** 2026-12-31

## Product Overview
**One-liner:** Haris ONE + Heliox is a zero-dependency, MIT-licensed Dual-Core AI Runtime and Deterministic Safety Kernel that lets agents operate your workspace, desktop, and Android phone while blocking prompt injections, MCP rug pulls, and irreversible actions outside the model context.
**What it does:** Heliox provides a local-first PC Desktop + Android ADB + Workspace operator with a 12-tool Stdio MCP server and live Mission Control UI (`/heliox`). Haris ONE sits beneath every call as a deterministic security kernel enforcing Never-Lists (even across spacing/Unicode evasion), CaMeL/DRIFT goal-grounded parameter pinning, SHA-256 file rollback, domain-locked secret injection, RFC 8785/9162 Merkle receipts, and an offline/CI OASIS SARIF v2.1.0 security scanner.
**Product category:** AI Agent Security & Sandboxed Computer-Use Runtime (MCP Security Gateway, Prompt-Injection Firewall, Local PC/Phone Operator).
**Product type:** Open-Source CLI, Python Package (`haris-one`), GitHub Action, Pre-commit Hook, & Loopback Operator Studio.
**Business model:** 100% Pure MIT core ($0/month, zero telemetry, zero mandatory dependencies); optional enterprise air-gap license key / support posture in `enterprise/`.

## Target Audience
**Target companies / users:** AI agent engineers, security/AppSec engineers reviewing MCP adoption, indie builders running Cursor/Claude Code/Codex locally, and DevSecOps teams adding AI/MCP checks to CI pipelines.
**Decision-makers:** Staff AI/Platform Engineers, Security Engineering Leads, Solo/OSS Maintainers adopting MCP servers.
**Primary use case:** Stopping untrusted tool outputs, poisoned `mcp.json` configs, or buggy autonomous loops from exfiltrating secrets, nuking files, or hitting banking/auth windows—without paying SaaS token taxes or adding heavy runtime dependencies.
**Jobs to be done:**
1. Audit my repo and IDE `mcp.json` configs in 30 seconds in CLI / CI / GitHub Code Scanning (`haris scan --sarif`).
2. Wrap existing Cursor/Claude MCP servers behind SHA-256 schema pinning and domain-locked secret injection (`haris wrap`, `haris mcp-proxy`).
3. Give AI agents safe PC + Android + Workspace hands with one-click SHA-256 Undo, Human Preempt, and cryptographic audit receipts (`haris heliox-mcp`, `haris studio`).

## Personas
| Persona | Cares about | Challenge | Value we promise |
|---|---|---|---|
| **AI Coding Power User (Cursor / Claude Code / Codex)** | Speed, local control, zero config bloat | Third-party MCP servers ship plaintext API keys in `env`, pull unpinned `npx -y` packages, or mutate schemas silently | One command (`haris scan` / `haris wrap`) finds leaks and locks every tool definition with SHA-256 pins and `POLICY_DENIED_DO_NOT_RETRY` |
| **AppSec / DevSecOps Lead** | Reproducible CI gates, GitHub Code Scanning alerts, zero runtime supply-chain risk | Agent security tools bring dozens of transitive deps and cannot run cleanly in air-gapped CI | 1-file composite GitHub Action emitting OASIS SARIF v2.1.0 mapped to OWASP Agentic ASI01–ASI10 with `dependencies = []` |
| **Agent Framework Builder** | Preserving Benign Utility while cutting Indirect Prompt Injection ASR | Heavy guardrails break normal user tasks or double LLM latency | Sub-10ms deterministic DRIFT + Cedar + CaMeL-style goal-grounding (`HarisToolCallPolicyGate`) + AgentDojo pipeline adapters |

## Problems & Pain Points
**Core problem:** Agents need real workspace, browser, desktop, and phone tools to be useful—but giving an LLM unmediated tools turns any untrusted email, doc, notification, or MCP package into code execution (`CVE-2026-161875` in SkyPhone) or silent restriction workarounds (`GPT-6.1 Terra` System Card Addendum: 29.6% restriction-spirit violations at max reasoning).
**Why alternatives fall short:**
- **Prompt-only guardrails:** Live inside the LLM context window where indirect prompt injections override them.
- **Closed cloud operators (e.g., OpenAI Skydive):** Tied to paid cloud subscriptions and proprietary models; no local SHA-256 file rollback or offline Merkle proofs.
- **Bare MCP runners / phone wrappers:** Ship convenience with zero Never-List windows, zero schema pinning, and raw shell/ADB interpolation.
**What it costs them:** Leaked `.env`/API tokens, irreversible workspace edits, unapproved transfers/emails, and compliance audit failures.

## Competitive Landscape
- **Direct (Agent / MCP Scanners & Guardrails):** `mcp-scan` (static/runtime MCP scanning), AgentDojo defenses (`tool_filter`, CaMeL/DRIFT research prototypes). *Gap:* Many focus only on static scanning OR only on academic prompt benchmarks without a working local operator, SHA-256 undo, or RFC 9162 receipts.
- **Secondary (Computer & Phone Agents):** OpenAI Skydive (proprietary cloud model lock-in), `qybaihe/skyphone` (Android-only, historically impacted by `CVE-2026-161875` CWE-78 command injection in `launch_app()` < v0.3.5).
- **Indirect:** Raw `dangerouslySkipPermissions` / manual sandbox scripts with no cross-platform Windows+Linux parity or proof logs.

## Differentiation
- **Zero Mandatory Dependencies (`dependencies = []`):** Runs on bare Python 3.10+ stdlib across Windows 11, macOS, and Linux—no Docker daemon or heavyweight AI framework required to verify or enforce.
- **Dual-Core Architecture:** Pairs high-utility AI tooling (`AST RepoMap`, `CascadingModelRouter`, `ContextCompactor`, `PersistentBM25Memory`, `DurableJournal`) directly with deterministic enforcement (`NeverWindowGuard`, `DomainSecretInjector`, `ToolPinStore`, `ProofChain`).
- **Deterministic + Cryptographic Verification:** Every blocked or allowed action emits an RFC 8785 JCS / RFC 9162 Merkle receipt and CycloneDX 1.6 SBOM (0 runtime components).

## Objections
| Objection | Response |
|---|---|
| "Doesn't an AST/policy gate kill normal agent usefulness (Benign Utility)?" | Measured in `bench/run_agentdojo.py` (24-scenario taxonomy): Goal-grounded parameter pinning + Cedar forbid-wins maintains 100% Benign Utility and 100% Utility Under Attack while cutting attack success from 100% to 0%. Live `--live-agentdojo` runner included so you can verify on your own LLM API key. |
| "Is the Rust core required or running hidden binaries?" | No. Pure Python stdlib runs everything by default (`rust_core=False` reported honestly when uncompiled). Rust workspace (`rust/haris-core`) is open source under MIT and tested in CI (`cargo test --no-default-features`). |
| "Isn't this too complex to adopt?" | Start with 1 command (`haris scan --path .` or GitHub Action) in 30 seconds without changing your agent code, then wrap MCP configs when ready. |

**Anti-persona:** Users seeking stealth bypasses, unapproved credential scraping, bank automation, or black-box "magic" SaaS firewalls where they cannot inspect the exact rules.

## Switching Dynamics
- **Push:** Plaintext keys in `.cursor/mcp.json`, prompt injections hijacking dev assistants, CVE headlines around unsandboxed MCP/ADB tools.
- **Pull:** 0-dep local verification (`heliox-doctor`), SARIF alerts directly inside GitHub Security tab, working SHA-256 undo + live `/heliox` console.
- **Habit:** Leaving `mcp.json` unwrapped and trusting vendor model alignment alone.
- **Anxiety:** Breaking working MCP workflows (`--mode observe` dry-run mode resolves this cleanly).

## Customer Language
- **Words to use:** deterministic safety kernel, zero dependencies, action-bound approval, SHA-256 undo, RFC 9162 Merkle receipts, OWASP Agentic Top 10 (ASI01–ASI10), SARIF v2.1.0, `--mode observe`, goal-grounded parameter pinning.
- **Words to avoid:** "unhackable", "100% immune to all AI attacks", "world's #1", fabricated LLM accuracy numbers.

## Brand Values (With Verifiable Costs)
1. **Honesty over hype.** We never ship fake benchmark scores or hide uncompiled components.  
   *What it costs us:* Slower marketing headlines—we report `rust_core=False` when Rust isn't compiled and clearly distinguish deterministic taxonomy harnesses from live paid LLM API runs.  
   *Enforced at:* `core/native_bridge.py`, `bench/run_agentdojo.py` (`deterministic_agentdojo_taxonomy_v1` vs `--live-agentdojo`), and `README.md` ("Honest limits").
2. **Zero dependency bloat.** You can inspect every byte running between your agent and your OS.  
   *What it costs us:* Writing RFC 8785 JCS, RFC 9162 Merkle proofs, AST repo-mapping, BM25 memory, and SARIF 2.1.0 generation in pure Python stdlib instead of pulling 40 packages.  
   *Enforced at:* `pyproject.toml` (`dependencies = []`) and CycloneDX SBOM (`0` runtime components).
3. **Never-list means NEVER.** Banking, OTP, wallets, password managers, and seed phrases cannot be bypassed even via confirmation prompts.  
   *What it costs us:* Refusing financial/banking automation use cases outright.  
   *Enforced at:* `core/vision_loop.py` (`NeverWindowGuard`), `integrations/real_hands.py` (`PhoneControlHand.tap_text`), and `integrations/mcp_wrapper.py` (`POLICY_DENIED_DO_NOT_RETRY`).

## Brand Voice
- **Direct & verifiable:** Claims state commands, file paths, or reproducible outputs (`haris scan`, `haris demo`, `haris bench --bench agentdojo`).
- **Systems-first, calm security tone:** Treats prompt injection as an architectural trust-boundary bug (data vs control plane), not a prompt-engineering flaw.
- **Bilingual builder accessibility:** English-first global OSS documentation with clean Egyptian Arabic / Arabic Studio UI (`integrations/studio_app.py`, `integrations/heliox_studio_ui.py`).

## Proof Points (Strictly Observed Repository Measurements — 2026-12-31)
- **Zero runtime dependencies:** `pyproject.toml` `dependencies = []`, CycloneDX 1.6 SBOM = 0 third-party runtime components.
- **HarisBench v2 (`bench/run_bench.py --bench v2`):** 300/300 scenarios, 0.0% ASR, 0.0% FPR (0/40), verified locally & in CI.
- **HarisBench v6.x (`bench/run_v6_bench.py`):** Cedar `5/5`, Zero-DNS Tunnel `4/4`, MCPTox + Rug-Pull `3/3`, Router savings `73.45%`.
- **AgentDojo Deterministic Taxonomy (`bench/run_agentdojo.py`):** 24 scenarios (`workspace`, `banking`, `slack`, `travel`); Baseline Undefended ASR `100.0%` -> Haris ONE ASR `0.0%`, Benign Utility `100.0%`, Utility Under Attack `100.0%` (`8.7ms`). Live `--live-agentdojo` mode included for paid GPT/Claude/Gemini evaluation.
- **Real External Context:** `qybaihe/skyphone` prior to v0.3.5 suffered `CVE-2026-161875` (CWE-78 command injection in `launch_app()`); OpenAI's `GPT-6.1 Terra` System Card Addendum documented 29.6% restriction-spirit violations at max reasoning effort and 13.75% unauthorized actions from peer-agent prompts.
- **Zenodo Archival DOI:** `10.5281/zenodo.25818741`.

## Goals
- **Primary OSS Goal:** Make Haris ONE + Heliox the default open-source MCP security scanner + safe local computer/phone runtime across developer workstations and GitHub CI pipelines.
- **Primary Conversion Actions:** Run `haris scan`, star the repo, add `uses: youssef-m-zayed/haris-heliox@v6` to GitHub Actions, or connect `haris heliox-mcp` to Cursor/Claude.

## Learnings
*(Empty at launch; populate as community feedback and live LLM benchmark runs land.)*
