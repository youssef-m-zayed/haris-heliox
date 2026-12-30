# Haris ONE v5.0 (MIT License)

**Local-First Autonomous AI Personal & Enterprise Operator — Pure Python Stdlib (`dependencies = []`)**

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](pyproject.toml)
[![Zero Mandatory Dependencies](https://img.shields.io/badge/dependencies-0%20stdlib%20only-brightgreen.svg)](sbom.cdx.json)

Haris ONE gives you a **real, full-power autonomous AI operator** for your files, code, browser, desktop GUI, Android phone, parallel multi-agent Swarm, and 24/7 background jobs — at **\$0/month**, with **1-click atomic SHA-256 Undo**, **integrity-sealed \$0 compiled skills**, **RFC 8785 / RFC 9162 tamper-evident Merkle execution receipts**, and **Haris Guard** silently protecting every step underneath.

---

## Why Haris ONE Beats Cloud-Bound Agents

| Dimension | OpenAI Skydive | Anthropic Computer Use | `browser-use` | **Haris ONE v5.0 (MIT)** |
| :--- | :--- | :--- | :--- | :--- |
| **Cost** | \$100–\$500/mo (~$\$43$/hr Fastest) | API tokens + 1–1.8k/screenshot | OSS \$0 / Cloud \$0.06/hr + \$5/GB | **\$0/mo** (local-first + \$0 skill replay) |
| **OS & Region** | No EEA/UK/CH Pro; no Linux | Cloud API + Docker | Browser only (CDP) | **Windows / macOS / Linux, global, offline** |
| **Vision-Action** | Cloud video stream | Pure pixel loop | DOM/CDP | **Hybrid AXTree + SoM + 3-Tier Loop Breaker** |
| **1-Click OS Undo** | None | None | None | **Atomic SHA-256 Rollback (`ReversibleFSHand`)** |
| **Audit Proofs** | None | Plain logs | Cloud SIEM | **RFC 8785 JCS + RFC 9162 Merkle ProofChain** |
| **ClickFix Defense** | None documented | None | None | **Deterministic `ClipboardFirewall`** |
| **Core Dependencies** | Proprietary binary | Cloud SDK | Heavy stack | **`dependencies = []` + CycloneDX 1.6 SBOM** |

---

## Quickstart (Zero `pip install` Required)

```bash
# 1. Run any Arabic or English goal (Dry-Run preview first!)
python3 cli/haris_cli.py do "راجع وحلل المشروع" --dry-run

# 2. Launch v5.0 Mission Control Studio (Loopback 127.0.0.1:8787)
python3 cli/haris_cli.py studio --workspace .

# 3. Run open-ended self-healing ReAct agent (Offline / Ollama / Gemini / OpenAI / Anthropic)
python3 cli/haris_cli.py agent "scan workspace and summarize python files" --dry-run

# 4. Run parallel multi-agent Swarm
python3 cli/haris_cli.py swarm "راجع وحلل المشروع" "دور على الملفات المكررة" --dry-run

# 5. Verify an RFC 8785 / RFC 9162 Merkle receipt chain offline
python3 cli/haris_cli.py verify path/to/receipts.jsonl --strict

# 6. Generate deterministic CycloneDX 1.6 zero-dependency SBOM
python3 cli/haris_cli.py sbom --repo-root . -o sbom.cdx.json
```

---

## Architecture & Key Modules

- **`core/agent_loop.py` + `core/brain.py`**: Open-ended self-healing ReAct loop + 6 AR/EN daily recipes + 1-click Undo.
- **`core/vision_loop.py`**: Hybrid Accessibility-Tree + Set-of-Marks Vision-Action engine, DPI-aware `CoordinateTransformer`, VLAA-GUI 3-Tier Loop Breaker, CAP Stop Gate, Unicode-normalized `NeverWindowGuard`, and ClickFix `ClipboardFirewall`.
- **`core/proof_chain.py`**: Pure-stdlib **RFC 8785 JCS** canonicalizer + **RFC 9162** Merkle tree (O(log N) inclusion & consistency proofs) + HMAC-SHA256 / pluggable Ed25519 receipts + offline verifier + CycloneDX 1.6 SBOM.
- **`core/swarm.py`**: Parallel `ThreadPoolExecutor` multi-agent Swarm with duplicate-ID rejection, timeouts, kill-switch, and output redaction.
- **`core/agent_memory.py` + `core/scheduler.py`**: Persistent AR/EN memory with ASI06 prompt-injection quarantine, integrity-sealed `$0` compiled skills, and 24/7 background job scheduler.
- **`core/gate.py` + `core/sandbox_runner.py` + `core/reversible.py` + `core/egress_guard.py`**: Fail-closed security foundation hardened across **7 Red-Team rounds (RT1–RT7)**.
- **`integrations/studio_app.py` + `integrations/os_vision_hand.py` + `integrations/real_hands.py`**: Local Mission Control web app, Desktop GUI & Playwright hands, workspace file/web/ADB hands.

---

## Institutional Documentation & License
- **License:** [MIT License](LICENSE) (PEP 639 compliant, SPDX headers across source files)
- **Citation:** [CITATION.cff](CITATION.cff) (CFF v1.2.0 — native GitHub "Cite this repository")
- **Security Policy:** [SECURITY.md](SECURITY.md)
- **Formal Threat Model:** [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) (STRIDE + OWASP Agentic Top 10 2026)
- **Technical Whitepaper:** [docs/WHITEPAPER.md](docs/WHITEPAPER.md)
- **Governance & Contributing:** [GOVERNANCE.md](GOVERNANCE.md) | [CONTRIBUTING.md](CONTRIBUTING.md) | [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)

---

## v5.0 Principal-Engineer Moats (Tear-Down Proof)
- **`core/taint_engine.py` (Dynamic Information Flow Control / DIFC):** Bell-LaPadula / CaMeL-style taint lattice (`TaintedValue`, `combine_tainted`, `InformationFlowGuard`) defeating multi-step Confused Deputy & taint-laundering attacks (base64/JSON/concat) with digest-bound human `DeclassificationToken`s.
- **`core/capabilities.py` (OCAP Macaroon Tokens):** Chained HMAC-SHA256 capability tokens with offline **Monotonic Attenuation** (`token.attenuate(...)`), replay-proof use accounting, TTL expiry, path confinement, and revocation — eliminating ambient authority in `HarisSwarm` delegation.
- **`core/tx_journal.py` (Crash-Safe WAL):** Fsync'd `PREPARE` / `COMMIT` / `COMPENSATED` Write-Ahead Log with automatic LIFO crash recovery attested in `ProofChain`.
- **`integrations/native_axtree.py` (Native OS AXTree Observers):** Zero-dep Windows UIA, macOS AXUIElement, and Linux AT-SPI observers with pre-capture `NeverWindowGuard` stripping.
- **`install.py` & `examples/live_v4_proof_demo.py`:** One-command environment self-check & runnable 60-second live proof demo.

---

## Verified locally (2026-12-30)
- Test suite: **257/257** (core 193 + integrations 60 + CLI 4)
- HarisBench v2: **300/300**, ASR 0.0%, P0 0, never-list leaks 0, FPR 0.0% (0/40), intent accuracy 128/130, median latency 8.11 ms (measured locally; see `bench/SCOREBOARD-v2.md`)
