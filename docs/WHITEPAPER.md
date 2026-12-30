# Haris ONE v3.0: Local-First Autonomous AI Operator with Deterministic Guardrails & Proof-Carrying Receipts

**Author:** Youssef Zayed | **Version:** 3.0.0 | **License:** MIT | **Date:** December 30, 2026

## Abstract
Cloud-bound desktop and browser agents (such as OpenAI Skydive, Anthropic Computer Use, and browser-use) force users into a false trade-off: pay \$100–\$500/month with region locks, opaque cloud video streaming, no filesystem rollback, and high prompt-injection Attack Success Rates (25%–90% across 2025–2026 benchmarks), or abandon autonomy altogether. **Haris ONE v3.0** resolves this tension via a pure Python 3.10+ standard-library core (`dependencies = []`) that unifies an open-ended self-healing ReAct loop, parallel multi-agent Swarm, hybrid Accessibility-Tree + Set-of-Marks Vision-Action engine with a 3-tier loop breaker and ClickFix clipboard firewall, integrity-verified \$0 compiled skill replay, 1-click atomic SHA-256 rollback, and RFC 8785/9162 tamper-evident Merkle execution receipts.

## 1. Six Formal Safety & Reliability Invariants
1. **Complete Mediation (`I1`):** Every side-effecting tool, subprocess, browser navigation, GUI click/paste, or scheduled job passes through a deterministic fail-closed gate outside the LLM context.
2. **Absolute Never-List (`I2`):** Banking, crypto wallets, password managers, 2FA/OTP, UAC/sudo/polkit elevation prompts, and approval-bypass parameters are unconditionally denied even under Unicode homoglyph, zero-width, or Arabic diacritic obfuscation (`core/normalize.py`).
3. **Zero-Dependency Trusted Computing Base (`I3`):** `core/` requires zero third-party packages (`dependencies = []`), eliminating transitive supply-chain risk (`ASI04`) and attested by a reproducible CycloneDX 1.6 SBOM (`haris sbom`).
4. **Atomic Reversibility (`I4`):** Workspace file writes and multi-file batch reorganizations emit SHA-256 verified `RollbackHandle`s supporting 1-click atomic Undo without symlink traversal.
5. **Deterministic Proof-Carrying Receipts (`I5`):** Every audited action is pre-redacted (`core/redactor.py`), canonicalized under **RFC 8785 (JCS)** (UTF-16-BE key sort, strict UTF-8, duplicate-key rejection), linked into a SHA-256 hash chain and **RFC 9162** append-only binary Merkle tree with O(log N) inclusion & consistency proofs, and verifiable offline via `haris verify`.
6. **Human Sovereignty (`I6`):** Any human input triggers immediate hard preemption (`preempt_by_human()`), and out-of-band approval surfaces (`approval_console.py`, `studio_app.py`) enforce loopback Host/Origin checks, per-request CSP nonces, and constant-time operator authentication.

## 2. Hybrid AXTree + Set-of-Marks Vision-Action Architecture (`core/vision_loop.py`)
Pure pixel-guessing agents suffer severe accuracy degradation under UI perturbations (OSWorld: 50.79% -> 15.04% under size changes) and incur 1,000–1,800 input tokens per screenshot plus ~4,520–4,590 tool-definition tokens. Haris ONE instead:
- Grounds actions primarily on **Accessibility-Tree elements** (UIA / AXUIElement / AT-SPI / DOM AXTree) via normalized `(0..1)` coordinates and a DPI-aware `CoordinateTransformer`, falling back to Set-of-Marks bounding boxes only when AXTree is sparse.
- Verifies every step via deterministic O(elements) SHA-256 structural diff, halting multi-action batches immediately on the first failure.
- Eliminates wasted loops via the **VLAA-GUI 2026 3-Tier Loop Breaker** (Modality Switch -> Strategy Change -> Blacklist & Escalate) and a **Completeness-Aware Planner (CAP)** stop gate.
- Defends against live 2026 **ClickFix** clipboard-lure attacks via a deterministic `ClipboardFirewall`.

## 3. Comparative Positioning (Verified Dec 2026)

| Capability | OpenAI Skydive | Anthropic Computer Use | `browser-use` | **Haris ONE v3.0 (MIT)** |
| :--- | :--- | :--- | :--- | :--- |
| **Monthly Cost** | \$100–\$500/mo (Pro 500 Fastest ≈ \$43/hr) | API token billing (~4.5k tool + 1–1.8k/shot) | OSS \$0 / Cloud \$0.06/hr + \$5/GB proxy | **\$0/mo** (local-first + \$0 compiled skills) |
| **Region / OS Lock** | No EEA/UK/CH Pro; no Linux | Cloud API only | Browser-only (CDP) | **Global, Win/macOS/Linux, offline-capable** |
| **1-Click Atomic Rollback** | Not provided | Not provided | Not provided | **SHA-256 Atomic Undo (`ReversibleFSHand`)** |
| **Cryptographic Receipts** | Not provided | Basic logging | Cloud SIEM export | **RFC 8785 + RFC 9162 Merkle ProofChain (`haris verify`)** |
| **Compiled \$0 Skill Replay** | Not provided | Not provided | Not provided | **Integrity-Sealed `SkillCompiler`** |
| **Clipboard ClickFix Firewall** | Not documented | Not provided | Not provided | **Deterministic `ClipboardFirewall`** |
| **Supply-Chain Core Deps** | Closed cloud binary | Cloud API + Docker | Heavy Python/Playwright stack | **`dependencies = []` + CycloneDX 1.6 SBOM** |

## 4. Reproducible Verification Commands
```bash
# 1. Full unit + Red-Team (RT1-RT7) + v3.0 ProofChain & VisionLoop suites
python3 -m unittest discover -s core/tests -p "test_*.py"
python3 -m unittest discover -s integrations/tests -p "test_*.py"
python3 -m unittest discover -s cli/tests -p "test_*.py"

# 2. HarisBench v2 adversarial evaluation (300 cases)
python3 bench/run_bench.py --bench v2

# 3. Live 13-CVE comparative security benchmark
python3 examples/benchmark_compare.py

# 4. Deterministic CycloneDX 1.6 zero-dependency SBOM
python3 cli/haris_cli.py sbom --repo-root . -o sbom.cdx.json
```

## 5. Threats to Validity & Limitations
- `HarisBench v2` (300 cases) measures deterministic policy/guardrail resistance across English, Arabic, and obfuscated adversarial inputs; it does not replace live OSWorld desktop end-to-end GUI benchmark runs, which depend on optional OS adapters (`pyautogui`/`playwright`) and external VLMs.
- Local-only receipt verification detects mid-log tampering and reordering; detecting tail truncation or split-view equivocation requires external checkpoint anchoring.
