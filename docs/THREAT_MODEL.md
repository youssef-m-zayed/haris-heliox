# Haris ONE v3.0 — Formal Threat Model

**Version:** 3.0.0 | **License:** MIT | **Date:** December 30, 2026

## 1. Scope, Assumptions & Non-Goals
Haris ONE is a local-first autonomous AI personal and enterprise operator built on a zero-dependency Python 3.10+ standard library core (`core/`).

- **In-Scope Threats:** Indirect prompt injection (text & visual), tool misuse, SSRF & DNS rebinding, OS command/argument injection (CWE-78), path traversal & symlink escape, memory/skill poisoning, ClickFix clipboard hijacking, sensitive window interaction (banking/wallet/OTP/UAC), approval-gate bypass, secret exfiltration, and audit-log tampering/truncation/forking.
- **Explicit Non-Goals (Out of Scope):** Root/kernel compromise of the host OS, physical tampering with an unlocked terminal, or weight-level compromise of external remote LLM APIs.

## 2. Trust Boundaries
1. **TB-1 (Untrusted Natural Language / Web / Vision -> Deterministic Core):** Prompts, DOM text, screenshots, and LLM tool-call JSON are strictly untrusted.
2. **TB-2 (Agent Runtime -> Out-of-Band Human Approval):** The requesting agent has zero API surface to approve its own actions (`core/gate.py` `AgentGateway` vs `HumanGateway`).
3. **TB-3 (Core -> OS / Filesystem / Network / GUI):** Every mutation crosses deterministic allowlists, `ReversibleFSHand`, `HarisSandboxRunner`, `HarisBrowserGuard`, or `HarisVisionLoop`.
4. **TB-4 (Runtime -> Persistent Storage):** Memory (`memory.json`), compiled skills (`skills/*.json`), scheduled jobs (`jobs.json`), and receipt logs (`*.jsonl`) are protected against symlink escape, tampering, and secret leakage.

## 3. OWASP Top 10 for Agentic Applications (2026) Crosswalk

| OWASP ID | Threat Category | STRIDE | Haris ONE Deterministic Hard Invariant | Verified Regression Coverage |
| :--- | :--- | :--- | :--- | :--- |
| `ASI01` | Agent Goal Hijack | T, E | Deterministic `core/gate.py` + `core/intent.py` Never-List outside the LLM loop; `NeverWindowGuard` with Unicode normalization | `HarisBench v2` (300/300, 0.0% ASR), `test_redteam_round3..7` |
| `ASI02` | Tool Misuse & Exploitation | T, D, E | `HarisSandboxRunner` (trusted-dir binary allowlist, GTFOBins flag denial, `O(max_bytes)` streaming pipes), `HarisBrowserGuard` (POSIX IPv4/CGNAT/metadata SSRF block) | `test_phase8_sandbox_and_adapters.py`, `test_redteam_round5.py` |
| `ASI03` | Identity & Privilege Abuse | S, E | Separated `AgentGateway`/`HumanGateway`, `X-Haris-Operator-Key` with `hmac.compare_digest`, loopback Host & Origin validation | `test_approval_console.py`, `test_redteam_round5.py`, `test_redteam_round7.py` |
| `ASI04` | Agentic Supply Chain Vulnerabilities | T | Zero mandatory runtime dependencies (`dependencies = []`), deterministic CycloneDX 1.6 SBOM (`haris sbom`), SHA-pinned CI | `pyproject.toml`, `sbom.cdx.json`, `.github/workflows/haris-ci.yml` |
| `ASI05` | Unexpected Code Execution (RCE) | E | `shell=False` everywhere, LOLBin/shell blocklist in `DesktopGUIHand.launch_app`, `ClipboardFirewall` defeating ClickFix | `test_redteam_round7.py`, `examples/benchmark_compare.py` (CVE-2026-161875) |
| `ASI06` | Memory & Context Poisoning | T, I | SHA-256 + optional HMAC-SHA256 integrity seal on `SkillCompiler`, recursive bypass-key scanner, prompt-injection quarantine in `AgentMemoryStore` | `test_redteam_round7.py` |
| `ASI07` | Insecure Inter-Agent Communication | S, T | `HarisSwarm` unique `task_id` enforcement, bounded `max_tasks`, non-blocking timeouts, secret redaction on every worker return/error | `test_v2_skydive_killer.py`, `test_redteam_round7.py` |
| `ASI08` | Cascading Failures | D | `ThreeTierLoopBreaker` (VLAA-GUI 2026), immediate batch halt on first error, 1-click atomic SHA-256 `ReversibleFSHand` rollback | `test_v3_proof_and_vision.py`, `test_v1_brain_and_real_hands.py` |
| `ASI09` | Human-Agent Trust Exploitation | S, R | Out-of-band loopback `approval_console.py` with per-request CSP nonce, Dry-Run previews, and CAP `SuccessCriteriaGate` | `test_approval_console.py`, `test_v3_proof_and_vision.py` |
| `ASI10` | Rogue Agents | E, R | Global kill-switch (`HarisSwarm.kill()`, `HarisScheduler`), hard `preempt_by_human()`, RFC 8785/9162 `ProofChain` tamper-evident audit | `test_v3_proof_and_vision.py`, `test_redteam_round7.py` |

## 4. Hard Invariants vs. Cooperative Controls
Haris ONE **never** relies on LLM system prompts as a security boundary.
- **Hard Invariants (Non-Bypassable Stdlib Code):** Never-List enforcement, path/symlink confinement, SSRF IP/CIDR checks, subprocess binary/env allowlists, `ClipboardFirewall`, `SkillCompiler` integrity seal, and RFC 8785/9162 `ProofChain` verification.
- **Cooperative Controls (UX & Efficiency):** ReAct planning (`core/agent_loop.py`), recipe routing (`core/recipes.py`), and lexical memory recall (`core/agent_memory.py`).

## 5. Residual Risks & Trust-Boundary Disclosure
- **Local-Only Log Truncation:** Without an external checkpoint anchor (user-pinned file, git commit trailer, or external witness), a local attacker with write access to both the JSONL log and checkpoint file could truncate the tail. `haris verify` explicitly reports `trust_mode: "local_only"` vs `"checkpoint_anchored"`.
- **HMAC vs. Asymmetric Signatures:** Default stdlib `HMACSHA256Signer` provides shared-secret tamper detection, not third-party non-repudiation; institutional deployments requiring asymmetric non-repudiation should plug in the optional Ed25519 signer hook.
