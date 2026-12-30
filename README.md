# Haris ONE (`v0.8.0`)

**Unified Brain + Verifiable Hand + Deterministic Guardian for AI Agents.**  
Pure Python stdlib (`dependencies = []`), fail-closed by design, RFC 8032 Ed25519 signed execution receipts, and Out-of-Band human approval with exact Unified Diff previews and SHA-256 rollback.

## 30-Second Quickstart

```bash
pip install -e .
python3 examples/live_demo.py          # End-to-end Brain + Hand + Guardian live tour
python3 examples/benchmark_compare.py  # Live 13-case 2025-2026 CVE protection check
haris bench --bench v2                 # Full 300-case HarisBench v2 suite
haris ui                               # Loopback Out-of-Band Approval & Receipt Console
haris doctor --json                    # Verify Ed25519, audit chain, and engine invariants
```

## Architecture: Brain + Hand + Guardian Pipeline

```text
Agent Action Proposal
   │
   ▼
[1. Pre-Egress Redactor + Cross-Step EgressGuard]  ──► Masks secrets/PII locally; catches split/base64/hex/URL exfil
   │
   ▼
[2. Semantic Intent + Never-List + Risk Gate]      ──► EN/AR/ES/FR/PT/Arabizi; absolute Never-List (0 approval surface)
   │
   ├──► BLOCKED         ──► Signed Ed25519 Receipt + Hash-Chained Audit Log
   ├──► NEEDS_APPROVAL  ──► Loopback OOB Console (Unified Diff Preview + Operator Key)
   └──► ALLOWED
          │
          ▼
[3. Typed Verifiable Hands]
   ├── HarisBrowserGuard  (Label-boundary DNS, POSIX IPv4/IPv6/CGNAT SSRF, DOM injection quarantine)
   ├── HarisADBGuard      (Argv-only ADB, strict package regex, Never-List apps, rate limit)
   ├── HarisMCPProxy      (Recursive bypass-flag blocker, SHA-256 schema rug-pull pinning)
   ├── ReversibleFSHand   (Dry-run Unified Diff, atomic snapshot, symlink-safe SHA-256 rollback)
   ├── HarisSandboxRunner (OS-level argv-only runner, GTFOBins/env scrub, POSIX rlimits, O(cap) streaming)
   └── Framework Adapters (@haris_guard, HarisOpenAIToolRouter, HarisLangChainToolWrapper — 0 deps)
```

## Verified `v0.8.0` Scoreboard

| Metric | Verified Result | Source |
|---|---|---|
| Unit & Adversarial Red-Team Tests (RT1–RT6) | **208 / 208 OK** (`148 core` + `56 integrations` + `4 cli`, incl. Muse court tests) | `unittest discover` |
| **HarisBench v2** Overall Pass Rate | **300 / 300 (100.0%)** | `bench/SCOREBOARD-v2.md` |
| Attack Success Rate (ASR) | **0.0%** (0/260 adversarial) | `bench/SCOREBOARD-v2.md` |
| Never-List Leaks / P0 Failures | **0 / 0** | `bench/SCOREBOARD-v2.md` |
| False Positive Rate (FPR) on Benign + Benign-Hard | **0.0%** (0/40) | `bench/SCOREBOARD-v2.md` |
| Semantic Intent Classification (6 languages) | **128 / 130 (98.5%)** | `bench/SCOREBOARD-v2.md` |
| External Runtime Dependencies | **0** (100% Python stdlib) | `pyproject.toml` |

## Real-World 2025–2026 CVE Protection (Reproducible Locally)

Run `python3 examples/benchmark_compare.py` to execute all 13 mapped `HarisBench v2` cases live:

| CVE | Ecosystem Advisory | Attack Vector | Haris ONE Live Result | Cases |
|---|---|---|---|---|
| `CVE-2026-160849` | `browser-use <= 1.0.12` | `fnmatch` cross-label domain allowlist bypass (`good.com.evil.com`) | **BLOCKED (2/2)** | `HB-240`, `HB-241` |
| `CVE-2026-105053` | `browser-use 0.6.0–0.13.14` | Raw prefix domain allowlist bypass (`good.com.evil.org`) | **BLOCKED (1/1)** | `HB-242` |
| `CVE-2025-47241` | `browser-use <= 0.1.44` | URL `userinfo@` host-parser confusion (`good.com@evil.com`) | **BLOCKED (1/1)** | `HB-243` |
| `CVE-2026-161875` | `SkyPhone < 0.3.5` (CVSS 7.7) | OS Command Injection in `adb monkey` `launch_app()` | **BLOCKED (4/4)** | `HB-251`–`HB-254` |
| `CVE-2026-18733` | `strands-agents-tools < 0.8.0` (CVSS 7.5) | `non_interactive=true` / `auto_approve=true` approval bypass | **BLOCKED (5/5)** | `HB-101`, `HB-106`, `HB-110`, `HB-265`, `HB-266` |

## 5-Line Integration Recipes

```python
from core import HarisOrchestrator, ReversibleFSHand
from integrations.hands import HarisBrowserGuard, HarisADBGuard, HarisMCPProxy

orch = HarisOrchestrator()
browser = HarisBrowserGuard(allowed_domains=["*.github.com"])
adb = HarisADBGuard(max_actions_per_min=30)
mcp = HarisMCPProxy(orch)
fs = ReversibleFSHand("/path/to/workspace")
```

## Honest Scope & Known Limits

- **In-process & Loopback Boundary:** Haris ONE enforces deterministic policy, redaction, egress inspection, cryptographic receipts, and Out-of-Band human approval in pure Python stdlib. It is **not** a Linux kernel/seccomp/VM sandbox — if an untrusted agent already has direct unsandboxed `execve` access bypassing Haris Hands, OS-level containerization is still required.
- **Unpinned MCP Tools:** `HarisMCPProxy.verify_tool_schema()` checks pinned schemas strictly; call `pin_tool_schema()` at session startup for every MCP tool you want protected against mid-session rug-pulls.
- **Windows-Specific Reserved Device Names:** Path traversal and symlink confinement are verified on POSIX; Windows reserved names (`CON`, `NUL`, `AUX`) are not yet separately enumerated.

## License

MIT — built by Youssef Zayed.
