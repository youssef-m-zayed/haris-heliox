# Security Policy

## Supported Versions

| Version | Supported | Security Model |
| :--- | :---: | :--- |
| `3.0.x` | Yes | Fail-closed Guard + RT1–RT7 Hardened + RFC 8785/9162 ProofChain |
| `2.0.x` | Security fixes only | Fail-closed Guard + RT1–RT6 Hardened |
| `< 2.0.0` | No | Upgrade to `3.0.x` |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

1. Use **GitHub Private Vulnerability Reporting** (`Security` -> `Advisories` -> `Report a vulnerability`) on `https://github.com/youssef-m-zayed/haris-heliox`.
2. Include a minimal reproduction script, affected module/function, expected vs. actual behavior, and whether the bypass violates a Hard Invariant (Never-List, Sandbox confinement, SSRF/Egress guard, Approval separation, or ProofChain integrity).

### Response SLA
- **Acknowledgement:** within 48 hours.
- **Triage & Severity Assessment (CVSS 4.0):** within 5 business days.
- **Fix & Regression Test:** Every verified vulnerability MUST ship with a permanent automated regression test under `core/tests/` or `integrations/tests/` before release.

## Scope & Hard Invariants
- **In Scope:** Any bypass of `core/gate.py` Never-List, `core/sandbox_runner.py` OS confinement, `core/egress_guard.py` / `integrations/hands.py` SSRF & DNS-rebinding guards, `core/vision_loop.py` `NeverWindowGuard` / `ClipboardFirewall`, `core/agent_memory.py` skill integrity seal, `core/proof_chain.py` RFC 8785/9162 verification, or loopback/CSP/operator-key enforcement in `integrations/approval_console.py` and `integrations/studio_app.py`.
- **Out of Scope:** Compromise of the underlying OS kernel/root account, physical access to the unlocked machine, or weight-level compromise of third-party remote LLM APIs.
