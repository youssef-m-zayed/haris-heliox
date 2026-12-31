# Haris ONE v6.0 — Audit × PRD integration roadmap
**Date:** 2026-12-31 · Merges Youssef's comprehensive audit (product/intelligence/DX,
Rust hybrid core + Python/TypeScript, security/isolation/crypto/protocols,
enterprise verticals) with `DEEP-RESEARCH-MARKET-PRD-PLAN-2026-12-31.md`.

## Honest status (no inflated claims)
- Python product v5.0.0 is the shipping reference. **Rust is a spike, not a
  core**: `rust/haris-core` (never-list kernel, zero deps) is not wired into
  the product and was not compiled in the authoring environment (no cargo);
  CI `cargo test` is its first compiler. No PyO3/napi binding exists yet.
- TypeScript client exists and is tested: `integrations/typescript/haris.ts`
  (zero deps, loopback-only, fail-closed).
- Policy packs were accepted (`--pack clinic`) but **never applied** before
  2026-12-31. Now real: `core/policy_packs.py`, narrowing-only, wired into
  `CoreGateEngine.decide`, unknown pack fails closed.

## Audit pillar → PRD → done / next
### 1. Product, intelligence, developer experience
Done now: `haris explain` (plain-language verdict+why, offline), `haris packs`,
guardian demo + Windows-first quickstart (PRD Must 1–3).
Next: replayable decision log in Studio; 3 real-task templates; stranger
gate 4/5 ≤3 min (PRD Must 1) before Show HN.
### 2. Rust hybrid core + Python/TypeScript
Done now: TS client + tests; Rust never-list spike + CI job.
Next (strangler, in order): (a) shared verdict corpus Python↔Rust parity in
CI; (b) port normalize/intent hot path; (c) PyO3 wheel + napi package behind
the same `decide()` contract; (d) only then claim "hybrid core". Python stays
reference until parity is proven — a rewrite without parity is a regression.
### 3. Security, isolation, crypto, protocols
Already in v5: never-list, bound one-time approval, taint, capabilities,
Merkle receipts (RFC 8785/9162), Ed25519 receipts, loopback daemon, MCP.
Done now: packs cannot widen a block (tested); pack-block drops approval
token. Next: approval-token issuance for pack-upgraded `needs_approval`
(currently verdict-only — safe but not yet approvable); signed installer;
executor/signing-key isolation; second adversarial court, zero P0.
### 4. Enterprise verticals
Done now: 7 packs — dev, clinic, office, law, finance, home, school —
each forbid/require-approval rules for its sector (patient export, prod
delete, payroll/ledger delete, privileged client files, exam leak).
PRD ICP-2 (regulated SMB without CISO: clinic/law/accounting) is the revenue
wedge; packs are its entry product. Next: 15–20 customer interviews before
any vertical claim; policy-pack authoring docs; per-vertical demo.

## Sequencing rule (audit + PRD agree)
Distribution/entry-door before features. v6 work that does not shorten
time-to-first-guarded-action or borrow an audience waits behind the
stranger gate. Won't (unchanged): own GUI model, bank automation, SaaS
before demand proof, bought stars.
