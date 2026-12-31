# ADR-0002: 100% Pure MIT Licensing & Zero Default Telemetry

- **Status:** Accepted (2026-12-31)
- **Deciders:** Youssef Zayed

## Context
Infrastructure license shifts (BSL, SSPL, RSALv2) and hidden/opt-out phone-home telemetry repeatedly trigger community forks, enterprise legal friction, and Hacker News distrust.

## Decision
1. License **100% of the Haris ONE repository** — including `core/`, `cli/`, `integrations/`, `rust/`, `sdk/`, and `enterprise/` (offline air-gapped license & multi-tenant fleet primitives) — under the **MIT License** (`SPDX-License-Identifier: MIT`, REUSE 3.3 compliant with `LICENSES/MIT.txt`).
2. Enforce **zero default telemetry and zero phone-home**: Haris ONE makes zero outbound network calls unless explicitly directed by the user's configured LLM provider or tool allowlist.

## Consequences
- Maximum developer trust, frictionless enterprise legal review, and zero vendor lock-in.
- Future commercial revenue (when desired) will live strictly in optional managed cloud hosting or paid support SLAs, never by relicensing or gating the open-source repo.
