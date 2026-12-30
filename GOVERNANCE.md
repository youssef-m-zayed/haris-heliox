# Haris ONE Governance

## Project Model
Haris ONE (`haris-heliox`) is an open-source project released under the **MIT License** with transparent, merit-based engineering governance.

## Roles
- **Lead Maintainer:** Youssef Zayed (`@youssef-m-zayed`) — holds release signing authority, security advisory triage, and architectural stewardship.
- **Contributors:** Anyone submitting Pull Requests, adversarial red-team benchmarks, or documentation improvements under the MIT License.
- **Security Reviewers:** Maintainers or invited researchers who audit changes to `core/gate.py`, `core/sandbox_runner.py`, `core/vision_loop.py`, and `core/proof_chain.py`.

## Decision & Release Process
1. All changes to `main` require passing CI (`unittest` suites, `HarisBench v2` 0.0% ASR/FPR gate, SPDX check, and CycloneDX 1.6 SBOM generation).
2. Releases follow Semantic Versioning (`MAJOR.MINOR.PATCH`).
3. Every release publishes a deterministic `sbom.cdx.json` asset attesting zero mandatory runtime dependencies.

## Access Continuity
To support OpenSSF Best Practices continuity, release procedures, threat models (`docs/THREAT_MODEL.md`), and verification commands are fully documented in-repo so any qualified co-maintainer designated by the Lead Maintainer can triage security issues and cut reproducible releases within 7 days.
