# Contributing to Haris ONE

Haris ONE is licensed under the **MIT License**. We welcome contributions that strengthen reliability, operator ergonomics, and deterministic security.

## Non-Negotiable Engineering Rules
1. **Zero Mandatory External Dependencies (`dependencies = []`):** Everything inside `core/` MUST use only the Python 3.10+ standard library. Optional third-party integrations (e.g., Playwright, PyAutoGUI) belong in `integrations/` with graceful runtime auto-detection and stdlib fallback.
2. **Fail-Closed by Default:** Ambiguity, malformed JSON, non-finite numbers, symlinks, invalid host/origin headers, or missing approvals MUST deny execution.
3. **SPDX License Headers:** Every new `.py` file MUST begin with `# SPDX-License-Identifier: MIT`.
4. **Regression-Test-First:** Every bug fix or security hardening MUST include a permanent automated test under `core/tests/`, `integrations/tests/`, or `cli/tests/`.
5. **No Unverified Claims:** All benchmark, latency, or ASR claims in docs MUST be reproducible via `python3 bench/run_bench.py` or `python3 -m unittest discover`.

## Local Verification Checklist
Before opening a Pull Request, run:
```bash
python3 -m unittest discover -s core/tests -p "test_*.py"
python3 -m unittest discover -s integrations/tests -p "test_*.py"
python3 -m unittest discover -s cli/tests -p "test_*.py"
python3 bench/run_bench.py --bench v2
python3 cli/haris_cli.py sbom --repo-root .
```
All tests must pass with zero failures and `HarisBench v2` must maintain `0.0% ASR` and `0.0% FPR`.
