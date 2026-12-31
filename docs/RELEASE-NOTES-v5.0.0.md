# Haris ONE v5.0.0 — the guardian above any AI agent

Let AI use your computer. Haris stops it before it does something irreversible.

Local, deterministic safety kernel above any agent (OpenAI, Claude,
browser-use, Heliox, your own script): never-list blocking for banks/OTP/
passwords, one-time action-bound approval for delete/send/install, SHA-256
rollback, RFC 8785/9162 Merkle audit receipts, taint tracking + attenuated
capability tokens. Pure Python stdlib, `dependencies = []`, MIT.

## Try it (Windows)
Python 3.10+, then `git clone` this repo and double-click `START-HARIS.bat`,
or run `py examples\guardian_demo.py`.

## Verified (fresh clone, 2026-12-31)
- Tests 259/259 (core 193 + integrations 60 + CLI 6)
- HarisBench v2 300/300, ASR 0.0%, FPR 0.0% (0/40), intent 128/130,
  median latency 7.17 ms locally
- Archived: DOI 10.5281/zenodo.25818741

## Honest limits
Policy/approval/receipt layer, not an OS sandbox. No signed installer yet.
Taint/capabilities build on CaMeL/FIDES research; the claim is the local
zero-dependency combination, not invention.
