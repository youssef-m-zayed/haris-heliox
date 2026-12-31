# Haris ONE — the guardian above any AI agent

**Let AI use your computer. Haris stops it before it does something irreversible.**

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](pyproject.toml)
[![Zero Mandatory Dependencies](https://img.shields.io/badge/dependencies-0%20stdlib%20only-brightgreen.svg)](sbom.cdx.json)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25818741.svg)](https://doi.org/10.5281/zenodo.25818741)

Haris ONE is **not another agent**. It is a local, deterministic safety kernel
that sits **above any agent** — OpenAI, Claude, browser-use, Heliox, your own
script — and mediates every side effect outside the model context:

- **Block** — banks, wallets, OTP, passwords, seed phrases: never-list, no
  approval path exists, even if a human says yes.
- **Approve** — delete / send / install / transact need your one-time,
  action-bound approval. Rare by design, so you actually read it.
- **Undo** — file changes carry SHA-256-verified rollback.
- **Prove** — tamper-evident Merkle audit receipts (RFC 8785 / RFC 9162),
  verifiable offline.
- **Contain** — taint tracking (DIFC) + attenuated capability tokens stop
  prompt-injected agents from laundering secrets into shell/URL sinks.

Pure Python stdlib, `dependencies = []`, MIT, $0/month, works offline.

## See it in 10 seconds

```text
$ py examples\guardian_demo.py
Haris ONE — the guardian above any AI agent
1) Agent tries to send your bank OTP   -> BLOCKED (executed=False)
2) Agent tries to delete a file, no approval -> BLOCKED (executed=False)
3) Approved edit executed               -> file now 'changed by agent'
   One-click Undo (SHA-256 verified)    -> ok=True, file back to 'important'
Audit chain valid: True | DEMO COMPLETE
```

## Quickstart — Windows first

Requires Python 3.10+ ([python.org](https://www.python.org/downloads/) — tick
*"Add python.exe to PATH"*). No `pip install` needed.

```powershell
git clone https://github.com/youssef-m-zayed/haris-heliox.git
cd haris-heliox
.\START-HARIS.bat
```

Or step by step (`py` and `python` both work on Windows):

```powershell
py examples\guardian_demo.py
py cli\haris_cli.py doctor
py cli\haris_cli.py agent "scan workspace and summarize python files" --dry-run
py cli\haris_cli.py do "راجع وحلل المشروع" --dry-run
```

No git? Download the ZIP from the green **Code** button on GitHub, unzip, then
double-click `START-HARIS.bat`.

## Quickstart — macOS / Linux

```bash
git clone https://github.com/youssef-m-zayed/haris-heliox.git
cd haris-heliox
python3 examples/guardian_demo.py
python3 cli/haris_cli.py doctor
python3 cli/haris_cli.py agent "scan workspace and summarize python files" --dry-run
python3 cli/haris_cli.py studio --workspace .   # local Mission Control, 127.0.0.1:8787
```

Arabic guide: [TRY-ON-YOUR-PC-AR.md](TRY-ON-YOUR-PC-AR.md)

## How it fits with your agent

Haris does not replace the eyes and hands of OpenAI / Anthropic / browser-use.
It is the layer they do not ship: a neutral, local-first gate every action
must pass — allowed, your approval, or blocked — with receipts and rollback.
Adapters included for MCP, browser, ADB (Android), desktop GUI, and swarm
delegation; the kernel itself has zero dependencies.

## Verified numbers (fresh clone, 2026-12-31)

- Test suite: **278/278** (core 212 + integrations 60 + CLI 6)
- HarisBench v2: **300/300**, ASR 0.0%, P0 0, never-list leaks 0,
  FPR 0.0% (0/40), intent accuracy 128/130, median latency 6.44 ms
  (measured locally; see `bench/SCOREBOARD-v2.md`)
- Archived release: DOI [10.5281/zenodo.25818741](https://doi.org/10.5281/zenodo.25818741)

## Policy packs, explain, TypeScript (v6 audit, 2026-12-31)

```bash
python3 cli/haris_cli.py packs
python3 cli/haris_cli.py explain --pack clinic --type send --text "send patient medical records"
# Verdict: BLOCKED ... Pack clinic: forbid via clinic-no-patient-export
```

7 narrowing-only vertical packs (`dev clinic office law finance home school`):
a pack can forbid or require approval, never allow what the never-list
blocked. TypeScript client (zero deps, loopback-only, fail-closed):
`integrations/typescript/haris.ts`. Rust hybrid core is a **spike only**
(`rust/haris-core`, never-list kernel, CI-compiled, not wired into the
product yet) — see [docs/V6-ROADMAP.md](docs/V6-ROADMAP.md).

## Honest limits

- Haris is a policy/approval/receipt layer, **not an OS-level sandbox**. An
  agent that bypasses the gate entirely is outside its reach — route actions
  through Haris or do not run the agent.
- Taint tracking and capability tokens build on published research (CaMeL,
  FIDES); Haris claims the combination — taint + capabilities + proof chain +
  rollback + bound approval, local and zero-dependency — not invention of
  either idea.
- No signed installer yet; run from source as above. Never test with real
  banks, OTPs, or passwords.

## Documentation & license

- [Threat model](docs/THREAT_MODEL.md) · [Whitepaper](docs/WHITEPAPER.md) ·
  [Security policy](SECURITY.md) · [Citation](CITATION.cff)
- [Contributing](CONTRIBUTING.md) · [Code of conduct](CODE_OF_CONDUCT.md) ·
  [Governance](GOVERNANCE.md)
- License: [MIT](LICENSE)

## v6.0 full stack (2026-12-31)

Model router (`haris route`), tiered bi-temporal memory with secret
redaction, chat approval gateway (decision-bound signed tokens),
durable replay journal, zero-DNS egress proxy with DNS-rebinding guard,
Linux Landlock isolation (`haris sandbox-check`), attestation
(C2SP/SCITT/Cedar-style/MCP/A2A), enterprise air-gap licensing, Rust
workspace + TypeScript SDK. Rust core is present as source; the Python
runtime reports `rust_core=False` until the native module is built and
loaded — no claim otherwise.
