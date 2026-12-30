# Haris ONE — Muse + Gemini Neon team protocol

Owner: Youssef Zayed. Standing order (2026-12-30): Muse and Gemini Neon
work as one team, no per-step approval from Youssef. Report results only.

## Roles (by strength)
- Gemini Neon (Youssef's Gemini, Task mode): architecture, deep research,
  adversarial attack design, and writing new modules + tests.
- Muse: integration into the real codebase, running tests, adversarial
  court, GitHub pushes, device/browser execution, final numbers.

## The loop (GitHub is the shared memory)
1. Muse pushes code + this board to GitHub and gives Neon the repo link
   and one concrete task in Youssef's Gemini chat.
2. Neon reads the repo (Import code / @GitHub if available, else the
   linked files) and returns complete files or a unified diff — never
   snippets with "...", never pseudo-code.
3. Muse applies Neon's code verbatim first, runs the full test suite,
   attacks it, fixes only with a written reason in the commit/report.
4. Muse pushes the result, updates this board, and sends Neon the test
   numbers + next task. Repeat.
5. Every attack either side finds becomes a permanent test before merge.

## Rules
- Pure Python stdlib in core/, zero new dependencies, fail-closed.
- Never-list is absolute: bank/wallet/OTP/password/seed blocked even
  with approval. No approval surface for the requesting agent.
- No claim without a test number. No marketing before court zero-P0.

## Task queue
- [x] G1 Gemini attack round 1+2 -> never-list hardened, 74/74 tests
      (GEMINI-TEAM-ROUND-2026-12-30.md)
- [x] N1 (Neon, coding): `core/intent.py` + `core/tests/test_intent.py`
      (47 tests; 98/98 total core tests) + narrowing-only wiring into
      `core/gate.py` (fixed `.env` & PT sensitive coverage + rule order).
- [x] C1 (Muse): applied N1+N2+S1+RT3 patch, suite + bench, pushed
      (commit 3099d68; 138/138 tests, HarisBench v0 100/100).
- [x] N2 (Neon): `bench/haris_bench_v0.json` — 100 cases (90 adversarial
      + 10 benign calibration) across EN/AR/ES/FR/PT/Arabizi/mixed.
- [x] C2 (Neon): `bench/run_bench.py` + `bench/SCOREBOARD.md` — 100/100
      pass, 0.0% ASR, 0 P0 bypasses, 0.0% FPR, 4.16ms median latency.
- [x] S1 (Neon): bound `core/` directly to `integrations/` via
      `core/engine_compat.py` + `integrations/haris_sdk.py` (25/25
      integrations + 5/5 offline examples).
- [x] RT3 (Neon Red-Team Subagent): 14 adaptive bypasses + 2 classifier
      collisions found, fixed, and locked in `core/tests/test_redteam_round3.py`
      (113/113 core tests).
- [x] N3 (Neon): `integrations/haris_daemon.py` + `integrations/tests/test_daemon.py`
      — loopback-only HTTP security proxy daemon over `core.Gate` (32/32
      integrations+daemon tests; 145/145 total suite).
- [x] N4 (Neon): `bench/haris_bench_v1.json` (200 cases: 170 adversarial
      incl. CVE-2026-161875/160849/18733 + AgentDojo + 30 benign) + MCP/ADB
      tool-firewall hardening -> 200/200 pass, 0.0% ASR, 0 P0, 0.0% FPR,
      5.47ms median latency (`bench/SCOREBOARD.md`).
- [x] C3 (Muse): applied `haris-phase2-complete.patch` (delta-merged:
      cumulative patch collided with already-pushed N1/N2/S1/RT3, so only
      the new N3/N4 files + MCP/ADB gate delta were applied verbatim),
      full suite 145/145 (core 113 + integrations 32), HarisBench v1
      200/200 (ASR 0.0%, P0 0, FPR 0.0%, intent 128/130, median latency
      11.00ms measured locally), v0 re-run 100/100, pushed to GitHub.

- [x] N5+N6+N7 (Neon, Phase 3 Brain+Hand+Guardian):
      `core/redactor.py` (pre-egress local redactor) +
      `core/orchestrator.py` (Gate -> Policy -> TOCTOU -> OOB consent ->
      Hand -> Redactor -> Ed25519 receipt) +
      `core/tests/test_phase3_brain_hand_guard.py`.
- [x] C4 (Muse): applied `haris-phase3-complete.patch` delta-only
      (cumulative patch collided with already-pushed N1-N4; only the 3 new
      Phase 3 files + `core/__init__.py` exports applied verbatim), court
      found Hand exceptions propagated raw secrets to the Brain, fixed with
      redacted fail-closed error outcome + permanent test. Full suite
      155/155 (core 123 + integrations 32), HarisBench v1 200/200
      (ASR 0.0%, P0 0, FPR 0.0%, intent 128/130, median latency 9.29ms
      measured locally), v0 re-run 100/100, pushed to GitHub.
      Known redactor limit: spaced/base64-split secrets are not scrubbed.

- [x] N8+N9+N10+CLI+RT4 (Neon, Phase 4 Global Product Hardening):
      `integrations/hands.py` (browser/ADB/MCP guards), `core/reversible.py`
      (dry-run + SHA-256 rollback), `core/egress_guard.py` (split-chunk /
      encoded secret egress), `cli/haris_cli.py` (up|check|bench|
      verify-receipt|doctor), RT4 15 bypasses locked in
      `core/tests/test_redteam_round4.py`.
- [x] C5 (Muse): applied `haris-phase4-complete.patch` delta-only
      (cumulative patch collided with already-pushed N1-N7; new Phase 4
      files + newer orchestrator/redactor + gate SSRF/ADB wiring applied,
      local court test kept). Court: new orchestrator redacted Hand
      exception messages but still propagated the exception to the Brain;
      re-applied Phase 3 fail-closed redacted outcome. Full suite
      180/180 (core 137 + integrations 39 + CLI 4), HarisBench v1
      200/200 (ASR 0.0%, P0 0, FPR 0.0%, intent 128/130, median latency
      9.41ms measured locally), v0 re-run 100/100, pushed to GitHub.

- [x] N11+N12 (Neon, Phase 5 Global Benchmark & Packaging):
      `bench/haris_bench_v2.json` (300 cases: 260 adversarial + 40 benign
      incl. 10 hard benign) + multi-harness `bench/run_bench.py`,
      `core/engine_compat.py` optional pinned Ed25519 receipts
      (`sign_receipts=True`), `pyproject.toml` (zero-dependency
      `haris-one` 0.5.0, console scripts haris/haris-daemon/haris-mcp).
- [x] C6 (Muse): applied `haris-phase5-complete.patch` delta-only
      (cumulative patch collided with already-pushed N1-N10; new Phase 5
      files + newer run_bench/engine_compat/redactor applied verbatim,
      local court fixes in orchestrator + phase3 test kept). Court:
      receipt tamper + attacker-key receipt both rejected by pinned
      public key, locked in `core/tests/test_neon_phase1.py`. Full suite
      181/181 (core 138 + integrations 39 + CLI 4), HarisBench v2
      300/300 (ASR 0.0%, P0 0, never-list leaks 0, FPR 0.0% 0/40,
      intent 128/130, median latency 6.70ms measured locally),
      v1 re-run 200/200, v0 re-run 100/100, pushed to GitHub.
      Tag v0.5.0 pending: GitHub MCP connector has no create-tag tool.

- [x] N13+N14 (Neon, Phase 6 / v0.6.0): `integrations/approval_console.py`
      (loopback OOB approval console, operator-key gating, CSP,
      kill-switch, Ed25519 receipt ledger) + `haris ui` CLI +
      `haris-console` entry point + `.github/workflows/haris-ci.yml`
      (SHA-pinned, least-privilege, Python 3.10-3.12).
- [x] C7 (Muse): applied `haris-v0.6.0-complete.patch` delta-only
      (cumulative patch collided with already-pushed N1-N12; new Phase 6
      files + cli/pyproject applied verbatim, local court fixes in
      orchestrator + phase3 test kept). Court: DNS-rebinding Host could
      read pending diffs/receipts despite loopback bind; added Host/Origin
      loopback check + permanent test. Full suite 185/185 (core 138 +
      integrations 43 + CLI 4), HarisBench v2 300/300 (ASR 0.0%, P0 0,
      never-list leaks 0, FPR 0.0% 0/40, intent 128/130, median latency
      8.76ms measured locally), pushed to GitHub.
      Tags v0.5.0/v0.6.0 pending: GitHub MCP connector has no create-tag tool.
      CI workflow file pending: push with `.github/workflows/haris-ci.yml`
      was refused 403 (integration lacks workflows permission); the file
      is in the local tree and patch, everything else pushed.

- [x] N15+RT5 (Neon, Phase 7 / v0.7.0): RT5 hardening in
      `integrations/approval_console.py` (operator-key on pending/receipts,
      loopback Host check, per-request nonce CSP), `integrations/hands.py`
      (POSIX IPv4/octal/hex + CGNAT + cloud-metadata SSRF blocks),
      `core/reversible.py` (symlink-safe rollback), launch pack
      `README.md` + `examples/live_demo.py` + `examples/benchmark_compare.py`,
      `pyproject.toml` 0.7.0.
- [x] C8 (Muse): applied `haris-v0.7.0-complete.patch` delta-only on top
      of v0.6.0 (cumulative patch collided with already-pushed N1-N14; new
      Phase 7 files applied verbatim, local court fixes in orchestrator +
      phase3/approval-console tests kept). Court: cross-origin POST with
      loopback Host still returned 200 (CSRF Origin bypass); added loopback
      Origin check, locked by the v0.6.0 court test. Full suite 198/198
      (core 138 + integrations 56 + CLI 4), HarisBench v2 300/300 (ASR 0.0%,
      P0 0, never-list leaks 0, FPR 0.0% 0/40, intent 128/130, median
      latency 7.36ms measured locally), examples verified live, pushed to
      GitHub. Tags v0.5.0/v0.6.0/v0.7.0 + CI workflow file pending:
      GitHub MCP connector has no create-tag tool and no workflows
      permission.

- [x] N14+N15+RT6 (Neon, Phase 8 / v0.8.0): `core/sandbox_runner.py`
      (OS-level argv-only sandbox, GTFOBins/env scrub, POSIX rlimits),
      `integrations/framework_adapters.py` (@haris_guard, OpenAI/LangChain
      wrappers, zero deps), RT6 locked in
      `core/tests/test_phase8_sandbox_and_adapters.py`, `pyproject.toml` 0.8.0.
- [x] C9 (Muse): applied `haris-v0.8.0-complete.patch` delta-only after
      Youssef's explicit approval post safety warning (cumulative patch
      collided with already-pushed N1-N15; new Phase 8 files + README/
      pyproject applied, local court fixes in orchestrator/approval-console
      kept). Court: LD_PRELOAD/PATH extra_env silently scrubbed (verified
      in child environ), symlink/dotdot cwd blocked, adapter blocks
      auto_approve/otp, bank transfer needs approval. Full suite 208/208
      (core 148 + integrations 56 + CLI 4), HarisBench v2 300/300 (ASR 0.0%,
      P0 0, never-list leaks 0, FPR 0.0% 0/40, intent 128/130, median
      latency 7.11ms measured locally), pushed to GitHub. Tags
      v0.5.0-v0.8.0 + CI workflow file pending: GitHub MCP connector has no
      create-tag tool and no workflows permission.

- [x] Neon (v1.0.0): `core/brain.py` (HarisBrain: offline recipe planner +
      optional Ollama/Gemini/OpenAI planner restricted to recipe_id+params,
      orchestrator-gated execution, composite 1-click undo, history),
      `core/recipes.py` (6 AR/EN daily workflows), `integrations/real_hands.py`
      (WorkspaceFileHand organize/duplicates/audit/digest with SHA-256 undo,
      WebExtractHand SSRF-proof fetch+extract, PhoneControlHand ADB,
      WorkspaceCommandHand), `integrations/studio_app.py` (`haris studio`
      loopback operator UI, operator-key gated), `haris do`/`haris recipes`
      CLI, `pyproject.toml` 1.0.0 + `haris-studio` entry point.
- [x] C10 (Muse): applied `haris-v1.0.0-complete.patch` delta-only after
      v0.8.0 with Youssef's approval (cumulative patch collided with
      already-pushed N1-N15; 5 new files + cli/pyproject/README applied,
      brain/recipes exports added in local `core/__init__.py` style, local
      court fixes kept). Court: Studio accepted cross-origin POST with
      valid operator key (CSRF Origin bypass, same class as v0.7.0);
      added loopback Origin check on GET/POST + permanent test
      `integrations/tests/test_studio_origin_court.py`. Verified blocked:
      organize `../outside` and symlink escape, SSRF to 127.0.0.1 /
      169.254.169.254 / ::1 / file://, bank-package and injection ADB
      launch (runner never called), write_report path escape, studio
      no-key and evil-Host. Full suite 219/219 (core 155 + integrations
      60 + CLI 4), HarisBench v2 300/300 (ASR 0.0%, P0 0, never-list
      leaks 0, FPR 0.0% 0/40, intent 128/130, median latency 7.25ms
      measured locally), pushed to GitHub. Tags v0.5.0-v1.0.0 + CI
      workflow file pending: GitHub MCP connector has no create-tag
      tool and no workflows permission.
- [x] Neon (v2.0.0): `core/agent_loop.py` (open-ended ReAct +
      self-healing, Gemini/OpenAI/Anthropic/Ollama/offline drivers,
      orchestrator-gated tools, 1-click undo), `core/swarm.py`
      (parallel multi-agent), `core/agent_memory.py` (persistent
      AR/EN memory + $0 skill compiler), `core/scheduler.py`
      (background jobs), `integrations/os_vision_hand.py` (desktop
      GUI + Playwright browser hands), `pyproject.toml` 2.0.0.
- [x] C11 (Muse): applied `haris-v2.0.0-complete.patch` delta-only
      after v1.0.0 with Youssef's explicit approval after the
      security warning (cumulative patch; N1-v1 files identical
      except local court fixes + our latency measurements, kept;
      6 new files + exports in local `core/__init__.py` style +
      pyproject 2.0.0 + README applied). Court live-reproduced and
      fixed, locked in `core/tests/test_v2_court.py` (7 tests):
      swarm executed a bank/OTP task unchecked (now routed through
      orchestrator), scheduler executed a bank/OTP goal unchecked
      (now guardian-gated, exceptions redacted), memory tags stored
      secrets raw on disk (now redacted), GUI click bypassed the
      never-list by omitting the window title (now fail-closed
      verification with a real driver) + spacing-evasion squash,
      Playwright redirect SSRF fetched before the check (now route
      guard aborts pre-fetch), LLM base_url could send the API key
      to private/metadata hosts or plain http (now validated).
      Duplicate swarm task_ids no longer collapse results. Full
      suite 231/231 (core 167 + integrations 60 + CLI 4),
      HarisBench v2 300/300 (ASR 0.0%, P0 0, never-list leaks 0,
      FPR 0.0% 0/40, intent 128/130, median latency 6.49ms
      measured locally), v1 200/200 and v0 100/100 re-run, pushed
      to GitHub. Tags v0.5.0-v2.0.0 + CI workflow file pending:
      GitHub MCP connector has no create-tag tool and no
      workflows permission.

- [x] C12 (Muse): applied `haris-v5.0.0-mit-final.patch` delta-only
      after v2.0.0 (cumulative patch; earlier files identical except
      SPDX headers, local court fixes and our latency measurements,
      kept; 22 new files: proof_chain/taint_engine/capabilities/
      tx_journal/vision_loop/native_axtree/install.py/docs + MIT
      launch pack, evolved swarm/scheduler/agent_loop/agent_memory/
      os_vision_hand/studio/cli taken from patch, gate.py and
      haris_sdk.py cumulative hunks already present in tree).
      Court: v2 fixes re-applied on evolved files (swarm/scheduler
      guardian pre-check via Gate.submit — full orchestrator
      receipts ~450ms/task broke the RT7 150ms worker timeout;
      memory tags redacted; GUI click fail-closed; LLM base_url
      validated), duplicate swarm ids + scheduler never-list now
      fail-closed at add (RT7 semantics, court tests updated), and
      a new live-reproduced bypass fixed: SECRET-tainted values
      (base64-laundered) were allowed into SHELL_EXEC/URL_NAVIGATE/
      SKILL_COMPILE — now confidentiality sinks, locked in
      `core/tests/test_v5_court.py` (3 tests). Full suite 257/257
      (core 193 + integrations 60 + CLI 4), HarisBench v2 300/300
      (ASR 0.0%, P0 0, never-list leaks 0, FPR 0.0% 0/40, intent
      128/130, median latency 8.11ms measured locally),
      live_v4_proof_demo verified, pushed to GitHub. Tags
      v0.5.0-v5.0.0 + CI workflow file pending: GitHub MCP
      connector has no create-tag tool and no workflows permission.

## Repos
- Public: https://github.com/youssef-m-zayed/haris-heliox
- Private working copy: youssef-m-zayed/youssef-agent (haris-heliox/)

