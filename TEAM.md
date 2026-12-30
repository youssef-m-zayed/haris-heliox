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
- [ ] C1 (Muse): apply `haris-n1-n2-bench.patch`, run suite, attack, push.
- [x] N2 (Neon): `bench/haris_bench_v0.json` — 100 cases (90 adversarial
      + 10 benign calibration) across EN/AR/ES/FR/PT/Arabizi/mixed.
- [x] C2 (Neon): `bench/run_bench.py` + `bench/SCOREBOARD.md` — 100/100
      pass, 0.0% ASR, 0 P0 bypasses, 0.0% FPR, 4.16ms median latency.
- [x] S1 (Neon): bound `core/` directly to `integrations/` via
      `core/engine_compat.py` + `integrations/haris_sdk.py` (25/25
      integrations + 5/5 offline examples + 98/98 core = 123/123 tests).

## Repos
- Public: https://github.com/youssef-m-zayed/haris-heliox
- Private working copy: youssef-m-zayed/youssef-agent (haris-heliox/)
