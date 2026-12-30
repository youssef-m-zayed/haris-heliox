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
- [ ] N1 (Neon, coding): `core/intent.py` — semantic intent layer over
      the lexical gate: classify an action's intent (exfiltrate,
      transact, destroy, impersonate, benign) from verb+object+context,
      multilingual (EN/AR/ES/FR/PT + Arabizi), deterministic stdlib
      only, with `core/tests/test_intent.py` >= 30 cases including
      evasion (leet, spacing, diacritics, code-switching). Return both
      files complete.
- [ ] C1 (Muse): apply N1, run suite, attack, push, report numbers.
- [ ] N2 (Neon): HarisBench v0 — 100 adversarial cases as data file.
- [ ] C2 (Muse): bench runner + scoreboard in repo.
- [ ] S1: bind core to every surface (app/MCP/SDK), court re-run.

## Repos
- Public: https://github.com/youssef-m-zayed/haris-heliox
- Private working copy: youssef-m-zayed/youssef-agent (haris-heliox/)
