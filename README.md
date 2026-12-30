# Haris ONE — Global Agent Control Layer

One product: **Brain + Hands + Guard**, built *on top of* existing agents
(OpenAI CUA/Skydive, Anthropic computer use, SkyPhone, browser-use,
Open Interpreter, UI-TARS, Heliox-OS) — not another agent, and not
Egypt/Arabic-only. Arabic evasion data is a moat, not a market boundary.

## What exists (verified 2026-12-30)
- `BRD-GLOBAL.md` — global BRD: dated incidents, ICPs/JTBD, competitor gap
  table, wedge (HarisBench), open-core model, grill_me decisions.
  Skills: market_researcher, product_marketing, grill_me.
- `ARCHITECTURE-GLOBAL.md` — trust boundaries, assurance levels A0/A1/A2,
  STRIDE + prompt-injection threat model, 10 ADRs, P0 closure design,
  11 risk-ordered vertical slices. Skills: grill_me_architect, owasp_security.
- `core/` — deterministic gate, stdlib only. Agent can never approve itself
  (no approve surface), one-time approval bound to action hash + TTL,
  chain-leak detection across actors, HMAC audit with signed checkpoints,
  multilingual evasion normalization. **37/37 adversarial tests pass**,
  decision mean ~1.2ms.
- `integrations/` — one action schema + adapters (Generic/OpenAI CUA/
  Anthropic/browser-use/Heliox), fail-closed SDK, MCP server.
  **25/25 tests pass.** Any existing tool passes through the guard in <10 lines.
- `ui/index.html` — EN-first dashboard with full AR RTL i18n, approval
  countdowns, bank/OTP never-list with risk scores, audit log, emergency
  stop, dark/light, WCAG 2.2 AA. Sample data, clearly labelled.

## The wedge (why a heavyweight can't copy it in two words)
1. **Never-list, absolute forever:** bank/wallet/OTP/password blocked in
   code, even with approval, even paid. SkyPhone publicly ships with
   "no confirmation prompts, app allowlists, or rate limits."
2. **Approval that isn't theatre:** users approve 97% of prompts blindly
   (Anthropic data) — so approval is rare, one-time, hash-bound, and the
   requester can never be the approver.
3. **HarisBench:** public adversarial benchmark + incident-to-test corpus,
   multilingual evasion data. Owning the definition of "safe enough"
   is harder to copy than any code.
4. **Local-first, vendor-neutral:** guards any agent; no account, no cloud
   screen stream required.

- Phase 1 (Neon suggestions, 2026-12-30): `core/policy.py`
  Cedar/OPA-style narrowing-only policies (permit can never unblock
  the never-list), `core/receipts.py` Ed25519 signed receipts
  (RFC 8032 vector), `core/secrets_broker.py` one-time secret grants
  bound to action hash with output/exception redaction,
  `core/metrics.py` kill/pivot triggers, `core/binding.py` one
  action hash across policy+approval+grant+receipt (TOCTOU).
  Core 51/51 + integrations 25/25. Detail: `PHASE1-NEON-2026-12-30.md`.

## Honest limits
- Core is a correct library; wiring it into app/MCP/SDK user path (P0-6)
  is the next slice. Until then no "uncopyable / world-class" claim.
- Classification is lexical, not semantic understanding.
- Audit rollback to an old checkpoint is only detectable with an
  externally pinned head/count.
- Analyst figures in BRD need primary-source verification before external use.
- No signed installer, Android not built, Heliox deep fork pending.
- GitHub public repo upload still blocked on integration permission for
  youssef-m-zayed/haris-heliox.

## Next slices (risk order)
S1 wire core into every surface · S2 HarisBench public · S3 SkyPhone +
browser-use + Open Interpreter integrations · S4 signed installer ·
S5 Android · second adversarial court, zero P0 before launch claims.
