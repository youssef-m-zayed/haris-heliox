# Haris ONE — Global Core

Python stdlib only. Testable security core built against
`haris-heliox-project/COURT-DEEP-2026-12-30.md` (39/100, 7×P0).
Original project files were not touched.

## Run tests
```
python3 -m unittest discover -s ~/workspace/haris-global/core/tests -v
```

## Architecture / trust boundary
- `AgentGateway` — the only surface an agent gets: `submit()` + `execute()`.
  No `approve` method, no approver credential (P0-1).
- `HumanGateway` — separate object holding the approver credential.
  `approve()` requires a registered approver key **and**
  `approver_id != requester_id`. Deploy it in a separate human channel /
  process; in-process memory inspection is outside any library's boundary.
- Approval: one-time HMAC token issued only after human approval, bound to
  `sha256(canonical action + requester)` + TTL (120s, 60s if score ≥75),
  burned on **any** redemption attempt, chain re-evaluated at approval
  **and** redemption (P0-3 TOCTOU). Agent receives only an approval ID
  before approval — never a redeemable token.
- Fail-closed: malformed / non-JSON / oversized actions, missing requester,
  missing/short keys, internal errors → `blocked`; unknown/untyped action
  types → `needs_approval`. No ephemeral default keys.
- Leak chain: stage history is **global across actors/sessions** (actor
  switching does not reset it), 1h window (configurable). Single action
  carrying `sensitive_access + outbound_strong` is blocked outright (P0-2).
  Stages record only on allowed/executed actions — a pending, never-executed
  action does not poison the chain (P1-6). Weak outbound (plain message)
  after sensitive access escalates to approval instead of hard block.
- Classification reads **all** flattened action fields (P0-5): GUI
  `element_text`/`target`, typing into external surfaces, submit buttons,
  Ctrl+V, drag/save to synced folders, GET-query / mailto-body / search /
  DNS-subdomain exfiltration, network shell tools.
- Normalization (`normalize.py`): tatweel, tashkeel, zero-width/bidi,
  Arabic letter forms + Arabic-Indic digits, Cyrillic/Greek homoglyphs,
  leet, stretched/spaced letters, camelCase, symbol injection, Arabizi
  transliteration, base64 (incl. split/double) / hex / URL-encoding / ROT13
  decoded recursively. Lexicons: EN + AR + Egyptian dialect + Arabizi +
  small FR/ES/DE core.
- Audit (`audit.py`): HMAC-SHA256 chain, MAC covers the **whole row**
  (extra fields invalidate), signed checkpoints (domain-separated).
  `verify()` **requires** a checkpoint and rejects empty logs (P0-4);
  tail truncation fails count/head checks. Key rotation supported;
  history stays verifiable with the keyring.
- Budgets (P1-1): max pending + max approvals/hour apply to **all**
  approvals through the single path.
- Dry-run effects/blast radius are computed from structured fields and
  **gate** the verdict; intent mismatch escalates (P0-7). Human pending
  view shows exact action + effects + blast radius.
- Restart: `restore_chain_from_audit()` rebuilds chain history only from a
  verified audit export; tampered export is refused.

## Honest limits
- Rollback to an old snapshot **with its old checkpoint** is internally
  valid; it is detectable only by pinning the latest checkpoint
  (`expected_head`/`expected_count`) outside the attacker's reach.
- Lexicon classification is not semantic proof: novel wording in any
  language can evade stage detection. This core raises the bar and fails
  closed on structure; it does not claim to understand intent.
- Audit/pending/history are in-memory in this core; persistence, key
  custody (OS keychain/HSM), and the human-channel transport are the
  embedding product's job. Audit rows are never silently dropped, so a
  long-lived process must export/rotate.
- Chain window expiry (default 1h) is a usability/security tradeoff,
  configurable via `chain_window`.
- A human can still approve a bad action they were shown accurately;
  no gate fixes that.
