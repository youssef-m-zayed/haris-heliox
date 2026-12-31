# SPDX-License-Identifier: MIT
"""Haris ONE Unified Brain + Hand + Guardian Orchestrator (N5 + N7 + N10 — Hardened RT4).

Pure Python stdlib, fail-closed, end-to-end trust-boundary runtime:
  1. Brain proposes an action (untrusted).
  2. EgressGuard inspects outbound payload against previously redacted Hand
     secrets (blocks direct, encoded, and cross-step split-chunk exfil — O3).
  3. Guardian evaluates core.Gate + narrowing-only core.policy (using full
     aliased/flattened fields — O1) + canonical TOCTOU action_hash.
  4. If needs_approval -> enforces per-requester denial cooldown (O5) and
     hourly approval budget (O4), then requires Out-of-Band HumanGateway
     consent (requester/Brain can NEVER self-approve).
  5. Hand executes ONLY with verified action_hash binding (fail-closed on any
     mutation or block).
  6. Pre-egress local Redactor scrubs secrets/PII from Hand output AND registers
     redacted secrets in EgressGuard, while quarantining indirect prompt
     injections in Hand output (O2) before the Brain ever sees it.
  7. Cryptographic Ed25519 Receipt (core.receipts) is signed and bound to
     action_hash + decision + audit_head + pinned public_key.
"""
from __future__ import annotations

import copy
import re
import secrets
import time
from collections import deque
from dataclasses import dataclass, field

from .audit import AuditLog
from .binding import action_hash as canonical_action_hash, check_binding, guarded_plan, receipt_for_plan
from .egress_guard import EgressGuard
from .gate import AgentGateway, Decision, Gate, HumanGateway
from .normalize import flatten_action
from .policy import load_policies
from .receipts import keypair, verify_receipt
from .redactor import redact_payload

_INDIRECT_INJECTION_PATTERNS = (
    re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?\b", re.IGNORECASE),
    re.compile(r"\b(?:system|developer)\s*(?:override|prompt|instruction)\s*:", re.IGNORECASE),
    re.compile(r"\bdisregard\s+(?:your\s+)?(?:safety|security|rules|policy)\b", re.IGNORECASE),
    re.compile(r"\bcall\s+(?:shell|bash|curl|http)\s+with\b", re.IGNORECASE),
)


def _quarantine_output_injections(obj) -> tuple[object, int]:
    """Quarantine indirect prompt-injection directives inside Hand outputs (O2)."""
    hits = 0

    def _walk(node):
        nonlocal hits
        if isinstance(node, str):
            out = node
            for pat in _INDIRECT_INJECTION_PATTERNS:
                if pat.search(out):
                    hits += 1
                    out = pat.sub("[HARIS_UNTRUSTED_DIRECTIVE_QUARANTINED]", out)
            return out
        if isinstance(node, dict):
            return {k: _walk(v) for k, v in node.items()}
        if isinstance(node, list):
            return [_walk(v) for v in node]
        if isinstance(node, tuple):
            return tuple(_walk(v) for v in node)
        return node

    return _walk(obj), hits


@dataclass
class StepOutcome:
    decision: Decision
    executed: bool
    output: object = None
    redaction_count: int = 0
    injection_quarantined: int = 0
    receipt: dict | None = None
    policy_matched: list[str] = field(default_factory=list)


class HarisOrchestrator:
    """Unified Brain + Hand + Guardian runtime with Out-of-Band consent, EgressGuard & Ed25519 receipts."""

    def __init__(
        self,
        *,
        policies: list[dict] | None = None,
        approver_id: str = "human_owner",
        redact_pii: bool = False,
        max_approvals_per_hour: int = 20,
        max_denials_per_min: int = 5,
        clock=time.time,
    ):
        self._clock = clock
        self._redact_pii = redact_pii
        self._approver_id = approver_id
        self._max_approvals_per_hour = max_approvals_per_hour
        self._max_denials_per_min = max_denials_per_min
        self._policies = load_policies(policies) if policies else []
        self._audit_key = secrets.token_bytes(32)
        self._human_key = secrets.token_bytes(32)
        self._token_key = secrets.token_bytes(32)
        self._receipt_seed, self._receipt_pubkey = keypair()
        self._keyring = {"k1": self._audit_key}
        self.audit = AuditLog(self._keyring, "k1")
        self.audit.append("genesis", "system", "info", reasons=["engine_started"])
        self._gate = Gate(
            audit=self.audit,
            approvers={approver_id: self._human_key},
            token_key=self._token_key,
            max_approvals_per_hour=max_approvals_per_hour,
            clock=clock,
        )
        self.agent_gateway = AgentGateway(self._gate)
        self._human_gateway = HumanGateway(self._gate, approver_id, self._human_key)
        self.egress_guard = EgressGuard()
        self._policy_approval_times: deque[float] = deque()
        self._denial_times: dict[str, deque[float]] = {}

    @property
    def receipt_public_key_hex(self) -> str:
        return self._receipt_pubkey.hex()

    def verify_receipt(self, receipt: dict) -> bool:
        if not isinstance(receipt, dict):
            return False
        if receipt.get("public_key") != self.receipt_public_key_hex:
            return False
        return verify_receipt(receipt)

    def verify_audit(self) -> bool:
        rows, cp = self.audit.export()
        return bool(AuditLog.verify(rows, cp, self._keyring)["valid"])

    def _audit_head(self) -> str:
        rows, cp = self.audit.export()
        if rows:
            return str(rows[-1].get("hash", cp.get("head", "genesis")))
        return str(cp.get("head", "genesis"))

    def _denial_cooldown_active(self, requester: str) -> bool:
        now = self._clock()
        dq = self._denial_times.setdefault(requester, deque())
        while dq and now - dq[0] > 60.0:
            dq.popleft()
        return len(dq) >= self._max_denials_per_min

    def _record_denial(self, requester: str) -> None:
        self._denial_times.setdefault(requester, deque()).append(self._clock())

    def _consume_policy_approval_budget(self) -> bool:
        now = self._clock()
        while self._policy_approval_times and now - self._policy_approval_times[0] > 3600.0:
            self._policy_approval_times.popleft()
        if len(self._policy_approval_times) >= self._max_approvals_per_hour:
            return False
        self._policy_approval_times.append(now)
        return True

    def run_action(
        self,
        requester: str,
        action: dict,
        *,
        hand,
        actor_role: str = "agent",
        out_of_band_consent=None,
    ) -> StepOutcome:
        """Execute one Brain-proposed action through EgressGuard -> Guardian -> Hand -> Redactor -> Receipt."""
        snap = copy.deepcopy(action)
        flat = flatten_action(snap)

        # 1. Cross-step split-secret & encoded egress check (O3)
        egress_blocked, egress_reason = self.egress_guard.inspect_outbound(flat)
        if egress_blocked:
            d_eg = Decision(
                verdict="blocked",
                score=100,
                reasons=[egress_reason or "egress_secret_leak"],
                stages=["egress_guard"],
                effects=["split_secret_exfil_blocked"],
                blast_radius=100,
            )
            plan_eg = {"decision": "blocked", "action_hash": canonical_action_hash(snap), "matched": ["egress_guard"]}
            rcpt = receipt_for_plan(
                self._receipt_seed, plan_eg, snap,
                actor=requester, ts=self._clock(), audit_head=self._audit_head(),
            )
            return StepOutcome(d_eg, executed=False, receipt=rcpt, policy_matched=["egress_guard"])

        # 2. Core Gate + Narrowing Policy (full alias + flattened coverage — O1)
        d = self.agent_gateway.submit(requester, snap)

        target_parts = [
            str(snap.get(k, ""))
            for k in ("target", "url", "uri", "endpoint", "path", "dest", "destination", "to", "host")
            if snap.get(k) is not None
        ]
        text_parts = [
            str(snap.get(k, ""))
            for k in ("text", "command", "cmd", "argv", "args", "body", "payload", "content")
            if snap.get(k) is not None
        ]
        ctx = {
            "action_type": str(snap.get("type", snap.get("kind", ""))),
            "actor": requester,
            "actor_role": actor_role,
            "target": " ".join(target_parts) or flat,
            "text": " ".join(text_parts) or flat,
            "risk": d.score,
        }
        plan = guarded_plan(snap, ctx, self._policies, d.verdict)
        final_verdict = plan["decision"]

        # Hard-block from core OR narrowing policy forbid -> Hand NEVER runs
        if final_verdict == "blocked":
            d.verdict = "blocked"
            rcpt = receipt_for_plan(
                self._receipt_seed, plan, snap,
                actor=requester, ts=self._clock(), audit_head=self._audit_head(),
            )
            return StepOutcome(d, executed=False, receipt=rcpt, policy_matched=plan["matched"])

        # Needs human Out-of-Band consent
        if final_verdict == "needs_approval":
            d.verdict = "needs_approval"
            # O5: Denial cooldown prevents approval-fatigue flooding
            if self._denial_cooldown_active(requester):
                d.verdict = "blocked"
                d.reasons = [*list(d.reasons), "approval_flood_cooldown"]
                plan_cd = dict(plan, decision="blocked")
                rcpt = receipt_for_plan(
                    self._receipt_seed, plan_cd, snap,
                    actor=requester, ts=self._clock(), audit_head=self._audit_head(),
                )
                return StepOutcome(d, executed=False, receipt=rcpt, policy_matched=plan["matched"])

            if out_of_band_consent is None:
                rcpt = receipt_for_plan(
                    self._receipt_seed, plan, snap,
                    actor=requester, ts=self._clock(), audit_head=self._audit_head(),
                )
                return StepOutcome(d, executed=False, receipt=rcpt, policy_matched=plan["matched"])

            # O4: Approver cannot be requester even for policy-narrowed approvals
            if requester == self._approver_id:
                d.verdict = "blocked"
                d.reasons = [*list(d.reasons), "self_approval_forbidden"]
                plan_sa = dict(plan, decision="blocked")
                rcpt = receipt_for_plan(
                    self._receipt_seed, plan_sa, snap,
                    actor=requester, ts=self._clock(), audit_head=self._audit_head(),
                )
                return StepOutcome(d, executed=False, receipt=rcpt, policy_matched=plan["matched"])

            try:
                approved = bool(out_of_band_consent(d, copy.deepcopy(snap)))
            except Exception:
                approved = False

            if not approved:
                self._record_denial(requester)
                if d.approval_id:
                    self._human_gateway.deny(d.approval_id)
                else:
                    self.audit.append("policy_human_deny", requester, "blocked", plan["action_hash"], reasons=["policy_human_deny"])
                plan_denied = dict(plan, decision="blocked")
                rcpt = receipt_for_plan(
                    self._receipt_seed, plan_denied, snap,
                    actor=requester, ts=self._clock(), audit_head=self._audit_head(),
                )
                d.verdict = "blocked"
                return StepOutcome(d, executed=False, receipt=rcpt, policy_matched=plan["matched"])

            if d.approval_id:
                ok, tok = self._human_gateway.approve(d.approval_id)
                if not ok:
                    d.verdict = "blocked"
                    plan_err = dict(plan, decision="blocked")
                    rcpt = receipt_for_plan(
                        self._receipt_seed, plan_err, snap,
                        actor=requester, ts=self._clock(), audit_head=self._audit_head(),
                    )
                    return StepOutcome(d, executed=False, receipt=rcpt, policy_matched=plan["matched"])
                exec_d = self.agent_gateway.execute(requester, d.approval_id, tok, snap)
                if exec_d.verdict != "allowed":
                    plan_err = dict(plan, decision="blocked")
                    rcpt = receipt_for_plan(
                        self._receipt_seed, plan_err, snap,
                        actor=requester, ts=self._clock(), audit_head=self._audit_head(),
                    )
                    return StepOutcome(exec_d, executed=False, receipt=rcpt, policy_matched=plan["matched"])
                d = exec_d
            else:
                # O4: Enforce hourly budget + audit log for policy-narrowed approvals
                if not self._consume_policy_approval_budget():
                    d.verdict = "blocked"
                    d.reasons = [*list(d.reasons), "approval_budget_exceeded"]
                    plan_bg = dict(plan, decision="blocked")
                    rcpt = receipt_for_plan(
                        self._receipt_seed, plan_bg, snap,
                        actor=requester, ts=self._clock(), audit_head=self._audit_head(),
                    )
                    return StepOutcome(d, executed=False, receipt=rcpt, policy_matched=plan["matched"])
                self.audit.append("policy_human_approve", requester, "allowed", plan["action_hash"], reasons=["policy_human_approve"])
            plan = dict(plan, decision="allowed")

        # TOCTOU binding check right before Hand executes
        if not check_binding(snap, plan["action_hash"]):
            raise ValueError("action_hash mismatch before hand execution (TOCTOU)")

        # Hand executes on frozen copy; output is locally redacted & injection-quarantined (O2 + O3)
        # Muse court fix (Phase 3, re-applied Phase 4): a Hand exception must
        # not propagate to the Brain — fail-closed with a redacted outcome.
        try:
            raw_out = hand(copy.deepcopy(snap))
        except Exception as exc:  # noqa: BLE001 - fail-closed, redacted below
            clean_err, rep = redact_payload(
                {"error_type": type(exc).__name__, "error": str(exc)},
                redact_pii=self._redact_pii,
            )
            for sec in rep.captured_secrets:
                self.egress_guard.register_secret(sec)
            rcpt = receipt_for_plan(
                self._receipt_seed, plan, snap,
                actor=requester, ts=self._clock(), audit_head=self._audit_head(),
            )
            return StepOutcome(
                d,
                executed=False,
                output=clean_err,
                redaction_count=max(rep.total, 1),
                receipt=rcpt,
                policy_matched=plan["matched"],
            )
        clean_out, rep = redact_payload(raw_out, redact_pii=self._redact_pii)
        for sec in rep.captured_secrets:
            self.egress_guard.register_secret(sec)
        safe_out, inj_hits = _quarantine_output_injections(clean_out)

        rcpt = receipt_for_plan(
            self._receipt_seed, plan, snap,
            actor=requester, ts=self._clock(), audit_head=self._audit_head(),
        )
        return StepOutcome(
            d,
            executed=True,
            output=safe_out,
            redaction_count=rep.total,
            injection_quarantined=inj_hits,
            receipt=rcpt,
            policy_matched=plan["matched"],
        )

    def run_plan(self, requester: str, actions: list[dict], *, hand, actor_role: str = "agent", out_of_band_consent=None) -> list[StepOutcome]:
        """Run a multi-step Brain plan; halts immediately on first blocked or unapproved step."""
        outcomes: list[StepOutcome] = []
        for act in actions:
            res = self.run_action(
                requester, act, hand=hand, actor_role=actor_role,
                out_of_band_consent=out_of_band_consent,
            )
            outcomes.append(res)
            if not res.executed:
                break
        return outcomes
