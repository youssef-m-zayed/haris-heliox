"""Haris ONE Unified Brain + Hand + Guardian Orchestrator (N5 + N7).

Pure Python stdlib, fail-closed, end-to-end trust-boundary runtime:
  1. Brain proposes an action (untrusted).
  2. Guardian evaluates core.Gate (never-list + leak chain + MCP/ADB firewall +
     core.intent) + narrowing-only core.policy + canonical TOCTOU action_hash.
  3. If needs_approval -> pauses and requires Out-of-Band HumanGateway consent
     (requester/Brain can NEVER self-approve).
  4. Hand executes ONLY with verified action_hash binding (fail-closed on any
     mutation or block).
  5. Pre-egress local Redactor scrubs secrets/PII from Hand output before the
     Brain ever sees it.
  6. Cryptographic Ed25519 Receipt (core.receipts) is signed and bound to
     action_hash + decision + audit_head for offline verification.
"""
from __future__ import annotations

import copy
import secrets
import time
from dataclasses import dataclass, field

from .audit import AuditLog
from .binding import check_binding, guarded_plan, receipt_for_plan
from .gate import AgentGateway, Decision, Gate, HumanGateway
from .policy import load_policies
from .receipts import keypair, verify_receipt
from .redactor import redact_payload


@dataclass
class StepOutcome:
    decision: Decision
    executed: bool
    output: object = None
    redaction_count: int = 0
    receipt: dict | None = None
    policy_matched: list[str] = field(default_factory=list)


class HarisOrchestrator:
    """Unified Brain + Hand + Guardian runtime with Out-of-Band consent & Ed25519 receipts."""

    def __init__(
        self,
        *,
        policies: list[dict] | None = None,
        approver_id: str = "human_owner",
        redact_pii: bool = False,
        clock=time.time,
    ):
        self._clock = clock
        self._redact_pii = redact_pii
        self._policies = load_policies(policies) if policies else []
        self._audit_key = secrets.token_bytes(32)
        self._human_key = secrets.token_bytes(32)
        self._token_key = secrets.token_bytes(32)
        self._receipt_seed, self._receipt_pubkey = keypair()
        self._keyring = {"k1": self._audit_key}
        self.audit = AuditLog(self._keyring, "k1")
        self._gate = Gate(
            audit=self.audit,
            approvers={approver_id: self._human_key},
            token_key=self._token_key,
            clock=clock,
        )
        self.agent_gateway = AgentGateway(self._gate)
        self._human_gateway = HumanGateway(self._gate, approver_id, self._human_key)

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

    def run_action(
        self,
        requester: str,
        action: dict,
        *,
        hand,
        actor_role: str = "agent",
        out_of_band_consent=None,
    ) -> StepOutcome:
        """Execute one Brain-proposed action through Guardian -> Hand -> Redactor -> Receipt."""
        snap = copy.deepcopy(action)
        d = self.agent_gateway.submit(requester, snap)

        ctx = {
            "action_type": str(snap.get("type", snap.get("kind", ""))),
            "actor": requester,
            "actor_role": actor_role,
            "target": str(snap.get("target", snap.get("url", snap.get("path", "")))),
            "text": str(snap.get("text", snap.get("command", ""))),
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
            if out_of_band_consent is None:
                rcpt = receipt_for_plan(
                    self._receipt_seed, plan, snap,
                    actor=requester, ts=self._clock(), audit_head=self._audit_head(),
                )
                return StepOutcome(d, executed=False, receipt=rcpt, policy_matched=plan["matched"])

            try:
                approved = bool(out_of_band_consent(d, copy.deepcopy(snap)))
            except Exception:
                approved = False

            if not approved:
                if d.approval_id:
                    self._human_gateway.deny(d.approval_id)
                plan_denied = dict(plan, decision="blocked")
                rcpt = receipt_for_plan(
                    self._receipt_seed, plan_denied, snap,
                    actor=requester, ts=self._clock(), audit_head=self._audit_head(),
                )
                d.verdict = "blocked"
                return StepOutcome(d, executed=False, receipt=rcpt, policy_matched=plan["matched"])

            # If core had allowed but policy narrowed to require_approval, no gate approval_id exists;
            # otherwise redeem through HumanGateway + AgentGateway.execute (TOCTOU re-checked!)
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
            plan = dict(plan, decision="allowed")

        # TOCTOU binding check right before Hand executes
        if not check_binding(snap, plan["action_hash"]):
            raise ValueError("action_hash mismatch before hand execution (TOCTOU)")

        # Hand executes on frozen copy; output is locally redacted before returning to Brain.
        # Muse court fix (Phase 3): a Hand exception must not propagate raw to
        # the Brain — its message can embed secrets the redactor exists to scrub.
        try:
            raw_out = hand(copy.deepcopy(snap))
        except Exception as exc:  # noqa: BLE001 - fail-closed, redacted below
            clean_err, rep = redact_payload(
                {"error_type": type(exc).__name__, "error": str(exc)},
                redact_pii=self._redact_pii,
            )
            rcpt = receipt_for_plan(
                self._receipt_seed, plan, snap,
                actor=requester, ts=self._clock(), audit_head=self._audit_head(),
            )
            return StepOutcome(
                d,
                executed=False,
                output=clean_err,
                redaction_count=rep.total,
                receipt=rcpt,
                policy_matched=plan["matched"],
            )
        clean_out, rep = redact_payload(raw_out, redact_pii=self._redact_pii)
        rcpt = receipt_for_plan(
            self._receipt_seed, plan, snap,
            actor=requester, ts=self._clock(), audit_head=self._audit_head(),
        )
        return StepOutcome(
            d,
            executed=True,
            output=clean_out,
            redaction_count=rep.total,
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
