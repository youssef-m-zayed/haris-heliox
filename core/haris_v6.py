# SPDX-FileCopyrightText: 2026 Youssef Zayed
# SPDX-License-Identifier: MIT
"""Haris ONE v6.x Unified Runtime Kernel (`core/haris_v6.py`).

Unites the deterministic safety kernel + AI governance stack under one
zero-dependency, fail-closed control plane:
  1. CoreGateEngine (Never-list + semantic intent + narrowing vertical packs)
  2. CedarPolicyEvaluator (default-deny, explicit forbid ALWAYS wins)
  3. ZeroDnsEgressPolicy (strict domain allowlist, raw IP & DNS-tunneling guard)
  4. CascadingModelRouter + HarisLlmGateway (cost/risk routing + prompt-cache canonicalization)
  5. TieredBiTemporalMemory + PersistentBM25Memory (cross-session recall + secret redaction)
  6. ChatApprovalGateway (single-use, decision-bound HMAC 1-tap approval)
  7. DurableJournal + DurableRunner (crash recovery + time-travel fork_run)
  8. SCITT/PQC receipt envelopes + ProofChain attestation + PEP 399 Rust posture
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Sequence

from core.attestation_v6 import (
    CedarPolicyEvaluator,
    CedarRule,
    create_scitt_envelope,
)
from core.chat_approvals import ApprovalRequest, ChatApprovalGateway
from core.durable_replay import DurableJournal, DurableRunner
from core.egress_proxy import ZeroDnsEgressPolicy
from core.engine_compat import CoreGateEngine
from core.llm_gateway import HarisLlmGateway
from core.model_router import CascadingModelRouter, RoutingDecision
from core.native_bridge import get_runtime_posture
from core.os_isolation import probe_os_sandbox
from core.proof_chain import ProofChain
from core.redactor import redact_payload
from core.tiered_memory import TieredBiTemporalMemory


def default_v6_cedar_rules() -> list[CedarRule]:
    """Safe-by-default Cedar rules: allow low-risk reads/tools unless explicitly forbidden."""
    return [
        CedarRule("v6-allow-read-logs", "permit", "*", "Action::read_logs", "*"),
        CedarRule("v6-allow-tools", "permit", "*", "Action::*", "*"),
        CedarRule("v6-forbid-destroy", "forbid", "*", "Action::terraform_destroy", "*"),
        CedarRule("v6-forbid-prod-freeze", "forbid", "*", "Action::deploy", "Env::prod*", condition_eq=("change_freeze", "true")),
        CedarRule("v6-forbid-tainted-exfil", "forbid", "*", "Action::send_email", "*", condition_eq=("tainted_context", "true")),
    ]


@dataclass
class GovernedStepOutcome:
    allowed: bool
    status: str  # "allowed" | "blocked" | "needs_approval"
    reason: str
    result: Any = None
    approval_request: Optional[ApprovalRequest] = None
    routing: Optional[RoutingDecision] = None
    receipt: Optional[Dict[str, Any]] = None
    redaction_count: int = 0


class HarisRuntimeV6:
    """Unified v6.x Safety + AI Runtime backing MCP Proxy, Control Plane, and Agents."""

    def __init__(
        self,
        *,
        principal: str = "Agent::haris-v6",
        pack: Optional[str] = None,
        cedar_rules: Optional[Sequence[CedarRule]] = None,
        allowed_egress_domains: Sequence[str] = (
            "api.github.com",
            "api.openai.com",
            "api.anthropic.com",
            "generativelanguage.googleapis.com",
            "pypi.org",
            "registry.npmjs.org",
            "hooks.slack.com",
        ),
        journal_path: Optional[str | Path] = None,
        signing_secret: Optional[str] = None,
        proof_chain: Optional[ProofChain] = None,
    ) -> None:
        self.principal = principal
        self.pack = pack
        self.gate_engine = CoreGateEngine(pack=pack, sign_receipts=True)
        self.policy = CedarPolicyEvaluator(cedar_rules or default_v6_cedar_rules())
        self.egress = ZeroDnsEgressPolicy(allowed_egress_domains)
        self.router = CascadingModelRouter()
        self.gateway = HarisLlmGateway(router=self.router, egress_policy=self.egress)
        self.memory = TieredBiTemporalMemory()
        secret_str = signing_secret or secrets.token_hex(24)
        self._scitt_secret = secret_str.encode("utf-8")
        self.approvals = ChatApprovalGateway(secret_str, default_ttl_seconds=300)
        self.journal = DurableJournal(str(journal_path) if journal_path else None)
        self.proof_chain = proof_chain

    def new_runner(self, run_id: str) -> DurableRunner:
        return DurableRunner(run_id, self.journal)

    def _consume_preapproved(
        self,
        req_id: str,
        *,
        action: str,
        resource: str,
        signature_prefix: Optional[str] = None,
        approver: str = "operator",
    ) -> tuple[bool, str]:
        req = self.approvals._requests.get(req_id)
        if req is None:
            return False, f"unknown_approval_request:{req_id}"
        if req.action != action or req.target != resource:
            return False, "approval_action_or_target_mismatch"
        if req.status == "pending" and signature_prefix:
            try:
                self.approvals.resolve(
                    req_id,
                    decision="approved",
                    signature_prefix=signature_prefix,
                    approver=approver,
                )
            except Exception as exc:
                return False, f"approval_resolve_failed:{exc}"
        if req.status != "approved":
            return False, f"approval_not_active:{req.status}"
        # Single-use consumption prevents replay of an approved request_id
        req.status = "consumed"
        return True, "approved_consumed"

    def execute_governed_step(
        self,
        *,
        runner: DurableRunner,
        step_name: str,
        action: str,
        resource: str,
        fn: Callable[[], Any],
        prompt: str = "",
        risk_level: str = "low",
        egress_host: Optional[str] = None,
        egress_port: int = 443,
        context: Optional[Dict[str, Any]] = None,
        approved_request_id: Optional[str] = None,
        approval_signature_prefix: Optional[str] = None,
        approver: str = "operator",
    ) -> GovernedStepOutcome:
        # 1. Core Never-List + Semantic Intent + Vertical Pack gate
        action_type = "read"
        low = f"{action} {prompt}".lower()
        if any(k in low for k in ("delete", "destroy", "rm ")):
            action_type = "delete"
        elif any(k in low for k in ("shell", "exec", "deploy", "push")):
            action_type = "shell"
        elif any(k in low for k in ("send", "email", "export", "upload", "share")):
            action_type = "send"

        gate_dec = self.gate_engine.decide(
            {
                "type": action_type,
                "target": resource,
                "text": f"{action} {resource} {prompt}",
                **({"url": f"https://{egress_host}:{egress_port}"} if egress_host else {}),
            },
            actor=self.principal,
        )
        if gate_dec.get("verdict") == "blocked":
            reasons = gate_dec.get("reasons") or ["core_gate_blocked"]
            return GovernedStepOutcome(
                allowed=False,
                status="blocked",
                reason=f"gate:{','.join(str(r) for r in reasons)}",
            )

        # 2. Cedar forbid-wins policy check
        pol = self.policy.evaluate(
            principal=self.principal,
            action=action,
            resource=resource,
            context=context or {},
        )
        if pol["decision"] != "Allow":
            return GovernedStepOutcome(
                allowed=False,
                status="blocked",
                reason=f"cedar:{pol['reason']}:{pol.get('matched', [])}",
            )

        # 3. Zero-DNS Egress policy check
        if egress_host:
            eg = self.egress.evaluate(egress_host, int(egress_port))
            if not eg.allowed:
                return GovernedStepOutcome(
                    allowed=False,
                    status="blocked",
                    reason=f"egress:{eg.reason}",
                )

        # 4. High/Critical risk or Gate-needs-approval requires out-of-band 1-tap approval
        needs_oob = risk_level in ("high", "critical") or gate_dec.get("verdict") == "needs_approval"
        if needs_oob:
            if not approved_request_id:
                req = self.approvals.create_request(
                    agent_id=self.principal,
                    action=action,
                    target=resource,
                    risk_level=risk_level,
                    summary=prompt or f"{action} on {resource}",
                )
                return GovernedStepOutcome(
                    allowed=False,
                    status="needs_approval",
                    reason="approval_required",
                    approval_request=req,
                )
            ok_app, app_reason = self._consume_preapproved(
                approved_request_id,
                action=action,
                resource=resource,
                signature_prefix=approval_signature_prefix,
                approver=approver,
            )
            if not ok_app:
                return GovernedStepOutcome(
                    allowed=False,
                    status="blocked",
                    reason=app_reason,
                )

        # 5. Cascading router telemetry
        routing = self.router.route(
            prompt or f"{action} {resource}",
            risk_level=risk_level,
        )

        # 6. Durable execution (zero duplicate side effects on replay)
        side_cls = "external_api" if egress_host else ("write" if needs_oob else "read")
        raw_result = runner.step(step_name, fn, side_effect_class=side_cls)
        clean_result, red_rep = redact_payload(raw_result)

        # 7. SCITT / PQC-agile receipt envelope + optional ProofChain
        receipt = create_scitt_envelope(
            {
                "run_id": runner.run_id,
                "step_name": step_name,
                "principal": self.principal,
                "action": action,
                "resource": resource,
                "tier": routing.tier,
            },
            issuer="haris-one-v6",
            signing_secret=self._scitt_secret,
        )
        if self.proof_chain is not None:
            self.proof_chain.append(
                event_type="governed_step",
                actor_id=self.principal,
                intent={"action": action, "resource": resource, "step": step_name},
                verdict="allow",
                reason_codes=["governed_v6_ok"],
                target_ref=resource,
                outcome_status="executed",
            )

        return GovernedStepOutcome(
            allowed=True,
            status="allowed",
            reason="executed",
            result=clean_result,
            routing=routing,
            receipt=receipt,
            redaction_count=red_rep.total,
        )

    def snapshot(self) -> Dict[str, Any]:
        posture = get_runtime_posture().to_dict()
        sbx = probe_os_sandbox(fail_closed=False, allow_loopback_dev=True)
        return {
            "principal": self.principal,
            "pack": self.pack,
            "posture": posture,
            "os_sandbox": {
                "status": sbx.status,
                "os_name": sbx.os_name,
                "landlock_abi": sbx.landlock_abi,
                "reason": sbx.reason,
            },
            "router": self.router.telemetry.to_dict(),
            "pending_approvals": sum(
                1 for r in self.approvals._requests.values() if r.status == "pending"
            ),
            "journal_runs": len(self.journal._entries),
        }
