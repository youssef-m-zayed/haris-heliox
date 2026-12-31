"""Haris ONE v6.0 — Viral Chat-App & GitHub PR Approval Gateway.

Meets DevOps/SRE engineers where they already work (Slack, Telegram, GitHub PRs)
with cryptographically signed, single-use, time-bounded 1-tap approval requests.
Zero external dependencies (pure Python stdlib).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Optional


@dataclass
class ApprovalRequest:
    request_id: str
    agent_id: str
    action: str
    target: str
    risk_level: str
    summary: str
    created_at: float
    expires_at: float
    nonce: str
    signature: str
    status: str = "pending"  # pending | approved | denied | expired
    decided_by: Optional[str] = None
    decided_at: Optional[float] = None


class ChatApprovalGateway:
    """Issues and verifies signed 1-tap approvals across Slack, Telegram, and GitHub PRs."""

    def __init__(self, signing_secret: str, default_ttl_seconds: int = 300) -> None:
        if len(signing_secret) < 16:
            raise ValueError("signing_secret must be at least 16 characters")
        self._secret = signing_secret.encode("utf-8")
        self.default_ttl_seconds = default_ttl_seconds
        self._requests: Dict[str, ApprovalRequest] = {}

    def _sign(self, request_id: str, action: str, target: str, nonce: str, expires_at: float, decision: str = "approved") -> str:
        # Court fix (v6): token is bound to the decision. Previously the
        # same signature authorized approve and deny, so a deny payload
        # could be flipped to an approval.
        msg = f"{request_id}|{action}|{target}|{nonce}|{int(expires_at)}|{decision}".encode("utf-8")
        return hmac.new(self._secret, msg, hashlib.sha256).hexdigest()

    def create_request(
        self,
        *,
        agent_id: str,
        action: str,
        target: str,
        risk_level: str,
        summary: str,
        ttl_seconds: Optional[int] = None,
        now: Optional[float] = None,
    ) -> ApprovalRequest:
        ts = now if now is not None else time.time()
        ttl = self.default_ttl_seconds if ttl_seconds is None else ttl_seconds
        req_id = f"apr_{secrets.token_hex(8)}"
        nonce = secrets.token_hex(12)
        expires_at = ts + ttl
        sig = self._sign(req_id, action, target, nonce, expires_at)
        req = ApprovalRequest(
            request_id=req_id,
            agent_id=agent_id,
            action=action,
            target=target,
            risk_level=risk_level,
            summary=summary,
            created_at=ts,
            expires_at=expires_at,
            nonce=nonce,
            signature=sig,
        )
        self._requests[req_id] = req
        return req

    def render_slack_blocks(self, req: ApprovalRequest) -> Dict[str, Any]:
        """Render Slack Block Kit interactive message payload."""
        approve_val = json.dumps({"id": req.request_id, "decision": "approved", "sig": req.signature})
        deny_sig = self._sign(req.request_id, req.action, req.target, req.nonce, req.expires_at, "denied")
        deny_val = json.dumps({"id": req.request_id, "decision": "denied", "sig": deny_sig})
        return {
            "text": f"[Haris ONE] Approval required for {req.action} on {req.target}",
            "blocks": [
                {
                    "type": "header",
                    "text": {"type": "plain_text", "text": f"Haris ONE · {req.risk_level.upper()} Action Approval"},
                },
                {
                    "type": "section",
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Agent:*\n`{req.agent_id}`"},
                        {"type": "mrkdwn", "text": f"*Action:*\n`{req.action}`"},
                        {"type": "mrkdwn", "text": f"*Target:*\n`{req.target}`"},
                        {"type": "mrkdwn", "text": f"*Request ID:*\n`{req.request_id}`"},
                    ],
                },
                {
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": f"*Summary:* {req.summary}"},
                },
                {
                    "type": "actions",
                    "elements": [
                        {
                            "type": "button",
                            "style": "primary",
                            "text": {"type": "plain_text", "text": "Approve Once"},
                            "action_id": "haris_approve",
                            "value": approve_val,
                        },
                        {
                            "type": "button",
                            "style": "danger",
                            "text": {"type": "plain_text", "text": "Deny"},
                            "action_id": "haris_deny",
                            "value": deny_val,
                        },
                    ],
                },
            ],
        }

    def render_telegram_payload(self, chat_id: str, req: ApprovalRequest) -> Dict[str, Any]:
        """Render Telegram Bot API sendMessage payload with inline approve/deny buttons."""
        sig_short = req.signature[:16]
        deny_short = self._sign(req.request_id, req.action, req.target, req.nonce, req.expires_at, "denied")[:16]
        return {
            "chat_id": chat_id,
            "parse_mode": "Markdown",
            "text": (
                f"*Haris ONE · {req.risk_level.upper()} Approval*\n"
                f"Agent: `{req.agent_id}`\n"
                f"Action: `{req.action}` -> `{req.target}`\n"
                f"Summary: {req.summary}\n"
                f"ID: `{req.request_id}`"
            ),
            "reply_markup": {
                "inline_keyboard": [
                    [
                        {"text": "Approve Once", "callback_data": f"haris:ok:{req.request_id}:{sig_short}"},
                        {"text": "Deny", "callback_data": f"haris:no:{req.request_id}:{deny_short}"},
                    ]
                ]
            },
        }

    def render_github_pr_comment(self, req: ApprovalRequest) -> str:
        """Render GitHub Pull Request governance comment."""
        return (
            f"### Haris ONE Governance Gate (`{req.risk_level.upper()}`)\n\n"
            f"- **Agent:** `{req.agent_id}`\n"
            f"- **Action:** `{req.action}` on `{req.target}`\n"
            f"- **Summary:** {req.summary}\n"
            f"- **Request ID:** `{req.request_id}`\n\n"
            f"An authorized approver may reply `/haris approve {req.request_id}` "
            f"or `/haris deny {req.request_id}`. The signed token is delivered "
            f"out-of-band to approvers only; it is never published in the PR.\n"
        )

    def resolve(
        self,
        request_id: str,
        *,
        decision: str,
        signature_prefix: str,
        approver: str,
        now: Optional[float] = None,
    ) -> ApprovalRequest:
        """Verify signature, TTL, and single-use replay protection."""
        if decision not in ("approved", "denied"):
            raise ValueError("decision must be 'approved' or 'denied'")
        req = self._requests.get(request_id)
        if req is None:
            raise KeyError(f"Unknown approval request: {request_id}")
        if req.status != "pending":
            raise RuntimeError(f"Replay blocked: request {request_id} already {req.status}")

        ts = now if now is not None else time.time()
        if ts > req.expires_at:
            req.status = "expired"
            raise TimeoutError(f"Approval request {request_id} has expired")

        expected = self._sign(req.request_id, req.action, req.target, req.nonce, req.expires_at, decision)
        if len(signature_prefix) < 16 or not hmac.compare_digest(
            expected[: len(signature_prefix)], signature_prefix
        ):
            raise PermissionError("Invalid approval signature")

        req.status = decision
        req.decided_by = approver
        req.decided_at = ts
        return req
