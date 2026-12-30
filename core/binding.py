# SPDX-License-Identifier: MIT
"""One action hash binding policy + approval + secret grant + receipt.

Gemini review P0 (TOCTOU): if policy checks intent A and the executor
runs mutated payload B, every layer is theatre. So all layers key off
the same sha256 of the canonical action, recomputed at execution:
mutate anything -> hash changes -> grant/receipt/policy no longer match.
"""
from __future__ import annotations

import hashlib
import hmac

from . import policy as _policy
from .receipts import canonical, make_receipt


def action_hash(action: dict) -> str:
    return hashlib.sha256(canonical(action)).hexdigest()


def check_binding(action: dict, expected_hash: str) -> bool:
    return hmac.compare_digest(action_hash(action), expected_hash)


def guarded_plan(action: dict, ctx: dict, policies: list[dict],
                 core_decision: str) -> dict:
    """Evaluate policy against the exact payload that will execute and
    return the hash every later layer (approval, secret grant, receipt)
    must present unchanged."""
    eff = _policy.evaluate(policies, ctx)
    return {"action_hash": action_hash(action),
            "decision": _policy.apply_to_decision(core_decision, eff["effect"]),
            "policy_effect": eff["effect"], "matched": eff["matched"]}


def receipt_for_plan(seed: bytes, plan: dict, action: dict, *,
                     actor: str, ts: float, audit_head: str) -> dict:
    if not check_binding(action, plan["action_hash"]):
        raise ValueError("action mutated after policy evaluation (TOCTOU)")
    return make_receipt(seed, action_hash=plan["action_hash"],
                        decision=plan["decision"], actor=actor, ts=ts,
                        audit_head=audit_head)
