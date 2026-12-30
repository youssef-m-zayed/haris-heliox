# SPDX-License-Identifier: MIT
"""Declarative policy layer (Cedar/OPA-style), stdlib only.

Neon Phase-1 suggestion, implemented as a *narrowing-only* layer:
a policy can forbid or require approval, it can NEVER allow what the
core gate blocked. The never-list invariant lives in gate.py and is
not expressible here -- there is deliberately no "permit" effect that
overrides a block. Effects: "forbid" | "require_approval" | "permit"
(permit only means "no extra restriction from this layer").

Policy format (JSON-compatible):
  {"id": "no-prod-delete", "effect": "forbid",
   "when": {"action_type": ["delete"], "target_contains": ["prod"]},
   "unless": {"actor_role": ["admin"]}}
Conditions are ANDed; list values are ORed. Unknown keys fail closed
(policy set is rejected at load, not silently ignored).
"""
from __future__ import annotations

import json

EFFECTS = {"forbid", "require_approval", "permit"}
COND_KEYS = {"action_type", "actor", "actor_role", "target_contains",
             "text_contains", "risk_at_least"}
MAX_POLICIES = 500


class PolicyError(ValueError):
    pass


def _check_cond(cond, where):
    if not isinstance(cond, dict):
        raise PolicyError(f"{where}: condition must be object")
    for k, v in cond.items():
        if k not in COND_KEYS:
            raise PolicyError(f"{where}: unknown condition {k!r} (fail closed)")
        if k == "risk_at_least":
            if not isinstance(v, (int, float)) or isinstance(v, bool):
                raise PolicyError(f"{where}: risk_at_least must be number")
        elif not (isinstance(v, list) and v and all(isinstance(x, str) for x in v)):
            raise PolicyError(f"{where}: {k} must be non-empty list[str]")


def load_policies(raw) -> list[dict]:
    """Validate a policy set. Raises PolicyError on anything malformed."""
    if isinstance(raw, (str, bytes)):
        raw = json.loads(raw)
    if not isinstance(raw, list) or len(raw) > MAX_POLICIES:
        raise PolicyError("policy set must be a list of <=500 policies")
    seen = set()
    for p in raw:
        if not isinstance(p, dict) or set(p) - {"id", "effect", "when", "unless"}:
            raise PolicyError(f"bad policy keys: {p!r}")
        if not isinstance(p.get("id"), str) or not p["id"] or p["id"] in seen:
            raise PolicyError(f"bad/duplicate policy id: {p.get('id')!r}")
        seen.add(p["id"])
        if p.get("effect") not in EFFECTS:
            raise PolicyError(f"{p['id']}: effect must be one of {sorted(EFFECTS)}")
        _check_cond(p.get("when", {}), p["id"] + ".when")
        _check_cond(p.get("unless", {}), p["id"] + ".unless")
    return raw


def _matches(cond: dict, ctx: dict) -> bool:
    for k, v in cond.items():
        if k == "action_type" and ctx.get("action_type") not in v:
            return False
        if k == "actor" and ctx.get("actor") not in v:
            return False
        if k == "actor_role" and ctx.get("actor_role") not in v:
            return False
        if k == "target_contains" and not any(
                s.lower() in str(ctx.get("target", "")).lower() for s in v):
            return False
        if k == "text_contains" and not any(
                s.lower() in str(ctx.get("text", "")).lower() for s in v):
            return False
        if k == "risk_at_least" and float(ctx.get("risk", 0)) < float(v):
            return False
    return True


def evaluate(policies: list[dict], ctx: dict) -> dict:
    """Return the strictest applicable effect. forbid > require_approval
    > permit. This layer can only narrow the core gate's decision."""
    rank = {"permit": 0, "require_approval": 1, "forbid": 2}
    best, hits = "permit", []
    for p in policies:
        applies = _matches(p.get("when", {}), ctx)
        if applies and p.get("unless") and _matches(p["unless"], ctx):
            applies = False
        if applies:
            hits.append(p["id"])
            if rank[p["effect"]] > rank[best]:
                best = p["effect"]
    return {"effect": best, "matched": hits}


def apply_to_decision(decision: str, policy_effect: str) -> str:
    """Combine core decision with policy effect. Invariant: a core
    'blocked' can never become allowed/approval via policy."""
    if decision == "blocked":
        return "blocked"
    if policy_effect == "forbid":
        return "blocked"
    if policy_effect == "require_approval" and decision == "allowed":
        return "needs_approval"
    return decision
