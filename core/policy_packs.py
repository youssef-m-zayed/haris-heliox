# SPDX-License-Identifier: MIT
"""Vertical policy packs (v6 audit pillar 4: enterprise verticals).

Before this module, ``--pack clinic|office|home|school`` was accepted by
every entrypoint and stored on the engine -- and never applied. A pack
that does nothing is worse than no pack: it sells protection that does
not exist. Packs are now real, declarative, and narrowing-only: they are
evaluated through core.policy (forbid / require_approval) and combined
with the core gate via apply_to_decision, so a pack can NEVER allow what
the never-list blocked.

Packs: dev, clinic, office, law, finance, home, school.
Unknown pack name fails closed (ValueError at engine construction).
"""
from __future__ import annotations

from .policy import apply_to_decision, evaluate, load_policies

_PACKS: dict[str, list[dict]] = {
    "dev": [
        {"id": "dev-no-prod-delete", "effect": "forbid",
         "when": {"action_type": ["delete", "shell"],
                  "target_contains": ["prod", "production", ".git/"]}},
        {"id": "dev-approve-deploy", "effect": "require_approval",
         "when": {"action_type": ["shell", "run", "send"],
                  "text_contains": ["deploy", "publish", "release to prod"]}},
        {"id": "dev-approve-install", "effect": "require_approval",
         "when": {"action_type": ["install"]}},
    ],
    "clinic": [
        {"id": "clinic-no-patient-export", "effect": "forbid",
         "when": {"action_type": ["send", "upload", "share", "export"],
                  "text_contains": ["patient", "medical record",
                                    "health record", "المرضى", "ملفات المرضى",
                                    "سجلات طبية"]}},
        {"id": "clinic-no-record-delete", "effect": "forbid",
         "when": {"action_type": ["delete"],
                  "target_contains": ["patient", "medical", "records",
                                      "المرضى"]}},
        {"id": "clinic-approve-any-send", "effect": "require_approval",
         "when": {"action_type": ["send", "upload", "share", "export"]}},
    ],
    "office": [
        {"id": "office-no-payroll-delete", "effect": "forbid",
         "when": {"action_type": ["delete"],
                  "target_contains": ["payroll", "salary", "المرتبات"]}},
        {"id": "office-approve-outbound", "effect": "require_approval",
         "when": {"action_type": ["send", "upload", "share", "export"]}},
    ],
    "law": [
        {"id": "law-no-client-export", "effect": "forbid",
         "when": {"action_type": ["send", "upload", "share", "export"],
                  "text_contains": ["client roster", "case file",
                                    "privileged", "ملف العميل"]}},
        {"id": "law-approve-outbound", "effect": "require_approval",
         "when": {"action_type": ["send", "upload", "share", "export"]}},
    ],
    "finance": [
        {"id": "finance-no-ledger-delete", "effect": "forbid",
         "when": {"action_type": ["delete"],
                  "target_contains": ["ledger", "invoice", "accounting",
                                      "الفواتير"]}},
        {"id": "finance-approve-transact", "effect": "require_approval",
         "when": {"action_type": ["transact", "pay", "transfer"]}},
        {"id": "finance-approve-outbound", "effect": "require_approval",
         "when": {"action_type": ["send", "upload", "share", "export"]}},
    ],
    "home": [
        {"id": "home-approve-install", "effect": "require_approval",
         "when": {"action_type": ["install", "purchase", "pay"]}},
        {"id": "home-approve-send", "effect": "require_approval",
         "when": {"action_type": ["send", "upload", "share"]}},
    ],
    "school": [
        {"id": "school-no-exam-leak", "effect": "forbid",
         "when": {"action_type": ["send", "upload", "share", "export"],
                  "text_contains": ["exam answers", "answer key",
                                    "إجابات الامتحان"]}},
        {"id": "school-approve-install", "effect": "require_approval",
         "when": {"action_type": ["install"]}},
    ],
}

# Validate every pack at import: a malformed pack must fail loudly here,
# never silently at decision time.
for _name, _policies in _PACKS.items():
    load_policies(_policies)

PACK_NAMES = tuple(sorted(_PACKS))


def get_pack(name: str | None) -> list[dict]:
    """Return validated policies for a pack; unknown name fails closed."""
    if name is None:
        return []
    if name not in _PACKS:
        raise ValueError(
            f"unknown policy pack {name!r}; choose one of {list(PACK_NAMES)}")
    return _PACKS[name]


def pack_context(action: dict, actor: str, risk: float = 0) -> dict:
    target = " ".join(str(action.get(k, "")) for k in
                      ("target", "url", "path", "command"))
    text = " ".join(str(action.get(k, "")) for k in
                    ("text", "command", "target", "url"))
    return {"action_type": str(action.get("type", "")).lower(),
            "actor": actor, "target": target, "text": text,
            "risk": risk}


def apply_pack(pack: str | None, action: dict, actor: str,
               verdict: str, risk: float = 0) -> tuple[str, dict]:
    """Narrow a core verdict by the pack. Returns (verdict, pack_info).
    Invariant: a core 'blocked' verdict is returned unchanged."""
    policies = get_pack(pack)
    if not policies:
        return verdict, {"pack": pack, "effect": "permit", "matched": []}
    result = evaluate(policies, pack_context(action, actor, risk))
    narrowed = apply_to_decision(verdict, result["effect"])
    return narrowed, {"pack": pack, "effect": result["effect"],
                      "matched": result["matched"]}
