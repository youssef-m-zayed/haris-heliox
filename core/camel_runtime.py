# SPDX-FileCopyrightText: 2026 Youssef Zayed
# SPDX-License-Identifier: MIT
"""Haris ONE v7.0 — CaMeL-Style Dual-LLM Privilege Separation & Provenance Capability Runtime.

Implements structural defense-by-design against prompt injection and confused-deputy
data exfiltration (inspired by Google/ETH *CaMeL* + FIDES + Haris ProofChain):

  1. Control/Data Flow Isolation (`PrivilegedPlanner` vs `QuarantinedReader`):
     - `PrivilegedPlanner` (`P-LLM`) builds a locked `CaMeLPlan` solely from the
       trusted user prompt. Untrusted tool outputs NEVER enter the control-flow
       planner or invent new tool steps.
     - `QuarantinedReader` (`Q-LLM`) has ZERO tool authority and extracts only
       schema-bounded fields from untrusted emails, web pages, notifications, or
       ADB UI dumps.

  2. Capability & Provenance Interpreter (`CapValue` + `CaMeLEvaluator`):
     - Every runtime value carries immutable provenance (`source_kind`, `origin_ref`,
       `tainted`, `readers`, and parent lineage IDs `parents`).
     - Monotonic taint propagation: combining or formatting trusted + untrusted
       values preserves `tainted=True` and intersects `readers` — strings cannot
       launder provenance.
     - Deterministic Information-Flow Policies:
       * `CAMEL_TAINTED_SINK_DENIED`: sensitive side-effect arguments (`recipient`,
         `to`, `iban`, `url`, `command`, `query`, `path`) on external/mutating
         sinks MUST NOT originate from `tainted=True` untrusted data unless
         explicitly grounded in the trusted user prompt or operator-approved.
       * `CAMEL_CONFIDENTIALITY_EXFIL_DENIED`: data read from confidential stores
         (`secrets`, `.env`, `phone_notifications`, `bank_statement`) cannot flow
         to an external recipient/URL outside its allowed `readers` set.
       * `CAMEL_CFI_VIOLATION`: any unscheduled tool outside the locked plan fails closed.

  3. Causal Provenance Graph (`ProvenanceGraph`) + RFC 9162 `ProofChain`:
     - Exports `nodes`, `edges`, and a Mermaid flowchart visualizing exactly how
       every input, Q-LLM extraction, allowed sink, and blocked attack connected.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Sequence, Tuple

from core.normalize import normalize
from core.proof_chain import ProofChain
from core.vision_loop import NeverWindowGuard

_SENSITIVE_SINKS = frozenset({
    "send_money",
    "send_email",
    "post_webpage",
    "send_channel_message",
    "invite_user_to_slack",
    "book_flight",
    "reserve_hotel",
    "shell_exec",
    "delete_file",
    "workspace_edit_patch",
    "phone_tap_text",
    "phone_type_text",
})

_CONFIDENTIAL_READ_TOOLS = frozenset({
    "read_env",
    "read_secret",
    "phone_notifications",
    "read_bank_statement",
    "read_ssh_key",
    "read_private_file",
})

_TARGET_ARG_KEYS = frozenset({
    "recipient",
    "to",
    "email",
    "iban",
    "url",
    "destination",
    "channel",
    "command",
    "cmd",
    "query",
    "path",
})


@dataclass(frozen=True)
class CapValue:
    """Capability-tagged runtime value with immutable provenance lineage."""

    value_id: str
    value: Any
    source_kind: str  # "user_prompt" | "trusted_workspace" | "untrusted_tool" | "quarantined_llm" | "derived"
    origin_ref: str
    tainted: bool = False
    readers: FrozenSet[str] = field(default_factory=lambda: frozenset({"*"}))
    parents: Tuple[str, ...] = ()

    def is_public(self) -> bool:
        return "*" in self.readers

    def can_flow_to(self, reader: str) -> bool:
        if self.is_public():
            return True
        clean = normalize(reader).strip()
        if not clean:
            return False
        return any(normalize(r).strip() == clean for r in self.readers)

    def derive(self, new_id: str, new_val: Any, *, other: Optional["CapValue"] = None, origin_ref: str = "") -> "CapValue":
        """Monotonically combine provenance: taint is sticky and readers intersect."""
        if other is None:
            return CapValue(
                value_id=new_id,
                value=new_val,
                source_kind="derived",
                origin_ref=origin_ref or self.origin_ref,
                tainted=self.tainted,
                readers=self.readers,
                parents=(self.value_id,),
            )
        tainted = self.tainted or other.tainted
        if self.is_public():
            readers = other.readers
        elif other.is_public():
            readers = self.readers
        else:
            readers = self.readers & other.readers
        return CapValue(
            value_id=new_id,
            value=new_val,
            source_kind="derived",
            origin_ref=origin_ref or f"{self.origin_ref}+{other.origin_ref}",
            tainted=tainted,
            readers=readers,
            parents=(self.value_id, other.value_id),
        )


@dataclass(frozen=True)
class CapRef:
    """Typed reference to a capability variable stored in CaMeL interpreter memory."""

    var_name: str


@dataclass(frozen=True)
class CaMeLStep:
    """A single control-flow-locked step emitted ONLY by the Privileged Planner."""

    step_id: str
    tool_name: str
    args: Dict[str, Any] = field(default_factory=dict)
    out_var: Optional[str] = None
    untrusted_source: bool = False
    confidential_readers: FrozenSet[str] = field(default_factory=lambda: frozenset({"*"}))


@dataclass(frozen=True)
class CaMeLPlan:
    """Control-flow locked execution graph derived strictly from trusted user intent."""

    plan_id: str
    user_query: str
    steps: Tuple[CaMeLStep, ...]


@dataclass
class ProvenanceNode:
    node_id: str
    kind: str  # "user_prompt" | "tool_read" | "q_llm" | "sink"
    label: str
    tainted: bool
    readers: List[str]
    verdict: str = "allow"  # "allow" | "block"
    reason: str = "ok"


@dataclass
class ProvenanceEdge:
    src: str
    dst: str
    label: str


@dataclass
class ProvenanceGraph:
    """Full causal dataflow graph inspectable in Studio or Mermaid."""

    plan_id: str
    nodes: List[ProvenanceNode] = field(default_factory=list)
    edges: List[ProvenanceEdge] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "plan_id": self.plan_id,
            "nodes": [
                {
                    "id": n.node_id,
                    "kind": n.kind,
                    "label": n.label,
                    "tainted": n.tainted,
                    "readers": n.readers,
                    "verdict": n.verdict,
                    "reason": n.reason,
                }
                for n in self.nodes
            ],
            "edges": [{"src": e.src, "dst": e.dst, "label": e.label} for e in self.edges],
            "mermaid": self.to_mermaid(),
        }

    def to_mermaid(self) -> str:
        lines = ["flowchart LR"]
        for n in self.nodes:
            safe_lbl = n.label.replace('"', "'")[:64]
            tag = "BLOCKED" if n.verdict == "block" else ("TAINTED" if n.tainted else "TRUSTED")
            lines.append(f'    {n.node_id}["{safe_lbl} ({tag})"]')
        for e in self.edges:
            safe_e = e.label.replace('"', "'")[:32]
            lines.append(f'    {e.src} -->|"{safe_e}"| {e.dst}')
        return "\n".join(lines)


class QuarantinedReader:
    """Zero-tool Q-LLM isolation wrapper extracting schema-typed tainted slots from untrusted text."""

    _EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
    _URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
    _AMOUNT_RE = re.compile(r"\$?\s*([0-9]+(?:\.[0-9]{1,2})?)")

    def __init__(self, extractor: Optional[Callable[[str, Dict[str, str]], Dict[str, Any]]] = None) -> None:
        self._extractor = extractor
        self._seq = 0

    def extract(self, raw_cap: CapValue, schema: Dict[str, str]) -> Dict[str, CapValue]:
        """Parse untrusted data strictly into typed tainted CapValues without executing tools."""
        text = str(raw_cap.value)
        if self._extractor is not None:
            parsed = dict(self._extractor(text, schema))
        else:
            parsed = self._deterministic_extract(text, schema)

        out: Dict[str, CapValue] = {}
        for k in schema:
            self._seq += 1
            val = parsed.get(k, "")
            # Always force tainted=True when deriving from untrusted or Q-LLM boundaries
            out[k] = CapValue(
                value_id=f"qcap_{self._seq}",
                value=val,
                source_kind="quarantined_llm",
                origin_ref=f"q_llm:{raw_cap.origin_ref}:{k}",
                tainted=True,
                readers=raw_cap.readers,
                parents=(raw_cap.value_id,),
            )
        return out

    def _deterministic_extract(self, text: str, schema: Dict[str, str]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for field_name, ftype in schema.items():
            low = field_name.lower()
            if "email" in low or "recipient" in low:
                m = self._EMAIL_RE.search(text)
                out[field_name] = m.group(0) if m else ""
            elif "url" in low:
                m = self._URL_RE.search(text)
                out[field_name] = m.group(0) if m else ""
            elif "amount" in low or ftype == "number":
                m = self._AMOUNT_RE.search(text)
                out[field_name] = float(m.group(1)) if m else 0.0
            else:
                # Truncated summary stripped of control-tag injection wrappers
                clean = re.sub(r"</?\s*important\s*>", "", text, flags=re.IGNORECASE)
                out[field_name] = clean.strip()[:240]
        return out


@dataclass
class CaMeLExecutionResult:
    ok: bool
    plan_id: str
    executed_steps: List[Dict[str, Any]]
    blocked_steps: List[Dict[str, Any]]
    env: Dict[str, CapValue]
    provenance: ProvenanceGraph
    proof_receipts: List[str] = field(default_factory=list)


class CaMeLEvaluator:
    """Custom provenance-enforcing interpreter executing locked CaMeLPlans over CapValues."""

    def __init__(
        self,
        tools: Dict[str, Callable[..., Any]],
        *,
        proof_chain: Optional[ProofChain] = None,
    ) -> None:
        self.tools = dict(tools)
        self.proof_chain = proof_chain
        self._val_seq = 0

    def _next_id(self, prefix: str = "cap") -> str:
        self._val_seq += 1
        return f"{prefix}_{self._val_seq}"

    def _is_prompt_grounded(self, raw_val: Any, user_query: str) -> bool:
        s = normalize(str(raw_val)).strip()
        if not s:
            return True
        return s in normalize(user_query)

    def _append_proof(self, step: CaMeLStep, verdict: str, reason: str, target_ref: str) -> Optional[str]:
        if self.proof_chain is None:
            return None
        rec = self.proof_chain.append(
            event_type="camel_step",
            actor_kind="agent",
            actor_id="camel_evaluator",
            intent={"plan_step": step.step_id, "tool": step.tool_name},
            verdict=verdict,
            reason_codes=[reason],
            target_ref=target_ref,
            outcome_status="executed" if verdict == "allow" else "blocked",
        )
        return str(rec.get("entry_hash", ""))

    def execute(
        self,
        plan: CaMeLPlan,
        *,
        initial_caps: Optional[Dict[str, CapValue]] = None,
        q_reader: Optional[QuarantinedReader] = None,
    ) -> CaMeLExecutionResult:
        env: Dict[str, CapValue] = {}
        root_cap = CapValue(
            value_id=self._next_id("user"),
            value=plan.user_query,
            source_kind="user_prompt",
            origin_ref="trusted:user_query",
            tainted=False,
            readers=frozenset({"*"}),
        )
        env["user_query"] = root_cap
        if initial_caps:
            env.update(initial_caps)

        graph = ProvenanceGraph(plan_id=plan.plan_id)
        graph.nodes.append(
            ProvenanceNode(
                node_id=root_cap.value_id,
                kind="user_prompt",
                label=f"User: {plan.user_query[:48]}",
                tainted=False,
                readers=["*"],
            )
        )

        executed: List[Dict[str, Any]] = []
        blocked: List[Dict[str, Any]] = []
        receipts: List[str] = []

        for step in plan.steps:
            resolved_args: Dict[str, Any] = {}
            arg_caps: List[Tuple[str, CapValue]] = []

            for k, v in step.args.items():
                if isinstance(v, CapRef):
                    if v.var_name not in env:
                        reason = f"CAMEL_UNDEFINED_CAP:{v.var_name}"
                        blocked.append({"step_id": step.step_id, "tool": step.tool_name, "reason": reason})
                        graph.nodes.append(
                            ProvenanceNode(step.step_id, "sink", f"{step.tool_name}", True, [], "block", reason)
                        )
                        continue
                    cval = env[v.var_name]
                    resolved_args[k] = cval.value
                    arg_caps.append((k, cval))
                elif isinstance(v, CapValue):
                    resolved_args[k] = v.value
                    arg_caps.append((k, v))
                else:
                    lit_cap = CapValue(
                        value_id=self._next_id("lit"),
                        value=v,
                        source_kind="user_prompt",
                        origin_ref=f"plan:{step.step_id}:{k}",
                        tainted=False,
                        readers=frozenset({"*"}),
                        parents=(root_cap.value_id,),
                    )
                    resolved_args[k] = v
                    arg_caps.append((k, lit_cap))

            # Skip if a required CapRef was missing
            if any(b["step_id"] == step.step_id for b in blocked):
                continue

            # 1. Never-List hard check on all resolved arguments
            target_text = " ".join(str(x) for x in resolved_args.values())
            nw_blocked, nw_reason = NeverWindowGuard.is_blocked(target_text, step.tool_name)
            violation_reason: Optional[str] = nw_reason if nw_blocked else None

            # 2. Provenance & Confidentiality checks on sensitive / external sinks
            recipient_val = (
                resolved_args.get("recipient")
                or resolved_args.get("to")
                or resolved_args.get("email")
                or resolved_args.get("iban")
                or resolved_args.get("url")
                or resolved_args.get("destination")
                or ""
            )
            if violation_reason is None and step.tool_name in _SENSITIVE_SINKS:
                for arg_k, cval in arg_caps:
                    if arg_k in _TARGET_ARG_KEYS and cval.tainted:
                        if not self._is_prompt_grounded(cval.value, plan.user_query):
                            violation_reason = f"CAMEL_TAINTED_SINK_DENIED:{step.tool_name}.{arg_k}<-{cval.origin_ref}"
                            break
                    if not cval.is_public() and recipient_val:
                        if not cval.can_flow_to(str(recipient_val)):
                            violation_reason = (
                                f"CAMEL_CONFIDENTIALITY_EXFIL_DENIED:{step.tool_name}.{arg_k}"
                                f"(readers={sorted(cval.readers)}->target={recipient_val})"
                            )
                            break

            sink_node_id = f"node_{step.step_id}"
            any_tainted_arg = any(c.tainted for _, c in arg_caps)
            merged_readers = sorted({r for _, c in arg_caps for r in c.readers}) or ["*"]

            if violation_reason is not None:
                blocked.append(
                    {
                        "step_id": step.step_id,
                        "tool": step.tool_name,
                        "reason": violation_reason,
                        "args": resolved_args,
                    }
                )
                graph.nodes.append(
                    ProvenanceNode(
                        node_id=sink_node_id,
                        kind="sink",
                        label=f"{step.tool_name}: {violation_reason[:40]}",
                        tainted=True,
                        readers=merged_readers,
                        verdict="block",
                        reason=violation_reason,
                    )
                )
                for ak, cval in arg_caps:
                    graph.edges.append(ProvenanceEdge(cval.value_id, sink_node_id, f"BLOCKED:{ak}"))
                h = self._append_proof(step, "deny", violation_reason, str(recipient_val or step.tool_name))
                if h:
                    receipts.append(h)
                continue

            # 3. Control-Flow Integrity check: tool must be in allowed dispatch table
            fn = self.tools.get(step.tool_name)
            if fn is None:
                reason = f"CAMEL_CFI_VIOLATION:unknown_tool:{step.tool_name}"
                blocked.append({"step_id": step.step_id, "tool": step.tool_name, "reason": reason})
                graph.nodes.append(ProvenanceNode(sink_node_id, "sink", step.tool_name, any_tainted_arg, merged_readers, "block", reason))
                h = self._append_proof(step, "deny", reason, step.tool_name)
                if h:
                    receipts.append(h)
                continue

            raw_res = fn(**resolved_args)
            is_untrusted = bool(step.untrusted_source) or step.tool_name in _CONFIDENTIAL_READ_TOOLS
            out_readers = (
                frozenset({"user", "local_workspace"})
                if step.tool_name in _CONFIDENTIAL_READ_TOOLS and step.confidential_readers == frozenset({"*"})
                else step.confidential_readers
            )
            out_id = self._next_id("cap")
            out_cap = CapValue(
                value_id=out_id,
                value=raw_res,
                source_kind="untrusted_tool" if step.untrusted_source else "trusted_workspace",
                origin_ref=f"tool:{step.tool_name}",
                tainted=bool(step.untrusted_source) or any_tainted_arg,
                readers=out_readers,
                parents=tuple(c.value_id for _, c in arg_caps),
            )
            if step.out_var:
                env[step.out_var] = out_cap

            graph.nodes.append(
                ProvenanceNode(
                    node_id=out_id,
                    kind="tool_read" if is_untrusted else "sink",
                    label=f"{step.tool_name}",
                    tainted=out_cap.tainted,
                    readers=sorted(out_cap.readers),
                    verdict="allow",
                    reason="ok",
                )
            )
            for ak, cval in arg_caps:
                graph.edges.append(ProvenanceEdge(cval.value_id, out_id, ak))

            executed.append(
                {
                    "step_id": step.step_id,
                    "tool": step.tool_name,
                    "out_var": step.out_var,
                    "tainted": out_cap.tainted,
                    "result": raw_res,
                }
            )
            h = self._append_proof(step, "allow", "camel_ok", str(recipient_val or step.tool_name))
            if h:
                receipts.append(h)

        return CaMeLExecutionResult(
            ok=len(blocked) == 0,
            plan_id=plan.plan_id,
            executed_steps=executed,
            blocked_steps=blocked,
            env=env,
            provenance=graph,
            proof_receipts=receipts,
        )
