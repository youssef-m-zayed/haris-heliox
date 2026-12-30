# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Youssef Zayed
"""Haris ONE v5.0 global core: Autonomous Operator, Vision-Action, Swarm, ProofChain & Fail-Closed Guard."""
from .audit import AuditLog
from .egress_guard import EgressGuard
from .gate import AgentGateway, Decision, Gate, HumanGateway, action_hash
from .intent import INTENTS, IntentResult, classify_intent
from .normalize import flatten_action, normalize, variants
from .orchestrator import HarisOrchestrator, StepOutcome
from .redactor import RedactionReport, redact_payload, redact_text
from .reversible import DryRunReport, ReversibleFSHand, RollbackHandle
from .sandbox_runner import HarisSandboxRunner, SandboxPolicy, SandboxResult
from .brain import ExecutionPlan, HarisBrain, HistoryStore, TaskResult
from .recipes import list_recipes, match_recipe
from .agent_loop import AgentLoopResult, HarisAgentLoop, LLMDriver, ToolSpec
from .agent_memory import AgentMemoryStore, SkillCompiler
from .scheduler import HarisScheduler, ScheduledJob
from .swarm import HarisSwarm, SwarmSummary, SwarmTask

from .proof_chain import (
    ProofChain, HMACSHA256Signer, NoneSigner, VerificationReport,
    generate_consistency_proof, generate_cyclonedx_sbom, generate_inclusion_proof,
    jcs_bytes, jcs_dumps, merkle_tree_hash, strict_json_loads, verify_chain,
    verify_consistency_proof, verify_inclusion_proof,
)
from .taint_engine import (
    DeclassificationToken, FlowDecision, InformationFlowGuard, SinkKind,
    TaintLabel, TaintedValue, combine_tainted,
)
from .capabilities import CapabilityAuthority, CapabilityDecision, CapabilityToken, Caveat
from .tx_journal import RecoveryReport, TxJournal
from .vision_loop import (
    ClipboardFirewall, CoordinateTransformer, HarisVisionLoop, LoopBreakerDecision,
    NeverWindowGuard, ScreenState, SuccessCriterion, ThreeTierLoopBreaker,
    UIElement, VisionAction, VisionLoopResult,
)

__all__ = [
    "AuditLog", "AgentGateway", "Decision", "DryRunReport", "EgressGuard", "ExecutionPlan",
    "HarisBrain", "HistoryStore", "TaskResult", "list_recipes", "match_recipe",
    "AgentLoopResult", "HarisAgentLoop", "LLMDriver", "ToolSpec",
    "AgentMemoryStore", "SkillCompiler", "HarisScheduler", "ScheduledJob",
    "HarisSwarm", "SwarmSummary", "SwarmTask",
    "Gate", "HarisSandboxRunner", "HumanGateway",
    "HarisOrchestrator", "INTENTS", "IntentResult", "RedactionReport",
    "ReversibleFSHand", "RollbackHandle", "StepOutcome", "action_hash", "classify_intent", "flatten_action",
    "normalize", "redact_payload", "redact_text", "variants",
    "ProofChain", "HMACSHA256Signer", "NoneSigner", "VerificationReport",
    "generate_consistency_proof", "generate_cyclonedx_sbom", "generate_inclusion_proof",
    "jcs_bytes", "jcs_dumps", "merkle_tree_hash", "strict_json_loads", "verify_chain",
    "verify_consistency_proof", "verify_inclusion_proof",
    "DeclassificationToken", "FlowDecision", "InformationFlowGuard", "SinkKind",
    "TaintLabel", "TaintedValue", "combine_tainted",
    "CapabilityAuthority", "CapabilityDecision", "CapabilityToken", "Caveat",
    "RecoveryReport", "TxJournal",
    "ClipboardFirewall", "CoordinateTransformer", "HarisVisionLoop", "LoopBreakerDecision",
    "NeverWindowGuard", "ScreenState", "SuccessCriterion", "ThreeTierLoopBreaker",
    "UIElement", "VisionAction", "VisionLoopResult",
]
