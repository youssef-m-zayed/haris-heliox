"""Haris ONE v6.0 — Cascading Semantic Model Router & Prompt-Cache Optimizer.

Zero-dependency stdlib implementation inspired by RouteLLM and vLLM Semantic Router:
- Classifies task complexity & security risk locally in sub-millisecond time.
- Routes routine/extraction/formatting tasks to fast/cheap tiers and escalates
  multi-step reasoning, code synthesis, or high-risk security tasks to frontier tiers.
- Canonicalizes system prompt + tool schema prefixes into deterministic byte order
  to maximize provider prompt-cache hit rates (up to 90% input token discount).
- Tracks live baseline-vs-routed cost savings and cache hit telemetry.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple


@dataclass(frozen=True)
class ModelTier:
    name: str
    model_id: str
    input_per_1m_usd: float
    output_per_1m_usd: float
    cached_input_discount: float = 0.90
    max_context_tokens: int = 128_000
    avg_latency_ms: int = 400


DEFAULT_TIERS: Dict[str, ModelTier] = {
    "fast": ModelTier(
        name="fast",
        model_id="haris-fast-mini",
        input_per_1m_usd=0.15,
        output_per_1m_usd=0.60,
        cached_input_discount=0.90,
        max_context_tokens=128_000,
        avg_latency_ms=220,
    ),
    "balanced": ModelTier(
        name="balanced",
        model_id="haris-balanced-sonnet",
        input_per_1m_usd=1.25,
        output_per_1m_usd=5.00,
        cached_input_discount=0.90,
        max_context_tokens=200_000,
        avg_latency_ms=650,
    ),
    "frontier": ModelTier(
        name="frontier",
        model_id="haris-frontier-opus",
        input_per_1m_usd=5.00,
        output_per_1m_usd=25.00,
        cached_input_discount=0.90,
        max_context_tokens=1_000_000,
        avg_latency_ms=1450,
    ),
}

_FRONTIER_SIGNALS = re.compile(
    r"\b(architect|formal proof|security audit|incident root cause|kubernetes|terraform|"
    r"production outage|refactor|cryptograph|zero-day|cve|sql injection|race condition|"
    r"distributed consensus|deadlock|memory leak|postmortem|compliance|cedar policy)\b",
    re.IGNORECASE,
)

_BALANCED_SIGNALS = re.compile(
    r"\b(debug|test|unittest|docker|ci/cd|github action|pr review|sql query|regex|"
    r"api integration|script|python|rust|typescript|migrate|optimize|analyze)\b",
    re.IGNORECASE,
)

_FAST_SIGNALS = re.compile(
    r"\b(summarize|extract|format|json|translate|classify|list|rename|typo|log line|"
    r"status check|ping|healthcheck|convert|markdown)\b",
    re.IGNORECASE,
)


@dataclass
class RoutingDecision:
    tier: str
    model_id: str
    complexity_score: float
    reasons: List[str]
    prefix_cache_key: str
    cache_hit: bool
    estimated_input_tokens: int
    estimated_output_tokens: int
    routed_cost_usd: float
    frontier_baseline_usd: float
    savings_pct: float


@dataclass
class RouterTelemetry:
    total_requests: int = 0
    tier_counts: Dict[str, int] = field(
        default_factory=lambda: {"fast": 0, "balanced": 0, "frontier": 0}
    )
    cache_hits: int = 0
    total_routed_usd: float = 0.0
    total_baseline_usd: float = 0.0

    @property
    def overall_savings_pct(self) -> float:
        if self.total_baseline_usd <= 0.0:
            return 0.0
        return round((1.0 - self.total_routed_usd / self.total_baseline_usd) * 100.0, 2)

    @property
    def cache_hit_rate(self) -> float:
        if self.total_requests == 0:
            return 0.0
        return round((self.cache_hits / self.total_requests) * 100.0, 2)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_requests": self.total_requests,
            "tier_counts": dict(self.tier_counts),
            "cache_hits": self.cache_hits,
            "cache_hit_rate_pct": self.cache_hit_rate,
            "total_routed_usd": round(self.total_routed_usd, 6),
            "total_baseline_usd": round(self.total_baseline_usd, 6),
            "overall_savings_pct": self.overall_savings_pct,
        }


def canonicalize_prompt_prefix(
    system_prompt: str,
    tools: Optional[Sequence[Dict[str, Any]]] = None,
) -> Tuple[str, str]:
    """Produce a byte-stable prefix + SHA-256 cache key for provider prompt caching.

    Sorting tool declarations by name and normalizing whitespace ensures identical
    prefixes across agent turns so providers hit 90% cached-input pricing.
    """
    norm_sys = "\n".join(line.rstrip() for line in system_prompt.strip().splitlines())
    sorted_tools: List[Dict[str, Any]] = []
    if tools:
        sorted_tools = sorted(
            tools,
            key=lambda t: str(t.get("name") or t.get("function", {}).get("name") or ""),
        )
    payload = {
        "system": norm_sys,
        "tools": sorted_tools,
    }
    canonical_str = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    cache_key = hashlib.sha256(canonical_str.encode("utf-8")).hexdigest()[:24]
    return canonical_str, cache_key


def _estimate_tokens(text: str) -> int:
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


class CascadingModelRouter:
    """Cost- and risk-aware cascading router with deterministic prompt-cache tracking."""

    def __init__(
        self,
        tiers: Optional[Dict[str, ModelTier]] = None,
        fast_threshold: float = 0.35,
        frontier_threshold: float = 0.72,
    ) -> None:
        self.tiers = dict(tiers or DEFAULT_TIERS)
        self.fast_threshold = fast_threshold
        self.frontier_threshold = frontier_threshold
        self._seen_prefixes: set[str] = set()
        self.telemetry = RouterTelemetry()

    def score_complexity(
        self,
        prompt: str,
        *,
        tool_count: int = 0,
        risk_level: str = "low",
        requires_code_exec: bool = False,
        context_tokens: int = 0,
    ) -> Tuple[float, List[str]]:
        score = 0.20
        reasons: List[str] = []

        f_hits = len(_FRONTIER_SIGNALS.findall(prompt))
        b_hits = len(_BALANCED_SIGNALS.findall(prompt))
        s_hits = len(_FAST_SIGNALS.findall(prompt))

        if f_hits:
            bump = min(0.45, 0.22 * f_hits)
            score += bump
            reasons.append(f"frontier_signals={f_hits}")
        if b_hits:
            bump = min(0.28, 0.12 * b_hits)
            score += bump
            reasons.append(f"balanced_signals={b_hits}")
        if s_hits and not f_hits:
            score -= min(0.15, 0.08 * s_hits)
            reasons.append(f"routine_signals={s_hits}")

        if risk_level in ("high", "critical"):
            score += 0.35
            reasons.append(f"risk={risk_level}")
        elif risk_level == "medium":
            score += 0.12
            reasons.append("risk=medium")

        if requires_code_exec:
            score += 0.15
            reasons.append("code_exec")

        if tool_count >= 5:
            score += 0.15
            reasons.append(f"tools={tool_count}")
        elif tool_count >= 2:
            score += 0.06
            reasons.append(f"tools={tool_count}")

        if context_tokens > 32_000:
            score += 0.18
            reasons.append(f"large_ctx={context_tokens}")
        elif len(prompt) > 1200:
            score += 0.10
            reasons.append("long_prompt")

        clamped = max(0.0, min(1.0, round(score, 4)))
        if not reasons:
            reasons.append("default_routine")
        return clamped, reasons

    def route(
        self,
        prompt: str,
        *,
        system_prompt: str = "",
        tools: Optional[Sequence[Dict[str, Any]]] = None,
        risk_level: str = "low",
        requires_code_exec: bool = False,
        expected_output_tokens: int = 400,
        force_tier: Optional[str] = None,
    ) -> RoutingDecision:
        canonical_prefix, cache_key = canonicalize_prompt_prefix(system_prompt, tools)
        cache_hit = cache_key in self._seen_prefixes
        self._seen_prefixes.add(cache_key)

        prefix_tokens = _estimate_tokens(canonical_prefix)
        prompt_tokens = _estimate_tokens(prompt)
        total_in = prefix_tokens + prompt_tokens

        score, reasons = self.score_complexity(
            prompt,
            tool_count=len(tools) if tools else 0,
            risk_level=risk_level,
            requires_code_exec=requires_code_exec,
            context_tokens=total_in,
        )

        if force_tier and force_tier in self.tiers:
            tier_name = force_tier
            reasons.append(f"forced={force_tier}")
        elif score >= self.frontier_threshold:
            tier_name = "frontier"
        elif score >= self.fast_threshold:
            tier_name = "balanced"
        else:
            tier_name = "fast"

        tier = self.tiers[tier_name]
        frontier = self.tiers["frontier"]

        def _calc_cost(t: ModelTier, hit: bool) -> float:
            eff_prefix = prefix_tokens * (1.0 - t.cached_input_discount) if hit else float(prefix_tokens)
            in_cost = ((eff_prefix + prompt_tokens) / 1_000_000.0) * t.input_per_1m_usd
            out_cost = (expected_output_tokens / 1_000_000.0) * t.output_per_1m_usd
            return in_cost + out_cost

        routed_usd = _calc_cost(tier, cache_hit)
        baseline_usd = _calc_cost(frontier, False)
        savings_pct = (
            round((1.0 - routed_usd / baseline_usd) * 100.0, 2) if baseline_usd > 0 else 0.0
        )

        self.telemetry.total_requests += 1
        self.telemetry.tier_counts[tier_name] = self.telemetry.tier_counts.get(tier_name, 0) + 1
        if cache_hit:
            self.telemetry.cache_hits += 1
        self.telemetry.total_routed_usd += routed_usd
        self.telemetry.total_baseline_usd += baseline_usd

        return RoutingDecision(
            tier=tier_name,
            model_id=tier.model_id,
            complexity_score=score,
            reasons=reasons,
            prefix_cache_key=cache_key,
            cache_hit=cache_hit,
            estimated_input_tokens=total_in,
            estimated_output_tokens=expected_output_tokens,
            routed_cost_usd=round(routed_usd, 6),
            frontier_baseline_usd=round(baseline_usd, 6),
            savings_pct=savings_pct,
        )

    def escalate(self, previous: RoutingDecision, reason: str = "low_confidence") -> RoutingDecision:
        """Cascade upward one tier when a cheaper model fails verification."""
        next_tier = "balanced" if previous.tier == "fast" else "frontier"
        tier = self.tiers[next_tier]
        frontier = self.tiers["frontier"]
        routed_usd = (
            (previous.estimated_input_tokens / 1_000_000.0) * tier.input_per_1m_usd
            + (previous.estimated_output_tokens / 1_000_000.0) * tier.output_per_1m_usd
        )
        baseline_usd = (
            (previous.estimated_input_tokens / 1_000_000.0) * frontier.input_per_1m_usd
            + (previous.estimated_output_tokens / 1_000_000.0) * frontier.output_per_1m_usd
        )
        savings_pct = (
            round((1.0 - routed_usd / baseline_usd) * 100.0, 2) if baseline_usd > 0 else 0.0
        )
        self.telemetry.total_requests += 1
        self.telemetry.tier_counts[next_tier] = self.telemetry.tier_counts.get(next_tier, 0) + 1
        self.telemetry.total_routed_usd += routed_usd
        self.telemetry.total_baseline_usd += baseline_usd
        return RoutingDecision(
            tier=next_tier,
            model_id=tier.model_id,
            complexity_score=min(1.0, round(previous.complexity_score + 0.30, 4)),
            reasons=[*previous.reasons, f"escalated:{reason}"],
            prefix_cache_key=previous.prefix_cache_key,
            cache_hit=True,
            estimated_input_tokens=previous.estimated_input_tokens,
            estimated_output_tokens=previous.estimated_output_tokens,
            routed_cost_usd=round(routed_usd, 6),
            frontier_baseline_usd=round(baseline_usd, 6),
            savings_pct=savings_pct,
        )
