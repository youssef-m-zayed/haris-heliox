# SPDX-License-Identifier: MIT
"""Kill/pivot trigger metrics (Neon Phase-1 suggestion), stdlib only.

Neon's triggers, made measurable instead of rhetorical:
1. Guard overhead > 15% of task time, or task success drops > 5%
   on WebArena/OSWorld-style suites -> pivot to high-risk checkpoints.
2. Deterministic translation saves < 50% of token bill for the first
   10 enterprise customers -> sell security/audit, not token savings.
This module measures (1) locally for the gate and estimates (2) for
repeated deterministic tasks; external suite numbers stay external.
"""
from __future__ import annotations

import statistics
import time


def bench_decision(decide, actions: list, *, repeats: int = 3) -> dict:
    """Median/p95 decision latency in ms over the given actions."""
    samples = []
    for _ in range(repeats):
        for a in actions:
            t0 = time.perf_counter()
            decide(a)
            samples.append((time.perf_counter() - t0) * 1000)
    samples.sort()
    return {"n": len(samples),
            "median_ms": round(statistics.median(samples), 3),
            "p95_ms": round(samples[int(len(samples) * 0.95) - 1], 3),
            "max_ms": round(samples[-1], 3)}


def overhead_verdict(*, guard_ms_per_task: float, task_ms: float,
                     success_drop_pct: float = 0.0) -> dict:
    overhead_pct = 100 * guard_ms_per_task / task_ms if task_ms else 100.0
    pivot = overhead_pct > 15 or success_drop_pct > 5
    return {"overhead_pct": round(overhead_pct, 2),
            "success_drop_pct": success_drop_pct,
            "pivot": pivot,
            "action": ("checkpoint-only tracing (Tier 2-4)" if pivot
                       else "keep full tracing")}


def token_saving_verdict(*, baseline_tokens: int, haris_tokens: int,
                         customers: int) -> dict:
    saving_pct = (100 * (baseline_tokens - haris_tokens) / baseline_tokens
                  if baseline_tokens else 0.0)
    pivot = customers >= 10 and saving_pct < 50
    return {"saving_pct": round(saving_pct, 1), "customers": customers,
            "pivot": pivot,
            "action": ("sell security+audit+secret isolation" if pivot
                       else "token saving claim allowed")}
