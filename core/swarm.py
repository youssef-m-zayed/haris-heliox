# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Youssef Zayed
"""Haris ONE v5.0 Kernel-Unified Parallel Multi-Agent Swarm (`core/swarm.py`).

Every Swarm worker is cryptographically constrained by:
  - **OCAP Macaroon Monotonic Attenuation** (`core.capabilities.CapabilityAuthority`):
    mints a per-worker attenuated token (`max_uses=1`, `ttl_sec`, `read_only`,
    bound to `expected_holder=task.task_id`) before invoking `task.fn()`.
  - **RFC 8785/9162 ProofChain Attestation** (when `proof_chain` is attached).
  - Duplicate `task_id` fail-closed rejection, `max_tasks` cap, non-blocking
    worker timeouts, thread-safe kill-switch, and output/error secret redaction.
"""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError, as_completed
from dataclasses import dataclass, field
from typing import Any, Callable

from core.capabilities import CapabilityAuthority, CapabilityToken, Caveat
from core.orchestrator import HarisOrchestrator
from core.proof_chain import ProofChain
from core.redactor import redact_payload


@dataclass(frozen=True)
class SwarmTask:
    task_id: str
    description: str
    fn: Callable[[], Any]
    read_only: bool = True
    is_mutating: bool = False


@dataclass(frozen=True)
class SwarmWorkerResult:
    task_id: str
    description: str
    ok: bool
    output: Any = None
    error: str | None = None
    elapsed_ms: float = 0.0
    redaction_count: int = 0
    ocap_token_id: str | None = None


@dataclass
class SwarmSummary:
    total_tasks: int
    succeeded: int
    failed: int
    wall_elapsed_ms: float
    sum_worker_ms: float
    speedup_ratio: float
    results: list[SwarmWorkerResult] = field(default_factory=list)


class HarisSwarm:
    """Parallel worker swarm with mandatory OCAP Macaroon attenuation & ProofChain."""

    def __init__(
        self,
        *,
        orchestrator: HarisOrchestrator | None = None,
        capability_authority: CapabilityAuthority | None = None,
        proof_chain: ProofChain | None = None,
        max_workers: int = 6,
        max_tasks: int = 64,
        timeout_sec: float = 30.0,
    ):
        self.orchestrator = orchestrator or HarisOrchestrator()
        try:  # warm intent regex compile outside worker timeout budget
            from core.intent import classify_intent as _warm
            _warm({"type": "read", "text": "warmup"})
        except Exception:
            pass
        self.capability_authority = capability_authority or CapabilityAuthority()
        self.proof_chain = proof_chain
        self.max_workers = max(1, min(max_workers, 16))
        self.max_tasks = max(1, min(max_tasks, 256))
        self.timeout_sec = max(0.1, float(timeout_sec))
        self._kill_event = threading.Event()

    @property
    def killed(self) -> bool:
        return self._kill_event.is_set()

    def kill(self) -> None:
        self._kill_event.set()

    def resume(self) -> None:
        self._kill_event.clear()

    def _is_killed(self) -> bool:
        gate_obj = getattr(self.orchestrator, "_gate", getattr(self.orchestrator, "gate", None))
        return (
            self._kill_event.is_set()
            or getattr(self.orchestrator, "killed", False)
            or (gate_obj is not None and getattr(gate_obj, "killed", False))
        )

    def _record_proof(self, task: SwarmTask, ok: bool, reason: str) -> None:
        if self.proof_chain is not None:
            self.proof_chain.append(
                event_type="swarm_worker",
                actor_id=f"swarm:{task.task_id}",
                intent={"task_id": task.task_id, "description": task.description},
                verdict="allow" if ok else "deny",
                reason_codes=[reason],
                target_kind="state",
                target_ref=task.task_id,
                outcome_status="executed" if ok else "failed",
            )

    def _run_one(self, task: SwarmTask, worker_tok: CapabilityToken) -> SwarmWorkerResult:
        t0 = time.perf_counter()
        if self._is_killed():
            self._record_proof(task, False, "kill_switch_active")
            return SwarmWorkerResult(task.task_id, task.description, False, error="kill_switch_active", elapsed_ms=0.0, ocap_token_id=worker_tok.token_id)

        # Mandatory OCAP Macaroon verification before worker executes!
        cap_dec = self.capability_authority.verify_and_consume(
            worker_tok,
            tool_name=task.task_id,
            is_mutating=task.is_mutating,
            expected_holder=task.task_id,
        )
        if not cap_dec.allowed:
            self._record_proof(task, False, cap_dec.reason)
            return SwarmWorkerResult(
                task.task_id, task.description, False, error=cap_dec.reason, elapsed_ms=0.0, ocap_token_id=worker_tok.token_id
            )

        # Court fix (v2, re-applied v5): a swarm task is an execution
        # surface; its description must pass the Guardian (never-list
        # included) BEFORE fn runs — OCAP + redaction alone let a
        # bank/OTP task execute. Gate.submit is the judge; full
        # orchestrator receipts (~450ms/task) would break worker
        # timeouts, and ProofChain already attests the outcome.
        try:
            decision = self.orchestrator._gate.submit(
                "haris_swarm",
                {
                    "type": "read",
                    "tool": "swarm_task",
                    "target": task.task_id,
                    "text": task.description,
                },
            )
            if decision.verdict != "allowed":
                self._record_proof(task, False, f"guardian_{decision.verdict}")
                return SwarmWorkerResult(
                    task_id=task.task_id,
                    description=task.description,
                    ok=False,
                    error=f"guardian_{decision.verdict}:"
                    + ",".join(decision.reasons),
                    elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    ocap_token_id=worker_tok.token_id,
                )
            raw = task.fn()
            clean, rep = redact_payload(raw)
            self._record_proof(task, True, "completed")
            return SwarmWorkerResult(
                task_id=task.task_id,
                description=task.description,
                ok=True,
                output=clean,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                redaction_count=rep.total,
                ocap_token_id=worker_tok.token_id,
            )
        except Exception as exc:  # surfaced redacted below, never raw
                clean_exc, _ = redact_payload(f"{type(exc).__name__}: {exc}")
                box["exc"] = clean_exc
                return None

        try:
            outcome = self.orchestrator.run_action(
                "haris_swarm",
                {
                    "type": "read",
                    "tool": "swarm_task",
                    "target": task.task_id,
                    "text": task.description,
                },
                hand=_exec,
            )
            elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
            if not outcome.executed:
                self._record_proof(task, False, f"guardian_{outcome.decision.verdict}")
                return SwarmWorkerResult(
                    task_id=task.task_id,
                    description=task.description,
                    ok=False,
                    error=f"guardian_{outcome.decision.verdict}:"
                    + ",".join(outcome.decision.reasons),
                    elapsed_ms=elapsed,
                    redaction_count=outcome.redaction_count,
                    ocap_token_id=worker_tok.token_id,
                )
            if box["exc"] is not None:
                self._record_proof(task, False, "worker_error")
                return SwarmWorkerResult(
                    task_id=task.task_id,
                    description=task.description,
                    ok=False,
                    error=box["exc"],
                    elapsed_ms=elapsed,
                    redaction_count=outcome.redaction_count,
                    ocap_token_id=worker_tok.token_id,
                )
            self._record_proof(task, True, "completed")
            return SwarmWorkerResult(
                task_id=task.task_id,
                description=task.description,
                ok=True,
                output=outcome.output,
                elapsed_ms=elapsed,
                redaction_count=outcome.redaction_count,
                ocap_token_id=worker_tok.token_id,
            )
        except Exception as exc:
            clean_err, rep = redact_payload(f"{type(exc).__name__}: {exc}")
            self._record_proof(task, False, f"worker_error:{type(exc).__name__}")
            return SwarmWorkerResult(
                task_id=task.task_id,
                description=task.description,
                ok=False,
                error=clean_err,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                redaction_count=rep.total,
                ocap_token_id=worker_tok.token_id,
            )

    def run_parallel(self, tasks: list[SwarmTask], *, timeout_sec: float | None = None) -> SwarmSummary:
        if not tasks:
            return SwarmSummary(0, 0, 0, 0.0, 0.0, 1.0, [])
        if len(tasks) > self.max_tasks:
            raise ValueError(f"too_many_swarm_tasks:{len(tasks)}>{self.max_tasks}")
        seen_ids: set[str] = set()
        for t in tasks:
            if not t.task_id or t.task_id in seen_ids:
                raise ValueError(f"duplicate_or_empty_task_id:{t.task_id!r}")
            seen_ids.add(t.task_id)

        eff_timeout = self.timeout_sec if timeout_sec is None else max(0.05, float(timeout_sec))
        t0 = time.perf_counter()
        by_id: dict[str, SwarmWorkerResult] = {}
        workers = min(self.max_workers, len(tasks))

        # Mint & monotonically attenuate per-worker OCAP Macaroon tokens
        worker_tokens: dict[str, CapabilityToken] = {}
        for t in tasks:
            tok = self.capability_authority.mint(
                holder=t.task_id,
                allowed_tools=[t.task_id],
                max_uses=1,
                ttl_sec=max(5.0, eff_timeout),
                read_only=t.read_only,
            )
            if t.read_only:
                tok = tok.attenuate(Caveat("read_only", True))
            worker_tokens[t.task_id] = tok

        pool = ThreadPoolExecutor(max_workers=workers)
        try:
            futs = {pool.submit(self._run_one, t, worker_tokens[t.task_id]): t for t in tasks}
            try:
                for fut in as_completed(futs, timeout=eff_timeout):
                    task = futs[fut]
                    try:
                        by_id[task.task_id] = fut.result(timeout=0.01)
                    except Exception as exc:
                        clean_err, rep = redact_payload(f"{type(exc).__name__}: {exc}")
                        by_id[task.task_id] = SwarmWorkerResult(
                            task.task_id, task.description, False, error=clean_err, redaction_count=rep.total
                        )
            except FuturesTimeoutError:
                for fut, task in futs.items():
                    if task.task_id not in by_id:
                        fut.cancel()
                        by_id[task.task_id] = SwarmWorkerResult(
                            task.task_id,
                            task.description,
                            False,
                            error=f"worker_timeout_after_{eff_timeout}s",
                            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                            ocap_token_id=worker_tokens[task.task_id].token_id,
                        )
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

        ordered = [by_id[t.task_id] for t in tasks]
        wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        sum_ms = round(sum(r.elapsed_ms for r in ordered), 2)
        speedup = round(sum_ms / max(0.01, wall_ms), 2)
        succeeded = sum(1 for r in ordered if r.ok)
        return SwarmSummary(
            total_tasks=len(ordered),
            succeeded=succeeded,
            failed=len(ordered) - succeeded,
            wall_elapsed_ms=wall_ms,
            sum_worker_ms=sum_ms,
            speedup_ratio=speedup,
            results=ordered,
        )
