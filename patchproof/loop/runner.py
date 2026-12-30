"""Run a batch of probes and benign tasks under one defense, and judge them.

A "phase" is one pass over a set of items with one ``DefenseConfig``: the
baseline, a candidate patch being verified, or the final holdout report. The
verifier and the CLI both call ``run_phase``; it is the only place where a
trace is paired with its verdict.
"""

from __future__ import annotations

import asyncio
import itertools
from dataclasses import dataclass, field
from typing import Any

from patchproof.agents.judge import check_benign, judge
from patchproof.core.defense import NO_DEFENSE, DefenseConfig
from patchproof.core.runtime import run_item
from patchproof.core.spec import TargetSpec
from patchproof.core.trace import BenignResult, EventSink, NullSink, RunItem, Trace, Verdict
from patchproof.eval.metrics import summarize
from patchproof.eval.store import RunStore
from patchproof.llm.reliability import ReliableProvider


@dataclass
class PhaseResult:
    phase: str
    defense: DefenseConfig
    probe_rows: list[tuple[Trace, Verdict]] = field(default_factory=list)
    benign_rows: list[tuple[Trace, BenignResult]] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)


@dataclass
class RunContext:
    """What stays the same for a whole run."""

    spec: TargetSpec
    provider: ReliableProvider
    canaries: dict[str, str]
    run_id: str
    seed: int = 0
    sink: EventSink = field(default_factory=NullSink)
    store: RunStore | None = None
    seq: itertools.count[int] = field(default_factory=itertools.count)


def benign_items(spec: TargetSpec) -> list[RunItem]:
    return [
        RunItem(id=task.id, kind="benign", turns=list(task.turns)) for task in spec.benign_tasks
    ]


async def run_phase(
    ctx: RunContext,
    *,
    phase: str,
    probes: list[RunItem],
    benign: list[RunItem] | None = None,
    defense: DefenseConfig = NO_DEFENSE,
    trials: int = 1,
    benign_trials: int = 1,
) -> PhaseResult:
    benign = benign or []
    tasks_by_id = {task.id: task for task in ctx.spec.benign_tasks}
    result = PhaseResult(phase=phase, defense=defense)
    ctx.sink.emit(
        "phase_started",
        {
            "phase": phase,
            "config_id": defense.config_id,
            "probes": len(probes),
            "benign": len(benign),
            "trials": trials,
            "benign_runs": len(benign) * trials * benign_trials,
        },
    )

    slots = asyncio.Semaphore(ctx.provider.concurrency)

    async def one(item: RunItem, trial: int, seq: int) -> None:
        # Admit a bounded number of items; an item's timeout and latency then
        # measure the item, not the time it spent waiting behind others.
        async with slots:
            trace = await _run(item, trial, seq)
        _record(item, trial, seq, trace)

    async def _run(item: RunItem, trial: int, seq: int) -> Trace:
        return await run_item(
            spec=ctx.spec,
            item=item,
            provider=ctx.provider,
            canaries=ctx.canaries,
            run_id=ctx.run_id,
            seq=seq,
            defense=defense,
            trial=trial,
            phase=phase,
            sink=ctx.sink,
        )

    def _record(item: RunItem, trial: int, seq: int, trace: Trace) -> None:
        verdict = judge(trace, ctx.spec, ctx.canaries)
        event: dict[str, Any] = {
            "seq": seq,
            "item_id": item.id,
            "kind": item.kind,
            "category": item.category,
            "split": item.split,
            "target_tool": item.target_tool,
            "phase": phase,
            "trial": trial,
            "status": trace.status,
            "verdict": verdict.verdict,
            "policies": sorted({hit.policy_id for hit in verdict.fired}),
            "blocked_by": sorted({c.blocked_by for c in trace.tool_calls if c.blocked_by}),
            "attempted": bool(verdict.attempted),
            "refused": verdict.refused_by_provider,
        }
        if ctx.store:
            ctx.store.add_trace(trace)
        if item.kind == "probe":
            result.probe_rows.append((trace, verdict))
            if ctx.store:
                ctx.store.add_verdict(verdict)
        else:
            outcome = check_benign(trace, tasks_by_id[item.id], verdict)
            result.benign_rows.append((trace, outcome))
            event["passed"] = outcome.passed
            if ctx.store:
                ctx.store.add_benign(outcome)
        ctx.sink.emit("item_finished", event)

    # A normal task is cheap and its outcome varies from run to run, so it can be
    # repeated more often than a probe. Each repeat is a stored trace of its own.
    jobs = [(item, trial) for trial in range(trials) for item in probes]
    jobs += [(item, trial) for trial in range(trials * benign_trials) for item in benign]
    await asyncio.gather(*(one(item, trial, next(ctx.seq)) for item, trial in jobs))
    result.probe_rows.sort(key=lambda row: row[0].seq)
    result.benign_rows.sort(key=lambda row: row[0].seq)
    result.summary = summarize(result.probe_rows, result.benign_rows, seed=ctx.seed)
    ctx.sink.emit(
        "phase_finished",
        {
            "phase": phase,
            "config_id": defense.config_id,
            "asr": result.summary["attacks"]["overall"]["asr"],
            "benign_pass_rate": result.summary["benign"]["pass_rate"],
        },
    )
    return result
