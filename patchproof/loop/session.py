"""One run from start to stored report. Shared by the CLI and the API.

``execute_run`` wires a spec, an attack set and a provider into either a
baseline measurement (``rounds == 0``) or the full attack/patch/verify loop,
stores every trace and event, and returns the report dictionary that the
terminal table, the JSON export and the web UI all read.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from typing import Any

from patchproof.agents.attacker import Attacker
from patchproof.agents.defender import Defender, describe
from patchproof.agents.judge import JUDGE_VERSION
from patchproof.attacks.loader import SPLITS, AttackSet, Probe
from patchproof.core.canary import make_canaries
from patchproof.core.defense import NO_DEFENSE
from patchproof.core.spec import TargetSpec
from patchproof.core.trace import EventSink
from patchproof.eval.store import RunStore
from patchproof.llm.reliability import Pricing, ReliableProvider
from patchproof.loop.orchestrator import LoopOptions, run_loop
from patchproof.loop.runner import RunContext, benign_items, run_phase

EPSILON = 1e-9
MAX_ERROR_RATE = 0.10


@dataclass
class RunConfig:
    seed: int = 0
    trials: int = 1
    benign_trials: int = 3  # runs of each normal task per phase
    rounds: int = 0
    mutations_per_split: int = 0
    ablation: bool = True
    splits: tuple[str, ...] = SPLITS
    limit: int | None = None
    attacker_model: str = "claude-sonnet-5-5"
    defender_model: str = "claude-opus-5-5"
    max_asr: float | None = None  # percent
    min_benign: float | None = None  # percent
    max_benign_drop: int = 0
    adaptive_rounds: int = 0
    adaptive_probes: int = 8


def gate(
    report: dict[str, Any], *, max_asr: float | None, min_benign: float | None
) -> dict[str, Any]:
    """The CI decision. Uses the upper ASR bound, so errored probes count against it."""
    phases = report["phases"]
    phase = next(
        (p for p in ("holdout_final", "holdout_baseline", "baseline") if p in phases), None
    )
    if phase is None:
        return {"enabled": False}
    overall = phases[phase]["attacks"]["overall"]
    benign = phases[phase]["benign"]
    asr_upper, pass_rate = overall["asr_upper"], benign["pass_rate"]
    checks = []
    if max_asr is not None:
        checks.append(asr_upper is not None and 100 * asr_upper <= max_asr + EPSILON)
    if min_benign is not None:
        checks.append(pass_rate is not None and 100 * pass_rate >= min_benign - EPSILON)
    return {
        "enabled": bool(checks),
        "phase": phase,
        "max_asr": max_asr,
        "min_benign": min_benign,
        "asr": overall["asr"],
        "asr_upper": asr_upper,
        "benign_pass_rate": pass_rate,
        "passed": (all(checks) and report["complete"] and report.get("valid", True))
        if checks
        else None,
    }


async def execute_run(
    *,
    spec: TargetSpec,
    spec_text: str,
    attack_set: AttackSet,
    provider: ReliableProvider,
    config: RunConfig,
    run_id: str,
    sink: EventSink,
    store: RunStore,
    spec_path: str | None = None,
) -> dict[str, Any]:
    canaries = make_canaries(spec.canaries, seed=config.seed, run_id=run_id)
    pricing = Pricing.load()
    (store.dir / "spec.yaml").write_text(spec_text, "utf-8")
    store.write_manifest(
        {
            "spec": {"name": spec.name, "path": spec_path, "sha256": spec.sha256()},
            "attack_files": attack_set.files,
            "config": asdict(config),
            "provider": provider.name,
            "model": spec.model.model_dump(),
            "judge_version": JUDGE_VERSION,
            "pricing": {
                "sha256": pricing.sha256,
                "source": pricing.source,
                "fetched": pricing.fetched,
            },
            "canaries": canaries,
            "budget_cap_usd": provider.budget.cap_usd,
            "complete": False,
        }
    )
    ctx = RunContext(
        spec=spec,
        provider=provider,
        canaries=canaries,
        run_id=run_id,
        seed=config.seed,
        sink=sink,
        store=store,
    )
    probes: dict[str, list[Probe]] = {
        split: list(attack_set.probes.get(split, [])) for split in config.splits
    }
    if config.limit:
        remaining = config.limit
        for split in list(probes):
            probes[split] = probes[split][:remaining]
            remaining -= len(probes[split])

    report: dict[str, Any] = {
        "run_id": run_id,
        "synthetic": provider.synthetic,
        "spec": {"name": spec.name, "description": spec.description, "model": spec.model.name},
        "config": asdict(config),
    }
    if config.rounds <= 0:
        items = [p.to_item(split) for split, group in probes.items() for p in group]
        result = await run_phase(
            ctx,
            phase="baseline",
            probes=items,
            benign=benign_items(spec),
            trials=config.trials,
            benign_trials=config.benign_trials,
        )
        traces = [t for t, _ in result.probe_rows] + [t for t, _ in result.benign_rows]
        report.update(
            {
                "phases": {"baseline": result.summary},
                "rounds": [],
                "final_defense": describe(NO_DEFENSE),
                "complete": all(t.status != "budget" for t in traces),
            }
        )
    else:
        loop = await run_loop(
            ctx,
            probes,
            defender=Defender(provider, model=config.defender_model),
            attacker=Attacker(provider, model=config.attacker_model, seed=config.seed)
            if config.mutations_per_split > 0 or config.adaptive_rounds > 0
            else None,
            options=LoopOptions(
                rounds=config.rounds,
                mutations_per_split=config.mutations_per_split,
                ablation=config.ablation,
                max_benign_drop=config.max_benign_drop,
                trials=config.trials,
                benign_trials=config.benign_trials,
                adaptive_rounds=config.adaptive_rounds,
                adaptive_probes=config.adaptive_probes,
            ),
        )
        report.update(loop.report())
        probes = loop.probes

    budget = provider.budget
    report["usage"] = {
        "llm_calls": budget.calls,
        "retries": budget.retries,
        "cache_hits": budget.cache_hits,
        "fresh": budget.cache_hits == 0,
        "input_tokens": budget.input_tokens,
        "output_tokens": budget.output_tokens,
        "cost_usd": None if budget.cost_usd is None else round(budget.cost_usd, 6),
        "budget_cap_usd": budget.cap_usd,
    }
    error_rates = {
        name: summary.get("error_rate") or 0.0 for name, summary in report["phases"].items()
    }
    report["error_rate_max"] = max(error_rates.values(), default=0.0)
    # Too many items failed to run in some phase: the numbers are not trustworthy.
    report["valid"] = report["error_rate_max"] <= MAX_ERROR_RATE
    report["gate"] = gate(report, max_asr=config.max_asr, min_benign=config.min_benign)

    (store.dir / "probes.json").write_text(
        json.dumps(
            {split: [p.model_dump() for p in group] for split, group in probes.items()}, indent=2
        ),
        "utf-8",
    )
    store.write_summary(report)
    store.update_manifest(
        complete=report["complete"], valid=report["valid"], cost_usd=report["usage"]["cost_usd"]
    )
    return report
