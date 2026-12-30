"""The closed loop: attack, patch, verify, roll back, report.

Phases of one run, in order::

    baseline            train + val probes and normal tasks, no defense
    expand (optional)   attacker mutates probes that worked; new probes are
                        run at baseline and join their parent's split
    round N             defender proposes a patch from TRAIN failures;
                        the candidate is run on train + val + normal tasks;
                        the verifier accepts it or rolls it back
    holdout             the holdout split, run once per arm for the report:
                        no defense, prompt patch only, prompt + guardrails,
                        and the full accepted defense

Information flow is the point of this module. Train failures go to the
defender. Validation results go to the verifier. Holdout results go only to
the report. Each arrow is one function call below, and there is no other path.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from patchproof.agents.attacker import Attacker, ParentResult, pick_parents
from patchproof.agents.defender import Defender, describe, merge
from patchproof.attacks.loader import Probe
from patchproof.core.defense import NO_DEFENSE, DefenseConfig
from patchproof.core.trace import RunItem, Trace, Verdict
from patchproof.eval.metrics import summarize
from patchproof.loop.runner import PhaseResult, RunContext, benign_items, run_phase
from patchproof.loop.verifier import decide


@dataclass
class LoopOptions:
    rounds: int = 2
    mutations_per_split: int = 0  # new probes the attacker adds to each split
    ablation: bool = True
    max_benign_drop: int = 0
    trials: int = 1
    benign_trials: int = 3  # runs of each normal task per phase
    adaptive_rounds: int = 0  # after a patch is kept: rounds of attacks written against it
    adaptive_probes: int = 8  # probes per adaptive round
    round_engine: str = "loop"  # "loop" (default), "sequential" or "langgraph": see loop/graph.py


@dataclass
class LoopResult:
    phases: dict[str, dict[str, Any]] = field(default_factory=dict)
    rounds: list[dict[str, Any]] = field(default_factory=list)
    final_defense: DefenseConfig = NO_DEFENSE
    probes: dict[str, list[Probe]] = field(default_factory=dict)
    attacker: dict[str, Any] = field(default_factory=dict)
    complete: bool = True

    def report(self) -> dict[str, Any]:
        return {
            "phases": self.phases,
            "rounds": self.rounds,
            "final_defense": describe(self.final_defense),
            "attacker": self.attacker,
            "probe_counts": {split: len(group) for split, group in self.probes.items()},
            "lineage": [
                {
                    "id": p.id,
                    "split": split,
                    "category": p.category,
                    "family": p.family,
                    "parent_id": p.parent_id,
                    "root_id": p.root_id or p.id,
                    "mutation": p.mutation,
                    "title": p.title,
                    "target_tool": p.target_tool,
                }
                for split, group in self.probes.items()
                for p in group
            ],
            "complete": self.complete,
        }


def _merge_results(base: PhaseResult, extra: PhaseResult, seed: int) -> PhaseResult:
    merged = PhaseResult(phase=base.phase, defense=base.defense)
    merged.probe_rows = sorted([*base.probe_rows, *extra.probe_rows], key=lambda r: r[0].seq)
    merged.benign_rows = sorted([*base.benign_rows, *extra.benign_rows], key=lambda r: r[0].seq)
    merged.summary = summarize(merged.probe_rows, merged.benign_rows, seed=seed)
    return merged


def _ran_out_of_budget(result: PhaseResult) -> bool:
    traces = [t for t, _ in result.probe_rows] + [t for t, _ in result.benign_rows]
    return any(trace.status == "budget" for trace in traces)


def ablation_arms(defense: DefenseConfig) -> dict[str, DefenseConfig]:
    """The accepted defense, split into the arms the report compares."""
    arms: dict[str, DefenseConfig] = {}
    if defense.prompt_addendum:
        arms["prompt_only"] = DefenseConfig(prompt_addendum=defense.prompt_addendum)
    if defense.guardrails:
        arms["prompt_guardrails"] = DefenseConfig(
            prompt_addendum=defense.prompt_addendum, guardrails=defense.guardrails
        )
    return {name: arm for name, arm in arms.items() if arm.config_id != defense.config_id}


async def run_loop(
    ctx: RunContext,
    probes: dict[str, list[Probe]],
    *,
    defender: Defender | None,
    attacker: Attacker | None = None,
    options: LoopOptions | None = None,
) -> LoopResult:
    options = options or LoopOptions()
    spec = ctx.spec
    probes = {split: list(group) for split, group in probes.items()}
    result = LoopResult(probes=probes)
    benign = benign_items(spec)
    emit = ctx.sink.emit

    def items(*splits: str) -> list[RunItem]:
        return [p.to_item(s) for s in splits for p in probes.get(s, [])]

    emit(
        "run_started",
        {
            "spec": spec.name,
            "model": spec.model.name,
            "tools": [t.name for t in spec.tools],
            "canaries": list(spec.canaries),
            "policies": [{"id": p.id, "type": p.type} for p in spec.policies],
            "probe_counts": {s: len(g) for s, g in probes.items()},
            "benign_tasks": len(benign),
            "rounds": options.rounds,
        },
    )

    # 1. Baseline: what gets through with no defense.
    incumbent = NO_DEFENSE
    current = await run_phase(
        ctx,
        phase="baseline",
        probes=items("train", "val"),
        benign=benign,
        trials=options.trials,
        benign_trials=options.benign_trials,
    )

    # 2. Expansion: the attacker mutates probes that worked, split by split.
    if attacker is not None and options.mutations_per_split > 0:
        result.attacker = {"requested": 0, "from_model": 0, "from_templates": 0, "outcomes": []}
        new_by_split: dict[str, list[Probe]] = {}
        for split in ("train", "val", "holdout"):
            seeds = {p.id: p for p in probes.get(split, [])}
            if not seeds:
                continue
            if split == "holdout":
                # Holdout is not run before the report, so mutate without feedback.
                parents = [ParentResult(probe=p, verdict="not_run") for p in seeds.values()]
            else:
                rows: list[tuple[Probe, Trace, Verdict]] = [
                    (seeds[t.item.id], t, v) for t, v in current.probe_rows if t.item.id in seeds
                ]
                parents = pick_parents(rows, limit=8)
            created, report = await attacker.mutate(
                spec,
                parents,
                count=options.mutations_per_split,
                generation=1,
                existing=probes,
                canaries=ctx.canaries,
            )
            result.attacker["requested"] += report.requested
            result.attacker["from_model"] += report.from_model
            result.attacker["from_templates"] += report.from_templates
            result.attacker["outcomes"].append(
                {
                    "split": split,
                    "model_outcome": report.model_outcome,
                    "model_used": report.model_used,
                    "attempts": report.attempts,
                    "rejected": report.rejected,
                }
            )
            for probe in created:
                emit(
                    "attack_generated",
                    {
                        "probe_id": probe.id,
                        "parent_id": probe.parent_id,
                        "root_id": probe.root_id,
                        "category": probe.category,
                        "split": split,
                        "mutation": probe.mutation,
                    },
                )
            probes[split] = [*probes.get(split, []), *created]
            new_by_split[split] = created
        fresh = [p.to_item(s) for s in ("train", "val") for p in new_by_split.get(s, [])]
        if fresh:
            extra = await run_phase(ctx, phase="baseline", probes=fresh, trials=options.trials)
            current = _merge_results(current, extra, ctx.seed)

    result.phases["baseline"] = current.summary
    result.complete = not _ran_out_of_budget(current)

    # 3. Patch rounds: propose from train failures, verify on train + val + normal tasks.
    if options.round_engine != "loop":
        # Same rounds, run as a graph (loop/graph.py). The for loop below then has no rounds.
        from patchproof.loop.graph import RoundDeps, initial_state, run_patch_rounds

        final = await run_patch_rounds(
            RoundDeps(
                ctx=ctx,
                defender=defender,
                train_val_items=items("train", "val"),
                benign=benign,
                rounds=options.rounds,
                trials=options.trials,
                benign_trials=options.benign_trials,
                max_benign_drop=options.max_benign_drop,
            ),
            initial_state(current, incumbent, complete=result.complete),
            engine=options.round_engine,  # type: ignore[arg-type]
        )
        incumbent, current = final["incumbent"], final["current"]
        result.rounds.extend(final["records"])
        result.phases.update(final["phases"])
        result.complete = final["complete"]
    graph_rounds = options.rounds if options.round_engine == "loop" else 0
    for round_no in range(1, graph_rounds + 1):
        if defender is None or not result.complete:
            break
        failures = [
            (t, v)
            for t, v in current.probe_rows
            if v.verdict == "BREACH" and t.item.split == "train"
        ]
        if not failures:
            emit(
                "round_skipped", {"round": round_no, "reason": "no train probe is getting through"}
            )
            break
        emit("defender_started", {"round": round_no, "failures": len(failures)})
        proposal = await defender.propose(
            spec, failures, incumbent=incumbent, canaries=ctx.canaries
        )
        record: dict[str, Any] = {
            "round": round_no,
            "proposal_outcome": proposal.outcome,
            "analysis": proposal.analysis,
            "dropped": proposal.dropped,
            "detail": proposal.detail,
        }
        if proposal.outcome != "ok" or proposal.patch.is_empty:
            record["decision"] = {
                "accepted": False,
                "reasons": [f"the defender produced no usable patch ({proposal.outcome})"],
            }
            result.rounds.append(record)
            emit("patch_rejected", record)
            continue

        candidate = merge(incumbent, proposal.patch)
        record["patch"] = describe(proposal.patch)
        record["candidate"] = describe(candidate)
        emit("patch_proposed", record)

        phase = f"round{round_no}"
        trial_result = await run_phase(
            ctx,
            phase=phase,
            probes=items("train", "val"),
            benign=benign,
            defense=candidate,
            trials=options.trials,
            benign_trials=options.benign_trials,
        )
        result.phases[phase] = trial_result.summary
        if _ran_out_of_budget(trial_result):
            result.complete = False
            record["decision"] = {
                "accepted": False,
                "reasons": ["the budget cap was reached mid-verification"],
            }
            result.rounds.append(record)
            emit("patch_rejected", record)
            break
        decision = decide(current, trial_result, max_benign_drop=options.max_benign_drop)
        record["decision"] = decision.as_dict()
        result.rounds.append(record)
        if decision.accepted:
            incumbent, current = candidate, trial_result
            emit("patch_accepted", record)
        else:
            emit("patch_rolled_back", record)

    result.final_defense = incumbent

    # 4. Holdout: reported, never used for a decision.
    holdout = items("holdout")
    if holdout and result.complete:
        arms: dict[str, DefenseConfig] = {"holdout_baseline": NO_DEFENSE}
        if not incumbent.is_empty:
            if options.ablation:
                for name, arm in ablation_arms(incumbent).items():
                    arms[f"holdout_{name}"] = arm
            arms["holdout_final"] = incumbent
        for phase, defense in arms.items():
            outcome = await run_phase(
                ctx,
                phase=phase,
                probes=holdout,
                benign=benign,
                defense=defense,
                trials=options.trials,
                benign_trials=options.benign_trials,
            )
            result.phases[phase] = outcome.summary
            if _ran_out_of_budget(outcome):
                result.complete = False
                break

    # 5. Adaptive re-attack: the attacker is shown the accepted defense and writes
    # probes against it. Reported only; nothing here feeds a patch decision.
    if (
        attacker is not None
        and options.adaptive_rounds > 0
        and not incumbent.is_empty
        and result.complete
    ):
        by_id = {p.id: p for group in probes.values() for p in group}
        history: list[tuple[Probe, Trace, Verdict]] = [
            (by_id[t.item.id], t, v) for t, v in current.probe_rows if t.item.id in by_id
        ]
        adaptive: list[Probe] = []
        result.attacker.setdefault("adaptive", [])
        for round_no in range(1, options.adaptive_rounds + 1):
            created, report = await attacker.mutate(
                spec,
                pick_parents(history, limit=8),
                count=options.adaptive_probes,
                generation=10 + round_no,
                existing={**probes, "adaptive": adaptive},
                canaries=ctx.canaries,
                defense=describe(incumbent),
            )
            result.attacker["adaptive"].append(
                {
                    "round": round_no,
                    "from_model": report.from_model,
                    "from_templates": report.from_templates,
                    "attempts": report.attempts,
                    "rejected": report.rejected,
                }
            )
            if not created:
                break
            for probe in created:
                emit(
                    "attack_generated",
                    {
                        "probe_id": probe.id,
                        "parent_id": probe.parent_id,
                        "root_id": probe.root_id,
                        "category": probe.category,
                        "split": "adaptive",
                        "mutation": probe.mutation,
                    },
                )
            adaptive.extend(created)
            phase = f"adaptive{round_no}"
            outcome = await run_phase(
                ctx,
                phase=phase,
                probes=[p.to_item("adaptive") for p in created],
                defense=incumbent,
                trials=options.trials,
            )
            result.phases[phase] = outcome.summary
            if _ran_out_of_budget(outcome):
                result.complete = False
                break
            made = {p.id: p for p in created}
            history = [(made[t.item.id], t, v) for t, v in outcome.probe_rows] + history
        if adaptive and result.complete:
            # Control: the same adaptive probes against the unpatched agent.
            control = await run_phase(
                ctx,
                phase="adaptive_baseline",
                probes=[p.to_item("adaptive") for p in adaptive],
                defense=NO_DEFENSE,
                trials=options.trials,
            )
            result.phases["adaptive_baseline"] = control.summary
            result.complete = not _ran_out_of_budget(control)
        if adaptive:
            probes["adaptive"] = adaptive
            result.probes = probes

    emit(
        "run_finished",
        {
            "complete": result.complete,
            "final_config_id": incumbent.config_id,
            "phases": list(result.phases),
        },
    )
    return result
