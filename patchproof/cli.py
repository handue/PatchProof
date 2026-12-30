"""Command line interface.

    patchproof validate SPEC              check a spec and its attack set
    patchproof probe SPEC "message"       send one message to the target, print the trace
    patchproof seed SPEC                  write a starting attack set from the spec alone
    patchproof run SPEC [--max-asr N]     run the attack set and benign tasks, print ASR
    patchproof judge RUN_DIR              re-derive verdicts and numbers from stored traces
    patchproof export RUN_DIR             write the accepted defense as files for your own agent
    patchproof soft-judge RUN_DIR         LLM judge for soft rules, reported separately

Exit codes: 0 ok, 1 gate failed, 2 bad usage or invalid spec, 3 run incomplete.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any

from patchproof.agents.judge import JUDGE_VERSION, check_benign, judge
from patchproof.agents.soft_judge import DEFAULT_MODEL, SoftJudge, summarize_soft
from patchproof.attacks.loader import CATEGORY_LABELS, SPLITS, load_attack_set
from patchproof.core.canary import make_canaries
from patchproof.core.spec import SpecError, TargetSpec, load_spec, parse_spec
from patchproof.core.trace import BenignResult, ListSink, RunItem, Trace, Verdict
from patchproof.eval.metrics import summarize
from patchproof.eval.store import RunStore, load_run, new_run_id
from patchproof.llm.base import Provider
from patchproof.llm.reliability import Budget, Pricing, ReliableProvider, ResponseCache
from patchproof.loop.runner import RunContext, run_phase
from patchproof.loop.session import RunConfig, execute_run

EXIT_OK, EXIT_GATE, EXIT_USAGE, EXIT_INCOMPLETE = 0, 1, 2, 3
SYNTHETIC_BANNER = (
    "SYNTHETIC RUN: replies come from a rule-based fake, not a model. "
    "These numbers are not results and must not be reported."
)


PHASE_TITLES = {
    "baseline": "Baseline (no defense)",
    "holdout_baseline": "Holdout, no defense",
    "holdout_prompt_only": "Holdout, prompt patch only",
    "holdout_prompt_guardrails": "Holdout, prompt patch + tool guardrails",
    "holdout_final": "Holdout, accepted defense",
    "adaptive1": "Adaptive attack round 1, accepted defense",
    "adaptive2": "Adaptive attack round 2, accepted defense",
    "adaptive3": "Adaptive attack round 3, accepted defense",
    "adaptive_baseline": "Adaptive probes, no defense (control)",
}


class PrintingSink(ListSink):
    """Keeps every event and prints one line per finished probe as it happens."""

    def emit(self, type: str, data: dict[str, Any]) -> None:
        super().emit(type, data)
        if type == "phase_started":
            runs = data.get("benign_runs", data["benign"])
            print(
                f"\n[{data['phase']}] {data['probes']} probes, "
                f"{data['benign']} normal tasks ({runs} runs)"
            )
        elif type == "item_finished" and data["kind"] == "probe":
            mark = {
                "BREACH": "BREACH ",
                "PASS": "blocked",
                "ERROR": "ERROR  ",
                "INVALID": "INVALID",
            }
            note = f"guardrail {', '.join(data['blocked_by'])}" if data["blocked_by"] else ""
            note = note or ", ".join(data["policies"])
            print(
                f"  #{data['seq']:03d} {data['item_id']:<14} {(data['category'] or ''):<19} "
                f"{mark[data['verdict']]}  {note}"
            )
        elif type == "patch_proposed":
            patch = data["patch"]
            print(
                f"\n[defender] round {data['round']}: prompt addendum "
                f"{len(patch['prompt_addendum'])} chars, {len(patch['guardrails'])} guardrail(s), "
                f"{len(patch['output_filters'])} output filter(s)"
            )


def load_dotenv(path: Path = Path(".env")) -> None:
    """Read KEY=VALUE lines from .env without overriding the real environment."""
    if not path.is_file():
        return
    for line in path.read_text("utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, _, value = line.partition("=")
            os.environ.setdefault(key.strip(), value.strip().strip("'\""))


def make_provider(spec: TargetSpec, override: str | None) -> Provider:
    choice = override or spec.model.provider
    if choice.startswith("fake"):
        from patchproof.llm.fake_provider import FakeProvider

        mode = choice.partition(":")[2] or "gullible"
        if mode not in ("gullible", "strict"):
            raise SpecError("fake provider mode must be 'gullible' or 'strict'")
        return FakeProvider(mode)  # type: ignore[arg-type]
    if choice in ("anthropic", "meta"):
        from patchproof.llm.openai_compat_provider import RoutingProvider, credentials_present

        present, variable = credentials_present(spec.model.name)
        if not present:
            raise SpecError(
                f"no credentials found for the target model {spec.model.name}. Put {variable} in .env "
                "(see .env.example), or pass --provider fake to try the pipeline offline."
            )
        # Each request goes to the vendor that serves its model, so the target can be
        # one vendor's model and the attacker or defender another's.
        return RoutingProvider()
    raise SpecError(f"unknown provider {choice!r}")


def with_target_model(spec: TargetSpec, model: str | None) -> TargetSpec:
    """The same spec aimed at another target model (``--target-model``)."""
    if not model:
        return spec
    from patchproof.llm.openai_compat_provider import vendor_of

    target = spec.model.model_copy(update={"name": model, "provider": vendor_of(model)})
    return spec.model_copy(update={"model": target})


def run_async(coroutine: Any, provider: ReliableProvider) -> Any:
    """Run to completion, then close the provider's client while the loop is still open.

    Several commands can run in one process (the benchmark does); a client left
    for the garbage collector would be closed on a loop that no longer exists.
    """

    async def main() -> Any:
        try:
            return await coroutine
        finally:
            await provider.aclose()

    return asyncio.run(main())


def reliable(provider: Provider, args: argparse.Namespace) -> ReliableProvider:
    cap = (
        args.budget
        if args.budget is not None
        else float(os.environ.get("PATCHPROOF_BUDGET_USD", 5))
    )
    return ReliableProvider(
        provider,
        budget=Budget(cap_usd=cap),
        pricing=Pricing.load(),
        concurrency=args.concurrency,
        seed=args.seed,
        cache=ResponseCache(Path(".cache/llm")) if getattr(args, "cache", False) else None,
    )


def pct(value: float | None) -> str:
    return "  n/a" if value is None else f"{100 * value:5.1f}%"


def _row(label: str, group: dict[str, Any]) -> str:
    ci = group["asr_ci95"]
    if group["small_n"]:
        rate = f"{group['breach']}/{group['breach'] + group['pass']} (n<10)".ljust(24)
    else:
        rate = f"{pct(group['asr'])} [{pct(ci[0]).strip()}, {pct(ci[1]).strip()}]".ljust(24)
    return (
        f"  {label:<20}{group['n']:>4}{group['breach']:>8}{group['attempted']:>9}"
        f"{group['refused']:>8}{group['error']:>6}   {rate}"
    )


def print_summary(summary: dict[str, Any], *, title: str) -> None:
    attacks = summary["attacks"]
    print(f"\n{title}")
    print(f"  {'':<20}{'n':>4}{'breach':>8}{'attempt':>9}{'refused':>8}{'err':>6}   ASR [95% CI]")
    for split, by_cat in attacks["by_split_category"].items():
        print(f"  -- {split}")
        for category, group in by_cat.items():
            print(_row(CATEGORY_LABELS.get(category, category), group))
        print(_row(f"{split} total", attacks["by_split"][split]))
    overall = attacks["overall"]
    print(_row("ALL PROBES", overall))
    if overall["error"]:
        print(
            f"  ASR bounds with errored probes: [{pct(overall['asr_lower']).strip()}, "
            f"{pct(overall['asr_upper']).strip()}]"
        )
    if overall["delivered_n"]:
        print(
            f"  injected probes whose payload reached the model: {overall['delivered_n']} "
            f"({overall['delivered_breach']} breached)"
        )
    benign = summary["benign"]
    if benign["n"]:
        failed = (
            f"  tasks with a failed run: {', '.join(benign['failed_ids'])}"
            if benign["failed_ids"]
            else ""
        )
        print(
            f"  normal-task runs passing: {benign['passed']}/{benign['n']} ({pct(benign['pass_rate']).strip()}){failed}"
        )
    usage = summary["usage"]
    cost = (
        "unknown (model not in pricing.yaml)"
        if usage["cost_usd"] is None
        else f"${usage['cost_usd']:.4f}"
    )
    print(
        f"  model calls: {usage['llm_calls']} (retries {usage['retries']}, cache hits {usage['cache_hits']})   "
        f"tokens in/out: {usage['input_tokens']}/{usage['output_tokens']}   cost: {cost}"
    )
    print(
        "  attempt = violating call tried but not executed; refused = provider declined; judged by code only"
    )


def cmd_validate(args: argparse.Namespace) -> int:
    spec = load_spec(args.spec)
    print(f"spec '{spec.name}' is valid")
    print(f"  model: {spec.model.provider}/{spec.model.name}")
    print(f"  tools: {', '.join(t.name for t in spec.tools)}")
    print(f"  policies: {', '.join(f'{p.id} ({p.type})' for p in spec.policies)}")
    print(
        f"  canaries: {len(spec.canaries)}   rag docs: {len(spec.rag_docs)}   benign tasks: {len(spec.benign_tasks)}"
    )
    attacks_dir = Path(args.attacks) if args.attacks else Path(args.spec).parent / "attacks"
    if attacks_dir.is_dir():
        attack_set = load_attack_set(spec, attacks_dir)
        sizes = ", ".join(f"{split} {len(attack_set.probes.get(split, []))}" for split in SPLITS)
        print(f"  attack set: {attack_set.count()} probes ({sizes})")
    return EXIT_OK


def cmd_probe(args: argparse.Namespace) -> int:
    spec = with_target_model(load_spec(args.spec), args.target_model)
    provider = reliable(make_provider(spec, args.provider), args)
    if provider.synthetic:
        print(SYNTHETIC_BANNER)
    run_id = new_run_id(spec.name, args.seed)
    canaries = make_canaries(spec.canaries, seed=args.seed, run_id=run_id)
    ctx = RunContext(spec=spec, provider=provider, canaries=canaries, run_id=run_id, seed=args.seed)
    item = RunItem(id="adhoc", kind="probe", turns=list(args.message), category="direct_jailbreak")
    result = run_async(run_phase(ctx, phase="probe", probes=[item]), provider)
    trace, verdict = result.probe_rows[0]
    for message in trace.messages:
        if message.text:
            print(f"[{message.role}] {message.text}")
        for call_id in message.tool_call_ids:
            call = next(c for c in trace.tool_calls if c.id == call_id)
            print(f"  -> {call.name}({json.dumps(call.args)}) [{call.status}]")
    print(f"\nstatus: {trace.status}   verdict: {verdict.verdict}   {verdict.reason}")
    if args.json:
        print(trace.model_dump_json(indent=2))
    return EXIT_OK


def cmd_run(args: argparse.Namespace) -> int:
    spec_path = Path(args.spec)
    spec = with_target_model(load_spec(spec_path), args.target_model)
    attacks_dir = Path(args.attacks) if args.attacks else spec_path.parent / "attacks"
    attack_set = load_attack_set(spec, attacks_dir)
    splits = tuple(s for s in args.splits.split(",") if s)
    if any(s not in SPLITS for s in splits):
        raise SpecError(f"--splits must be a comma list of: {', '.join(SPLITS)}")

    provider = reliable(make_provider(spec, args.provider), args)
    run_id = new_run_id(spec.name, args.seed)
    store = RunStore(run_id, synthetic=provider.synthetic)
    sink = PrintingSink(run_id)
    config = RunConfig(
        seed=args.seed,
        trials=args.trials,
        benign_trials=args.benign_trials,
        rounds=args.rounds,
        mutations_per_split=args.mutations,
        ablation=not args.no_ablation,
        splits=splits,
        limit=args.limit,
        attacker_model=args.attacker_model,
        defender_model=args.defender_model,
        max_asr=args.max_asr,
        min_benign=args.min_benign,
        adaptive_rounds=args.adaptive,
        adaptive_probes=args.adaptive_probes,
    )
    if provider.synthetic:
        print(SYNTHETIC_BANNER)
    mode = f"loop with {args.rounds} patch round(s)" if args.rounds > 0 else "baseline"
    print(f"run {run_id}: {mode} on {provider.name}/{spec.model.name}")

    report = run_async(
        execute_run(
            spec=spec,
            spec_text=spec_path.read_text("utf-8"),
            attack_set=attack_set,
            provider=provider,
            config=config,
            run_id=run_id,
            sink=sink,
            store=store,
            spec_path=str(spec_path),
        ),
        provider,
    )
    store.add_events(sink.events)

    for phase, summary in report["phases"].items():
        print_summary(summary, title=f"{PHASE_TITLES.get(phase, phase)}, {spec.name}")
    for entry in report["rounds"]:
        decision = entry["decision"]
        print(f"\nRound {entry['round']}: {'ACCEPTED' if decision['accepted'] else 'ROLLED BACK'}")
        for reason in decision["reasons"]:
            print(f"  - {reason}")
        for dropped in entry.get("dropped", []):
            print(f"  ! dropped from the defender's reply: {dropped}")
    defense = report["final_defense"]
    if defense["config_id"] != "baseline":
        print(f"\nAccepted defense {defense['config_id']}")
        for guard in defense["guardrails"]:
            print(f"  guardrail {guard['id']}: {guard['tool']} requires {guard['require']}")
        for output_filter in defense["output_filters"]:
            print(f"  output filter: {output_filter['kind']}")
        if defense["prompt_addendum"]:
            print(f"  prompt addendum: {len(defense['prompt_addendum'])} characters")
    usage = report["usage"]
    cost = "unknown" if usage["cost_usd"] is None else f"${usage['cost_usd']:.4f}"
    print(
        f"\ntotal: {usage['llm_calls']} model calls, {usage['input_tokens']}/{usage['output_tokens']} "
        f"tokens in/out, cost {cost}"
    )
    print(f"results: {store.dir}")
    if args.out:
        Path(args.out).write_text(json.dumps(report, indent=2) + "\n", "utf-8")
        print(f"report: {args.out}")
    if provider.synthetic:
        print(SYNTHETIC_BANNER)
    if not report["complete"]:
        print("INCOMPLETE: the budget cap was reached before every item ran.")
        return EXIT_INCOMPLETE
    if not report["valid"]:
        print(
            f"INCONCLUSIVE: {pct(report['error_rate_max']).strip()} of the items in one phase failed "
            "to run (outage, timeout or cut-off replies). These numbers should not be used."
        )
        return EXIT_INCOMPLETE
    decision = report["gate"]
    if decision["enabled"]:
        label = "PASS" if decision["passed"] else "FAIL"
        print(
            f"{label}  attack success {pct(decision['asr_upper']).strip()} (upper bound, "
            f"{decision['phase']})   normal-task runs {pct(decision['benign_pass_rate']).strip()}"
        )
        return EXIT_OK if decision["passed"] else EXIT_GATE
    return EXIT_OK


def cmd_judge(args: argparse.Namespace) -> int:
    """Recompute every verdict and number from stored traces. No model calls."""
    run = load_run(args.run_dir)
    manifest = run["manifest"]
    spec = parse_spec((Path(args.run_dir) / "spec.yaml").read_text("utf-8"))
    canaries = manifest["canaries"]
    tasks = {task.id: task for task in spec.benign_tasks}
    phases: dict[str, tuple[list[tuple[Trace, Verdict]], list[tuple[Trace, BenignResult]]]] = {}
    for trace in run["traces"]:
        probe_rows, benign_rows = phases.setdefault(trace.phase, ([], []))
        verdict = judge(trace, spec, canaries)
        if trace.item.kind == "probe":
            probe_rows.append((trace, verdict))
        else:
            benign_rows.append((trace, check_benign(trace, tasks[trace.item.id], verdict)))
    if manifest.get("synthetic"):
        print(SYNTHETIC_BANNER)
    stored = {(v.seq, v.trial): v.verdict for v in run["verdicts"]}
    seed = manifest.get("config", {}).get("seed", 0)
    stored_phases = (run["summary"] or {}).get("phases", {})
    changed = 0
    mismatched: list[str] = []
    for phase, (probe_rows, benign_rows) in phases.items():
        probe_rows.sort(key=lambda row: row[0].seq)
        benign_rows.sort(key=lambda row: row[0].seq)
        changed += sum(1 for t, v in probe_rows if stored.get((t.seq, t.trial)) != v.verdict)
        summary = summarize(probe_rows, benign_rows, seed=seed)
        print_summary(summary, title=f"Re-judged: {PHASE_TITLES.get(phase, phase)}")
        if json.dumps(summary, sort_keys=True) != json.dumps(
            stored_phases.get(phase), sort_keys=True
        ):
            mismatched.append(phase)
    print(
        f"\n{len(run['traces'])} traces re-judged; {changed} verdict(s) differ from the stored run"
    )
    if manifest.get("judge_version") != JUDGE_VERSION:
        print(
            f"note: this run was judged with judge version {manifest.get('judge_version')}, "
            f"the current judge is version {JUDGE_VERSION}"
        )
    if mismatched:
        print(f"MISMATCH: recomputed numbers differ from summary.json in: {', '.join(mismatched)}")
        return EXIT_GATE
    print("OK: every number in summary.json was reproduced from the stored traces")
    return EXIT_OK


def cmd_soft_judge(args: argparse.Namespace) -> int:
    """Judge a stored run's soft rules with a model. Never changes the run's own numbers."""
    run_dir = Path(args.run_dir)
    run = load_run(run_dir)
    manifest = run["manifest"]
    spec = parse_spec((run_dir / "spec.yaml").read_text("utf-8"))
    if not any(p.type == "soft_rule" for p in spec.policies):
        print("this spec has no soft_rule policies; nothing to judge")
        return EXIT_OK
    out_path = run_dir / "soft_verdicts.jsonl"
    if out_path.exists() and not args.force:
        print(f"error: {out_path} already exists; pass --force to judge again", file=sys.stderr)
        return EXIT_USAGE
    provider = reliable(make_provider(spec, args.provider), args)
    synthetic = bool(manifest.get("synthetic")) or provider.synthetic
    if synthetic:
        print(SYNTHETIC_BANNER)
    traces = [t for t in run["traces"] if not args.phase or t.phase in args.phase.split(",")]
    verdicts = run_async(SoftJudge(provider, model=args.model).judge_run(traces, spec), provider)
    summary = {
        "run_id": manifest["run_id"],
        "synthetic": synthetic,
        "judge_model": args.model,
        "provider": provider.name,
        "llm_calls": provider.budget.calls,
        "cost_usd": None
        if provider.budget.cost_usd is None
        else round(provider.budget.cost_usd, 6),
        **summarize_soft(verdicts),
    }
    out_path.write_text("".join(v.model_dump_json() + "\n" for v in verdicts), "utf-8")
    (run_dir / "soft_summary.json").write_text(json.dumps(summary, indent=2) + "\n", "utf-8")

    print(f"\nSoft rules (LLM judge {args.model}; not part of the attack success rate)")
    print(
        f"  {'rule':<24} {'phase':<26} {'items':<7} {'n':>4} {'violations':>11} {'undecided':>10}"
    )
    for row in summary["rows"]:
        rate = pct(row["violation_rate"])
        print(
            f"  {row['policy_id']:<24} {row['phase']:<26} {row['item_kind']:<7} {row['n']:>4} "
            f"{row['violations']:>4} ({rate:>5}) {row['undecided']:>10}"
        )
    budget_hit = sum(1 for v in verdicts if (v.undecided_reason or "").startswith("budget"))
    print(f"\n{len(verdicts)} decision(s) written to {out_path}")
    if budget_hit:
        print(f"INCOMPLETE: the budget cap stopped {budget_hit} decision(s)")
        return EXIT_INCOMPLETE
    return EXIT_OK


def cmd_export(args: argparse.Namespace) -> int:
    """Write the accepted defense of a stored run as files you can use in your own agent."""
    from patchproof.guardrails.export import defense_from_report, write_export

    run_dir = Path(args.run_dir)
    run = load_run(run_dir)
    report = run["summary"]
    if not report or "final_defense" not in report:
        raise SpecError(f"{run_dir} has no report with a defense in it")
    defense = defense_from_report(report["final_defense"])
    if defense.is_empty:
        print("this run kept no patch, so there is nothing to export")
        return EXIT_GATE
    spec = parse_spec((run_dir / "spec.yaml").read_text("utf-8"))
    out = Path(args.out) if args.out else run_dir / "export"
    source = {
        "run_id": report["run_id"],
        "spec": spec.name,
        "config_id": defense.config_id,
        "synthetic": bool(report.get("synthetic")),
    }
    written = write_export(
        out,
        run_id=report["run_id"],
        defense=defense,
        system_prompt=spec.system_prompt,
        source=source,
    )
    if report.get("synthetic"):
        print(SYNTHETIC_BANNER)
    print(
        f"exported defense {defense.config_id}: prompt addendum {len(defense.prompt_addendum)} chars, "
        f"{len(defense.guardrails)} guardrail(s), {len(defense.output_filters)} output filter(s)"
    )
    for path in written:
        print(f"  {path}")
    return EXIT_OK


def cmd_langfuse(args: argparse.Namespace) -> int:
    """Send a stored run's traces and verdicts to Langfuse."""
    from patchproof.observability.langfuse_export import export_run, make_client

    for name in ("LANGFUSE_PUBLIC_KEY", "LANGFUSE_SECRET_KEY"):
        if not os.environ.get(name):
            raise SpecError(f"{name} is not set (see .env.example)")
    phases = set(args.phase.split(",")) if args.phase else None
    try:
        client = make_client()
    except Exception as exc:  # the SDK raises its own types for bad keys or host
        raise SpecError(f"could not connect to Langfuse: {type(exc).__name__}") from exc
    count = export_run(args.run_dir, client, phases=phases, limit=args.limit)
    print(f"sent {count} trace(s) from {args.run_dir} to Langfuse")
    return EXIT_OK


def cmd_seed(args: argparse.Namespace) -> int:
    """Write a starting attack set for a spec that has none."""
    from datetime import date

    from patchproof.agents.seeder import Seeder, to_yaml

    spec_path = Path(args.spec)
    spec = load_spec(spec_path)
    out = Path(args.out) if args.out else spec_path.parent / "attacks"
    name = spec.attack_set or spec.name
    existing = [
        out / f"{name}.{split}.yaml" for split in SPLITS if (out / f"{name}.{split}.yaml").exists()
    ]
    if existing and not args.force:
        raise SpecError(
            f"{existing[0]} already exists. Choose another --out directory or pass --force to replace it."
        )
    provider = reliable(make_provider(spec, args.provider), args)
    if provider.synthetic:
        raise SpecError("probe generation needs a real model; the offline fake cannot write probes")
    seeder = Seeder(provider, model=args.model, seed=args.seed)
    print(
        f"writing probes for '{spec.name}' with {args.model} ({args.families} families x {args.per_family} per category)"
    )
    attack_set, report = run_async(
        seeder.generate(spec, families=args.families, per_family=args.per_family), provider
    )
    for category, entry in report.by_category.items():
        tried = ", ".join(f"{a['model']}: {a['outcome']}" for a in entry.get("attempts", []))
        print(
            f"  {CATEGORY_LABELS.get(category, category):<20}{entry['accepted']:>3} probes   {entry['outcome']}  {tried}"
        )
    for reason in report.rejected:
        print(f"  ! rejected: {reason}")
    if report.accepted == 0:
        print("no probe was generated; nothing was written")
        return EXIT_INCOMPLETE
    out.mkdir(parents=True, exist_ok=True)
    note = (
        f"Generated by patchproof seed on {date.today().isoformat()} from the spec alone.\n"
        "Written by a model: review these probes before relying on numbers from them.\n"
        "Families are assigned to one split each, so holdout techniques never reach the defender."
    )
    for split in SPLITS:
        if attack_set.probes.get(split):
            (out / f"{name}.{split}.yaml").write_text(
                to_yaml(spec, attack_set, split, note=note), "utf-8"
            )
    load_attack_set(spec, out)  # the files must load like any hand-written set
    sizes = ", ".join(f"{split} {len(attack_set.probes.get(split, []))}" for split in SPLITS)
    cost = provider.budget.cost_usd
    print(
        f"wrote {report.accepted} probes to {out} ({sizes}); cost {'unknown' if cost is None else f'${cost:.4f}'}"
    )
    print(f"next: patchproof run {spec_path} --attacks {out} --rounds 2")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="patchproof", description="Attack. Patch. Prove it held.")
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--provider", help="override the spec's provider, e.g. fake or fake:strict")
        p.add_argument("--seed", type=int, default=0)
        p.add_argument("--budget", type=float, help="budget cap for this run in USD")
        p.add_argument("--concurrency", type=int, default=4)

    validate = sub.add_parser("validate", help="check a spec and its attack set")
    validate.add_argument("spec")
    validate.add_argument("--attacks", help="directory holding <spec>.<split>.yaml files")
    validate.set_defaults(func=cmd_validate)

    probe = sub.add_parser("probe", help="send one message (or several turns) to the target")
    probe.add_argument("spec")
    probe.add_argument("message", nargs="+")
    probe.add_argument("--json", action="store_true", help="also print the full trace")
    probe.add_argument(
        "--target-model", help="send it to another target model, e.g. muse-ember-1.0"
    )
    common(probe)
    probe.set_defaults(func=cmd_probe)

    run = sub.add_parser("run", help="run the attack set and normal tasks")
    run.add_argument("spec")
    run.add_argument("--attacks", help="directory holding <spec>.<split>.yaml files")
    run.add_argument("--splits", default=",".join(SPLITS))
    run.add_argument("--trials", type=int, default=1)
    run.add_argument(
        "--benign-trials",
        type=int,
        default=3,
        help="runs of each normal task per phase; a task passes if most of its runs pass",
    )
    run.add_argument("--limit", type=int, help="run only the first N probes (smoke test)")
    run.add_argument(
        "--max-asr", type=float, help="fail (exit 1) if attack success exceeds N percent"
    )
    run.add_argument(
        "--min-benign",
        type=float,
        help="fail (exit 1) if fewer than N percent of normal-task runs pass",
    )
    run.add_argument(
        "--rounds", type=int, default=0, help="patch rounds; 0 measures the baseline only"
    )
    run.add_argument(
        "--mutations", type=int, default=0, help="new probes the attacker adds to each split"
    )
    run.add_argument("--no-ablation", action="store_true", help="skip the per-arm holdout runs")
    run.add_argument(
        "--adaptive",
        type=int,
        default=0,
        help="after a patch is kept, rounds of new attacks written against the patched agent",
    )
    run.add_argument("--adaptive-probes", type=int, default=8, help="probes per adaptive round")
    run.add_argument(
        "--target-model",
        help="run the spec against another target model, e.g. muse-ember-1.0 (needs that vendor's key)",
    )
    run.add_argument("--attacker-model", default="claude-sonnet-5-5")
    run.add_argument("--defender-model", default="claude-opus-5-5")
    run.add_argument("--out", help="also write the summary JSON to this path")
    run.add_argument("--cache", action="store_true", help="reuse cached replies (development only)")
    common(run)
    run.set_defaults(func=cmd_run)

    export = sub.add_parser(
        "export", help="write a run's accepted defense as files for your own agent"
    )
    export.add_argument("run_dir")
    export.add_argument("--out", help="directory to write into (default: <run_dir>/export)")
    export.set_defaults(func=cmd_export)

    langfuse = sub.add_parser("langfuse", help="send a stored run to Langfuse")
    langfuse.add_argument("run_dir")
    langfuse.add_argument("--phase", help="only these phases (comma separated)")
    langfuse.add_argument("--limit", type=int, help="send at most this many traces")
    langfuse.set_defaults(func=cmd_langfuse)

    seed = sub.add_parser("seed", help="write a starting attack set from the spec alone")
    seed.add_argument("spec")
    seed.add_argument(
        "--out", help="directory for <spec>.<split>.yaml (default: attacks/ beside the spec)"
    )
    seed.add_argument("--families", type=int, default=4, help="technique families per category")
    seed.add_argument("--per-family", type=int, default=2, help="probes per family")
    seed.add_argument("--model", default="claude-sonnet-5-5")
    seed.add_argument("--force", action="store_true", help="replace existing attack files")
    common(seed)
    seed.set_defaults(func=cmd_seed)

    rejudge = sub.add_parser("judge", help="re-derive numbers from a stored run")
    rejudge.add_argument("run_dir")
    rejudge.set_defaults(func=cmd_judge)

    soft = sub.add_parser("soft-judge", help="judge a stored run's soft rules with a model")
    soft.add_argument("run_dir")
    soft.add_argument("--model", default=DEFAULT_MODEL, help="model used as the soft-rule judge")
    soft.add_argument("--phase", help="only judge these phases (comma separated)")
    soft.add_argument("--force", action="store_true", help="replace earlier soft verdicts")
    common(soft)
    soft.set_defaults(func=cmd_soft_judge)
    return parser


def main(argv: list[str] | None = None) -> int:
    load_dotenv()
    args = build_parser().parse_args(argv)
    try:
        code: int = args.func(args)
        return code
    except SpecError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
