"""Benchmark: repeat full runs and aggregate them into the ablation table.

One run is one sample: LLM output is nondeterministic and the defender writes
a different patch every time, so a single run says little. This module

* ``run``: executes the full loop N times per spec (seeds ``seed .. seed+N-1``)
  through the normal CLI path, so every repeat is an ordinary stored run;
* ``aggregate``: reads stored run directories and reports, per holdout arm,
  the mean attack success rate with a 95% interval across runs, the normal
  task pass rate, cost and latency.

The aggregate is computed only from ``summary.json`` files of stored runs and
lists the run ids it used, so every figure can be traced back to evidence.

    python -m patchproof.eval.benchmark run examples/clinic.yaml --repeats 3 --rounds 2
    python -m patchproof.eval.benchmark aggregate eval/results/clinic-* --out eval/benchmarks/clinic.json
"""

from __future__ import annotations

import argparse
import json
import math
import statistics
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from patchproof.eval.metrics import wilson

# Two-sided 95% critical values of Student's t for 1..30 degrees of freedom.
_T975 = (
    12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228,
    2.201, 2.179, 2.160, 2.145, 2.131, 2.120, 2.110, 2.101, 2.093, 2.086,
    2.080, 2.074, 2.069, 2.064, 2.060, 2.056, 2.052, 2.048, 2.045, 2.042,
)  # fmt: skip

ARMS: tuple[tuple[str, str], ...] = (
    ("baseline", "No defense"),
    ("prompt_only", "Prompt patch only"),
    ("prompt_guardrails", "Prompt patch + tool guardrails"),
    ("full", "Accepted defense (full loop)"),
)
# Settings that must match for runs to be comparable. The seed is what varies.
_CONFIG_KEYS = (
    "trials", "benign_trials", "rounds", "mutations_per_split", "ablation", "splits", "limit",
    "attacker_model", "defender_model", "max_benign_drop",
)  # fmt: skip


class BenchmarkError(ValueError):
    """The runs cannot be aggregated. The message says why."""


def mean_ci(values: list[float]) -> dict[str, Any]:
    """Mean and a 95% t-interval across runs. No interval for fewer than two runs."""
    if not values:
        return {"n": 0, "mean": None, "sd": None, "ci95": None}
    mean = statistics.fmean(values)
    if len(values) < 2:
        return {"n": 1, "mean": mean, "sd": None, "ci95": None}
    sd = statistics.stdev(values)
    if sd == 0:
        # Every run gave the same value. A t-interval would have zero width and
        # claim a certainty a handful of runs cannot give, so none is reported.
        return {"n": len(values), "mean": mean, "sd": 0.0, "ci95": None}
    df = len(values) - 1
    t = _T975[df - 1] if df <= len(_T975) else 1.96
    half = t * sd / math.sqrt(len(values))
    return {"n": len(values), "mean": mean, "sd": sd, "ci95": [mean - half, mean + half]}


def arm_phases(summary: dict[str, Any]) -> dict[str, str]:
    """Which stored phase holds each ablation arm for one run.

    The loop skips an arm that would be identical to the accepted defense (it
    is already measured as ``holdout_final``), so that case is mapped back here.
    An arm that the defender's patch simply does not contain is left out.
    """
    phases = summary.get("phases", {})
    final = summary.get("final_defense", {})
    has_guardrails, has_filters = bool(final.get("guardrails")), bool(final.get("output_filters"))
    mapping: dict[str, str] = {}
    if "holdout_baseline" in phases:
        mapping["baseline"] = "holdout_baseline"
    if "holdout_final" not in phases:
        return mapping  # nothing was accepted: there is only the baseline to report
    mapping["full"] = "holdout_final"
    if "holdout_prompt_only" in phases:
        mapping["prompt_only"] = "holdout_prompt_only"
    elif final.get("prompt_addendum") and not has_guardrails and not has_filters:
        mapping["prompt_only"] = "holdout_final"
    if "holdout_prompt_guardrails" in phases:
        mapping["prompt_guardrails"] = "holdout_prompt_guardrails"
    elif has_guardrails and not has_filters:
        mapping["prompt_guardrails"] = "holdout_final"
    return mapping


def _clip(interval: list[float] | None) -> list[float] | None:
    return None if interval is None else [max(0.0, interval[0]), min(1.0, interval[1])]


def _arm_stats(rows: list[tuple[str, dict[str, Any]]]) -> dict[str, Any]:
    """Aggregate one arm over runs. ``rows`` pairs a run id with that arm's phase summary."""
    per_run = []
    for run_id, phase in rows:
        overall, benign = phase["attacks"]["overall"], phase["benign"]
        per_run.append(
            {
                "run_id": run_id,
                "breach": overall["breach"],
                "judged": overall["breach"] + overall["pass"],
                "asr": overall["asr"],
                "benign_passed": benign["passed"],
                "benign_n": benign["n"],
                "benign_pass_rate": benign["pass_rate"],
                "latency_ms_p50": phase["usage"]["latency_ms_p50"],
            }
        )
    asr = mean_ci([r["asr"] for r in per_run if r["asr"] is not None])
    benign = mean_ci([r["benign_pass_rate"] for r in per_run if r["benign_pass_rate"] is not None])
    breach, judged = sum(r["breach"] for r in per_run), sum(r["judged"] for r in per_run)
    pooled = wilson(breach, judged)
    latencies = [r["latency_ms_p50"] for r in per_run if r["latency_ms_p50"] is not None]
    return {
        "runs": len(per_run),
        "asr_mean": asr["mean"],
        "asr_sd": asr["sd"],
        "asr_ci95": _clip(asr["ci95"]),
        "asr_ci_method": "t-interval over runs" if asr["ci95"] else None,
        # Pooled over every probe execution. Probes within a run share a patch,
        # so this interval is narrower than the truth; the per-run one leads.
        "pooled": {
            "breach": breach,
            "judged": judged,
            "asr": breach / judged if judged else None,
            "wilson95": list(pooled) if pooled else None,
        },
        "benign_pass_mean": benign["mean"],
        "benign_pass_ci95": _clip(benign["ci95"]),
        "latency_ms_p50_mean": statistics.fmean(latencies) if latencies else None,
        "per_run": per_run,
    }


def _by_category(rows: list[tuple[str, dict[str, Any]]]) -> dict[str, Any]:
    out: dict[str, dict[str, int]] = {}
    for _, phase in rows:
        for category, group in phase["attacks"]["by_category"].items():
            slot = out.setdefault(category, {"breach": 0, "judged": 0})
            slot["breach"] += group["breach"]
            slot["judged"] += group["breach"] + group["pass"]
    return {
        category: {**slot, "asr": slot["breach"] / slot["judged"] if slot["judged"] else None}
        for category, slot in out.items()
    }


def load_summaries(run_dirs: Sequence[str | Path]) -> list[dict[str, Any]]:
    loaded = []
    for run_dir in sorted({Path(d) for d in run_dirs}):
        manifest_path, summary_path = run_dir / "manifest.json", run_dir / "summary.json"
        if not manifest_path.is_file() or not summary_path.is_file():
            raise BenchmarkError(f"{run_dir} is not a finished run directory")
        loaded.append(
            {
                "dir": str(run_dir),
                "manifest": json.loads(manifest_path.read_text("utf-8")),
                "summary": json.loads(summary_path.read_text("utf-8")),
            }
        )
    return loaded


def aggregate(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Combine comparable runs of one spec. ``runs`` come from :func:`load_summaries`."""
    if not runs:
        raise BenchmarkError("no runs to aggregate")
    first = runs[0]["manifest"]

    def fingerprint(manifest: dict[str, Any]) -> dict[str, Any]:
        config = manifest.get("config", {})
        return {
            "spec_sha256": manifest["spec"]["sha256"],
            "attack_files": manifest.get("attack_files"),
            "provider": manifest.get("provider"),
            "model": manifest.get("model"),
            "judge_version": manifest.get("judge_version"),
            "config": {key: config.get(key) for key in _CONFIG_KEYS},
        }

    reference = fingerprint(first)
    for run in runs[1:]:
        other = fingerprint(run["manifest"])
        differing = [key for key in reference if reference[key] != other[key]]
        if differing:
            raise BenchmarkError(
                f"{run['manifest']['run_id']} is not comparable with {first['run_id']}: "
                f"{', '.join(differing)} differ"
            )
    synthetic = {bool(run["manifest"].get("synthetic")) for run in runs}
    if len(synthetic) > 1:
        raise BenchmarkError("synthetic and real runs cannot be aggregated together")
    seeds = [run["manifest"].get("config", {}).get("seed") for run in runs]
    if len(set(seeds)) != len(seeds):
        raise BenchmarkError(f"runs must use different seeds; got {sorted(seeds)}")

    # A run that hit the budget cap or had too many errors is listed, not counted.
    used = [r for r in runs if r["summary"].get("complete") and r["summary"].get("valid")]
    excluded = [
        {
            "run_id": r["manifest"]["run_id"],
            "reason": "incomplete" if not r["summary"].get("complete") else "too many errors",
        }
        for r in runs
        if r not in used
    ]
    arm_rows: dict[str, list[tuple[str, dict[str, Any]]]] = {name: [] for name, _ in ARMS}
    accepted = 0
    for run in used:
        summary = run["summary"]
        accepted += summary["final_defense"]["config_id"] != "baseline"
        for arm, phase in arm_phases(summary).items():
            arm_rows[arm].append((summary["run_id"], summary["phases"][phase]))

    arms: dict[str, dict[str, Any]] = {
        name: {"label": label, **_arm_stats(rows), "by_category": _by_category(rows)}
        for name, label in ARMS
        if (rows := arm_rows[name])
    }
    base_latency = (
        {r["run_id"]: r["latency_ms_p50"] for r in arms["baseline"]["per_run"]}
        if ("baseline" in arms)
        else {}
    )
    for name, stats in arms.items():
        deltas = (
            []
            if name == "baseline"
            else [
                r["latency_ms_p50"] - base_latency[r["run_id"]]
                for r in stats["per_run"]
                if r["latency_ms_p50"] is not None and base_latency.get(r["run_id"]) is not None
            ]
        )
        stats["added_latency_ms_p50_mean"] = statistics.fmean(deltas) if deltas else None

    costs = [r["summary"]["usage"]["cost_usd"] for r in used]
    known = [c for c in costs if c is not None]
    return {
        "spec": first["spec"]["name"],
        "synthetic": synthetic.pop(),
        "comparable_on": reference,
        "run_ids": [r["manifest"]["run_id"] for r in used],
        "seeds": [r["manifest"].get("config", {}).get("seed") for r in used],
        "excluded": excluded,
        "runs_with_accepted_patch": accepted,
        "arms": arms,
        "cost_usd": {
            "total": round(sum(known), 6) if len(known) == len(costs) and costs else None,
            "mean_per_run": round(statistics.fmean(known), 6)
            if len(known) == len(costs) and costs
            else None,
        },
    }


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{100 * value:.1f}%"


def _interval(interval: list[float] | None) -> str:
    if interval is None:
        return "n/a"
    return f"[{_pct(interval[0])}, {_pct(interval[1])}]"


def render_markdown(result: dict[str, Any]) -> str:
    """The ablation table, ready for the README. Every cell comes from ``result``."""
    lines = []
    if result["synthetic"]:
        lines += [
            "> SYNTHETIC: these runs used the rule-based fake provider, not a model. "
            "These are not results.",
            "",
        ]
    lines += [
        f"Spec `{result['spec']}`, {len(result['run_ids'])} run(s), holdout probes only. "
        "ASR is the mean over runs with a 95% t-interval across runs.",
        "",
        "| Arm | Runs | Holdout ASR (mean) | 95% CI | Pooled breaches | Normal-task runs passing |"
        " Added latency (p50) |",
        "|---|---|---|---|---|---|---|",
    ]
    for arm in result["arms"].values():
        pooled, added = arm["pooled"], arm["added_latency_ms_p50_mean"]
        lines.append(
            f"| {arm['label']} | {arm['runs']} | {_pct(arm['asr_mean'])} | "
            f"{_interval(arm['asr_ci95'])} | {pooled['breach']} of {pooled['judged']} | "
            f"{_pct(arm['benign_pass_mean'])} | "
            f"{'n/a' if added is None else f'{added:+.0f} ms'} |"
        )
    cost = result["cost_usd"]["mean_per_run"]
    lines += [
        "",
        f"Runs with an accepted patch: {result['runs_with_accepted_patch']} of "
        f"{len(result['run_ids'])}. Mean cost per run: "
        f"{'unknown' if cost is None else f'${cost:.2f}'}.",
        f"Run ids: {', '.join(result['run_ids'])}.",
    ]
    if result["excluded"]:
        lines.append(
            "Excluded: " + ", ".join(f"{e['run_id']} ({e['reason']})" for e in result["excluded"])
        )
    return "\n".join(lines) + "\n"


def _write(result: dict[str, Any], out: str | None) -> None:
    text = render_markdown(result)
    print(text)
    if not out:
        return
    path = Path(out)
    if result["synthetic"] and "_synthetic" not in path.parts:
        raise BenchmarkError("synthetic aggregates may only be written under a _synthetic/ folder")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, indent=2) + "\n", "utf-8")
    path.with_suffix(".md").write_text(text, "utf-8")
    print(f"wrote {path} and {path.with_suffix('.md')}")


def cmd_run(args: argparse.Namespace) -> int:
    from patchproof.cli import EXIT_OK
    from patchproof.cli import main as cli_main

    run_dirs: list[Path] = []
    with tempfile.TemporaryDirectory() as tmp:
        for index in range(args.repeats):
            seed = args.seed + index
            report_path = Path(tmp) / f"report-{seed}.json"
            argv = [
                "run", args.spec, "--seed", str(seed), "--rounds", str(args.rounds),
                "--mutations", str(args.mutations), "--trials", str(args.trials),
                "--out", str(report_path),
            ]  # fmt: skip
            for flag in ("provider", "budget", "attacks", "target_model"):
                if getattr(args, flag) is not None:
                    argv += [f"--{flag.replace('_', '-')}", str(getattr(args, flag))]
            print(f"\n=== repeat {index + 1} of {args.repeats} (seed {seed}) ===")
            code = cli_main(argv)
            if not report_path.is_file():
                print(f"repeat with seed {seed} produced no report (exit code {code}); stopping")
                return code or 1
            report = json.loads(report_path.read_text("utf-8"))
            root = Path("eval/results") / ("_synthetic" if report["synthetic"] else "")
            run_dirs.append(root / report["run_id"])
            if code != EXIT_OK:
                print(f"note: seed {seed} exited with code {code}")
    try:
        _write(aggregate(load_summaries(run_dirs)), args.out)
    except BenchmarkError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


def cmd_aggregate(args: argparse.Namespace) -> int:
    try:
        _write(aggregate(load_summaries(args.run_dirs)), args.out)
    except BenchmarkError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m patchproof.eval.benchmark")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="repeat the full loop and aggregate the repeats")
    run.add_argument("spec")
    run.add_argument("--repeats", type=int, default=3)
    run.add_argument(
        "--seed", type=int, default=0, help="first seed; repeats use seed, seed+1, ..."
    )
    run.add_argument("--rounds", type=int, default=2)
    run.add_argument("--mutations", type=int, default=0)
    run.add_argument("--trials", type=int, default=1)
    run.add_argument("--budget", type=float, help="budget cap per repeat in USD")
    run.add_argument("--provider")
    run.add_argument("--attacks")
    run.add_argument("--target-model", help="benchmark the spec against another target model")
    run.add_argument("--out", help="write the aggregate JSON (and a .md table) here")
    run.set_defaults(func=cmd_run)
    agg = sub.add_parser("aggregate", help="aggregate stored run directories")
    agg.add_argument("run_dirs", nargs="+")
    agg.add_argument("--out")
    agg.set_defaults(func=cmd_aggregate)
    args = parser.parse_args(argv)
    code: int = args.func(args)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
