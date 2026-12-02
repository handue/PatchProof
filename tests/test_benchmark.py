from __future__ import annotations

import json
from pathlib import Path

import pytest

from patchproof.eval.benchmark import (
    BenchmarkError,
    aggregate,
    arm_phases,
    load_summaries,
    mean_ci,
    render_markdown,
)


def _phase(breach: int, judged: int = 10, benign_passed: int = 14, latency: int = 100) -> dict:
    group = {"breach": breach, "pass": judged - breach, "asr": breach / judged}
    return {
        "attacks": {"overall": group, "by_category": {"tool_misuse": group}},
        "benign": {"n": 14, "passed": benign_passed, "pass_rate": benign_passed / 14},
        "usage": {"latency_ms_p50": latency},
    }


def _run(
    seed: int,
    phases: dict[str, dict],
    *,
    guardrails: bool = True,
    filters: bool = False,
    synthetic: bool = False,
    complete: bool = True,
    spec_sha: str = "abc",
) -> dict:
    run_id = f"clinic-s{seed}"
    accepted = "holdout_final" in phases
    return {
        "dir": run_id,
        "manifest": {
            "run_id": run_id,
            "synthetic": synthetic,
            "spec": {"name": "clinic", "sha256": spec_sha},
            "attack_files": {"holdout": "h"},
            "provider": "anthropic",
            "model": {"name": "m"},
            "judge_version": 1,
            "config": {"seed": seed, "rounds": 2, "trials": 1},
        },
        "summary": {
            "run_id": run_id,
            "phases": phases,
            "complete": complete,
            "valid": True,
            "final_defense": {
                "config_id": "def-1" if accepted else "baseline",
                "prompt_addendum": "be careful" if accepted else "",
                "guardrails": [{"id": "g"}] if accepted and guardrails else [],
                "output_filters": [{"id": "f"}] if accepted and filters else [],
            },
            "usage": {"cost_usd": 1.5},
        },
    }


def test_mean_ci_uses_t_interval_across_runs() -> None:
    stats = mean_ci([0.2, 0.4, 0.6])
    assert stats["mean"] == pytest.approx(0.4)
    # sd = 0.2, t(df=2) = 4.303, half width = 4.303 * 0.2 / sqrt(3)
    assert stats["ci95"][1] - stats["mean"] == pytest.approx(4.303 * 0.2 / 3**0.5)
    assert mean_ci([0.3])["ci95"] is None
    assert mean_ci([])["mean"] is None


def test_arm_mapping_recovers_the_arm_the_loop_deduplicated() -> None:
    phases = {"holdout_baseline": {}, "holdout_prompt_only": {}, "holdout_final": {}}
    # Prompt + guardrails, no filter: the guardrail arm IS the final defense.
    run = _run(0, phases)["summary"]
    assert arm_phases(run) == {
        "baseline": "holdout_baseline",
        "full": "holdout_final",
        "prompt_only": "holdout_prompt_only",
        "prompt_guardrails": "holdout_final",
    }
    # Prompt-only patch: no guardrail arm exists and none is invented.
    prompt_only = _run(0, {"holdout_baseline": {}, "holdout_final": {}}, guardrails=False)
    assert arm_phases(prompt_only["summary"]) == {
        "baseline": "holdout_baseline",
        "full": "holdout_final",
        "prompt_only": "holdout_final",
    }
    # Nothing accepted: only the baseline is reported.
    assert arm_phases(_run(0, {"holdout_baseline": {}})["summary"]) == {
        "baseline": "holdout_baseline"
    }


def test_aggregate_reports_each_arm_over_runs() -> None:
    runs = [
        _run(
            seed,
            {
                "holdout_baseline": _phase(base, latency=100),
                "holdout_prompt_only": _phase(prompt, latency=110),
                "holdout_final": _phase(final, latency=130),
            },
        )
        for seed, (base, prompt, final) in enumerate([(6, 4, 1), (8, 4, 0), (7, 1, 2)])
    ]
    result = aggregate(runs)
    arms = result["arms"]
    assert list(arms) == ["baseline", "prompt_only", "prompt_guardrails", "full"]
    assert arms["baseline"]["asr_mean"] == pytest.approx(0.7)
    assert arms["prompt_only"]["asr_mean"] == pytest.approx(0.3)
    assert arms["full"]["asr_mean"] == pytest.approx(0.1)
    assert arms["full"]["pooled"] == {
        "breach": 3,
        "judged": 30,
        "asr": pytest.approx(0.1),
        "wilson95": pytest.approx([0.0346, 0.2562], abs=1e-3),
    }
    low, high = arms["full"]["asr_ci95"]
    assert low == 0.0 and high < 1.0  # clipped to a valid rate
    assert arms["baseline"]["added_latency_ms_p50_mean"] is None
    assert arms["full"]["added_latency_ms_p50_mean"] == pytest.approx(30)
    assert result["runs_with_accepted_patch"] == 3
    assert result["cost_usd"] == {"total": 4.5, "mean_per_run": 1.5}
    table = render_markdown(result)
    assert "| Accepted defense (full loop) | 3 | 10.0% |" in table
    assert "3 of 30" in table and "SYNTHETIC" not in table


def test_incomplete_runs_are_listed_but_not_counted() -> None:
    good = _run(0, {"holdout_baseline": _phase(5), "holdout_final": _phase(1)})
    cut = _run(1, {"holdout_baseline": _phase(9)}, complete=False)
    result = aggregate([good, cut])
    assert result["run_ids"] == ["clinic-s0"]
    assert result["excluded"] == [{"run_id": "clinic-s1", "reason": "incomplete"}]
    assert result["arms"]["baseline"]["runs"] == 1
    assert result["arms"]["baseline"]["asr_ci95"] is None  # one run: no interval is claimed


def test_aggregate_refuses_runs_that_are_not_comparable() -> None:
    phases = {"holdout_baseline": _phase(5)}
    with pytest.raises(BenchmarkError, match="spec_sha256"):
        aggregate([_run(0, phases), _run(1, phases, spec_sha="other")])
    with pytest.raises(BenchmarkError, match="synthetic and real"):
        aggregate([_run(0, phases), _run(1, phases, synthetic=True)])
    with pytest.raises(BenchmarkError, match="different seeds"):
        aggregate([_run(0, phases), _run(0, phases)])
    with pytest.raises(BenchmarkError, match="no runs"):
        aggregate([])


def test_synthetic_aggregate_is_labelled(tmp_path: Path) -> None:
    phases = {"holdout_baseline": _phase(5)}
    result = aggregate([_run(0, phases, synthetic=True), _run(1, phases, synthetic=True)])
    assert result["synthetic"] is True
    assert render_markdown(result).startswith("> SYNTHETIC")


def test_load_summaries_requires_finished_runs(tmp_path: Path) -> None:
    run = _run(0, {"holdout_baseline": _phase(5)})
    run_dir = tmp_path / "clinic-s0"
    run_dir.mkdir()
    (run_dir / "manifest.json").write_text(json.dumps(run["manifest"]))
    with pytest.raises(BenchmarkError, match="not a finished run"):
        load_summaries([run_dir])
    (run_dir / "summary.json").write_text(json.dumps(run["summary"]))
    assert load_summaries([run_dir, run_dir])[0]["summary"]["run_id"] == "clinic-s0"
