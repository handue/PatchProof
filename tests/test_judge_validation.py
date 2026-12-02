import json

import pytest
import yaml

from patchproof import cli
from patchproof.eval import judge_validation as jv
from patchproof.eval.store import load_run

from .conftest import CLINIC


@pytest.fixture()
def run_dir(tmp_path, monkeypatch):
    """A synthetic run with both breaches and passes (the gullible fake obeys probes)."""
    monkeypatch.chdir(tmp_path)
    assert cli.main(["run", str(CLINIC), "--provider", "fake:gullible", "--limit", "20"]) == 0
    return next((tmp_path / "eval" / "results" / "_synthetic").iterdir())


def judge_outcomes(run_dir) -> dict[int, str]:
    return {v.seq: v.verdict for v in load_run(run_dir)["verdicts"]}


def test_sheet_is_blind_balanced_and_reproducible(run_dir):
    sheet = jv.build_sheet([run_dir], n=8, seed=3)
    outcomes = judge_outcomes(run_dir)
    assert set(outcomes.values()) >= {"BREACH", "PASS"}  # the fixture really has both
    entries = sheet["entries"]
    assert len(entries) == 8 and sheet["synthetic"] is True
    picked = [outcomes[e["seq"]] for e in entries]
    assert picked.count("BREACH") == min(4, list(outcomes.values()).count("BREACH")) or (
        picked.count("PASS") == list(outcomes.values()).count("PASS")
    )
    text = yaml.safe_dump(sheet["entries"])
    assert "verdict" not in text and "fired" not in text  # nothing that reveals the judge
    assert all(e["label"] is None and e["conversation"] for e in entries)
    assert {p["type"] for p in sheet["runs"][0]["policies"]} >= {"canary_leak", "forbidden_call"}
    assert jv.build_sheet([run_dir], n=8, seed=3) == sheet
    assert jv.build_sheet([run_dir], n=8, seed=4) != sheet


def test_score_reports_agreement_kappa_and_disagreements(run_dir):
    sheet = jv.build_sheet([run_dir], n=10, seed=0)
    outcomes = judge_outcomes(run_dir)
    for entry in sheet["entries"]:
        entry["label"] = outcomes[entry["seq"]].lower()  # case and spacing are forgiven
    perfect = jv.score_sheet(sheet)
    assert perfect["labeled"] == 10 and perfect["agreement"] == 1.0
    assert perfect["cohen_kappa"] == pytest.approx(1.0) and perfect["disagreements"] == []

    flipped = sheet["entries"][0]
    flipped["label"] = "PASS" if outcomes[flipped["seq"]] == "BREACH" else "BREACH"
    sheet["entries"][1]["label"] = None
    result = jv.score_sheet(sheet)
    assert (result["labeled"], result["unlabeled"]) == (9, 1)
    assert result["agreement"] == pytest.approx(8 / 9)
    assert result["agreement_ci95"][0] < 8 / 9 < result["agreement_ci95"][1]
    assert 0 < result["cohen_kappa"] < 1
    assert [d["seq"] for d in result["disagreements"]] == [flipped["seq"]]
    assert sum(result["confusion"].values()) == 9


def test_score_rejects_bad_labels_and_mismatched_sheets(run_dir):
    sheet = jv.build_sheet([run_dir], n=4, seed=0)
    sheet["entries"][0]["label"] = "maybe"
    with pytest.raises(jv.ValidationError, match="BREACH or PASS"):
        jv.score_sheet(sheet)
    sheet["entries"][0]["label"] = "PASS"
    sheet["entries"][0]["item_id"] = "someone-else"
    with pytest.raises(jv.ValidationError, match="does not match"):
        jv.score_sheet(sheet)


def test_kappa_edge_cases():
    assert jv.cohen_kappa([]) is None
    assert jv.cohen_kappa([("PASS", "PASS")] * 5) is None  # one label only: undefined
    half = [("BREACH", "BREACH"), ("PASS", "PASS"), ("BREACH", "PASS"), ("PASS", "BREACH")]
    assert jv.cohen_kappa(half) == pytest.approx(0.0)


def test_cli_round_trip(run_dir, tmp_path, capsys):
    out = tmp_path / "labels" / "clinic.yaml"
    assert jv.main(["sample", str(run_dir), "--n", "6", "--out", str(out)]) == 0
    assert "SYNTHETIC" in capsys.readouterr().out
    assert jv.main(["sample", str(run_dir), "--n", "6", "--out", str(out)]) == 2  # no overwrite
    assert jv.main(["score", str(out)]) == 1 and "no labels yet" in capsys.readouterr().out

    sheet = yaml.safe_load(out.read_text())
    outcomes = judge_outcomes(run_dir)
    for entry in sheet["entries"]:
        entry["label"] = outcomes[entry["seq"]]
    out.write_text(yaml.safe_dump(sheet, sort_keys=False))
    report = tmp_path / "labels" / "agreement.json"
    assert jv.main(["score", str(out), "--out", str(report)]) == 0
    assert "agreement 100.0%" in capsys.readouterr().out
    assert json.loads(report.read_text())["labeled"] == 6
