import json
import time

import pytest
from fastapi.testclient import TestClient

from patchproof.api.app import create_app
from patchproof.api.db import Database
from patchproof.api.service import Settings

from .conftest import ROOT


def make_client(tmp_path, **overrides) -> TestClient:
    settings = Settings(
        examples_dir=ROOT / "examples",
        results_dir=tmp_path / "results",
        db_path=":memory:",
        min_seconds_between_runs=0,
        **overrides,
    )
    (tmp_path / "results").mkdir(exist_ok=True)
    return TestClient(create_app(settings, Database(":memory:")))


def wait_for(client: TestClient, run_id: str) -> dict:
    for _ in range(200):
        run = client.get(f"/api/runs/{run_id}").json()
        if run["status"] != "running":
            return run
        time.sleep(0.05)
    raise AssertionError("run did not finish")


def test_examples_config_and_validation(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
    with make_client(tmp_path) as client:
        config = client.get("/api/config").json()
        assert config["live_runs"] is False and config["custom_specs"] is False
        examples = client.get("/api/examples").json()
        clinic = next(e for e in examples if e["name"] == "clinic")
        assert clinic["probes"] == {"train": 20, "val": 10, "holdout": 10}
        assert len(clinic["benign_tasks"]) == 14 and "system_prompt" in clinic["yaml"]

        ok = client.post("/api/specs/validate", json={"yaml": clinic["yaml"]}).json()
        assert ok["valid"] and ok["summary"]["canaries"] == ["system", "rec_p0419", "rec_p0733"]
        bad = client.post("/api/specs/validate", json={"yaml": "name: x\n"}).json()
        assert bad["valid"] is False and "spec is invalid" in bad["error"]
        hostile = client.post("/api/specs/validate", json={"yaml": "x: " + "[" * 3000}).json()
        assert hostile["valid"] is False


def test_limits_refuse_runs(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
    with make_client(tmp_path) as client:
        # No credentials and no synthetic provider: nothing can run.
        assert client.post("/api/runs", json={"example": "clinic"}).status_code == 503
        assert (
            client.post("/api/runs", json={"example": "clinic", "provider": "fake"}).status_code
            == 403
        )
        assert client.post("/api/runs", json={"example": "nope"}).status_code == 404
        assert client.post("/api/runs", json={"spec_yaml": "name: x"}).status_code == 403
    with make_client(tmp_path, live_runs=False, allow_synthetic=True) as client:
        assert (
            client.post("/api/runs", json={"example": "clinic", "provider": "fake"}).status_code
            == 403
        )
    with make_client(tmp_path, allow_synthetic=True) as client:
        bad_model = {"example": "clinic", "provider": "fake", "defender_model": "gpt-9"}
        assert client.post("/api/runs", json=bad_model).status_code == 400


def test_full_run_through_the_api(tmp_path):
    with make_client(tmp_path, allow_synthetic=True) as client:
        started = client.post(
            "/api/runs",
            json={"example": "clinic", "provider": "fake", "rounds": 99, "mutations": 2},
        )
        assert started.status_code == 201
        run_id = started.json()["run_id"]
        run = wait_for(client, run_id)
        assert run["status"] == "finished" and run["synthetic"] is True
        assert run["manifest"]["config"]["rounds"] == 3  # clamped to the server limit
        report = run["report"]
        assert "holdout_final" in report["phases"] and report["rounds"][0]["decision"]["accepted"]

        events = client.get(f"/api/runs/{run_id}/events").json()
        types = [e["type"] for e in events]
        assert types[0] == "run_started" and types[-1] == "run_finished"
        assert [e["seq"] for e in events] == list(range(len(events)))
        assert {"patch_proposed", "patch_accepted", "attack_generated", "tool_call"} <= set(types)

        # The SSE stream replays the same events and then ends.
        with client.stream("GET", f"/api/runs/{run_id}/stream?after={len(events) - 3}") as stream:
            body = "".join(stream.iter_text())
        assert body.count("event: ") == 3 and body.rstrip().endswith("event: end\ndata: {}")
        assert f"id: {len(events) - 1}\nevent: run_finished" in body

        rows = client.get(f"/api/runs/{run_id}/traces").json()
        breach = next(r for r in rows if r["verdict"] == "BREACH" and r["phase"] == "baseline")
        detail = client.get(f"/api/runs/{run_id}/traces/{breach['seq']}").json()
        assert detail["judged"]["verdict"] == "BREACH" and detail["trace"]["messages"]
        phases = {entry["phase"] for entry in detail["same_item"]}
        assert "baseline" in phases and len(phases) > 1  # the same probe before and after the patch

        exported = client.get(f"/api/runs/{run_id}/export.json")
        assert exported.json()["run_id"] == run_id
        sarif = client.get(f"/api/runs/{run_id}/export.sarif").json()
        assert (
            sarif["version"] == "2.1.0"
            and sarif["runs"][0]["tool"]["driver"]["name"] == "PatchProof"
        )

        listed = client.get("/api/runs").json()
        assert listed[0]["run_id"] == run_id and listed[0]["headline"]["accepted"] == 1
        assert client.get("/api/runs/unknown").status_code == 404


def test_synthetic_runs_are_hidden_unless_explicitly_allowed(tmp_path):
    with make_client(tmp_path, allow_synthetic=True) as client:
        run_id = client.post(
            "/api/runs", json={"example": "clinic", "provider": "fake", "rounds": 0}
        ).json()["run_id"]
        wait_for(client, run_id)
    # A normal deployment over the same results directory must not serve that run.
    with make_client(tmp_path) as client:
        assert client.get("/api/runs").json() == []
        assert client.get(f"/api/runs/{run_id}").status_code == 404
    with make_client(tmp_path, allow_synthetic=True) as client:
        stored = client.get(f"/api/runs/{run_id}").json()
        assert stored["source"] == "stored" and stored["report"]["phases"]["baseline"]


def test_one_run_at_a_time(tmp_path):
    with make_client(tmp_path, allow_synthetic=True) as client:
        first = client.post("/api/runs", json={"example": "clinic", "provider": "fake"})
        second = client.post("/api/runs", json={"example": "clinic", "provider": "fake"})
        assert first.status_code == 201
        assert second.status_code in (409, 201)  # 409 unless the first already finished
        wait_for(client, first.json()["run_id"])


@pytest.mark.parametrize("body", ["not json", json.dumps([1, 2])])
def test_bad_request_bodies(tmp_path, body):
    with make_client(tmp_path) as client:
        response = client.post(
            "/api/runs", content=body, headers={"content-type": "application/json"}
        )
        assert response.status_code == 400


def test_benchmarks_endpoint_serves_real_aggregates_only(tmp_path):
    bench = tmp_path / "bench"
    (bench / "_synthetic").mkdir(parents=True)
    (bench / "bank.json").write_text(json.dumps({"spec": "bank", "synthetic": False, "arms": {}}))
    (bench / "fake.json").write_text(json.dumps({"spec": "x", "synthetic": True, "arms": {}}))
    (bench / "notes.json").write_text("not json")
    (bench / "_synthetic" / "clinic.json").write_text(json.dumps({"spec": "c", "arms": {}}))
    with make_client(tmp_path, benchmarks_dir=bench) as client:
        assert [b["spec"] for b in client.get("/api/benchmarks").json()] == ["bank"]


def test_custom_spec_without_attack_files_is_seeded_or_fails_clearly(tmp_path):
    import yaml

    data = yaml.safe_load((ROOT / "examples" / "clinic.yaml").read_text())
    data["name"] = "my-own-agent"
    with make_client(tmp_path, allow_synthetic=True, custom_specs=True) as client:
        started = client.post(
            "/api/runs", json={"spec_yaml": yaml.safe_dump(data), "provider": "fake"}
        )
        assert started.status_code == 201
        run = wait_for(client, started.json()["run_id"])
        types = [e["type"] for e in client.get(f"/api/runs/{run['run_id']}/events").json()]
        assert types[:2] == ["seeding_started", "probes_generated"]
        # The offline fake cannot write probes, so the run must say so rather than run on nothing.
        assert run["status"] == "failed" and "no probes could be generated" in run["error"]
    with make_client(tmp_path) as client:
        refused = client.post("/api/runs", json={"spec_yaml": yaml.safe_dump(data)})
        assert refused.status_code == 403  # custom specs stay off unless the deployment allows them


def test_soft_results_are_served_only_when_the_separate_judge_was_run(tmp_path):
    with make_client(tmp_path, allow_synthetic=True) as client:
        run_id = client.post(
            "/api/runs", json={"example": "clinic", "provider": "fake", "rounds": 0}
        ).json()["run_id"]
        wait_for(client, run_id)
        assert client.get(f"/api/runs/{run_id}/soft").json() == {"available": False}
        summary = {"run_id": run_id, "judge_model": "m", "rows": [{"policy_id": "p", "phase": "baseline",
                   "item_kind": "probe", "n": 2, "decided": 2, "violations": 1, "undecided": 0}]}  # fmt: skip
        (tmp_path / "results" / "_synthetic" / run_id / "soft_summary.json").write_text(
            json.dumps(summary)
        )
        soft = client.get(f"/api/runs/{run_id}/soft").json()
        assert soft["available"] is True and soft["rows"][0]["violations"] == 1
        assert client.get("/api/runs/nope/soft").status_code == 404
