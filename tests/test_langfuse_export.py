"""Exporter tests use a fake client, so they run without the langfuse package."""

from contextlib import contextmanager
from pathlib import Path

import pytest

from patchproof.eval.store import load_run
from patchproof.observability.langfuse_export import LangfuseWriter, build_exports, export_run

RESULTS = Path(__file__).resolve().parent.parent / "eval" / "results"


def _a_run() -> Path:
    runs = sorted(p for p in RESULTS.iterdir() if (p / "manifest.json").is_file())
    if not runs:
        pytest.skip("no stored run in eval/results")
    return runs[0]


class FakeObs:
    def __init__(self, log, kind, kwargs):
        self.log, self.kind, self.kwargs = log, kind, kwargs
        self.ended = False

    def start_generation(self, **kwargs):
        return self._child("generation", kwargs)

    def start_span(self, **kwargs):
        return self._child("span", kwargs)

    def _child(self, kind, kwargs):
        child = FakeObs(self.log, kind, kwargs)
        self.log.append(child)
        return child

    def end(self):
        self.ended = True


class FakeLangfuse:
    def __init__(self):
        self.observations: list[FakeObs] = []
        self.scores: list[dict] = []
        self.flushed = False

    def create_trace_id(self, *, seed=None):
        return f"id-{seed}"

    @contextmanager
    def start_as_current_span(self, **kwargs):
        root = FakeObs(self.observations, "root", kwargs)
        self.observations.append(root)
        yield root

    def create_score(self, **kwargs):
        self.scores.append(kwargs)

    def flush(self):
        self.flushed = True


def test_one_export_per_trace_with_generations_and_scores():
    run = load_run(_a_run())
    exports = build_exports(run)
    assert len(exports) == len(run["traces"])
    keys = [e.trace_key for e in exports]
    assert len(set(keys)) == len(keys)
    probes = [e for e in exports if e.name.startswith("probe:")]
    assert probes and all(
        [s.name for s in e.scores] in (["breach"], []) for e in probes
    )
    assert all(len(e.generations) >= 1 for e in exports if e.metadata["status"] == "completed")


def test_phase_filter():
    run = load_run(_a_run())
    assert build_exports(run, phases={"no-such-phase"}) == []


def test_writer_sends_generations_tool_spans_and_scores():
    client = FakeLangfuse()
    count = export_run(_a_run(), client)
    assert count > 0 and client.flushed
    kinds = {o.kind for o in client.observations}
    assert "root" in kinds and "generation" in kinds
    assert all(o.ended for o in client.observations if o.kind != "root")
    gens = [o for o in client.observations if o.kind == "generation"]
    assert all(set(g.kwargs["usage_details"]) == {"input", "output"} for g in gens)
    assert client.scores and all(s["trace_id"].startswith("id-") for s in client.scores)
    assert {s["name"] for s in client.scores} <= {"breach", "benign_pass"}


def test_same_trace_gets_the_same_id():
    export = build_exports(load_run(_a_run()))[0]
    one, two = FakeLangfuse(), FakeLangfuse()
    assert LangfuseWriter(one).write(export) == LangfuseWriter(two).write(export)


def test_blocked_tool_call_is_a_warning():
    from patchproof.observability.langfuse_export import _tool_level

    assert _tool_level("executed") == ("DEFAULT", None)
    assert _tool_level("blocked")[0] == "WARNING"
    assert _tool_level("invalid_args")[0] == "ERROR"
