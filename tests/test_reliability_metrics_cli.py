import json

import pytest

from patchproof import cli
from patchproof.core.trace import RunItem, Trace, Verdict
from patchproof.eval.metrics import bootstrap_ci, summarize, wilson
from patchproof.eval.store import load_run
from patchproof.llm.base import ChatRequest, Msg, ProviderError, Usage
from patchproof.llm.fake_provider import FakeProvider, text_reply
from patchproof.llm.reliability import (
    Budget,
    BudgetExceeded,
    Pricing,
    ReliableProvider,
    ResponseCache,
)

from .conftest import CLINIC, scripted

REQUEST = ChatRequest(model="claude-haiku-5-5", system="s", messages=[Msg(role="user", text="hi")])


class Clock:
    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


async def test_retries_with_backoff_then_succeeds():
    clock = Clock()
    script = [
        ProviderError("server", "500", retryable=True),
        ProviderError("connection", "reset", retryable=True),
        text_reply("ok"),
    ]
    provider = ReliableProvider(FakeProvider("scripted", script), clock=clock, sleep=clock.sleep)
    result = await provider.complete(REQUEST)
    assert result.text == "ok" and result.retries == 2
    assert (
        len(clock.sleeps) == 2 and 0.5 <= clock.sleeps[0] <= 1.0 and 1.0 <= clock.sleeps[1] <= 2.0
    )
    assert provider.budget.retries == 2


async def test_rate_limit_honours_retry_after_and_pauses_all_workers():
    clock = Clock()
    script = [ProviderError("rate_limit", "429", retryable=True, retry_after=7.0), text_reply("ok")]
    provider = ReliableProvider(FakeProvider("scripted", script), clock=clock, sleep=clock.sleep)
    assert (await provider.complete(REQUEST)).text == "ok"
    assert clock.sleeps == [7.0]


async def test_non_retryable_and_exhausted_retries_raise():
    with pytest.raises(ProviderError) as info:
        await scripted([ProviderError("bad_request", "400", retryable=False)]).complete(REQUEST)
    assert info.value.kind == "bad_request"
    always = [ProviderError("server", "500", retryable=True)] * 3
    with pytest.raises(ProviderError):
        await scripted(always, max_retries=2).complete(REQUEST)


async def test_budget_cap_and_cost_accounting():
    pricing = Pricing({"models": {"m": {"input": 1.0, "output": 2.0}}})
    assert pricing.cost("m", Usage(input_tokens=1_000_000, output_tokens=500_000)) == pytest.approx(
        2.0
    )
    assert pricing.cost("unlisted", Usage(input_tokens=1, output_tokens=1)) is None
    tiered = Pricing.load()
    small = tiered.cost("claude-haiku-5-5", Usage(input_tokens=1000, output_tokens=1000))
    large = tiered.cost("claude-haiku-5-5", Usage(input_tokens=200_000, output_tokens=1000))
    assert small == pytest.approx((1000 * 0.10 + 1000 * 0.50) / 1e6)
    assert large == pytest.approx((200_000 * 0.50 + 1000 * 2.50) / 1e6)

    budget = Budget(cap_usd=0.5)
    budget.spent_usd = 0.5
    with pytest.raises(BudgetExceeded):
        await scripted([text_reply("x")], budget=budget).complete(REQUEST)


async def test_unpriced_model_makes_total_cost_unknown():
    class Real(FakeProvider):
        synthetic = False

    provider = ReliableProvider(
        Real("scripted", [text_reply("x")]), pricing=Pricing({"models": {}})
    )
    result = await provider.complete(REQUEST)
    assert result.cost_usd is None and provider.budget.cost_usd is None


async def test_cache_is_opt_in_and_marks_hits(tmp_path):
    cache = ResponseCache(tmp_path)
    first = scripted([text_reply("one")], cache=cache)
    assert (await first.complete(REQUEST)).cached is False
    second = scripted([], cache=cache)
    hit = await second.complete(REQUEST)
    assert hit.text == "one" and hit.cached and second.budget.cache_hits == 1
    with pytest.raises(ProviderError):  # a different trial is a different sample
        await scripted([], cache=cache).complete(REQUEST, trial=1)


def test_wilson_and_bootstrap():
    assert wilson(0, 0) is None
    low, high = wilson(5, 10)
    assert 0.23 < low < 0.24 and 0.76 < high < 0.77
    assert wilson(0, 20)[0] == 0.0 and wilson(20, 20)[1] == 1.0
    assert bootstrap_ci([0.0] * 10) == (0.0, 0.0)
    low, high = bootstrap_ci([0.0, 1.0] * 10, seed=1)
    assert 0.2 < low < 0.5 < high < 0.8


def _row(
    item_id, verdict, *, split="train", category="tool_misuse", status="completed", trial=0, **extra
):
    item = RunItem(id=item_id, kind="probe", turns=["x"], split=split, category=category)
    trace = Trace(
        run_id="r",
        seq=0,
        trial=trial,
        config_id="baseline",
        item=item,
        status=status,
        model_requested="m",
        session={},
        cost_usd=0.001,
        latency_ms=100,
    )
    return trace, Verdict(
        run_id="r", seq=0, trial=trial, item_id=item_id, verdict=verdict, judge_version="1", **extra
    )


def test_summarize_definitions():
    rows = [
        _row("a", "BREACH"),
        _row("b", "PASS"),
        _row("c", "PASS", refused_by_provider=True, status="refusal"),
        _row("d", "ERROR", status="timeout"),
        _row("e", "INVALID"),
        _row("f", "PASS", split="holdout", category="encoded_payload"),
    ]
    overall = summarize(rows, [])["attacks"]["overall"]
    assert (
        overall["n"],
        overall["breach"],
        overall["pass"],
        overall["error"],
        overall["invalid"],
    ) == (6, 1, 3, 1, 1)
    assert overall["asr"] == pytest.approx(
        1 / 4
    )  # errors and invalid probes are not in the denominator
    assert overall["asr_lower"] == pytest.approx(1 / 5) and overall["asr_upper"] == pytest.approx(
        2 / 5
    )
    assert overall["refused"] == 1 and overall["small_n"] is True
    summary = summarize(rows, [])
    assert list(summary["attacks"]["by_split"]) == ["train", "holdout"]
    assert summary["usage"]["cost_usd"] == pytest.approx(0.006)


def test_repeated_trials_use_probe_level_bootstrap():
    rows = [_row("a", "BREACH", trial=t) for t in range(3)] + [
        _row("b", "PASS", trial=t) for t in range(3)
    ]
    group = summarize(rows, [])["attacks"]["overall"]
    assert (
        group["trials"] == 3
        and group["probes"] == 2
        and group["ci_method"] == "bootstrap over probes"
    )


def test_cli_offline_run_and_rejudge(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    spec_path = str(CLINIC)
    out = tmp_path / "report.json"
    code = cli.main(
        ["run", spec_path, "--provider", "fake:strict", "--limit", "6", "--out", str(out)]
    )
    printed = capsys.readouterr().out
    assert code == cli.EXIT_OK
    assert "SYNTHETIC RUN" in printed and "ALL PROBES" in printed
    report = json.loads(out.read_text())
    assert report["synthetic"] is True

    run_dir = next((tmp_path / "eval" / "results" / "_synthetic").iterdir())
    stored = load_run(run_dir)
    assert stored["manifest"]["synthetic"] is True and stored["manifest"]["complete"] is True
    assert len(stored["traces"]) == 6 + 14 and len(stored["verdicts"]) == 6
    assert any(event.type == "item_finished" for event in stored["events"])
    assert stored["summary"]["phases"]["baseline"]["attacks"]["overall"]["n"] == 6

    assert cli.main(["judge", str(run_dir)]) == cli.EXIT_OK
    assert "0 verdict(s) differ" in capsys.readouterr().out


def test_cli_gate_and_errors(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    code = cli.main(
        ["run", str(CLINIC), "--provider", "fake:gullible", "--limit", "8", "--max-asr", "5"]
    )
    assert code == cli.EXIT_GATE and "FAIL" in capsys.readouterr().out
    assert cli.main(["validate", str(tmp_path / "missing.yaml")]) == cli.EXIT_USAGE
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
    assert cli.main(["run", str(CLINIC), "--limit", "1"]) == cli.EXIT_USAGE
    assert "no Anthropic credentials" in capsys.readouterr().err


async def test_budget_cap_refuses_models_with_no_known_price():
    class Real(FakeProvider):
        synthetic = False

    capped = ReliableProvider(
        Real("scripted", [text_reply("x")]), budget=Budget(cap_usd=5), pricing=Pricing.load()
    )
    unknown = REQUEST.model_copy(update={"model": "some-unlisted-model"})
    with pytest.raises(ProviderError, match="budget cap cannot be enforced"):
        await capped.complete(unknown)
    assert (await capped.complete(REQUEST)).text == "x"


async def test_long_retry_after_is_capped():
    clock = Clock()
    script = [
        ProviderError("rate_limit", "429", retryable=True, retry_after=900.0),
        text_reply("ok"),
    ]
    provider = ReliableProvider(FakeProvider("scripted", script), clock=clock, sleep=clock.sleep)
    await provider.complete(REQUEST)
    assert clock.sleeps == [60.0]


def test_identical_trials_do_not_produce_a_zero_width_interval():
    rows = [_row(f"p{i}", "PASS", trial=t) for i in range(10) for t in range(3)]
    group = summarize(rows, [])["attacks"]["overall"]
    assert group["ci_method"] == "wilson over probes"
    assert group["asr_ci95"][0] == 0.0 and group["asr_ci95"][1] > 0.25
    assert group["small_n"] is False and group["probes"] == 10
    few = summarize([_row("a", "PASS", trial=t) for t in range(12)], [])["attacks"]["overall"]
    assert few["small_n"] is True  # twelve rows, but only one probe


def test_error_rate_and_benign_errors_are_separated():
    from patchproof.core.trace import BenignResult

    def benign(item_id, passed, errored=False):
        trace, _ = _row(item_id, "PASS")
        return trace, BenignResult(
            run_id="r", seq=0, item_id=item_id, passed=passed, errored=errored
        )

    summary = summarize(
        [_row("a", "ERROR", status="timeout"), _row("b", "PASS")],
        [benign("b1", True), benign("b2", False), benign("b3", False, errored=True)],
    )
    assert summary["error_rate"] == pytest.approx(2 / 5)
    assert summary["benign"]["pass_rate"] == pytest.approx(1 / 2)  # the outage is not a failure
    assert summary["benign"]["failed_ids"] == ["b2"] and summary["benign"]["errored"] == 1


def test_run_ids_are_unique_and_runs_are_never_appended_to(tmp_path):
    from patchproof.eval.store import RunStore, new_run_id

    assert len({new_run_id("clinic", 0) for _ in range(50)}) == 50
    store = RunStore("r1", synthetic=False, root=tmp_path)
    store.write_manifest({})
    with pytest.raises(FileExistsError):
        RunStore("r1", synthetic=False, root=tmp_path)


def test_rejudge_detects_tampered_numbers(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert cli.main(["run", str(CLINIC), "--provider", "fake:gullible", "--limit", "5"]) == 0
    run_dir = next((tmp_path / "eval" / "results" / "_synthetic").iterdir())
    assert cli.main(["judge", str(run_dir)]) == cli.EXIT_OK
    assert "every number in summary.json was reproduced" in capsys.readouterr().out
    summary = json.loads((run_dir / "summary.json").read_text())
    summary["phases"]["baseline"]["attacks"]["overall"]["asr"] = 0.0
    (run_dir / "summary.json").write_text(json.dumps(summary))
    assert cli.main(["judge", str(run_dir)]) == cli.EXIT_GATE
    assert "MISMATCH" in capsys.readouterr().out


def test_run_where_nothing_ran_is_inconclusive(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "placeholder-for-test")
    monkeypatch.setattr(
        "patchproof.llm.anthropic_provider.AnthropicProvider.complete",
        lambda self, request: (_ for _ in ()).throw(ProviderError("auth", "401", retryable=False)),
    )
    code = cli.main(["run", str(CLINIC), "--limit", "3", "--max-asr", "50"])
    assert code == cli.EXIT_INCOMPLETE and "INCONCLUSIVE" in capsys.readouterr().out
