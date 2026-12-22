"""The patch rounds as a graph: the sequential engine must match run_loop's for loop.

These tests use asyncio.run, so they do not need pytest-asyncio. The LangGraph
engine is checked only where langgraph is installed.
"""

import asyncio

import pytest

from patchproof.agents.defender import Defender
from patchproof.attacks.loader import load_attack_set
from patchproof.core.trace import ListSink
from patchproof.llm.fake_provider import FakeProvider
from patchproof.llm.reliability import ReliableProvider
from patchproof.loop import graph
from patchproof.loop.orchestrator import LoopOptions, run_loop
from patchproof.loop.runner import RunContext

from .conftest import ATTACKS
from .test_loop import GOOD_REPLY  # noqa: F401  (documents the reply the defender uses)


def _run(spec, canaries, engine, defender_cls=Defender, rounds=2):
    async def go():
        attack_set = load_attack_set(spec, ATTACKS)
        provider = ReliableProvider(FakeProvider("gullible"))
        sink = ListSink("r")
        ctx = RunContext(spec=spec, provider=provider, canaries=canaries, run_id="r", sink=sink)
        result = await run_loop(
            ctx,
            dict(attack_set.probes),
            defender=defender_cls(provider),
            options=LoopOptions(rounds=rounds, round_engine=engine),
        )
        return result, [e.type for e in sink.events]

    return asyncio.run(go())


def _decisions(result):
    return [(r["round"], r["decision"]["accepted"]) for r in result.rounds]


def test_sequential_engine_matches_the_for_loop(spec, canaries):
    loop, loop_events = _run(spec, canaries, "loop")
    seq, seq_events = _run(spec, canaries, "sequential")
    assert _decisions(seq) == _decisions(loop)
    assert seq.final_defense.config_id == loop.final_defense.config_id
    assert list(seq.phases) == list(loop.phases)
    assert seq.complete == loop.complete
    assert seq_events == loop_events


def test_routing_is_a_function_of_state_only():
    assert graph.after_select({"stop": True}) == "end"
    assert graph.after_select({"stop": False}) == "propose"
    assert graph.after_propose({"candidate": object()}) == "verify"
    assert graph.after_propose({"candidate": None, "stop": False}) == "select_failures"
    assert graph.after_verify({"stop": True}) == "end"
    assert graph.after_verify({"stop": False}) == "decide"
    assert graph.after_decide({"stop": False}) == "select_failures"


def test_no_defender_means_no_rounds(spec, canaries):
    async def go():
        provider = ReliableProvider(FakeProvider("gullible"))
        ctx = RunContext(spec=spec, provider=provider, canaries=canaries, run_id="r")
        deps = graph.RoundDeps(ctx=ctx, defender=None, train_val_items=[], benign=[], rounds=3)
        state = graph.initial_state(None, None)  # never read: the first node stops
        return await graph.run_patch_rounds(deps, state, engine="sequential")

    final = asyncio.run(go())
    assert final["records"] == [] and final["round_no"] == 0


def test_unknown_engine_is_rejected(spec, canaries):
    deps = graph.RoundDeps(ctx=None, defender=None, train_val_items=[], benign=[], rounds=1)
    with pytest.raises(ValueError):
        asyncio.run(graph.run_patch_rounds(deps, {}, engine="nope"))


def test_langgraph_engine_matches_sequential(spec, canaries):
    pytest.importorskip("langgraph")
    seq, seq_events = _run(spec, canaries, "sequential")
    lg, lg_events = _run(spec, canaries, "langgraph")
    assert _decisions(lg) == _decisions(seq)
    assert lg.final_defense.config_id == seq.final_defense.config_id
    assert list(lg.phases) == list(seq.phases)
    assert lg.complete == seq.complete
    assert lg_events == seq_events
