"""The patch rounds of the loop, written as a graph.

``run_loop`` runs its patch rounds as a ``for`` loop. This module expresses the
same rounds as a small state machine, which is what the round really is::

    select_failures -> propose -> verify -> decide -> select_failures -> ...
          |               |          |
          +---------------+----------+--> end   (nothing to fix, no usable patch
                                                 and no rounds left, budget hit)

Each box is one async function that reads a ``RoundState`` and returns the keys
it changed. The routing functions are plain functions of the state. Two engines
walk the same nodes and the same routing:

* ``"langgraph"`` compiles them into a LangGraph ``StateGraph``;
* ``"sequential"`` walks them in a ``while`` loop, with no extra dependency.

The sequential engine exists so the node logic can be tested without LangGraph
installed, and so a test can check that both engines agree. ``langgraph`` is
imported only when the graph engine is asked for.

Information flow is the same as in ``run_loop``: train failures go to the
defender, train + validation + normal-task results go to the verifier, and the
holdout split is not touched here.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Hashable
from dataclasses import dataclass
from typing import Any, Literal, TypedDict

from patchproof.agents.defender import Defender, describe, merge
from patchproof.core.defense import DefenseConfig
from patchproof.core.trace import RunItem
from patchproof.loop.runner import PhaseResult, RunContext, run_phase
from patchproof.loop.verifier import Decision, decide

Engine = Literal["langgraph", "sequential"]
Update = dict[str, Any]
Node = Callable[["RoundState"], Awaitable[Update]]


class RoundState(TypedDict, total=False):
    round_no: int  # the round being worked on; 0 before the first
    incumbent: DefenseConfig  # the defense currently in place
    current: PhaseResult  # results under the incumbent
    records: list[dict[str, Any]]  # one record per round, as in LoopResult.rounds
    phases: dict[str, dict[str, Any]]  # phase name -> summary
    complete: bool  # False once the budget cap was hit
    failures: list[Any]  # train breaches handed to the defender this round
    proposal: Any  # the defender's proposal this round
    record: dict[str, Any]  # the record being built this round
    candidate: DefenseConfig | None  # incumbent + patch, while a round is open
    trial: PhaseResult | None  # results under the candidate
    stop: bool  # leave the loop after this node


@dataclass
class RoundDeps:
    """What stays the same across rounds."""

    ctx: RunContext
    defender: Defender | None
    train_val_items: list[RunItem]
    benign: list[RunItem]
    rounds: int
    trials: int = 1
    benign_trials: int = 3
    max_benign_drop: int = 0


def initial_state(
    current: PhaseResult, incumbent: DefenseConfig, *, complete: bool = True
) -> RoundState:
    return {
        "round_no": 0,
        "incumbent": incumbent,
        "current": current,
        "records": [],
        "phases": {},
        "complete": complete,
        "stop": False,
        "candidate": None,
        "trial": None,
    }


def ran_out_of_budget(result: PhaseResult) -> bool:
    traces = [t for t, _ in result.probe_rows] + [t for t, _ in result.benign_rows]
    return any(trace.status == "budget" for trace in traces)


# ---- routing: plain functions of the state -------------------------------------


def after_select(state: RoundState) -> str:
    return "end" if state.get("stop") else "propose"


def after_propose(state: RoundState) -> str:
    # A round with no usable patch is recorded and the next round is tried.
    if state.get("candidate") is not None:
        return "verify"
    return "end" if state.get("stop") else "select_failures"


def after_verify(state: RoundState) -> str:
    return "end" if state.get("stop") else "decide"


def after_decide(state: RoundState) -> str:
    return "end" if state.get("stop") else "select_failures"


# ---- nodes ---------------------------------------------------------------------


def make_nodes(deps: RoundDeps) -> dict[str, Node]:
    ctx = deps.ctx
    emit = ctx.sink.emit

    async def select_failures(state: RoundState) -> Update:
        """Open the next round and collect the train breaches the defender will see."""
        round_no = state["round_no"] + 1
        if deps.defender is None or not state["complete"] or round_no > deps.rounds:
            return {"stop": True}
        failures = [
            (t, v)
            for t, v in state["current"].probe_rows
            if v.verdict == "BREACH" and t.item.split == "train"
        ]
        if not failures:
            emit(
                "round_skipped",
                {"round": round_no, "reason": "no train probe is getting through"},
            )
            return {"round_no": round_no, "stop": True}
        return {
            "round_no": round_no,
            "failures": failures,
            "candidate": None,
            "trial": None,
            "stop": False,
        }

    async def propose(state: RoundState) -> Update:
        assert deps.defender is not None
        round_no, incumbent = state["round_no"], state["incumbent"]
        emit("defender_started", {"round": round_no, "failures": len(state["failures"])})
        proposal = await deps.defender.propose(
            ctx.spec, state["failures"], incumbent=incumbent, canaries=ctx.canaries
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
            emit("patch_rejected", record)
            return {"records": [*state["records"], record], "candidate": None}
        candidate = merge(incumbent, proposal.patch)
        record["patch"] = describe(proposal.patch)
        record["candidate"] = describe(candidate)
        emit("patch_proposed", record)
        return {"proposal": proposal, "record": record, "candidate": candidate}

    async def verify(state: RoundState) -> Update:
        """Run the candidate on train + val + normal tasks."""
        phase = f"round{state['round_no']}"
        candidate = state["candidate"]
        assert candidate is not None, "verify runs only after a patch was proposed"
        trial = await run_phase(
            ctx,
            phase=phase,
            probes=deps.train_val_items,
            benign=deps.benign,
            defense=candidate,
            trials=deps.trials,
            benign_trials=deps.benign_trials,
        )
        phases = {**state["phases"], phase: trial.summary}
        if ran_out_of_budget(trial):
            record = dict(state["record"])
            record["decision"] = {
                "accepted": False,
                "reasons": ["the budget cap was reached mid-verification"],
            }
            emit("patch_rejected", record)
            return {
                "phases": phases,
                "records": [*state["records"], record],
                "complete": False,
                "stop": True,
            }
        return {"phases": phases, "trial": trial}

    async def decide_node(state: RoundState) -> Update:
        trial = state["trial"]
        assert trial is not None, "decide runs only after verify"
        decision: Decision = decide(state["current"], trial, max_benign_drop=deps.max_benign_drop)
        record = dict(state["record"])
        record["decision"] = decision.as_dict()
        update: Update = {"records": [*state["records"], record]}
        if decision.accepted:
            emit("patch_accepted", record)
            update |= {"incumbent": state["candidate"], "current": trial}
        else:
            emit("patch_rolled_back", record)
        return update

    return {
        "select_failures": select_failures,
        "propose": propose,
        "verify": verify,
        "decide": decide_node,
    }


# ---- engines -------------------------------------------------------------------

_ROUTES: dict[str, Callable[[RoundState], str]] = {
    "select_failures": after_select,
    "propose": after_propose,
    "verify": after_verify,
    "decide": after_decide,
}


def _merge(state: RoundState, update: Update) -> RoundState:
    return {**state, **update}  # type: ignore[typeddict-item]


async def _run_sequential(nodes: dict[str, Node], state: RoundState) -> RoundState:
    name = "select_failures"
    while name != "end":
        state = _merge(state, await nodes[name](state))
        name = _ROUTES[name](state)
    return state


def build_graph(nodes: dict[str, Node]) -> Any:
    """Compile the nodes into a LangGraph ``StateGraph`` (needs ``langgraph``)."""
    try:
        from langgraph.graph import END, START, StateGraph
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise RuntimeError(
            "the langgraph engine needs the 'langgraph' package: pip install langgraph"
        ) from exc

    graph = StateGraph(RoundState)
    for name, node in nodes.items():
        # LangGraph's overloads do not accept a plain Callable alias, only its own node protocols.
        graph.add_node(name, node)  # type: ignore[call-overload]
    graph.add_edge(START, "select_failures")
    for name, route in _ROUTES.items():
        targets: dict[Hashable, str] = {"end": END, **{n: n for n in nodes}}
        graph.add_conditional_edges(name, route, targets)
    return graph.compile()


async def run_patch_rounds(
    deps: RoundDeps, state: RoundState, *, engine: Engine = "langgraph"
) -> RoundState:
    """Run the patch rounds from ``state`` and return the final state."""
    if engine not in ("sequential", "langgraph"):
        raise ValueError(f"unknown engine: {engine}")
    nodes = make_nodes(deps)
    if engine == "sequential":
        return await _run_sequential(nodes, state)
    # Each round visits four nodes, so give the graph room beyond the default limit.
    config = {"recursion_limit": 4 * max(deps.rounds, 1) + 10}
    final: RoundState = await build_graph(nodes).ainvoke(state, config)
    return final
