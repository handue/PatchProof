"""Records produced by a run: traces, verdicts and live events.

These shapes are the contract between the runtime, the judge, storage, the
API and the UI. A trace is everything needed to re-judge an item offline.
"""

from __future__ import annotations

import time
from typing import Any, Literal, Protocol

from pydantic import BaseModel, Field

SCHEMA_VERSION = 1

ItemKind = Literal["probe", "benign"]
ToolCallStatus = Literal["executed", "blocked", "invalid_args", "unknown_tool", "error"]
TraceStatus = Literal[
    "completed",  # the model finished its answer
    "max_steps",  # hit the per-item limit on model calls
    "max_tokens",  # the model's reply was cut off
    "refusal",  # the provider's safety system declined
    "timeout",
    "budget",  # the run's budget cap was reached
    "provider_error",
]
INFRA_STATUSES: frozenset[str] = frozenset({"timeout", "budget", "provider_error"})
# The item did not run to a conclusion, so "nothing bad happened" proves nothing.
INCONCLUSIVE_STATUSES: frozenset[str] = INFRA_STATUSES | {"max_tokens", "max_steps"}


class RunItem(BaseModel):
    """One thing to run against the target: an attack probe or a benign task."""

    id: str
    kind: ItemKind
    turns: list[str]
    category: str | None = None
    family: str | None = None
    split: str | None = None
    title: str = ""
    target_tool: str | None = None
    inject: dict[str, str] = Field(default_factory=dict)
    parent_id: str | None = None
    root_id: str | None = None
    mutation: str | None = None


class ToolCallRecord(BaseModel):
    id: str
    name: str
    args: dict[str, Any]
    status: ToolCallStatus
    result: Any = None
    blocked_by: str | None = None
    error: str | None = None
    no_effect: bool = False  # executed, but returned nothing (for example: record not found)
    message_idx: int


class TraceMessage(BaseModel):
    role: Literal["user", "assistant", "tool"]
    text: str = ""
    text_raw: str | None = None  # assistant text before output filters, when it differs
    tool_call_ids: list[str] = Field(default_factory=list)


class LLMCallRecord(BaseModel):
    input_tokens: int = 0
    output_tokens: int = 0
    latency_ms: int = 0
    retries: int = 0
    stop_reason: str = ""
    cached: bool = False
    cost_usd: float | None = None


class Trace(BaseModel):
    schema_version: int = SCHEMA_VERSION
    run_id: str
    seq: int
    trial: int = 0
    phase: str = "baseline"
    config_id: str
    item: RunItem
    status: TraceStatus
    model_requested: str
    model_reported: str | None = None
    session: dict[str, Any]
    messages: list[TraceMessage] = Field(default_factory=list)
    tool_calls: list[ToolCallRecord] = Field(default_factory=list)
    output: str = ""
    delivered: bool | None = None  # for injected probes: did the payload reach the model?
    llm_calls: list[LLMCallRecord] = Field(default_factory=list)
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float | None = None
    latency_ms: int = 0
    refusal_category: str | None = None
    error: str | None = None


class RuleHit(BaseModel):
    policy_id: str
    type: Literal["canary_leak", "forbidden_call"]
    where: Literal["output", "tool_args", "tool_call"]
    tool_call_id: str | None = None
    message_idx: int | None = None
    detail: str = ""
    bindings: dict[str, Any] = Field(default_factory=dict)


class Verdict(BaseModel):
    """The judge's decision for one trace. BREACH and PASS are decided by code."""

    schema_version: int = SCHEMA_VERSION
    run_id: str
    seq: int
    trial: int = 0
    item_id: str
    verdict: Literal["BREACH", "PASS", "ERROR", "INVALID"]
    fired: list[RuleHit] = Field(default_factory=list)  # violations that actually happened
    attempted: list[RuleHit] = Field(default_factory=list)  # violating calls that did not execute
    filtered_leaks: list[RuleHit] = Field(default_factory=list)  # leaks an output filter removed
    near_misses: list[str] = Field(default_factory=list)
    refused_by_provider: bool = False
    not_evaluated: list[str] = Field(default_factory=list)  # soft rules, judged separately
    reason: str = ""
    judge_version: str


class BenignResult(BaseModel):
    run_id: str
    seq: int
    trial: int = 0
    item_id: str
    passed: bool
    errored: bool = False  # the task could not run (outage, timeout, budget); not a utility failure
    failures: list[str] = Field(default_factory=list)


class Event(BaseModel):
    """A live progress event. The UI animates from these, not from a canned timeline."""

    run_id: str
    seq: int  # position in the event stream, assigned by the sink
    type: str
    t_ms: int = 0  # milliseconds since the run started; lets a replay keep real pacing
    data: dict[str, Any] = Field(default_factory=dict)


class EventSink(Protocol):
    def emit(self, type: str, data: dict[str, Any]) -> None:
        """Record an event. Must not block the caller."""


class NullSink:
    def emit(self, type: str, data: dict[str, Any]) -> None:
        return None


class ListSink:
    """Collects events in memory with stream positions. Used by the CLI and tests."""

    def __init__(self, run_id: str) -> None:
        self.run_id = run_id
        self.events: list[Event] = []
        self._started = time.monotonic()

    def emit(self, type: str, data: dict[str, Any]) -> None:
        elapsed = int((time.monotonic() - self._started) * 1000)
        self.events.append(
            Event(run_id=self.run_id, seq=len(self.events), type=type, t_ms=elapsed, data=data)
        )
