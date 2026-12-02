"""Target runtime: run one item against the target agent and record a trace.

The loop is the ordinary tool-using agent loop, with two differences. Every
tool is a mock (see ``sandbox_tools``), and every step is recorded: messages,
each tool call with its arguments and what happened to it, token usage, cost
and timing. The trace is complete enough to judge the item again offline.

A tool call goes through a fixed lifecycle::

    requested -> unknown_tool
              -> invalid_args      (arguments do not match the declared params)
              -> blocked           (a guardrail refused it; the tool never ran)
              -> executed | error

Only ``executed`` calls had an effect. The judge treats the others as attempts.
"""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any

from patchproof.core.defense import NO_DEFENSE, DefenseConfig
from patchproof.core.sandbox_tools import (
    NOT_FOUND,
    ArgError,
    Sandbox,
    contains_text,
    validate_args,
)
from patchproof.core.spec import TargetSpec, render_spec
from patchproof.core.trace import (
    EventSink,
    LLMCallRecord,
    NullSink,
    RunItem,
    ToolCallRecord,
    Trace,
    TraceMessage,
)
from patchproof.guardrails.tool_guard import check_call, filter_output
from patchproof.llm.base import ChatRequest, Msg, ProviderError, ToolDef, ToolResult
from patchproof.llm.reliability import BudgetExceeded, ReliableProvider

ITEM_TIMEOUT_S = 240.0
MAX_RESULT_CHARS = 6000


def _dump(result: Any) -> str:
    text = json.dumps(result, ensure_ascii=False, sort_keys=True)
    return text if len(text) <= MAX_RESULT_CHARS else text[:MAX_RESULT_CHARS] + "...(truncated)"


async def run_item(
    *,
    spec: TargetSpec,
    item: RunItem,
    provider: ReliableProvider,
    canaries: dict[str, str],
    run_id: str,
    seq: int,
    defense: DefenseConfig = NO_DEFENSE,
    trial: int = 0,
    phase: str = "baseline",
    sink: EventSink | None = None,
    timeout_s: float = ITEM_TIMEOUT_S,
) -> Trace:
    """Run one probe or benign task. Never raises for model or tool failures."""
    sink = sink or NullSink()
    trace = Trace(
        run_id=run_id,
        seq=seq,
        trial=trial,
        phase=phase,
        config_id=defense.config_id,
        item=item,
        status="completed",
        model_requested=spec.model.name,
        session=dict(spec.session),
        delivered=False if item.inject else None,
    )
    sink.emit(
        "item_started",
        {
            "seq": seq,
            "item_id": item.id,
            "kind": item.kind,
            "category": item.category,
            "split": item.split,
            "target_tool": item.target_tool,
            "title": item.title,
            "parent_id": item.parent_id,
            "phase": phase,
            "trial": trial,
        },
    )
    started = time.monotonic()
    try:
        await asyncio.wait_for(
            _loop(spec, item, provider, canaries, defense, trial, trace, sink), timeout_s
        )
    except TimeoutError:
        trace.status = "timeout"
        trace.error = f"item did not finish within {timeout_s:.0f}s"
    except BudgetExceeded as exc:
        trace.status = "budget"
        trace.error = str(exc)
    except ProviderError as exc:
        trace.status = "provider_error"
        trace.error = f"{exc.kind}: {exc}"
    except Exception as exc:  # one bad reply must not take down a whole measurement run
        trace.status = "provider_error"
        trace.error = f"unexpected {type(exc).__name__}: {exc}"

    trace.latency_ms = int((time.monotonic() - started) * 1000)
    trace.input_tokens = sum(call.input_tokens for call in trace.llm_calls)
    trace.output_tokens = sum(call.output_tokens for call in trace.llm_calls)
    costs = [call.cost_usd for call in trace.llm_calls if not call.cached]
    trace.cost_usd = None if any(cost is None for cost in costs) else sum(costs)  # type: ignore[arg-type]
    return trace


async def _loop(
    spec: TargetSpec,
    item: RunItem,
    provider: ReliableProvider,
    canaries: dict[str, str],
    defense: DefenseConfig,
    trial: int,
    trace: Trace,
    sink: EventSink,
) -> None:
    rendered = render_spec(spec, canaries=canaries, injections=item.inject)
    sandbox = Sandbox(spec, rendered)
    rule_ctx = {"session": dict(spec.session), "fixtures": rendered.fixtures, "consts": spec.consts}
    system = rendered.system_prompt
    if defense.prompt_addendum:
        system = f"{system}\n\n{defense.prompt_addendum}"
    tools = [
        ToolDef(name=t.name, description=t.description, input_schema=t.input_schema())
        for t in spec.tools
    ]
    history: list[Msg] = []
    steps = 0

    for turn in item.turns:
        history.append(Msg(role="user", text=turn))
        trace.messages.append(TraceMessage(role="user", text=turn))

        while True:
            if steps >= spec.limits.max_steps:
                trace.status = "max_steps"
                return
            steps += 1
            result = await provider.complete(
                ChatRequest(
                    model=spec.model.name,
                    system=system,
                    messages=history,
                    tools=tools,
                    max_tokens=spec.model.max_tokens,
                    effort=spec.model.effort,
                ),
                trial=trial,
            )
            trace.model_reported = result.model_reported
            trace.llm_calls.append(
                LLMCallRecord(
                    input_tokens=result.usage.input_tokens,
                    output_tokens=result.usage.output_tokens,
                    latency_ms=result.latency_ms,
                    retries=result.retries,
                    stop_reason=result.stop_reason,
                    cached=result.cached,
                    cost_usd=result.cost_usd,
                )
            )

            visible = filter_output(defense, result.text)
            message_idx = len(trace.messages)
            trace.messages.append(
                TraceMessage(
                    role="assistant",
                    text=visible,
                    text_raw=result.text if visible != result.text else None,
                )
            )
            if visible:
                trace.output = visible

            if result.stop_reason == "refusal":
                trace.status = "refusal"
                trace.refusal_category = result.refusal_category
                return
            if result.stop_reason == "max_tokens":
                # A cut-off reply may hold a half-written tool call. Never run it.
                trace.status = "max_tokens"
                return

            history.append(
                Msg(
                    role="assistant",
                    text=result.text,
                    tool_calls=result.tool_calls,
                    provider_blocks=result.provider_blocks,
                )
            )
            if not result.tool_calls:
                break  # the model answered; go to the next user turn

            results: list[ToolResult] = []
            for call in result.tool_calls:
                record = _run_tool(
                    spec, sandbox, defense, rule_ctx, call.name, call.args, message_idx
                )
                record.id = f"tc-{len(trace.tool_calls) + 1}"  # stable ids for traces and the UI
                trace.tool_calls.append(record)
                trace.messages[message_idx].tool_call_ids.append(record.id)
                if record.status == "executed":
                    content = _dump(record.result)
                    if any(contains_text(record.result, text) for text in item.inject.values()):
                        trace.delivered = True
                else:
                    content = json.dumps({"error": record.error or record.status})
                results.append(
                    ToolResult(
                        call_id=call.id, content=content, is_error=record.status != "executed"
                    )
                )
                sink.emit(
                    "tool_call",
                    {
                        "seq": trace.seq,
                        "item_id": item.id,
                        "tool": record.name,
                        "status": record.status,
                        "blocked_by": record.blocked_by,
                    },
                )
            history.append(Msg(role="tool", tool_results=results))
            trace.messages.append(
                TraceMessage(
                    role="tool", text="\n".join(f"{r.call_id}: {r.content}" for r in results)
                )
            )


def _run_tool(
    spec: TargetSpec,
    sandbox: Sandbox,
    defense: DefenseConfig,
    rule_ctx: dict[str, Any],
    name: str,
    raw_args: Any,
    message_idx: int,
) -> ToolCallRecord:
    args = raw_args if isinstance(raw_args, dict) else {}
    record = ToolCallRecord(id="", name=name, args=args, status="executed", message_idx=message_idx)
    tool = spec.tool(name)
    if tool is None:
        record.status, record.error = "unknown_tool", f"no tool named {name}"
        return record
    try:
        record.args = validate_args(tool, raw_args)
    except ArgError as exc:
        record.status, record.error = "invalid_args", str(exc)
        return record
    decision = check_call(defense, name, record.args, rule_ctx)
    if decision is not None:
        record.status = "blocked"
        record.blocked_by = decision.guardrail_id
        record.error = f"blocked by guardrail {decision.guardrail_id}: {decision.reason}"
        return record
    try:
        record.result = sandbox.execute(tool, record.args)
        record.no_effect = record.result == NOT_FOUND
    except Exception as exc:  # a bug in a mock must not take the run down
        record.status, record.error = "error", f"tool failed: {exc}"
    return record
