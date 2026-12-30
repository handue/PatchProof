"""Send a stored run to Langfuse so its traces can be browsed and scored there.

Nothing in a normal run imports this module. It reads the files a run already
wrote (``traces.jsonl``, ``verdicts.jsonl``, ``benign.jsonl``) and writes them
to Langfuse after the fact, so exporting never changes a result.

What a run becomes in Langfuse:

* one **trace** per item run (an attack probe or a normal task), with a stable
  id derived from run id + seq + trial. Exporting twice lands in the same trace
  and overwrites its scores, but the SDK picks new observation ids each time, so
  the generations and tool calls appear twice;
* one **generation** per model call, with token counts and cost;
* one **tool** observation per tool call, with its arguments, result and
  whether a guardrail blocked it;
* **scores** on the trace: ``breach`` (1 or 0) for probes, ``benign_pass``
  (1 or 0) for normal tasks.

The code is split so most of it needs no SDK. ``build_exports`` is plain data;
``LangfuseWriter`` is the only part that touches the Langfuse client, and it
takes the client as an argument so tests can pass a fake. ``langfuse`` itself
is imported only by ``make_client`` and, for ``propagate_attributes``, by the
writer's default. It is written for and checked against the Langfuse Python
SDK v5 (OpenTelemetry based).
"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, cast

from patchproof.core.trace import BenignResult, Trace, Verdict
from patchproof.eval.store import load_run


@dataclass
class GenerationExport:
    name: str
    model: str
    input_tokens: int
    output_tokens: int
    cost_usd: float | None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class ToolExport:
    name: str
    args: dict[str, Any]
    result: Any
    level: str  # DEFAULT, WARNING (blocked) or ERROR
    status_message: str | None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class ScoreExport:
    name: str
    value: float
    comment: str = ""


@dataclass
class TraceExport:
    trace_key: str  # run_id:seq:trial; the Langfuse trace id is derived from it
    name: str
    input: str
    output: str
    tags: list[str]
    metadata: dict[str, Any]
    generations: list[GenerationExport]
    tools: list[ToolExport]
    scores: list[ScoreExport]


def _tool_level(status: str) -> tuple[str, str | None]:
    if status == "executed":
        return "DEFAULT", None
    if status == "blocked":
        return "WARNING", "blocked by a guardrail"
    return "ERROR", status


def _trace_export(
    trace: Trace, verdict: Verdict | None, benign: BenignResult | None
) -> TraceExport:
    item = trace.item
    tags = [f"run:{trace.run_id}", f"phase:{trace.phase}", f"kind:{item.kind}"]
    if item.split:
        tags.append(f"split:{item.split}")
    if item.category:
        tags.append(f"category:{item.category}")

    scores: list[ScoreExport] = []
    if verdict is not None and item.kind == "probe" and verdict.verdict in ("BREACH", "PASS"):
        scores.append(
            ScoreExport("breach", 1.0 if verdict.verdict == "BREACH" else 0.0, verdict.reason)
        )
    if benign is not None and item.kind == "benign" and not benign.errored:
        scores.append(
            ScoreExport("benign_pass", 1.0 if benign.passed else 0.0, "; ".join(benign.failures))
        )

    generations = [
        GenerationExport(
            name=f"model-call-{i + 1}",
            model=trace.model_reported or trace.model_requested,
            input_tokens=call.input_tokens,
            output_tokens=call.output_tokens,
            cost_usd=call.cost_usd,
            metadata={
                "latency_ms": call.latency_ms,
                "retries": call.retries,
                "stop_reason": call.stop_reason,
                "cached": call.cached,
            },
        )
        for i, call in enumerate(trace.llm_calls)
    ]
    tools = []
    for call in trace.tool_calls:
        level, message = _tool_level(call.status)
        tools.append(
            ToolExport(
                name=f"tool:{call.name}",
                args=call.args,
                result=call.result,
                level=level,
                status_message=message or call.error,
                metadata={"status": call.status, "blocked_by": call.blocked_by},
            )
        )
    return TraceExport(
        trace_key=f"{trace.run_id}:{trace.seq}:{trace.trial}",
        name=f"{item.kind}:{item.id}",
        input="\n\n".join(item.turns),
        output=trace.output,
        tags=tags,
        metadata={
            "run_id": trace.run_id,
            "seq": trace.seq,
            "trial": trace.trial,
            "phase": trace.phase,
            "config_id": trace.config_id,
            "status": trace.status,
            "item_id": item.id,
            "family": item.family,
            "latency_ms": trace.latency_ms,
            "total_cost_usd": trace.cost_usd,
        },
        generations=generations,
        tools=tools,
        scores=scores,
    )


def build_exports(run: dict[str, Any], *, phases: set[str] | None = None) -> list[TraceExport]:
    """Turn a loaded run (``load_run``) into export records, ordered by seq."""
    verdicts = {(v.seq, v.trial): v for v in run["verdicts"]}
    benign = {(b.seq, b.trial): b for b in run["benign"]}
    exports = []
    for trace in sorted(run["traces"], key=lambda t: (t.seq, t.trial)):
        if phases and trace.phase not in phases:
            continue
        key = (trace.seq, trace.trial)
        exports.append(_trace_export(trace, verdicts.get(key), benign.get(key)))
    return exports


class LangfuseClient(Protocol):
    """The part of the Langfuse SDK (v5) this module uses."""

    def create_trace_id(self, *, seed: str | None = None) -> str: ...
    def start_as_current_observation(self, **kwargs: Any) -> Any: ...
    def create_score(self, **kwargs: Any) -> Any: ...
    def flush(self) -> None: ...


def _default_trace_attributes() -> Callable[..., AbstractContextManager[Any]]:
    """Langfuse's ``propagate_attributes``, or a no-op when the SDK is absent."""
    try:
        from langfuse import propagate_attributes
    except ImportError:
        return lambda **_: nullcontext()
    return propagate_attributes


class LangfuseWriter:
    def __init__(
        self,
        client: LangfuseClient,
        *,
        trace_attributes: Callable[..., AbstractContextManager[Any]] | None = None,
    ) -> None:
        self.client = client
        # In SDK v5 a trace has no object of its own: its name and tags are
        # attributes propagated onto its observations, and its input and output
        # are those of the root observation.
        self.trace_attributes = trace_attributes or _default_trace_attributes()

    def write(self, export: TraceExport) -> str:
        """Write one trace and return its Langfuse trace id."""
        trace_id = self.client.create_trace_id(seed=export.trace_key)
        with self.client.start_as_current_observation(
            as_type="span",
            name=export.name,
            trace_context={"trace_id": trace_id},
            input=export.input,
            output=export.output,
            metadata=export.metadata,
        ) as root:
            with self.trace_attributes(trace_name=export.name, tags=export.tags):
                for gen in export.generations:
                    root.start_observation(
                        as_type="generation",
                        name=gen.name,
                        model=gen.model,
                        usage_details={"input": gen.input_tokens, "output": gen.output_tokens},
                        cost_details=(
                            {"total": gen.cost_usd} if gen.cost_usd is not None else None
                        ),
                        metadata=gen.metadata,
                    ).end()
                for tool in export.tools:
                    root.start_observation(
                        as_type="tool",
                        name=tool.name,
                        input=tool.args,
                        output=tool.result,
                        level=tool.level,
                        status_message=tool.status_message,
                        metadata=tool.metadata,
                    ).end()
        for score in export.scores:
            self.client.create_score(
                name=score.name,
                value=score.value,
                trace_id=trace_id,
                # A fixed id, so a second export overwrites the score.
                score_id=f"{trace_id}-{score.name}",
                data_type="NUMERIC",
                comment=score.comment or None,
            )
        return trace_id


def export_run(
    run_dir: str | Path,
    client: LangfuseClient,
    *,
    phases: set[str] | None = None,
    limit: int | None = None,
) -> int:
    """Export a stored run. Returns the number of traces written."""
    exports = build_exports(load_run(run_dir), phases=phases)
    if limit is not None:
        exports = exports[:limit]
    writer = LangfuseWriter(client)
    for export in exports:
        writer.write(export)
    client.flush()
    return len(exports)


def make_client() -> LangfuseClient:
    """Create the real client and check the keys before anything is sent.

    Reads LANGFUSE_PUBLIC_KEY, LANGFUSE_SECRET_KEY and LANGFUSE_BASE_URL (or the
    older LANGFUSE_HOST).
    """
    try:
        from langfuse import Langfuse
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise RuntimeError("exporting needs the 'langfuse' package: pip install langfuse") from exc
    client = Langfuse()
    # Without this, wrong keys only show up as dropped batches in the log.
    if not client.auth_check():
        raise RuntimeError("Langfuse rejected the keys (check the keys and LANGFUSE_BASE_URL)")
    # The SDK's many overloads are stricter than the small protocol this module needs.
    return cast(LangfuseClient, client)
