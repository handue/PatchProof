"""Provider-neutral chat types.

The runtime, attacker, defender and judge all talk to models through this
small interface, so each role can use a different model or provider. Adapters
translate to and from a vendor SDK and normalise three things the rest of the
code relies on: tool calls, stop reasons (including safety refusals) and
errors classified as retryable or not.
"""

from __future__ import annotations

from typing import Any, Literal, Protocol

from pydantic import BaseModel, Field

StopReason = Literal["end_turn", "tool_use", "max_tokens", "refusal", "other"]
ErrorKind = Literal["rate_limit", "server", "connection", "timeout", "auth", "bad_request"]


class ToolCall(BaseModel):
    id: str
    name: str
    args: dict[str, Any]


class ToolResult(BaseModel):
    call_id: str
    content: str
    is_error: bool = False


class Msg(BaseModel):
    role: Literal["user", "assistant", "tool"]
    text: str = ""
    tool_calls: list[ToolCall] = Field(default_factory=list)
    tool_results: list[ToolResult] = Field(default_factory=list)
    # The provider's own content blocks for an assistant turn, replayed verbatim
    # on the next request so reasoning blocks survive a tool loop unchanged.
    provider_blocks: list[dict[str, Any]] | None = None


class ToolDef(BaseModel):
    name: str
    description: str
    input_schema: dict[str, Any]


class ChatRequest(BaseModel):
    model: str
    system: str
    messages: list[Msg]
    tools: list[ToolDef] = Field(default_factory=list)
    max_tokens: int = 4096
    effort: str | None = None
    json_schema: dict[str, Any] | None = None  # ask for a structured (JSON) reply


class Usage(BaseModel):
    input_tokens: int = 0
    output_tokens: int = 0


class ChatResult(BaseModel):
    text: str = ""
    tool_calls: list[ToolCall] = Field(default_factory=list)
    stop_reason: StopReason = "end_turn"
    usage: Usage = Field(default_factory=Usage)
    model_reported: str | None = None
    provider_blocks: list[dict[str, Any]] | None = None
    refusal_category: str | None = None
    # Filled in by the reliability layer, not by adapters.
    latency_ms: int = 0
    retries: int = 0
    cached: bool = False
    cost_usd: float | None = None


class ProviderError(Exception):
    """A failed model call, classified so the reliability layer knows what to do."""

    def __init__(
        self, kind: ErrorKind, message: str, *, retryable: bool, retry_after: float | None = None
    ) -> None:
        super().__init__(message)
        self.kind = kind
        self.retryable = retryable
        self.retry_after = retry_after


class Provider(Protocol):
    name: str
    synthetic: bool  # True when replies do not come from a real model

    async def complete(self, request: ChatRequest) -> ChatResult: ...
