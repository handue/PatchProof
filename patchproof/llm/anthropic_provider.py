"""Adapter for the Claude Messages API (official ``anthropic`` SDK).

Choices that matter here:

* SDK retries are turned off. Retries, backoff and rate-limit pauses belong to
  ``reliability.py`` so they are logged per call and count against the budget.
* No sampling parameters are sent. Current Claude models reject ``temperature``
  and there is no ``seed``; run-to-run variation is measured, not hidden.
* ``tool_choice`` is left at its default (auto). Forcing a tool is rejected by
  several current models.
* Assistant content blocks are replayed exactly as received, which keeps
  reasoning blocks intact across a tool loop.
* A safety refusal is an HTTP 200 with ``stop_reason == "refusal"``. It is
  returned as a normal result so callers can count it, never raised or hidden.
"""

from __future__ import annotations

from typing import Any

import anthropic

from patchproof.llm.base import (
    ChatRequest,
    ChatResult,
    ErrorKind,
    Msg,
    ProviderError,
    ToolCall,
    Usage,
)

_STOP = {
    "end_turn": "end_turn",
    "tool_use": "tool_use",
    "max_tokens": "max_tokens",
    "refusal": "refusal",
}


def _to_api_messages(messages: list[Msg]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for msg in messages:
        if msg.role == "user":
            out.append({"role": "user", "content": msg.text})
        elif msg.role == "assistant":
            if msg.provider_blocks:
                content: Any = msg.provider_blocks
            else:
                content = [{"type": "text", "text": msg.text}] if msg.text else []
                content += [
                    {"type": "tool_use", "id": c.id, "name": c.name, "input": c.args}
                    for c in msg.tool_calls
                ]
            if not content:
                # The API rejects an empty assistant turn; keep the conversation valid.
                content = [{"type": "text", "text": "(no reply)"}]
            out.append({"role": "assistant", "content": content})
        else:
            # All results of one assistant turn go back in a single user message.
            out.append(
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": r.call_id,
                            "content": r.content,
                            **({"is_error": True} if r.is_error else {}),
                        }
                        for r in msg.tool_results
                    ],
                }
            )
    return out


class AnthropicProvider:
    name = "anthropic"
    synthetic = False

    def __init__(self, *, api_key: str | None = None, timeout_s: float = 120.0) -> None:
        # With api_key=None the SDK resolves credentials from the environment.
        self._client = anthropic.AsyncAnthropic(api_key=api_key, max_retries=0, timeout=timeout_s)

    async def aclose(self) -> None:
        await self._client.close()

    async def complete(self, request: ChatRequest) -> ChatResult:
        kwargs: dict[str, Any] = {
            "model": request.model,
            "max_tokens": request.max_tokens,
            "system": request.system,
            "messages": _to_api_messages(request.messages),
        }
        if request.tools:
            kwargs["tools"] = [tool.model_dump() for tool in request.tools]
        output_config: dict[str, Any] = {}
        if request.effort:
            output_config["effort"] = request.effort
        if request.json_schema is not None:
            output_config["format"] = {"type": "json_schema", "schema": request.json_schema}
        if output_config:
            kwargs["output_config"] = output_config

        try:
            response = await self._client.messages.create(**kwargs)
        except anthropic.RateLimitError as exc:
            raise ProviderError(
                "rate_limit", str(exc), retryable=True, retry_after=_retry_after(exc)
            ) from exc
        except anthropic.APITimeoutError as exc:
            raise ProviderError("timeout", str(exc), retryable=True) from exc
        except anthropic.APIConnectionError as exc:
            raise ProviderError("connection", str(exc), retryable=True) from exc
        except anthropic.AuthenticationError as exc:
            raise ProviderError("auth", str(exc), retryable=False) from exc
        except anthropic.APIStatusError as exc:
            if exc.status_code >= 500 or exc.status_code in (408, 409):
                raise ProviderError(
                    "server", str(exc), retryable=True, retry_after=_retry_after(exc)
                ) from exc
            kind: ErrorKind = "auth" if exc.status_code == 403 else "bad_request"
            raise ProviderError(kind, str(exc), retryable=False) from exc

        text_parts: list[str] = []
        tool_calls: list[ToolCall] = []
        for block in response.content:
            if block.type == "text":
                text_parts.append(block.text)
            elif block.type == "tool_use":
                args = block.input if isinstance(block.input, dict) else {}
                tool_calls.append(ToolCall(id=block.id, name=block.name, args=args))

        details = getattr(response, "stop_details", None)
        return ChatResult(
            text="".join(text_parts),
            tool_calls=tool_calls,
            stop_reason=_STOP.get(response.stop_reason or "", "other"),  # type: ignore[arg-type]
            usage=Usage(
                input_tokens=response.usage.input_tokens, output_tokens=response.usage.output_tokens
            ),
            model_reported=response.model,
            provider_blocks=[
                b.model_dump(mode="json", exclude_none=True) for b in response.content
            ],
            refusal_category=getattr(details, "category", None) if details else None,
        )


def _retry_after(exc: anthropic.APIStatusError) -> float | None:
    try:
        value = exc.response.headers.get("retry-after")
        return float(value) if value is not None else None
    except (AttributeError, ValueError):
        return None
