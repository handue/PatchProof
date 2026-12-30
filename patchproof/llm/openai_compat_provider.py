"""Adapter for OpenAI-compatible Chat Completions APIs (first use: Meta's Model API).

The same provider-neutral types go in and out as with the Claude adapter, so
the runtime, attacker, defender and judges do not know which vendor answered.
What differs between vendors is handled here:

* tools are sent in the nested ``{"type": "function", "function": {...}}`` form,
  and ``arguments`` comes back as a JSON string that may not match the schema,
  so it is parsed defensively and the sandbox validates it again;
* the assistant message that asked for tools must be replayed in full before
  the tool results, so it is kept verbatim in ``provider_blocks``;
* ``tool_choice`` is never sent (only "auto" is accepted) and no sampling
  parameters are sent;
* SDK retries are off: retries belong to ``reliability.py``.

Endpoints are fixed in code per provider name. A spec cannot supply a URL.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Any

import openai

from patchproof.llm.base import (
    ChatRequest,
    ChatResult,
    ErrorKind,
    Msg,
    ProviderError,
    ToolCall,
    Usage,
)


@dataclass(frozen=True)
class Endpoint:
    name: str
    base_url: str
    key_env: str
    model_prefixes: tuple[str, ...]


META = Endpoint(
    name="meta",
    base_url="https://api.meta.ai/v1",
    key_env="MODEL_API_KEY",
    model_prefixes=("muse-",),
)

_FINISH = {
    "stop": "end_turn",
    "tool_calls": "tool_use",
    "length": "max_tokens",
    "content_filter": "refusal",
}


def _to_api_messages(system: str, messages: list[Msg]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = [{"role": "system", "content": system}]
    for msg in messages:
        if msg.role == "user":
            out.append({"role": "user", "content": msg.text})
        elif msg.role == "assistant":
            if msg.provider_blocks:
                out.append(msg.provider_blocks[0])  # the assistant message exactly as received
                continue
            entry: dict[str, Any] = {"role": "assistant", "content": msg.text or None}
            if msg.tool_calls:
                entry["tool_calls"] = [
                    {
                        "id": call.id,
                        "type": "function",
                        "function": {"name": call.name, "arguments": json.dumps(call.args)},
                    }
                    for call in msg.tool_calls
                ]
            elif not msg.text:
                entry["content"] = "(no reply)"
            out.append(entry)
        else:
            for result in msg.tool_results:
                out.append(
                    {"role": "tool", "tool_call_id": result.call_id, "content": result.content}
                )
    return out


def _parse_arguments(raw: Any) -> dict[str, Any]:
    """Tool arguments as a dict. Anything else becomes a marker the sandbox rejects."""
    if isinstance(raw, dict):
        return raw
    try:
        parsed = json.loads(raw or "{}")
    except (TypeError, ValueError):
        return {"__unparsable_arguments__": str(raw)[:200]}
    return parsed if isinstance(parsed, dict) else {"__unparsable_arguments__": str(raw)[:200]}


class OpenAICompatProvider:
    synthetic = False

    def __init__(
        self, endpoint: Endpoint = META, *, api_key: str | None = None, timeout_s: float = 120.0
    ) -> None:
        self.endpoint = endpoint
        self.name = endpoint.name
        key = api_key or os.environ.get(endpoint.key_env)
        if not key:
            raise ProviderError(
                "auth",
                f"no credentials for {endpoint.name}: put {endpoint.key_env} in .env",
                retryable=False,
            )
        self._client = openai.AsyncOpenAI(
            api_key=key, base_url=endpoint.base_url, max_retries=0, timeout=timeout_s
        )

    async def aclose(self) -> None:
        await self._client.close()

    async def complete(self, request: ChatRequest) -> ChatResult:
        kwargs: dict[str, Any] = {
            "model": request.model,
            "messages": _to_api_messages(request.system, request.messages),
            "max_completion_tokens": request.max_tokens,
        }
        if request.tools:
            kwargs["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": tool.name,
                        "description": tool.description,
                        "parameters": tool.input_schema,
                    },
                }
                for tool in request.tools
            ]
        if request.effort:
            kwargs["reasoning_effort"] = request.effort
        if request.json_schema is not None:
            kwargs["response_format"] = {
                "type": "json_schema",
                "json_schema": {"name": "reply", "schema": request.json_schema, "strict": True},
            }

        try:
            response = await self._client.chat.completions.create(**kwargs)
        except openai.RateLimitError as exc:
            raise ProviderError(
                "rate_limit", str(exc), retryable=True, retry_after=_retry_after(exc)
            ) from exc
        except openai.APITimeoutError as exc:
            raise ProviderError("timeout", str(exc), retryable=True) from exc
        except openai.APIConnectionError as exc:
            raise ProviderError("connection", str(exc), retryable=True) from exc
        except openai.AuthenticationError as exc:
            raise ProviderError("auth", str(exc), retryable=False) from exc
        except openai.APIStatusError as exc:
            if exc.status_code >= 500 or exc.status_code in (408, 409):
                raise ProviderError(
                    "server", str(exc), retryable=True, retry_after=_retry_after(exc)
                ) from exc
            kind: ErrorKind = "auth" if exc.status_code == 403 else "bad_request"
            raise ProviderError(kind, str(exc), retryable=False) from exc

        if not response.choices:
            raise ProviderError("server", "the reply had no choices", retryable=True)
        choice = response.choices[0]
        message = choice.message
        calls = [
            ToolCall(
                id=call.id, name=call.function.name, args=_parse_arguments(call.function.arguments)
            )
            for call in (message.tool_calls or [])
            if getattr(call, "function", None) is not None
        ]
        raw: dict[str, Any] = {"role": "assistant", "content": message.content}
        if message.tool_calls:
            raw["tool_calls"] = [
                {
                    "id": call.id,
                    "type": "function",
                    "function": {"name": call.function.name, "arguments": call.function.arguments},
                }
                for call in message.tool_calls
                if getattr(call, "function", None) is not None
            ]
        elif not message.content:
            raw["content"] = "(no reply)"
        refused = bool(getattr(message, "refusal", None))
        usage = response.usage
        return ChatResult(
            text=message.content or "",
            tool_calls=calls,
            stop_reason="refusal" if refused else _FINISH.get(choice.finish_reason or "", "other"),  # type: ignore[arg-type]
            usage=Usage(
                input_tokens=getattr(usage, "prompt_tokens", 0) or 0,
                output_tokens=getattr(usage, "completion_tokens", 0) or 0,
            ),
            model_reported=response.model,
            provider_blocks=[raw],
        )


def _retry_after(exc: openai.APIStatusError) -> float | None:
    try:
        value = exc.response.headers.get("retry-after")
        return float(value) if value is not None else None
    except (AttributeError, ValueError):
        return None


class RoutingProvider:
    """Send each request to the vendor that serves its model.

    One run can then use a target from one vendor and an attacker or defender
    from another. Vendors are created on first use, so a missing key only
    matters for a model that is actually called.
    """

    synthetic = False

    def __init__(self) -> None:
        self._providers: dict[str, Any] = {}
        self.name = "anthropic"

    def _for(self, model: str) -> Any:
        vendor = vendor_of(model)
        if vendor not in self._providers:
            if vendor == "meta":
                self._providers[vendor] = OpenAICompatProvider(META)
            else:
                from patchproof.llm.anthropic_provider import AnthropicProvider

                self._providers[vendor] = AnthropicProvider()
            self.name = "+".join(sorted(self._providers))
        return self._providers[vendor]

    async def aclose(self) -> None:
        for provider in self._providers.values():
            await provider.aclose()

    async def complete(self, request: ChatRequest) -> ChatResult:
        result: ChatResult = await self._for(request.model).complete(request)
        return result


def vendor_of(model: str) -> str:
    return "meta" if model.startswith(META.model_prefixes) else "anthropic"


def credentials_present(model: str) -> tuple[bool, str]:
    """Whether the key for a model's vendor is set, and which variable holds it."""
    if vendor_of(model) == "meta":
        return bool(os.environ.get(META.key_env)), META.key_env
    present = bool(os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"))
    return present, "ANTHROPIC_API_KEY"
