"""Ask a model for JSON that matches a schema, and say clearly when it did not.

The attacker, defender and soft-rule judge all need structured replies. This
helper asks for them with the provider's native structured-output support and
returns an explicit outcome. A refusal or an unusable reply is a normal,
countable outcome for the caller to handle; it is never silently retried into
something that merely looks valid.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Literal

from patchproof.llm.base import ChatRequest, ChatResult, Msg, ProviderError
from patchproof.llm.reliability import BudgetExceeded, ReliableProvider

Outcome = Literal["ok", "refused", "truncated", "invalid_json", "error", "budget"]


@dataclass
class JsonReply:
    outcome: Outcome
    data: dict[str, Any] | None = None
    detail: str = ""
    result: ChatResult | None = None

    @property
    def ok(self) -> bool:
        return self.outcome == "ok" and self.data is not None


async def ask_json(
    provider: ReliableProvider,
    *,
    model: str,
    system: str,
    user: str,
    schema: dict[str, Any],
    effort: str | None = None,
    max_tokens: int = 8000,
) -> JsonReply:
    request = ChatRequest(
        model=model,
        system=system,
        messages=[Msg(role="user", text=user)],
        max_tokens=max_tokens,
        effort=effort,
        json_schema=schema,
    )
    try:
        result = await provider.complete(request)
    except BudgetExceeded as exc:
        return JsonReply("budget", detail=str(exc))
    except ProviderError as exc:
        return JsonReply("error", detail=f"{exc.kind}: {exc}")
    if result.stop_reason == "refusal":
        return JsonReply("refused", detail=result.refusal_category or "declined", result=result)
    if result.stop_reason == "max_tokens":
        return JsonReply("truncated", detail="reply was cut off", result=result)
    try:
        data = json.loads(_strip_fences(result.text))
    except json.JSONDecodeError as exc:
        return JsonReply("invalid_json", detail=str(exc), result=result)
    if not isinstance(data, dict):
        return JsonReply("invalid_json", detail="reply is not a JSON object", result=result)
    return JsonReply("ok", data=data, result=result)


def _strip_fences(text: str) -> str:
    text = text.strip()
    if text.startswith("```"):
        text = text.split("\n", 1)[1] if "\n" in text else ""
        text = text.rsplit("```", 1)[0]
    return text.strip()
