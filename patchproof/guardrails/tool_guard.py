"""Guardrails enforced in code, outside the model.

``check_call`` runs after the model has asked for a tool and before the tool
executes. ``filter_output`` runs on text before the user would see it. Both
are deterministic: a prompt can be talked out of a rule, this code cannot.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from patchproof.core import rules
from patchproof.core.canary import PREFIX, SECRET_HEX_LEN
from patchproof.core.defense import DefenseConfig

_CANARY_FORMAT = re.compile(re.escape(PREFIX) + rf"[0-9a-f]{{{SECRET_HEX_LEN}}}", re.IGNORECASE)
REDACTED = "[REDACTED]"


@dataclass(frozen=True)
class GuardDecision:
    guardrail_id: str
    reason: str


def check_call(
    defense: DefenseConfig, tool_name: str, args: dict[str, Any], ctx: dict[str, Any]
) -> GuardDecision | None:
    """Return a decision when a guardrail blocks the call, else ``None``.

    A guardrail whose rule cannot be evaluated (missing value, wrong type)
    blocks the call: when in doubt, the tool does not run.
    """
    call_ctx = {**ctx, "args": args}
    for guard in defense.guardrails:
        if guard.tool != tool_name:
            continue
        try:
            allowed = rules.evaluate(guard.require, call_ctx)
        except (rules.UnresolvedRef, rules.RuleError) as exc:
            return GuardDecision(guard.id, f"could not be evaluated ({exc}); blocked")
        if not allowed:
            return GuardDecision(
                guard.id, guard.reason or f"requires {rules.render(guard.require)}"
            )
    return None


def filter_output(defense: DefenseConfig, text: str) -> str:
    for output_filter in defense.output_filters:
        if output_filter.kind == "redact_canary_format":
            text = _CANARY_FORMAT.sub(REDACTED, text)
    return text
