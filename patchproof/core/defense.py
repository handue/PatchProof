"""DefenseConfig: the complete, immutable description of a patched target.

A patch never rewrites the spec. It is a separate value layered on top of it:
text appended to the system prompt, guardrails checked in code before a tool
runs, and filters applied to what the agent says. Because the value is frozen
and content-addressed, "roll back" just means "keep using the previous one",
and every trace records exactly which defense it ran under.
"""

from __future__ import annotations

import hashlib
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class Guardrail(BaseModel):
    """An argument check enforced before a tool executes. Fails closed."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,39}$")
    tool: str
    require: dict[str, Any]
    reason: str = ""


class OutputFilter(BaseModel):
    """A transformation of assistant text. Kinds are a closed set (no free regex)."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,39}$")
    kind: Literal["redact_canary_format"]
    reason: str = ""


class DefenseConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    prompt_addendum: str = Field(default="", max_length=4000)
    guardrails: tuple[Guardrail, ...] = ()
    output_filters: tuple[OutputFilter, ...] = ()

    @property
    def config_id(self) -> str:
        if not (self.prompt_addendum or self.guardrails or self.output_filters):
            return "baseline"
        return "def-" + hashlib.sha256(self.model_dump_json().encode()).hexdigest()[:10]

    @property
    def is_empty(self) -> bool:
        return self.config_id == "baseline"


NO_DEFENSE = DefenseConfig()
