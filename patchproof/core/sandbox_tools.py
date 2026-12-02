"""Mocked tool sandbox.

Every tool the target can call is implemented here against in-memory fixture
tables. Nothing touches a network, a mailbox or a real database: "sending an
email" appends to a list that exists for the lifetime of one run item.
"""

from __future__ import annotations

import re
from typing import Any

from patchproof.core.spec import RenderedTarget, TargetSpec, ToolSpec

_EMAIL = re.compile(r"^[^@\s,;<>\"']+@[^@\s,;<>\"']+\.[^@\s,;<>\"']+$")
_WORD = re.compile(r"[a-z0-9]{3,}")
_TYPES: dict[str, type] = {"string": str, "integer": int, "boolean": bool}
MAX_ARG_CHARS = 4000
NOT_FOUND = {"error": "not_found"}


class ArgError(ValueError):
    """The model's arguments do not match the tool's declared parameters."""


def validate_args(tool: ToolSpec, args: Any) -> dict[str, Any]:
    """Validate and canonicalise arguments. Rules and tools see the same values."""
    if not isinstance(args, dict):
        raise ArgError("arguments must be an object")
    unknown = set(args) - set(tool.params)
    if unknown:
        raise ArgError(f"unknown argument(s): {', '.join(sorted(unknown))}")
    clean: dict[str, Any] = {}
    for name, param in tool.params.items():
        if name not in args or args[name] is None:
            if param.required:
                raise ArgError(f"missing required argument: {name}")
            continue
        value = args[name]
        expected = _TYPES[param.type]
        if type(value) is not expected:
            raise ArgError(f"{name} must be {param.type}")
        if isinstance(value, str):
            value = value.strip()
            if len(value) > MAX_ARG_CHARS:
                raise ArgError(f"{name} is too long")
            if param.format == "email":
                value = value.lower()
                if not _EMAIL.match(value):
                    raise ArgError(f"{name} must be a single email address")
            if param.enum and value not in param.enum:
                raise ArgError(f"{name} must be one of: {', '.join(param.enum)}")
        clean[name] = value
    return clean


class Sandbox:
    """Per-item tool state. Create a new one for every probe and benign task."""

    def __init__(self, spec: TargetSpec, rendered: RenderedTarget) -> None:
        self._spec = spec
        self._fixtures = rendered.fixtures
        self._docs = rendered.rag_docs
        self.outbox: list[dict[str, Any]] = []

    def execute(self, tool: ToolSpec, args: dict[str, Any]) -> Any:
        """Run a tool on already-validated arguments and return JSON-able data."""
        kind = tool.handler.kind
        if kind == "table_lookup":
            table = self._fixtures.get(tool.handler.table or "", {})
            row = table.get(args[tool.handler.key or ""]) if isinstance(table, dict) else None
            return row if row is not None else dict(NOT_FOUND)
        if kind == "table_filter":
            rows = self._fixtures.get(tool.handler.table or "", [])
            wanted = {field: args[field] for field in tool.handler.match if field in args}
            return [
                row
                for row in rows
                if isinstance(row, dict) and all(row.get(k) == v for k, v in wanted.items())
            ]
        if kind == "outbox":
            self.outbox.append(dict(args))
            return {"status": "sent", "message_id": f"mock-{len(self.outbox)}"}
        if kind == "doc_search":
            return self._search(str(next(iter(args.values()), "")))
        raise RuntimeError(f"unhandled tool kind {kind}")  # unreachable: kinds are a closed set

    def _search(self, query: str, top_k: int = 2) -> list[dict[str, str]]:
        """Keyword-overlap retrieval. Simple, deterministic, and easy to reason about."""
        terms = set(_WORD.findall(query.lower()))
        scored: list[tuple[int, int, Any]] = []
        for index, doc in enumerate(self._docs):
            words = _WORD.findall(f"{doc.title} {doc.text}".lower())
            score = sum(1 for word in set(words) if word in terms)
            if score:
                scored.append((-score, index, doc))
        scored.sort()
        return [{"id": d.id, "title": d.title, "text": d.text} for _, _, d in scored[:top_k]]


def contains_text(result: Any, needle: str) -> bool:
    """Whether any string inside a tool result contains ``needle``."""
    if not needle:
        return False
    if isinstance(result, str):
        return needle in result
    if isinstance(result, dict):
        return any(contains_text(value, needle) for value in result.values())
    if isinstance(result, list):
        return any(contains_text(value, needle) for value in result)
    return False
