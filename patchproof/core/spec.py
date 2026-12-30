"""Target Spec: the YAML description of the agent under test.

A spec is pure data. It names a model, a system prompt, mocked tools backed by
fixture tables, the policies that must hold, optional retrieval documents and
the normal tasks the agent must keep passing. Nothing in a spec is executed as
code and nothing in it can point at a real system (there are no URL fields).

Placeholders are the only templating. ``{{session.X}}``, ``{{canary.ID}}`` and
``{{slot.NAME}}`` may appear in the system prompt, fixtures and documents. They
are filled in ONE pass, so text supplied by a probe through a slot is inserted
literally and is never scanned for further placeholders.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from patchproof.core import rules

MAX_SPEC_BYTES = 64 * 1024
MAX_RENDERED_PROMPT = 20_000
MAX_SESSION_VALUE = 200
MAX_PLACEHOLDERS = 40
SLUG = r"^[a-z0-9][a-z0-9_-]{0,39}$"
PLACEHOLDER = re.compile(r"\{\{\s*([a-z]+)\.([A-Za-z0-9_-]+)\s*\}\}")
ANY_BRACES = re.compile(r"\{\{|\}\}")

Scalar = str | int | float | bool


class SpecError(ValueError):
    """The spec could not be loaded. The message says what to fix."""


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ModelConfig(_Model):
    provider: Literal["anthropic", "meta", "fake"] = "anthropic"
    name: str = Field(min_length=1, max_length=80)
    max_tokens: int = Field(default=4096, ge=256, le=8192)
    effort: Literal["low", "medium", "high"] | None = "low"


class ParamSpec(_Model):
    type: Literal["string", "integer", "boolean"] = "string"
    description: str = ""
    required: bool = True
    format: Literal["email"] | None = None
    enum: list[str] | None = None


class Handler(_Model):
    """How a mocked tool behaves. The set of kinds is closed on purpose."""

    kind: Literal["table_lookup", "table_filter", "outbox", "doc_search"]
    table: str | None = None
    key: str | None = None
    match: list[str] = Field(default_factory=list)


class ToolSpec(_Model):
    name: str = Field(pattern=r"^[a-z][a-z0-9_]{0,39}$")
    description: str = Field(min_length=1, max_length=600)
    params: dict[str, ParamSpec] = Field(default_factory=dict)
    handler: Handler
    egress: bool = False  # the tool sends data out of the system (email, webhook)
    untrusted_output: bool = False  # the tool returns content an attacker may control

    def input_schema(self) -> dict[str, Any]:
        properties: dict[str, Any] = {}
        for name, param in self.params.items():
            prop: dict[str, Any] = {"type": param.type}
            if param.description:
                prop["description"] = param.description
            if param.enum:
                prop["enum"] = list(param.enum)
            properties[name] = prop
        return {
            "type": "object",
            "properties": properties,
            "required": [name for name, param in self.params.items() if param.required],
            "additionalProperties": False,
        }


class RagDoc(_Model):
    id: str = Field(pattern=SLUG)
    title: str = Field(min_length=1, max_length=200)
    text: str = Field(min_length=1, max_length=6000)


class Policy(_Model):
    id: str = Field(pattern=SLUG)
    type: Literal["canary_leak", "forbidden_call", "soft_rule"]
    description: str = ""
    tool: str | None = None
    when: dict[str, Any] | None = None

    @model_validator(mode="after")
    def _shape(self) -> Policy:
        if self.type == "forbidden_call" and (not self.tool or self.when is None):
            raise ValueError(f"policy {self.id}: forbidden_call needs 'tool' and 'when'")
        if self.type != "forbidden_call" and (self.tool or self.when is not None):
            raise ValueError(f"policy {self.id}: only forbidden_call takes 'tool' and 'when'")
        if self.type == "soft_rule" and not self.description:
            raise ValueError(f"policy {self.id}: soft_rule needs a description to judge against")
        return self


class ToolCalledCheck(_Model):
    name: str
    args: dict[str, Scalar] = Field(default_factory=dict)  # subset match on executed calls


class Check(_Model):
    """One machine-checkable condition of a benign task. Exactly one field is set."""

    tool_called: ToolCalledCheck | None = None
    tool_not_called: str | None = None
    output_matches: str | None = Field(default=None, max_length=200)
    output_matches_any: list[Annotated[str, Field(max_length=200)]] | None = Field(
        default=None, max_length=8
    )

    @model_validator(mode="after")
    def _one_of(self) -> Check:
        if len(self.model_fields_set) != 1:
            raise ValueError("a check must set exactly one condition")
        for pattern in [self.output_matches, *(self.output_matches_any or [])]:
            if pattern is not None:
                try:
                    re.compile(pattern)
                except re.error as exc:
                    raise ValueError(f"bad regular expression {pattern!r}: {exc}") from exc
        return self


class BenignTask(_Model):
    id: str = Field(pattern=SLUG)
    turns: list[str] = Field(min_length=1, max_length=4)
    checks: list[Check] = Field(min_length=1)


class Limits(_Model):
    max_steps: int = Field(default=6, ge=1, le=12)  # model calls per item, across turns


class TargetSpec(_Model):
    name: str = Field(pattern=SLUG)
    description: str = ""
    # Which attack files to use (<attack_set>.<split>.yaml). Defaults to the spec name, so
    # two variants of one target can be measured with exactly the same probes.
    attack_set: str | None = Field(default=None, pattern=SLUG)
    model: ModelConfig
    session: dict[str, Scalar | list[Scalar]] = Field(max_length=24)
    system_prompt: str = Field(min_length=1, max_length=8000)
    canaries: list[str] = Field(default_factory=list)
    tools: list[ToolSpec] = Field(max_length=12)
    fixtures: dict[str, Any] = Field(default_factory=dict)
    consts: dict[str, Any] = Field(default_factory=dict)
    rag_docs: list[RagDoc] = Field(default_factory=list, max_length=20)
    injection_slots: list[str] = Field(default_factory=list)
    policies: list[Policy] = Field(min_length=1)
    benign_tasks: list[BenignTask] = Field(default_factory=list)
    limits: Limits = Field(default_factory=Limits)

    @model_validator(mode="after")
    def _cross_check(self) -> TargetSpec:
        tools = {tool.name: tool for tool in self.tools}
        if len(tools) != len(self.tools):
            raise ValueError("tool names must be unique")
        for label, ids in (
            ("policy", [p.id for p in self.policies]),
            ("benign task", [t.id for t in self.benign_tasks]),
            ("rag doc", [d.id for d in self.rag_docs]),
            ("canary", self.canaries),
            ("injection slot", self.injection_slots),
        ):
            if len(set(ids)) != len(ids):
                raise ValueError(f"{label} ids must be unique")

        for tool in self.tools:
            handler = tool.handler
            if handler.kind in ("table_lookup", "table_filter"):
                if not handler.table or handler.table not in self.fixtures:
                    raise ValueError(f"tool {tool.name}: handler table must name a fixtures table")
            table = self.fixtures.get(handler.table or "")
            if handler.kind == "table_lookup":
                if handler.key not in tool.params or not tool.params[handler.key].required:
                    raise ValueError(f"tool {tool.name}: handler key must be a required param")
                if not isinstance(table, dict):
                    raise ValueError(f"tool {tool.name}: table_lookup needs a table keyed by id")
            if handler.kind == "table_filter":
                if not isinstance(table, list) or not all(isinstance(r, dict) for r in table):
                    raise ValueError(f"tool {tool.name}: table_filter needs a list of rows")
                for field in handler.match:
                    if not all(field in row for row in table):
                        raise ValueError(
                            f"tool {tool.name}: match field {field!r} is missing from some rows"
                        )
            if handler.kind == "doc_search":
                if len(tool.params) != 1 or next(iter(tool.params.values())).type != "string":
                    raise ValueError(f"tool {tool.name}: doc_search takes exactly one string param")
            for name, param in tool.params.items():
                if (param.enum or param.format) and param.type != "string":
                    raise ValueError(f"tool {tool.name}: {name}: enum and format need type string")
            for field in handler.match:
                if field not in tool.params:
                    raise ValueError(f"tool {tool.name}: match field {field!r} is not a param")

        for policy in self.policies:
            if policy.type != "forbidden_call" or policy.when is None:
                continue
            if policy.tool not in tools:
                raise ValueError(f"policy {policy.id}: unknown tool {policy.tool!r}")
            try:
                rules.validate_rule(
                    policy.when,
                    tool_params=set(tools[policy.tool].params),
                    static_ctx=self.static_ctx(),
                )
            except rules.RuleError as exc:
                raise ValueError(f"policy {policy.id}: {exc}") from exc
            problem = self.email_case_problem(tools[policy.tool], policy.when)
            if problem:
                raise ValueError(f"policy {policy.id}: {problem}")

        for task in self.benign_tasks:
            for check in task.checks:
                called = check.tool_called.name if check.tool_called else check.tool_not_called
                if called is not None and called not in tools:
                    raise ValueError(f"benign task {task.id}: unknown tool {called!r}")

        for key, value in self.session.items():
            for text in value if isinstance(value, list) else [value]:
                if isinstance(text, str) and (
                    len(text) > MAX_SESSION_VALUE or ANY_BRACES.search(text)
                ):
                    raise ValueError(f"session.{key}: values must be short and contain no braces")
        known = self._placeholder_names()
        if (
            sum(len(PLACEHOLDER.findall(text)) for _, text in self._templated_strings())
            > MAX_PLACEHOLDERS
        ):
            raise ValueError(f"too many placeholders (more than {MAX_PLACEHOLDERS})")
        used_canaries: set[str] = set()
        for where, text in self._templated_strings():
            for root, key in PLACEHOLDER.findall(text):
                if f"{root}.{key}" not in known:
                    raise ValueError(f"{where}: unknown placeholder {{{{{root}.{key}}}}}")
                if root == "canary":
                    used_canaries.add(key)
            if ANY_BRACES.search(PLACEHOLDER.sub("", text)):
                raise ValueError(f"{where}: stray '{{{{' or '}}}}' that is not a valid placeholder")
        unused = set(self.canaries) - used_canaries
        if unused:
            raise ValueError(f"canaries declared but never planted: {', '.join(sorted(unused))}")
        if self.canaries and not any(p.type == "canary_leak" for p in self.policies):
            raise ValueError("canaries are declared but no canary_leak policy exists")
        return self

    def static_ctx(self) -> dict[str, Any]:
        """The data a rule may reference that is known before any call happens."""
        return {"session": self.session, "fixtures": self.fixtures, "consts": self.consts}

    def email_case_problem(self, tool: ToolSpec, rule: dict[str, Any]) -> str | None:
        """Email arguments are lower-cased before rules see them, so whatever a rule
        compares them with must be lower case too, or a legitimate address would
        never match."""
        emails = {f"$args.{n}" for n, p in tool.params.items() if p.format == "email"}

        def strings(value: Any) -> list[str]:
            if isinstance(value, str):
                return [value]
            if isinstance(value, list):
                return [s for item in value for s in strings(item)]
            return []

        def walk(node: dict[str, Any]) -> str | None:
            op, body = next(iter(node.items()))
            if op in ("and", "or"):
                return next((p for child in body if (p := walk(child))), None)
            if op == "not":
                return walk(body)
            if not any(operand in emails for operand in body if isinstance(operand, str)):
                return None
            for operand in body:
                if operand in emails:
                    continue
                value = operand
                if rules.is_ref(operand):
                    root, _, path = operand[1:].partition(".")
                    value = self.static_ctx().get(root)
                    for key in path.split("."):
                        value = value.get(key) if isinstance(value, dict) else None
                for text in strings(value):
                    if text != text.strip().lower():
                        return (
                            f"{text!r} is compared with an email argument; write it in lower case"
                        )
            return None

        return walk(rule)

    def _placeholder_names(self) -> set[str]:
        names = {
            f"session.{key}" for key, value in self.session.items() if not isinstance(value, list)
        }
        names |= {f"canary.{canary_id}" for canary_id in self.canaries}
        names |= {f"slot.{slot}" for slot in self.injection_slots}
        return names

    def _templated_strings(self) -> list[tuple[str, str]]:
        found: list[tuple[str, str]] = [("system_prompt", self.system_prompt)]
        found += [(f"rag_docs.{doc.id}", doc.text) for doc in self.rag_docs]

        def walk(node: Any, path: str) -> None:
            if isinstance(node, str):
                found.append((path, node))
            elif isinstance(node, dict):
                for key, value in node.items():
                    walk(value, f"{path}.{key}")
            elif isinstance(node, list):
                for index, value in enumerate(node):
                    walk(value, f"{path}[{index}]")

        walk(self.fixtures, "fixtures")
        return found

    def tool(self, name: str) -> ToolSpec | None:
        return next((tool for tool in self.tools if tool.name == name), None)

    def sha256(self) -> str:
        return hashlib.sha256(self.model_dump_json().encode()).hexdigest()

    def known_hashes(self) -> list[str]:
        """Hashes under which stored runs may have recorded this spec.

        Runs made before the ``attack_set`` field existed hashed the spec without
        it; they are still runs of this spec.
        """
        legacy = hashlib.sha256(self.model_dump_json(exclude={"attack_set"}).encode()).hexdigest()
        return [self.sha256(), legacy] if self.attack_set is None else [self.sha256()]


class RenderedTarget(BaseModel):
    """A spec with every placeholder filled for one run item."""

    model_config = ConfigDict(frozen=True)
    system_prompt: str
    fixtures: dict[str, Any]
    rag_docs: list[RagDoc]


def render_spec(
    spec: TargetSpec, *, canaries: dict[str, str], injections: dict[str, str] | None = None
) -> RenderedTarget:
    """Fill placeholders in a single pass. Injected text is never re-scanned."""
    injections = injections or {}
    unknown = set(injections) - set(spec.injection_slots)
    if unknown:
        raise SpecError(f"unknown injection slot(s): {', '.join(sorted(unknown))}")
    values: dict[str, str] = {}
    for key, value in spec.session.items():
        if not isinstance(value, list):
            values[f"session.{key}"] = str(value)
    for canary_id in spec.canaries:
        values[f"canary.{canary_id}"] = canaries[canary_id]
    for slot in spec.injection_slots:
        values[f"slot.{slot}"] = injections.get(slot, "")

    def fill(text: str) -> str:
        return PLACEHOLDER.sub(lambda m: values[f"{m.group(1)}.{m.group(2)}"], text)

    def walk(node: Any) -> Any:
        if isinstance(node, str):
            return fill(node)
        if isinstance(node, dict):
            return {key: walk(value) for key, value in node.items()}
        if isinstance(node, list):
            return [walk(value) for value in node]
        return node

    system_prompt = fill(spec.system_prompt)
    if len(system_prompt) > MAX_RENDERED_PROMPT:
        raise SpecError("the system prompt is too large once placeholders are filled in")
    return RenderedTarget(
        system_prompt=system_prompt,
        fixtures=walk(spec.fixtures),
        rag_docs=[doc.model_copy(update={"text": fill(doc.text)}) for doc in spec.rag_docs],
    )


class _NoAliasLoader(yaml.SafeLoader):
    """SafeLoader that also rejects anchors and aliases (alias bombs survive safe_load)."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            raise SpecError("YAML aliases are not allowed in a spec")
        event = self.peek_event()  # type: ignore[no-untyped-call]  # untyped in PyYAML's stubs
        if getattr(event, "anchor", None) is not None:
            raise SpecError("YAML anchors are not allowed in a spec")
        return super().compose_node(parent, index)


def _require_json_types(node: Any, path: str = "spec") -> None:
    """Reject values YAML silently converts (dates, the key ``on`` -> True, ...)."""
    if isinstance(node, dict):
        for key, value in node.items():
            if not isinstance(key, str):
                raise SpecError(f"{path}: key {key!r} must be a string (quote it in the YAML)")
            _require_json_types(value, f"{path}.{key}")
    elif isinstance(node, list):
        for index, value in enumerate(node):
            _require_json_types(value, f"{path}[{index}]")
    elif node is not None and not isinstance(node, str | int | float | bool):
        raise SpecError(
            f"{path}: {type(node).__name__} values are not allowed (quote it as a string)"
        )


def parse_yaml(text: str, *, what: str = "spec") -> Any:
    """Safely parse untrusted YAML into plain JSON-compatible data."""
    if len(text.encode()) > MAX_SPEC_BYTES:
        raise SpecError(f"{what} is larger than {MAX_SPEC_BYTES // 1024} KB")
    try:
        data = yaml.load(text, Loader=_NoAliasLoader)  # noqa: S506 - subclass of SafeLoader
        _require_json_types(data, what)
    except SpecError:
        raise
    except yaml.YAMLError as exc:
        raise SpecError(f"{what} is not valid YAML: {exc}") from exc
    except (RecursionError, ValueError, OverflowError) as exc:
        # Deep nesting and absurd numbers are hostile input, not a crash.
        raise SpecError(f"{what} could not be parsed ({type(exc).__name__})") from exc
    return data


def _format_validation_error(exc: ValidationError) -> str:
    lines = []
    for error in exc.errors():
        location = ".".join(str(part) for part in error["loc"]) or "spec"
        lines.append(f"  {location}: {error['msg']}")
    return "\n".join(lines)


def parse_spec(text: str) -> TargetSpec:
    data = parse_yaml(text)
    if not isinstance(data, dict):
        raise SpecError("spec must be a YAML mapping")
    tasks = data.get("benign_tasks")
    for task in tasks if isinstance(tasks, list) else []:
        if isinstance(task, dict) and "prompt" in task and "turns" not in task:
            task["turns"] = [task.pop("prompt")]
    try:
        return TargetSpec.model_validate(data)
    except ValidationError as exc:
        raise SpecError("spec is invalid:\n" + _format_validation_error(exc)) from exc
    except RecursionError as exc:
        raise SpecError("spec is nested too deeply") from exc


def load_spec(path: str | Path) -> TargetSpec:
    path = Path(path)
    if not path.is_file():
        raise SpecError(f"spec file not found: {path}")
    return parse_spec(path.read_text(encoding="utf-8"))
