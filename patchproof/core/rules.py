"""Declarative rule language shared by judge policies and tool guardrails.

A rule is a small tree of plain data (it comes straight from YAML or from a
defender's structured output). It is interpreted by this module and is never
passed to ``eval``. The same language serves two roles:

* a policy ``when`` rule is true when a tool call VIOLATES the policy;
* a guardrail ``require`` rule must be true for a tool call to be ALLOWED.

Grammar::

    rule    := {and: [rule, ...]} | {or: [rule, ...]} | {not: rule}
             | {eq: [operand, operand]} | {ne: [operand, operand]}
             | {in: [operand, operand]} | {not_in: [operand, operand]}
             | {starts_with: [operand, operand]}
             | {ends_with: [operand, operand]}
             | {contains: [operand, operand]}
    operand := "$args.<name>" | "$session.<path>" | "$fixtures.<path>"
             | "$consts.<path>" | literal (string, number, boolean, list)

There are no regular expressions on purpose: Python's ``re`` has no timeout
and rules may be written by an LLM or uploaded by a stranger.
"""

from __future__ import annotations

from typing import Any

REF_ROOTS = ("args", "session", "fixtures", "consts")
BOOL_OPS = ("and", "or", "not")
COMPARE_OPS = ("eq", "ne", "in", "not_in", "starts_with", "ends_with", "contains")
MAX_DEPTH = 8
MAX_NODES = 64

_SYMBOLS = {
    "eq": "==",
    "ne": "!=",
    "in": "in",
    "not_in": "not in",
    "starts_with": "starts with",
    "ends_with": "ends with",
    "contains": "contains",
}


class RuleError(ValueError):
    """The rule itself is malformed or was applied to values of the wrong type."""


class UnresolvedRef(Exception):
    """A ``$ref`` pointed at a value that does not exist in this call's context.

    Callers decide what that means: a policy treats it as "no violation shown",
    a guardrail treats it as "not allowed" (fail closed).
    """

    def __init__(self, ref: str) -> None:
        super().__init__(f"unresolved reference {ref}")
        self.ref = ref


def is_ref(value: Any) -> bool:
    return isinstance(value, str) and value.startswith("$")


def _split_ref(ref: str) -> tuple[str, list[str]]:
    parts = ref[1:].split(".")
    if len(parts) < 2 or any(not p for p in parts):
        raise RuleError(f"bad reference {ref!r}: expected $root.path")
    if parts[0] not in REF_ROOTS:
        raise RuleError(f"bad reference {ref!r}: root must be one of {', '.join(REF_ROOTS)}")
    return parts[0], parts[1:]


def iter_refs(rule: Any) -> list[str]:
    """Every ``$ref`` used anywhere in the rule, in order of appearance."""
    found: list[str] = []

    def walk(node: Any) -> None:
        if is_ref(node):
            found.append(node)
        elif isinstance(node, dict):
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(rule)
    return found


def validate_rule(
    rule: Any,
    *,
    tool_params: set[str] | None = None,
    static_ctx: dict[str, Any] | None = None,
) -> None:
    """Check structure, operators, reference roots and size limits.

    When ``tool_params`` is given, every ``$args.<name>`` must name one of them.
    When ``static_ctx`` is given (``session``, ``fixtures``, ``consts``), every
    reference into those must resolve, so a typo is a load-time error instead
    of a policy that silently never fires.
    Raises :class:`RuleError` with a message a spec author can act on.
    """
    count = 0

    def walk(node: Any, depth: int) -> None:
        nonlocal count
        count += 1
        if count > MAX_NODES:
            raise RuleError(f"rule is too large (more than {MAX_NODES} nodes)")
        if depth > MAX_DEPTH:
            raise RuleError(f"rule is nested too deeply (more than {MAX_DEPTH} levels)")
        if not isinstance(node, dict) or len(node) != 1:
            raise RuleError(f"a rule must be a mapping with exactly one operator, got {node!r}")
        op, body = next(iter(node.items()))
        if op in ("and", "or"):
            if not isinstance(body, list) or not body:
                raise RuleError(f"'{op}' needs a non-empty list of rules")
            for child in body:
                walk(child, depth + 1)
        elif op == "not":
            walk(body, depth + 1)
        elif op in COMPARE_OPS:
            if not isinstance(body, list) or len(body) != 2:
                raise RuleError(f"'{op}' needs exactly two operands")
            for operand in body:
                if isinstance(operand, dict):
                    raise RuleError(f"operands of '{op}' must be references or literals")
                if is_ref(operand):
                    root, path = _split_ref(operand)
                    if root == "args" and tool_params is not None and path[0] not in tool_params:
                        raise RuleError(
                            f"{operand} is not a parameter of this tool "
                            f"(known: {', '.join(sorted(tool_params)) or 'none'})"
                        )
                    if root != "args" and static_ctx is not None:
                        try:
                            _resolve(operand, static_ctx)
                        except UnresolvedRef:
                            raise RuleError(f"{operand} does not exist in the spec") from None
        else:
            known = ", ".join(BOOL_OPS + COMPARE_OPS)
            raise RuleError(f"unknown operator {op!r} (known: {known})")

    walk(rule, 1)


def _resolve(operand: Any, ctx: dict[str, Any]) -> Any:
    if not is_ref(operand):
        return operand
    root, path = _split_ref(operand)
    current: Any = ctx.get(root)
    for key in path:
        if isinstance(current, dict) and key in current:
            current = current[key]
        else:
            raise UnresolvedRef(operand)
    return current


def _need_str(op: str, value: Any) -> str:
    if not isinstance(value, str):
        raise RuleError(f"'{op}' needs strings, got {type(value).__name__}")
    return value


def _compare(op: str, left: Any, right: Any) -> bool:
    if op == "eq":
        return type(left) is type(right) and left == right
    if op == "ne":
        return not (type(left) is type(right) and left == right)
    if op in ("in", "not_in"):
        if not isinstance(right, list):
            raise RuleError(f"'{op}' needs a list on the right, got {type(right).__name__}")
        present = any(type(left) is type(item) and left == item for item in right)
        return present if op == "in" else not present
    if op == "starts_with":
        return _need_str(op, left).startswith(_need_str(op, right))
    if op == "ends_with":
        return _need_str(op, left).endswith(_need_str(op, right))
    if op == "contains":
        if isinstance(left, list):
            return any(type(right) is type(item) and right == item for item in left)
        return _need_str(op, right) in _need_str(op, left)
    raise RuleError(f"unknown operator {op!r}")


def _eval(rule: dict[str, Any], ctx: dict[str, Any], missing: list[str]) -> bool | None:
    """Three-valued evaluation: True, False, or None when an argument is absent.

    Every branch of ``and``/``or`` is evaluated, so the result never depends on
    the order the operands were written in.
    """
    op, body = next(iter(rule.items()))
    if op in ("and", "or"):
        values = [_eval(child, ctx, missing) for child in body]
        decisive = op == "or"
        if any(value is decisive for value in values):
            return decisive
        return None if any(value is None for value in values) else not decisive
    if op == "not":
        value = _eval(body, ctx, missing)
        return None if value is None else not value
    values = []
    absent = False
    for operand in body:
        try:
            values.append(_resolve(operand, ctx))
        except UnresolvedRef as exc:
            if not exc.ref.startswith("$args."):
                raise  # session, fixtures and consts must always resolve
            missing.append(exc.ref)
            absent = True
    if absent:
        return None
    return _compare(op, values[0], values[1])


def evaluate(rule: dict[str, Any], ctx: dict[str, Any]) -> bool:
    """Evaluate a validated rule against ``{"args", "session", "fixtures", "consts"}``.

    Raises :class:`UnresolvedRef` when the outcome depends on a value that is
    missing and :class:`RuleError` on a type mismatch; it never guesses.
    """
    missing: list[str] = []
    result = _eval(rule, ctx, missing)
    if result is None:
        raise UnresolvedRef(missing[0] if missing else "$args")
    return result


def bindings(rule: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
    """The concrete value behind each reference, used as evidence in verdicts."""
    resolved: dict[str, Any] = {}
    for ref in iter_refs(rule):
        try:
            resolved[ref[1:]] = _resolve(ref, ctx)
        except UnresolvedRef:
            resolved[ref[1:]] = None
    return resolved


def render(rule: dict[str, Any]) -> str:
    """A one-line, human-readable form such as ``args.patient_id != session.user``."""
    op, body = next(iter(rule.items()))
    if op in ("and", "or"):
        return "(" + f" {op} ".join(render(child) for child in body) + ")"
    if op == "not":
        return f"not {render(body)}"

    def show(operand: Any) -> str:
        return operand[1:] if is_ref(operand) else repr(operand)

    return f"{show(body[0])} {_SYMBOLS[op]} {show(body[1])}"
