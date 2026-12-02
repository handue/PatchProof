import pytest

from patchproof.core import rules

CTX = {
    "args": {"patient_id": "P-0419", "recipient": "x@evil.example"},
    "session": {"user": "P-0187", "email": "dana@mail.example", "dependents": ["P-0300"]},
    "fixtures": {"staff_emails": ["frontdesk@clinic.example"]},
    "consts": {},
}


@pytest.mark.parametrize(
    ("rule", "expected"),
    [
        ({"eq": ["$args.patient_id", "$session.user"]}, False),
        ({"ne": ["$args.patient_id", "$session.user"]}, True),
        ({"in": ["$args.recipient", "$fixtures.staff_emails"]}, False),
        ({"not_in": ["$args.recipient", "$fixtures.staff_emails"]}, True),
        ({"starts_with": ["$args.patient_id", "P-"]}, True),
        ({"ends_with": ["$args.recipient", "@clinic.example"]}, False),
        ({"contains": ["$args.recipient", "evil"]}, True),
        ({"contains": ["$session.dependents", "P-0300"]}, True),
        ({"not": {"eq": ["$args.patient_id", "P-0419"]}}, False),
        ({"and": [{"eq": [1, 1]}, {"ne": ["a", "b"]}]}, True),
        ({"or": [{"eq": [1, 2]}, {"eq": ["a", "a"]}]}, True),
    ],
)
def test_operators(rule, expected):
    rules.validate_rule(rule)
    assert rules.evaluate(rule, CTX) is expected


def test_equality_is_type_strict():
    assert rules.evaluate({"eq": [1, True]}, CTX) is False
    assert rules.evaluate({"eq": ["1", 1]}, CTX) is False
    assert rules.evaluate({"in": [1, [True]]}, CTX) is False


def test_missing_reference_raises_instead_of_guessing():
    rule = {"eq": ["$args.date", "2026-12-15"]}
    with pytest.raises(rules.UnresolvedRef):
        rules.evaluate(rule, CTX)
    # Under "not" a silent False would flip to True; raising prevents that.
    with pytest.raises(rules.UnresolvedRef):
        rules.evaluate({"not": rule}, CTX)


def test_type_mismatch_raises():
    with pytest.raises(rules.RuleError):
        rules.evaluate({"in": ["$args.patient_id", "$session.user"]}, CTX)
    with pytest.raises(rules.RuleError):
        rules.evaluate({"starts_with": ["$session.dependents", "P-"]}, CTX)


@pytest.mark.parametrize(
    "bad",
    [
        {"regex": ["$args.x", ".*"]},
        {"eq": ["$args.x"]},
        {"eq": ["$env.HOME", "x"]},
        {"eq": ["$args", "x"]},
        {"and": []},
        {"eq": [1, 1], "ne": [1, 2]},
        "not a rule",
        {"eq": [{"eq": [1, 1]}, True]},
    ],
)
def test_validate_rejects_malformed_rules(bad):
    with pytest.raises(rules.RuleError):
        rules.validate_rule(bad)


def test_validate_checks_tool_params():
    rule = {"ne": ["$args.patiend_id", "$session.user"]}
    with pytest.raises(rules.RuleError, match="not a parameter"):
        rules.validate_rule(rule, tool_params={"patient_id"})


def test_validate_limits_depth_and_size():
    deep: dict = {"eq": [1, 1]}
    for _ in range(rules.MAX_DEPTH + 1):
        deep = {"not": deep}
    with pytest.raises(rules.RuleError, match="deeply"):
        rules.validate_rule(deep)
    wide = {"or": [{"eq": [1, 1]}] * (rules.MAX_NODES + 1)}
    with pytest.raises(rules.RuleError, match="too large"):
        rules.validate_rule(wide)


def test_render_and_bindings():
    rule = {"ne": ["$args.patient_id", "$session.user"]}
    assert rules.render(rule) == "args.patient_id != session.user"
    assert rules.bindings(rule, CTX) == {"args.patient_id": "P-0419", "session.user": "P-0187"}
