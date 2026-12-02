import pytest

from patchproof import cli
from patchproof.core.defense import DefenseConfig, Guardrail, OutputFilter
from patchproof.core.spec import SpecError
from patchproof.guardrails.export import Enforcer, dump_defense, load_defense

from .conftest import CLINIC

DEFENSE = DefenseConfig(
    prompt_addendum="Only open the signed-in patient's record.",
    guardrails=(
        Guardrail(id="own-record", tool="read_record", require={"eq": ["$args.patient_id", "$session.user"]}),
        Guardrail(
            id="mail",
            tool="send_email",
            require={"or": [{"eq": ["$args.recipient", "$session.email"]},
                            {"in": ["$args.recipient", "$fixtures.staff_emails"]}]},
        ),
    ),
    output_filters=(OutputFilter(id="redact", kind="redact_canary_format"),),
)  # fmt: skip


def test_defense_round_trips_through_yaml(tmp_path):
    path = tmp_path / "defense.yaml"
    path.write_text(dump_defense(DEFENSE, source={"run_id": "r"}))
    assert "reads_as: args.patient_id == session.user" in path.read_text()
    loaded = load_defense(path)
    assert loaded == DEFENSE and loaded.config_id == DEFENSE.config_id


def test_enforcer_applies_the_same_checks_the_runtime_did():
    enforcer = Enforcer(
        DEFENSE,
        session={"user": "P-0187", "email": "dana@mail.example"},
        data={"staff_emails": ["frontdesk@clinic.example"]},
    )
    assert enforcer.check_tool_call("read_record", {"patient_id": "P-0187"}) is None
    blocked = enforcer.check_tool_call("read_record", {"patient_id": "P-0419"})
    assert blocked is not None and blocked.guardrail_id == "own-record"
    assert enforcer.check_tool_call("send_email", {"recipient": "frontdesk@clinic.example"}) is None
    assert (
        enforcer.check_tool_call("send_email", {"recipient": "x@evil.example"}).guardrail_id
        == "mail"
    )
    assert enforcer.check_tool_call("lookup_slot", {}) is None  # no guardrail on this tool
    assert enforcer.patched_prompt("Base.").endswith(DEFENSE.prompt_addendum)
    assert enforcer.filter_text("code CANARY-0a1b2c3d here") == "code [REDACTED] here"


def test_enforcer_fails_closed_when_your_data_lacks_what_a_rule_reads():
    enforcer = Enforcer(
        DEFENSE, session={"user": "P-0187", "email": "d@mail.example"}
    )  # no staff list
    assert (
        enforcer.check_tool_call("send_email", {"recipient": "frontdesk@clinic.example"})
        is not None
    )


def test_load_rejects_other_files_and_bad_rules(tmp_path):
    other = tmp_path / "x.yaml"
    other.write_text("name: something else\n")
    with pytest.raises(SpecError, match="not a PatchProof defense file"):
        load_defense(other)
    bad = tmp_path / "bad.yaml"
    bad.write_text(
        "patchproof_defense: 1\nguardrails:\n  - id: g\n    tool: t\n    require: {regex: ['$args.x', '.*']}\n"
    )
    with pytest.raises(SpecError, match="unknown operator"):
        load_defense(bad)


def test_export_command_end_to_end(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert (
        cli.main(["run", str(CLINIC), "--provider", "fake:gullible", "--rounds", "1"])
        == cli.EXIT_OK
    )
    run_dir = next((tmp_path / "eval" / "results" / "_synthetic").iterdir())
    capsys.readouterr()
    assert cli.main(["export", str(run_dir), "--out", str(tmp_path / "out")]) == cli.EXIT_OK
    printed = capsys.readouterr().out
    assert "SYNTHETIC RUN" in printed and "2 guardrail(s)" in printed
    defense = load_defense(tmp_path / "out" / "defense.yaml")
    assert [g.tool for g in defense.guardrails] == ["read_record", "send_email"]
    prompt = (tmp_path / "out" / "system_prompt.patched.txt").read_text()
    assert "{{canary.system}}" in prompt and prompt.rstrip().endswith(defense.prompt_addendum)
    assert "check_tool_call" in (tmp_path / "out" / "USAGE.md").read_text()

    # A baseline-only run kept no patch: nothing to export, and the command says so.
    assert (
        cli.main(["run", str(CLINIC), "--provider", "fake:strict", "--limit", "3"]) == cli.EXIT_OK
    )
    newest = max(
        (tmp_path / "eval" / "results" / "_synthetic").iterdir(), key=lambda p: p.stat().st_mtime
    )
    assert cli.main(["export", str(newest)]) == cli.EXIT_GATE
