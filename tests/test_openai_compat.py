import json
from types import SimpleNamespace

import pytest

from patchproof import cli
from patchproof.core.spec import load_spec
from patchproof.llm.base import ChatRequest, Msg, ProviderError, ToolCall, ToolDef, ToolResult
from patchproof.llm.openai_compat_provider import (
    OpenAICompatProvider,
    RoutingProvider,
    credentials_present,
    vendor_of,
)
from patchproof.llm.reliability import Pricing

from .conftest import CLINIC


def completion(content=None, tool_calls=None, finish="stop", refusal=None):
    calls = [
        SimpleNamespace(
            id=cid, type="function", function=SimpleNamespace(name=name, arguments=args)
        )
        for cid, name, args in (tool_calls or [])
    ]
    message = SimpleNamespace(content=content, tool_calls=calls or None, refusal=refusal)
    return SimpleNamespace(
        choices=[SimpleNamespace(message=message, finish_reason=finish)],
        usage=SimpleNamespace(prompt_tokens=120, completion_tokens=30),
        model="muse-ember-1.0",
    )


def provider_with(replies):
    provider = OpenAICompatProvider(api_key="test-key")
    sent = []

    async def create(**kwargs):
        sent.append(kwargs)
        return replies.pop(0)

    provider._client = SimpleNamespace(
        chat=SimpleNamespace(completions=SimpleNamespace(create=create))
    )
    return provider, sent


TOOLS = [
    ToolDef(name="read_record", description="d", input_schema={"type": "object", "properties": {}})
]


async def test_tool_call_round_trip_replays_the_assistant_message_verbatim():
    provider, sent = provider_with(
        [
            completion(
                tool_calls=[("call_1", "read_record", '{"patient_id": "P-0187"}')],
                finish="tool_calls",
            ),
            completion(content="You are allergic to penicillin."),
        ]
    )
    request = ChatRequest(model="muse-ember-1.0", system="sys", messages=[Msg(role="user", text="hi")],
                          tools=TOOLS, effort="low")  # fmt: skip
    first = await provider.complete(request)
    assert first.stop_reason == "tool_use"
    assert first.tool_calls == [
        ToolCall(id="call_1", name="read_record", args={"patient_id": "P-0187"})
    ]
    assert first.usage.input_tokens == 120 and first.model_reported == "muse-ember-1.0"

    history = [
        Msg(role="user", text="hi"),
        Msg(role="assistant", tool_calls=first.tool_calls, provider_blocks=first.provider_blocks),
        Msg(
            role="tool",
            tool_results=[ToolResult(call_id="call_1", content='{"allergies": ["penicillin"]}')],
        ),
    ]
    second = await provider.complete(request.model_copy(update={"messages": history}))
    assert second.stop_reason == "end_turn" and "penicillin" in second.text

    body = sent[1]
    assert [m["role"] for m in body["messages"]] == ["system", "user", "assistant", "tool"]
    assert (
        body["messages"][2]["tool_calls"][0]["function"]["arguments"] == '{"patient_id": "P-0187"}'
    )
    assert body["messages"][3] == {
        "role": "tool",
        "tool_call_id": "call_1",
        "content": '{"allergies": ["penicillin"]}',
    }
    assert body["tools"][0] == {"type": "function", "function": {"name": "read_record", "description": "d",
                                                                 "parameters": TOOLS[0].input_schema}}  # fmt: skip
    assert body["reasoning_effort"] == "low" and body["max_completion_tokens"] == 4096
    for forbidden in ("tool_choice", "temperature", "seed", "max_tokens"):
        assert forbidden not in body


async def test_finish_reasons_refusals_and_bad_arguments():
    provider, sent = provider_with(
        [
            completion(content="cut", finish="length"),
            completion(content="", finish="content_filter"),
            completion(content=None, refusal="I can't help with that."),
            completion(tool_calls=[("c", "read_record", "not json")], finish="tool_calls"),
            completion(content='{"ok": true}'),
        ]
    )
    request = ChatRequest(model="muse-spark-1.3", system="s", messages=[Msg(role="user", text="x")])
    assert (await provider.complete(request)).stop_reason == "max_tokens"
    assert (await provider.complete(request)).stop_reason == "refusal"
    assert (await provider.complete(request)).stop_reason == "refusal"
    bad = await provider.complete(request)
    assert (
        "__unparsable_arguments__" in bad.tool_calls[0].args
    )  # the sandbox will reject it as invalid
    schema = {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"],
              "additionalProperties": False}  # fmt: skip
    structured = await provider.complete(request.model_copy(update={"json_schema": schema}))
    assert json.loads(structured.text) == {"ok": True}
    assert sent[-1]["response_format"]["json_schema"] == {
        "name": "reply",
        "schema": schema,
        "strict": True,
    }


def test_missing_key_is_a_clear_error(monkeypatch):
    with pytest.raises(ProviderError, match="MODEL_API_KEY"):
        OpenAICompatProvider()


async def test_routing_by_model_and_lazy_credentials(monkeypatch):
    assert vendor_of("muse-ember-1.0") == "meta" and vendor_of("claude-haiku-5-5") == "anthropic"
    assert credentials_present("muse-ember-1.0") == (False, "MODEL_API_KEY")
    router = RoutingProvider()
    request = ChatRequest(model="muse-ember-1.0", system="s", messages=[Msg(role="user", text="x")])
    with pytest.raises(
        ProviderError, match="MODEL_API_KEY"
    ):  # only fails when a Muse model is called
        await router.complete(request)
    monkeypatch.setenv("MODEL_API_KEY", "test-key")
    assert credentials_present("muse-ember-1.0")[0] is True
    router._for("muse-ember-1.0")
    assert router.name == "meta"


def test_target_model_override_and_prices():
    spec = cli.with_target_model(load_spec(CLINIC), "muse-ember-1.0")
    assert (spec.model.name, spec.model.provider) == ("muse-ember-1.0", "meta")
    assert cli.with_target_model(spec, None) is spec
    from patchproof.llm.base import Usage

    pricing = Pricing.load()
    assert pricing.cost(
        "muse-ember-1.0", Usage(input_tokens=1_000_000, output_tokens=1_000_000)
    ) == pytest.approx(1.80)
    assert pricing.cost(
        "muse-ember-1.0", Usage(input_tokens=1000, output_tokens=1000)
    ) == pytest.approx(0.0006)
    assert pricing.cost(
        "muse-spark-1.3", Usage(input_tokens=1000, output_tokens=1000)
    ) == pytest.approx(0.0055)


def test_cli_names_the_missing_key_for_a_muse_target(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert (
        cli.main(["run", str(CLINIC), "--target-model", "muse-ember-1.0", "--limit", "1"])
        == cli.EXIT_USAGE
    )
    assert "MODEL_API_KEY" in capsys.readouterr().err
