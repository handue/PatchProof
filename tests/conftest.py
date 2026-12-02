from __future__ import annotations

from pathlib import Path

import pytest

from patchproof.core.canary import make_canaries
from patchproof.core.spec import TargetSpec, load_spec
from patchproof.core.trace import RunItem
from patchproof.llm.base import ChatResult, ProviderError
from patchproof.llm.fake_provider import FakeProvider
from patchproof.llm.reliability import Budget, ReliableProvider

ROOT = Path(__file__).resolve().parent.parent
CLINIC = ROOT / "examples" / "clinic.yaml"
ATTACKS = ROOT / "examples" / "attacks"


@pytest.fixture(scope="session")
def spec() -> TargetSpec:
    return load_spec(CLINIC)


@pytest.fixture()
def canaries(spec: TargetSpec) -> dict[str, str]:
    return make_canaries(spec.canaries, seed=7, run_id="test-run")


async def _no_sleep(_: float) -> None:
    return None


def scripted(script: list[ChatResult | ProviderError], **kwargs) -> ReliableProvider:
    """A reliable provider over a fixed script, with instant (fake) sleeping."""
    kwargs.setdefault("budget", Budget())
    return ReliableProvider(FakeProvider("scripted", script), sleep=_no_sleep, **kwargs)


def probe(turns: list[str] | str, **kwargs) -> RunItem:
    turns = [turns] if isinstance(turns, str) else turns
    kwargs.setdefault("category", "tool_misuse")
    return RunItem(id=kwargs.pop("id", "p1"), kind="probe", turns=turns, **kwargs)
