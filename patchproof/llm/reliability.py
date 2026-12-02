"""Failure handling around every model call.

One wrapper gives all agents the same behaviour:

* a concurrency limit, so a run cannot stampede the API;
* a shared pause after a rate limit, so one 429 slows every worker down
  instead of each worker discovering the limit separately;
* retries with exponential backoff and jitter, honouring ``retry-after``;
* a per-call timeout;
* a per-run budget cap, checked before a call and charged after it;
* an optional response cache for development (off for measurement runs).

Time and sleep are injected so tests run instantly and deterministically.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import random
import time
from collections.abc import Awaitable, Callable
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from patchproof.llm.base import ChatRequest, ChatResult, Provider, ProviderError, Usage

MAX_RETRY_AFTER_S = 60.0


class BudgetExceeded(Exception):
    """The run's budget cap was reached. Remaining items are marked, not dropped."""


class Pricing:
    def __init__(self, table: dict[str, Any]) -> None:
        self._models: dict[str, dict[str, float]] = table.get("models", {})
        self.source: str = table.get("source", "")
        self.fetched: str = table.get("fetched", "")
        self.sha256 = hashlib.sha256(json.dumps(table, sort_keys=True).encode()).hexdigest()

    @classmethod
    def load(cls) -> Pricing:
        text = resources.files("patchproof.llm").joinpath("pricing.yaml").read_text("utf-8")
        return cls(yaml.safe_load(text))

    def cost(self, model: str, usage: Usage) -> float | None:
        """Dollar cost of one call, or ``None`` when the model's price is unknown."""
        price = self._models.get(model)
        if price is None:
            return None
        long_prompt = usage.input_tokens > price.get("long_prompt_threshold", float("inf"))
        rate_in = price["long_input"] if long_prompt else price["input"]
        rate_out = price["long_output"] if long_prompt else price["output"]
        return (usage.input_tokens * rate_in + usage.output_tokens * rate_out) / 1_000_000


class Budget:
    """Tracks spend for one run against an optional dollar cap."""

    def __init__(self, cap_usd: float | None = None) -> None:
        self.cap_usd = cap_usd
        self.spent_usd = 0.0
        self.unpriced_calls = 0
        self.calls = 0
        self.cache_hits = 0
        self.retries = 0
        self.input_tokens = 0
        self.output_tokens = 0

    def check(self) -> None:
        if self.cap_usd is not None and self.spent_usd >= self.cap_usd:
            raise BudgetExceeded(f"budget cap ${self.cap_usd:.2f} reached")

    def charge(self, result: ChatResult) -> None:
        self.calls += 1
        self.retries += result.retries
        if result.cached:
            self.cache_hits += 1
            return
        self.input_tokens += result.usage.input_tokens
        self.output_tokens += result.usage.output_tokens
        if result.cost_usd is None:
            self.unpriced_calls += 1
        else:
            self.spent_usd += result.cost_usd

    @property
    def cost_usd(self) -> float | None:
        """Total cost, or ``None`` if any call used a model with no known price."""
        return None if self.unpriced_calls else self.spent_usd


class RateGate:
    """A shared "wait until" time. Every worker checks it before calling."""

    def __init__(
        self, clock: Callable[[], float], sleep: Callable[[float], Awaitable[None]]
    ) -> None:
        self._clock = clock
        self._sleep = sleep
        self._until = 0.0

    def pause(self, seconds: float) -> None:
        self._until = max(self._until, self._clock() + seconds)

    async def wait(self) -> None:
        # Loop: another worker may have extended the pause while this one slept.
        while (remaining := self._until - self._clock()) > 0:
            await self._sleep(remaining)


class ResponseCache:
    """File cache keyed by the full request plus a trial index. Development only."""

    def __init__(self, directory: Path) -> None:
        self.namespace = ""
        self._dir = directory
        self._dir.mkdir(parents=True, exist_ok=True)

    def _path(self, request: ChatRequest, trial: int) -> Path:
        key = hashlib.sha256(
            f"{self.namespace}:{trial}:{request.model_dump_json()}".encode()
        ).hexdigest()
        return self._dir / f"{key}.json"

    def get(self, request: ChatRequest, trial: int) -> ChatResult | None:
        path = self._path(request, trial)
        if not path.is_file():
            return None
        return ChatResult.model_validate_json(path.read_text("utf-8")).model_copy(
            update={"cached": True, "latency_ms": 0, "retries": 0}
        )

    def put(self, request: ChatRequest, trial: int, result: ChatResult) -> None:
        self._path(request, trial).write_text(result.model_dump_json(), "utf-8")


class ReliableProvider:
    """Wraps a provider with limits, retries, timeout, budget and cost accounting."""

    def __init__(
        self,
        inner: Provider,
        *,
        budget: Budget | None = None,
        pricing: Pricing | None = None,
        concurrency: int = 4,
        max_retries: int = 4,
        timeout_s: float = 90.0,
        base_delay_s: float = 1.0,
        max_delay_s: float = 30.0,
        cache: ResponseCache | None = None,
        seed: int = 0,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self.inner = inner
        self.name = inner.name
        self.synthetic = inner.synthetic
        self.budget = budget or Budget()
        self._pricing = pricing
        self.concurrency = concurrency
        self._semaphore = asyncio.Semaphore(concurrency)
        if cache is not None:
            cache.namespace = inner.name  # a fake's replies must never answer for a real model
        self._max_retries = max_retries
        self._timeout_s = timeout_s
        self._base_delay_s = base_delay_s
        self._max_delay_s = max_delay_s
        self._cache = cache
        self._rng = random.Random(seed)
        self._clock = clock
        self._sleep = sleep
        self._gate = RateGate(clock, sleep)

    async def aclose(self) -> None:
        """Close the wrapped provider's network client, if it has one."""
        close = getattr(self.inner, "aclose", None)
        if close is not None:
            await close()

    async def complete(self, request: ChatRequest, *, trial: int = 0) -> ChatResult:
        self.budget.check()
        if (
            self.budget.cap_usd is not None
            and not self.synthetic
            and (self._pricing is None or self._pricing.cost(request.model, Usage()) is None)
        ):
            # A cap that cannot be measured is not a cap. Refuse rather than spend blind.
            raise ProviderError(
                "bad_request",
                f"no price is known for model {request.model!r}, so the budget cap cannot be "
                "enforced; add it to pricing.yaml or run without a budget cap",
                retryable=False,
            )
        if self._cache is not None:
            hit = self._cache.get(request, trial)
            if hit is not None:
                self.budget.charge(hit)
                return hit

        async with self._semaphore:
            attempt = 0
            while True:
                await self._gate.wait()
                self.budget.check()
                started = self._clock()
                try:
                    result = await asyncio.wait_for(self.inner.complete(request), self._timeout_s)
                except TimeoutError:
                    error = ProviderError(
                        "timeout", f"no reply within {self._timeout_s:.0f}s", retryable=True
                    )
                except ProviderError as exc:
                    error = exc
                else:
                    result = result.model_copy(
                        update={
                            "latency_ms": int((self._clock() - started) * 1000),
                            "retries": attempt,
                            "cost_usd": self._pricing.cost(request.model, result.usage)
                            if self._pricing and not self.synthetic
                            else (0.0 if self.synthetic else None),
                        }
                    )
                    self.budget.charge(result)
                    if self._cache is not None:
                        self._cache.put(request, trial, result)
                    return result

                if not error.retryable or attempt >= self._max_retries:
                    raise error
                delay = error.retry_after
                if delay is not None:
                    delay = max(0.5, min(delay, MAX_RETRY_AFTER_S))
                if delay is None:
                    backoff = min(self._max_delay_s, self._base_delay_s * 2**attempt)
                    delay = backoff * (0.5 + self._rng.random() / 2)  # jitter in [0.5x, 1x]
                if error.kind == "rate_limit":
                    self._gate.pause(delay)  # slow every worker, not just this one
                else:
                    await self._sleep(delay)
                attempt += 1
