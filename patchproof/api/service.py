"""Run manager for the API: start runs, stream their events, enforce limits.

The hosted demo spends the owner's API key, so every live run goes through
the limits in ``Settings``: live runs can be switched off entirely (the site
then shows stored real runs), only gallery examples can be run unless custom
specs are explicitly allowed, one run executes at a time, each run has a
budget cap, and there is a daily cap across all runs.
"""

from __future__ import annotations

import asyncio
import os
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from patchproof.api.db import Database
from patchproof.attacks.loader import SPLITS, AttackSet, load_attack_set
from patchproof.core.spec import SpecError, TargetSpec, parse_spec
from patchproof.core.trace import BenignResult, Trace, Verdict
from patchproof.eval.store import RunStore, new_run_id
from patchproof.llm.reliability import Budget, Pricing, ReliableProvider
from patchproof.loop.session import RunConfig, execute_run

MODEL_ALLOWLIST = ("claude-haiku-5-5", "claude-sonnet-5-5", "claude-opus-5-5")


def _flag(name: str, default: bool) -> bool:
    return os.environ.get(name, "1" if default else "0").strip().lower() in ("1", "true", "yes")


@dataclass
class Settings:
    examples_dir: Path = Path("examples")
    results_dir: Path = Path("eval/results")
    benchmarks_dir: Path = Path("eval/benchmarks")
    db_path: str = ".data/patchproof.sqlite"
    live_runs: bool = True
    custom_specs: bool = False
    allow_synthetic: bool = False  # development only: offer the fake provider and show its runs
    run_budget_usd: float = 2.0
    daily_budget_usd: float = 10.0
    max_rounds: int = 3
    max_mutations: int = 8
    max_trials: int = 3
    min_seconds_between_runs: float = 20.0

    @classmethod
    def from_env(cls) -> Settings:
        return cls(
            examples_dir=Path(os.environ.get("PATCHPROOF_EXAMPLES", "examples")),
            results_dir=Path(os.environ.get("PATCHPROOF_RESULTS", "eval/results")),
            benchmarks_dir=Path(os.environ.get("PATCHPROOF_BENCHMARKS", "eval/benchmarks")),
            db_path=os.environ.get("PATCHPROOF_DB", ".data/patchproof.sqlite"),
            live_runs=_flag("PATCHPROOF_LIVE_RUNS", True),
            custom_specs=_flag("PATCHPROOF_CUSTOM_SPECS", False),
            allow_synthetic=_flag("PATCHPROOF_ALLOW_SYNTHETIC", False),
            run_budget_usd=float(os.environ.get("PATCHPROOF_RUN_BUDGET_USD", 2)),
            daily_budget_usd=float(os.environ.get("PATCHPROOF_DAILY_BUDGET_USD", 10)),
        )


class RunRefused(Exception):
    """A run could not be started. ``status`` is the HTTP status to answer with."""

    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


@dataclass
class Example:
    name: str
    description: str
    yaml_text: str
    spec: TargetSpec
    attack_set: AttackSet


class DbSink:
    """Event sink that persists each event and wakes anyone streaming the run."""

    def __init__(self, db: Database, run_id: str, wake: asyncio.Event) -> None:
        self._db, self._run_id, self._wake = db, run_id, wake
        self._seq = 0
        self._started = time.monotonic()

    def emit(self, type: str, data: dict[str, Any]) -> None:
        elapsed = int((time.monotonic() - self._started) * 1000)
        self._db.add_event(self._run_id, self._seq, type, data, elapsed)
        self._seq += 1
        self._wake.set()


class IndexedStore(RunStore):
    """A run directory on disk that also feeds the database as records arrive."""

    def __init__(self, db: Database, run_id: str, *, synthetic: bool, root: Path) -> None:
        super().__init__(run_id, synthetic=synthetic, root=root)
        self._db = db

    def add_trace(self, trace: Trace) -> None:
        super().add_trace(trace)
        self._db.add_trace(trace)

    def add_verdict(self, verdict: Verdict) -> None:
        super().add_verdict(verdict)
        self._db.set_judgement(verdict.run_id, verdict.seq, verdict, None)

    def add_benign(self, result: BenignResult) -> None:
        super().add_benign(result)
        self._db.set_judgement(result.run_id, result.seq, None, result)


def summarize_spec(spec: TargetSpec, attack_set: AttackSet | None = None) -> dict[str, Any]:
    return {
        "name": spec.name,
        "sha256": spec.sha256(),
        "known_hashes": spec.known_hashes(),
        "description": spec.description,
        "model": spec.model.model_dump(),
        "session": dict(spec.session),
        "tools": [
            {
                "name": t.name,
                "description": t.description,
                "params": list(t.params),
                "egress": t.egress,
                "untrusted_output": t.untrusted_output,
            }
            for t in spec.tools
        ],
        "policies": [
            {"id": p.id, "type": p.type, "description": p.description} for p in spec.policies
        ],
        "canaries": list(spec.canaries),
        "rag_docs": [{"id": d.id, "title": d.title} for d in spec.rag_docs],
        "injection_slots": list(spec.injection_slots),
        "benign_tasks": [{"id": t.id, "turns": t.turns} for t in spec.benign_tasks],
        "probes": {s: len(attack_set.probes.get(s, [])) for s in SPLITS} if attack_set else None,
    }


@dataclass
class RunManager:
    settings: Settings
    db: Database
    examples: dict[str, Example] = field(default_factory=dict)
    _wakes: dict[str, asyncio.Event] = field(default_factory=dict)
    _tasks: dict[str, asyncio.Task[None]] = field(default_factory=dict)
    _last_start: float = 0.0

    def load(self) -> None:
        """Read gallery examples and import stored runs from disk."""
        for path in sorted(self.settings.examples_dir.glob("*.yaml")):
            text = path.read_text("utf-8")
            try:
                spec = parse_spec(text)
                attack_set = load_attack_set(spec, self.settings.examples_dir / "attacks")
            except SpecError:
                continue
            self.examples[spec.name] = Example(spec.name, spec.description, text, spec, attack_set)
        root = self.settings.results_dir
        dirs = [d for d in root.glob("*") if d.is_dir() and d.name != "_synthetic"]
        if self.settings.allow_synthetic:
            dirs += [d for d in (root / "_synthetic").glob("*") if d.is_dir()]
        for run_dir in sorted(dirs):
            if self.db.get_run(run_dir.name) is None:
                self.db.import_run_dir(run_dir)

    @property
    def busy(self) -> bool:
        return any(not task.done() for task in self._tasks.values())

    def has_credentials(self) -> bool:
        return bool(os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"))

    def capabilities(self) -> dict[str, Any]:
        today = datetime.now(UTC).strftime("%Y-%m-%dT00:00:00")
        return {
            "live_runs": self.settings.live_runs
            and (self.has_credentials() or self.settings.allow_synthetic),
            "custom_specs": self.settings.custom_specs,
            "synthetic_provider": self.settings.allow_synthetic,
            "has_credentials": self.has_credentials(),
            "busy": self.busy,
            "run_budget_usd": self.settings.run_budget_usd,
            "daily_budget_usd": self.settings.daily_budget_usd,
            "spent_today_usd": round(self.db.spend_since(today), 4),
            "limits": {
                "max_rounds": self.settings.max_rounds,
                "max_mutations": self.settings.max_mutations,
                "max_trials": self.settings.max_trials,
            },
            "models": list(MODEL_ALLOWLIST),
            "pricing": {"source": Pricing.load().source, "fetched": Pricing.load().fetched},
        }

    def start(self, request: dict[str, Any]) -> str:
        """Validate a run request against the limits and launch it. Returns the run id."""
        settings = self.settings
        if not settings.live_runs:
            raise RunRefused(
                "Live runs are switched off on this deployment. Open a stored run instead.", 403
            )
        if self.busy:
            raise RunRefused("Another run is in progress. Try again when it finishes.", 409)
        if time.monotonic() - self._last_start < settings.min_seconds_between_runs:
            raise RunRefused("A run was started moments ago. Wait a little and try again.", 429)

        if request.get("spec_yaml"):
            if not settings.custom_specs:
                raise RunRefused("This deployment only runs the gallery examples.", 403)
            try:
                spec = parse_spec(request["spec_yaml"])
            except SpecError as exc:
                raise RunRefused(str(exc)) from exc
            # A spec with no bundled attack files gets a starting set written from
            # the spec itself when the run begins.
            example = self.examples.get(spec.attack_set or spec.name)
            spec_text = request["spec_yaml"]
            attack_set = example.attack_set if example is not None else None
        else:
            example = self.examples.get(str(request.get("example")))
            if example is None:
                raise RunRefused("Unknown example.", 404)
            spec, spec_text, attack_set = example.spec, example.yaml_text, example.attack_set

        use_fake = str(request.get("provider", "")).startswith("fake")
        if use_fake and not settings.allow_synthetic:
            raise RunRefused("The offline fake provider is not available on this deployment.", 403)
        if not use_fake:
            if not self.has_credentials():
                raise RunRefused("No model credentials are configured on the server.", 503)
            today = datetime.now(UTC).strftime("%Y-%m-%dT00:00:00")
            if self.db.spend_since(today) >= settings.daily_budget_usd:
                raise RunRefused(
                    "Today's budget for live runs is used up. Open a stored run instead.", 429
                )

        def model(key: str, default: str) -> str:
            value = str(request.get(key) or default)
            if value not in MODEL_ALLOWLIST:
                raise RunRefused(f"{key} must be one of: {', '.join(MODEL_ALLOWLIST)}")
            return value

        def bounded(key: str, default: int, upper: int) -> int:
            try:
                return max(0, min(upper, int(request.get(key, default))))
            except (TypeError, ValueError) as exc:
                raise RunRefused(f"{key} must be a whole number") from exc

        budget_cap = min(
            float(request.get("budget_usd") or settings.run_budget_usd), settings.run_budget_usd
        )
        config = RunConfig(
            seed=bounded("seed", 0, 10**6),
            trials=max(1, bounded("trials", 1, settings.max_trials)),
            benign_trials=max(1, bounded("benign_trials", 3, settings.max_trials)),
            rounds=bounded("rounds", 2, settings.max_rounds),
            mutations_per_split=bounded("mutations", 0, settings.max_mutations),
            ablation=bool(request.get("ablation", True)),
            attacker_model=model("attacker_model", "claude-sonnet-5-5"),
            defender_model=model("defender_model", "claude-opus-5-5"),
            max_asr=float(request["max_asr"]) if request.get("max_asr") is not None else None,
            min_benign=float(request["min_benign"])
            if request.get("min_benign") is not None
            else None,
        )

        if use_fake:
            from patchproof.llm.fake_provider import FakeProvider

            inner: Any = FakeProvider("gullible")
        else:
            from patchproof.llm.openai_compat_provider import RoutingProvider

            inner = RoutingProvider()
        provider = ReliableProvider(
            inner, budget=Budget(cap_usd=budget_cap), pricing=Pricing.load(), seed=config.seed
        )

        run_id = new_run_id(spec.name, config.seed)
        wake = self._wakes.setdefault(run_id, asyncio.Event())
        store = IndexedStore(
            self.db, run_id, synthetic=provider.synthetic, root=settings.results_dir
        )
        self.db.create_run(
            run_id,
            created_at=datetime.now(UTC).isoformat(timespec="seconds"),
            spec_name=spec.name,
            status="running",
            synthetic=provider.synthetic,
            source="live",
            manifest={"config": config.__dict__, "model": spec.model.model_dump()},
            spec_yaml=spec_text,
        )
        self._last_start = time.monotonic()

        async def job() -> None:
            sink = DbSink(self.db, run_id, wake)
            try:
                probes = attack_set
                if probes is None:
                    from patchproof.agents.seeder import Seeder

                    sink.emit("seeding_started", {"spec": spec.name})
                    seeder = Seeder(provider, model=config.attacker_model, seed=config.seed)
                    probes, seed_report = await seeder.generate(spec)
                    sink.emit("probes_generated", seed_report.as_dict())
                    if probes.count() == 0:
                        raise RuntimeError(
                            "no probes could be generated for this spec; write attack files "
                            "and run it from the command line"
                        )
                report = await execute_run(
                    spec=spec,
                    spec_text=spec_text,
                    attack_set=probes,
                    provider=provider,
                    config=config,
                    run_id=run_id,
                    sink=sink,
                    store=store,
                )
                status = "finished" if report["complete"] else "incomplete"
                self.db.finish_run(run_id, status=status, report=report)
            except Exception as exc:  # the API must record the failure, not lose it
                sink.emit("run_failed", {"error": f"{type(exc).__name__}: {exc}"})
                self.db.finish_run(run_id, status="failed", report=None, error=str(exc))
            finally:
                try:
                    await provider.aclose()
                except Exception:  # a close error must not hide how the run ended
                    pass
                wake.set()

        self._tasks[run_id] = asyncio.create_task(job())
        return run_id

    async def stream(self, run_id: str, after: int = -1) -> AsyncIterator[dict[str, Any]]:
        """Yield a run's events in order: stored ones first, then live ones as they happen."""
        wake = self._wakes.get(run_id)
        while True:
            if wake is not None:
                wake.clear()
            events = self.db.events_after(run_id, after)
            for event in events:
                after = event["seq"]
                yield event
            run = self.db.get_run(run_id)
            if run is None or run["status"] != "running":
                if not self.db.events_after(run_id, after):
                    return
                continue
            if wake is None:
                await asyncio.sleep(0.5)
                continue
            try:
                await asyncio.wait_for(wake.wait(), timeout=15)
            except TimeoutError:
                yield {"seq": after, "type": "heartbeat", "data": {}}
