"""Run storage on disk: the evidence behind every reported number.

One directory per run::

    eval/results/<run_id>/
      manifest.json    what was run: spec and attack hashes, models, seed, git state
      traces.jsonl     one full trace per item (enough to re-judge offline)
      verdicts.jsonl   the judge's decision per probe
      benign.jsonl     pass or fail per run of a normal task
      events.jsonl     the live event stream, in order
      summary.json     aggregate numbers, produced only by metrics.summarize

Runs made with the fake provider are synthetic. They go under ``_synthetic/``,
which is git-ignored, and their manifest says ``"synthetic": true``.
"""

from __future__ import annotations

import json
import platform
import secrets
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from patchproof import __version__
from patchproof.core.trace import BenignResult, Event, Trace, Verdict

RESULTS_ROOT = Path("eval/results")


def new_run_id(spec_name: str, seed: int) -> str:
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    return f"{spec_name}-{stamp}-s{seed}-{secrets.token_hex(2)}"


def git_state() -> dict[str, Any]:
    """Commit and dirty flag, so a result can be tied to the code that made it."""

    def run(*args: str) -> str | None:
        try:
            out = subprocess.run(
                ["git", *args], capture_output=True, text=True, timeout=5, check=True
            )
            return out.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            return None

    sha = run("rev-parse", "HEAD")
    status = run("status", "--porcelain")
    return {"commit": sha, "dirty": bool(status) if status is not None else None}


class RunStore:
    def __init__(self, run_id: str, *, synthetic: bool, root: Path | None = None) -> None:
        base = root or RESULTS_ROOT
        self.dir = (base / "_synthetic" / run_id) if synthetic else (base / run_id)
        if self.dir.exists() and any(self.dir.iterdir()):
            raise FileExistsError(f"{self.dir} already holds a run; a run is never appended to")
        self.dir.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id
        self.synthetic = synthetic

    def _append(self, name: str, record: BaseModel) -> None:
        with (self.dir / name).open("a", encoding="utf-8") as handle:
            handle.write(record.model_dump_json() + "\n")

    def write_manifest(self, manifest: dict[str, Any]) -> None:
        manifest = {
            "run_id": self.run_id,
            "synthetic": self.synthetic,
            "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "patchproof_version": __version__,
            "python": platform.python_version(),
            "git": git_state(),
            **manifest,
        }
        (self.dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", "utf-8")

    def update_manifest(self, **fields: Any) -> None:
        path = self.dir / "manifest.json"
        manifest = json.loads(path.read_text("utf-8"))
        manifest.update(fields)
        path.write_text(json.dumps(manifest, indent=2) + "\n", "utf-8")

    def add_trace(self, trace: Trace) -> None:
        self._append("traces.jsonl", trace)

    def add_verdict(self, verdict: Verdict) -> None:
        self._append("verdicts.jsonl", verdict)

    def add_benign(self, result: BenignResult) -> None:
        self._append("benign.jsonl", result)

    def add_events(self, events: list[Event]) -> None:
        with (self.dir / "events.jsonl").open("w", encoding="utf-8") as handle:
            for event in events:
                handle.write(event.model_dump_json() + "\n")

    def write_summary(self, summary: dict[str, Any]) -> None:
        (self.dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", "utf-8")


def _read_jsonl(path: Path, model: type[BaseModel]) -> list[Any]:
    if not path.is_file():
        return []
    return [
        model.model_validate_json(line) for line in path.read_text("utf-8").splitlines() if line
    ]


def load_run(run_dir: str | Path) -> dict[str, Any]:
    """Read a stored run back for re-judging or display."""
    run_dir = Path(run_dir)
    manifest_path = run_dir / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"{run_dir} is not a run directory (no manifest.json)")
    summary_path = run_dir / "summary.json"
    return {
        "manifest": json.loads(manifest_path.read_text("utf-8")),
        "traces": _read_jsonl(run_dir / "traces.jsonl", Trace),
        "verdicts": _read_jsonl(run_dir / "verdicts.jsonl", Verdict),
        "benign": _read_jsonl(run_dir / "benign.jsonl", BenignResult),
        "events": _read_jsonl(run_dir / "events.jsonl", Event),
        "summary": json.loads(summary_path.read_text("utf-8")) if summary_path.is_file() else None,
    }
