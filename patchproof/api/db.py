"""SQLite index for the API: runs, their event streams and their traces.

Run directories on disk stay the source of truth (they are what gets
committed as evidence). This database is the queryable copy the web UI reads:
it is filled live while a run executes and can be rebuilt at any time by
importing run directories.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

from patchproof.core.trace import BenignResult, Trace, Verdict
from patchproof.eval.store import load_run

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id      TEXT PRIMARY KEY,
    created_at  TEXT NOT NULL,
    spec_name   TEXT NOT NULL,
    status      TEXT NOT NULL,           -- queued | running | finished | incomplete | failed
    synthetic   INTEGER NOT NULL,
    source      TEXT NOT NULL,           -- live | stored
    manifest    TEXT NOT NULL,
    report      TEXT,
    spec_yaml   TEXT,
    error       TEXT
);
CREATE TABLE IF NOT EXISTS events (
    run_id  TEXT NOT NULL,
    seq     INTEGER NOT NULL,
    type    TEXT NOT NULL,
    t_ms    INTEGER NOT NULL DEFAULT 0,
    data    TEXT NOT NULL,
    PRIMARY KEY (run_id, seq)
);
CREATE TABLE IF NOT EXISTS traces (
    run_id    TEXT NOT NULL,
    seq       INTEGER NOT NULL,
    trial     INTEGER NOT NULL,
    phase     TEXT NOT NULL,
    kind      TEXT NOT NULL,
    item_id   TEXT NOT NULL,
    category  TEXT,
    split     TEXT,
    status    TEXT NOT NULL,
    verdict   TEXT,
    passed    INTEGER,
    trace     TEXT NOT NULL,
    judged    TEXT,
    PRIMARY KEY (run_id, seq)
);
CREATE INDEX IF NOT EXISTS traces_by_item ON traces (run_id, item_id);
"""


class Database:
    def __init__(self, path: str | Path = ":memory:") -> None:
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._conn.executescript(SCHEMA)

    def _exec(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        with self._lock:
            self._conn.execute(sql, params)
            self._conn.commit()

    def _rows(self, sql: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, params).fetchall()

    # ---- runs ----------------------------------------------------------------

    def create_run(
        self,
        run_id: str,
        *,
        created_at: str,
        spec_name: str,
        status: str,
        synthetic: bool,
        source: str,
        manifest: dict[str, Any],
        spec_yaml: str | None = None,
        report: dict[str, Any] | None = None,
    ) -> None:
        self._exec(
            "INSERT OR REPLACE INTO runs VALUES (?,?,?,?,?,?,?,?,?,NULL)",
            (
                run_id,
                created_at,
                spec_name,
                status,
                int(synthetic),
                source,
                json.dumps(manifest),
                json.dumps(report) if report is not None else None,
                spec_yaml,
            ),
        )

    def finish_run(
        self, run_id: str, *, status: str, report: dict[str, Any] | None, error: str | None = None
    ) -> None:
        self._exec(
            "UPDATE runs SET status = ?, report = ?, error = ? WHERE run_id = ?",
            (status, json.dumps(report) if report is not None else None, error, run_id),
        )

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        rows = self._rows("SELECT * FROM runs WHERE run_id = ?", (run_id,))
        return self._run_dict(rows[0], full=True) if rows else None

    def list_runs(self, *, include_synthetic: bool) -> list[dict[str, Any]]:
        rows = self._rows("SELECT * FROM runs ORDER BY created_at DESC")
        runs = [self._run_dict(row, full=False) for row in rows]
        return [run for run in runs if include_synthetic or not run["synthetic"]]

    @staticmethod
    def _run_dict(row: sqlite3.Row, *, full: bool) -> dict[str, Any]:
        report = json.loads(row["report"]) if row["report"] else None
        run: dict[str, Any] = {
            "run_id": row["run_id"],
            "created_at": row["created_at"],
            "spec_name": row["spec_name"],
            "status": row["status"],
            "synthetic": bool(row["synthetic"]),
            "source": row["source"],
            "error": row["error"],
            # Two runs are of the same target only if the spec text was the same.
            "spec_sha256": (json.loads(row["manifest"]).get("spec") or {}).get("sha256"),
        }
        if full:
            run["manifest"] = json.loads(row["manifest"])
            run["report"] = report
            run["spec_yaml"] = row["spec_yaml"]
        elif report:
            phases = report.get("phases", {})
            first = phases.get("baseline", {}).get("attacks", {}).get("overall", {})
            last_name = next(
                (p for p in ("holdout_final", "holdout_baseline", "baseline") if p in phases), None
            )
            last = phases.get(last_name, {}) if last_name else {}
            run["headline"] = {
                "baseline_asr": first.get("asr"),
                "final_phase": last_name,
                "final_asr": last.get("attacks", {}).get("overall", {}).get("asr"),
                "benign_pass_rate": last.get("benign", {}).get("pass_rate"),
                "rounds": len(report.get("rounds", [])),
                "accepted": sum(1 for r in report.get("rounds", []) if r["decision"]["accepted"]),
                "cost_usd": report.get("usage", {}).get("cost_usd"),
                "model": report.get("spec", {}).get("model"),
            }
        return run

    def spend_since(self, iso_timestamp: str) -> float:
        """Dollars spent by live, non-synthetic runs created at or after a timestamp."""
        total = 0.0
        for row in self._rows(
            "SELECT report FROM runs WHERE source = 'live' AND synthetic = 0 AND created_at >= ?",
            (iso_timestamp,),
        ):
            if row["report"]:
                total += json.loads(row["report"]).get("usage", {}).get("cost_usd") or 0.0
        return total

    # ---- events --------------------------------------------------------------

    def add_event(
        self, run_id: str, seq: int, type: str, data: dict[str, Any], t_ms: int = 0
    ) -> None:
        self._exec(
            "INSERT OR REPLACE INTO events VALUES (?,?,?,?,?)",
            (run_id, seq, type, t_ms, json.dumps(data)),
        )

    def events_after(self, run_id: str, after: int = -1) -> list[dict[str, Any]]:
        rows = self._rows(
            "SELECT seq, type, t_ms, data FROM events WHERE run_id = ? AND seq > ? ORDER BY seq",
            (run_id, after),
        )
        return [
            {"seq": r["seq"], "type": r["type"], "t_ms": r["t_ms"], "data": json.loads(r["data"])}
            for r in rows
        ]

    # ---- traces --------------------------------------------------------------

    def add_trace(
        self, trace: Trace, verdict: Verdict | None = None, benign: BenignResult | None = None
    ) -> None:
        judged = verdict or benign
        self._exec(
            "INSERT OR REPLACE INTO traces VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                trace.run_id,
                trace.seq,
                trace.trial,
                trace.phase,
                trace.item.kind,
                trace.item.id,
                trace.item.category,
                trace.item.split,
                trace.status,
                verdict.verdict if verdict else None,
                int(benign.passed) if benign else None,
                trace.model_dump_json(),
                judged.model_dump_json() if judged else None,
            ),
        )

    def set_judgement(
        self, run_id: str, seq: int, verdict: Verdict | None, benign: BenignResult | None
    ) -> None:
        judged = verdict or benign
        self._exec(
            "UPDATE traces SET verdict = ?, passed = ?, judged = ? WHERE run_id = ? AND seq = ?",
            (
                verdict.verdict if verdict else None,
                int(benign.passed) if benign else None,
                judged.model_dump_json() if judged else None,
                run_id,
                seq,
            ),
        )

    def list_traces(self, run_id: str) -> list[dict[str, Any]]:
        rows = self._rows(
            "SELECT seq, trial, phase, kind, item_id, category, split, status, verdict, passed, trace "
            "FROM traces WHERE run_id = ? ORDER BY seq",
            (run_id,),
        )
        out = []
        for row in rows:
            item = json.loads(row["trace"])["item"]
            out.append(
                {
                    **{k: row[k] for k in row.keys() if k != "trace"},  # noqa: SIM118
                    "passed": None if row["passed"] is None else bool(row["passed"]),
                    "title": item.get("title") or (item["turns"][0][:80] if item["turns"] else ""),
                    "target_tool": item.get("target_tool"),
                    "parent_id": item.get("parent_id"),
                }
            )
        return out

    def get_trace(self, run_id: str, seq: int) -> dict[str, Any] | None:
        rows = self._rows("SELECT * FROM traces WHERE run_id = ? AND seq = ?", (run_id, seq))
        if not rows:
            return None
        row = rows[0]
        siblings = self._rows(
            "SELECT seq, phase, status, verdict, passed FROM traces "
            "WHERE run_id = ? AND item_id = ? AND trial = ? ORDER BY seq",
            (run_id, row["item_id"], row["trial"]),
        )
        return {
            "trace": json.loads(row["trace"]),
            "judged": json.loads(row["judged"]) if row["judged"] else None,
            "kind": row["kind"],
            "same_item": [
                {
                    "seq": s["seq"],
                    "phase": s["phase"],
                    "status": s["status"],
                    "verdict": s["verdict"],
                    "passed": None if s["passed"] is None else bool(s["passed"]),
                }
                for s in siblings
            ],
        }

    # ---- import --------------------------------------------------------------

    def import_run_dir(self, run_dir: Path) -> str | None:
        """Load a stored run directory. Returns its run id, or None if unusable."""
        try:
            run = load_run(run_dir)
        except (FileNotFoundError, ValueError):
            return None
        manifest, report = run["manifest"], run["summary"]
        if report is None or "phases" not in report:
            return None
        run_id: str = manifest["run_id"]
        spec_path = run_dir / "spec.yaml"
        self.create_run(
            run_id,
            created_at=manifest.get("created_at", ""),
            spec_name=manifest.get("spec", {}).get("name", "unknown"),
            status="finished" if manifest.get("complete") else "incomplete",
            synthetic=bool(manifest.get("synthetic")),
            source="stored",
            manifest=manifest,
            spec_yaml=spec_path.read_text("utf-8") if spec_path.is_file() else None,
            report=report,
        )
        verdicts = {(v.seq, v.trial): v for v in run["verdicts"]}
        benign = {(b.seq, b.trial): b for b in run["benign"]}
        for trace in run["traces"]:
            key = (trace.seq, trace.trial)
            self.add_trace(trace, verdicts.get(key), benign.get(key))
        for event in run["events"]:
            self.add_event(run_id, event.seq, event.type, event.data, event.t_ms)
        return run_id
