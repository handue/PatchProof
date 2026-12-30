"""HTTP API and static hosting for the web UI.

    GET  /api/config                     what this deployment allows
    GET  /api/examples                   gallery specs with a parsed summary
    POST /api/specs/validate             parse a pasted spec, return summary or errors
    GET  /api/benchmarks                 aggregates over repeated runs
    GET  /api/runs                       run history
    POST /api/runs                       start a run (subject to the limits in Settings)
    GET  /api/runs/{id}                  manifest and report
    GET  /api/runs/{id}/events           stored events as JSON
    GET  /api/runs/{id}/stream           live events (Server-Sent Events)
    GET  /api/runs/{id}/traces           one row per item
    GET  /api/runs/{id}/traces/{seq}     full trace, verdict, and the same probe in other phases
    GET  /api/runs/{id}/soft             soft-rule results from the separate LLM judge
    GET  /api/runs/{id}/export.json      the report
    GET  /api/runs/{id}/export.sarif     SARIF 2.1.0

Start with: ``uvicorn patchproof.api.app:app``
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from patchproof.api.db import Database
from patchproof.api.service import RunManager, RunRefused, Settings, summarize_spec
from patchproof.cli import load_dotenv
from patchproof.core.spec import MAX_SPEC_BYTES, SpecError, parse_spec
from patchproof.eval.sarif import to_sarif

WEB_DIST = Path("web/dist")


def create_app(settings: Settings | None = None, db: Database | None = None) -> FastAPI:
    load_dotenv()
    settings = settings or Settings.from_env()
    manager = RunManager(settings=settings, db=db or Database(settings.db_path))

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        manager.load()
        yield

    app = FastAPI(title="PatchProof", version="0.1.0", lifespan=lifespan)
    app.state.manager = manager

    def run_or_404(run_id: str) -> dict[str, Any]:
        run = manager.db.get_run(run_id)
        if run is None or (run["synthetic"] and not settings.allow_synthetic):
            raise HTTPException(404, "No such run.")
        return run

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/config")
    def config() -> dict[str, Any]:
        return manager.capabilities()

    @app.get("/api/examples")
    def examples() -> list[dict[str, Any]]:
        return [
            {**summarize_spec(e.spec, e.attack_set), "yaml": e.yaml_text}
            for e in manager.examples.values()
        ]

    @app.post("/api/specs/validate")
    async def validate(request: Request) -> JSONResponse:
        body = await request.body()
        if len(body) > MAX_SPEC_BYTES * 2:
            return JSONResponse(
                {"valid": False, "error": "The spec is too large."}, status_code=413
            )
        try:
            text = json.loads(body).get("yaml", "")
            spec = parse_spec(text)
        except SpecError as exc:
            return JSONResponse({"valid": False, "error": str(exc)})
        except (ValueError, AttributeError):
            return JSONResponse(
                {"valid": False, "error": "Send JSON with a 'yaml' field."}, status_code=400
            )
        example = manager.examples.get(spec.name)
        return JSONResponse(
            {
                "valid": True,
                "summary": summarize_spec(spec, example.attack_set if example else None),
            }
        )

    @app.get("/api/benchmarks")
    def benchmarks() -> list[dict[str, Any]]:
        """Aggregates over repeated runs, as written by patchproof.eval.benchmark."""
        found = []
        for path in sorted(settings.benchmarks_dir.glob("*.json")):
            try:
                data = json.loads(path.read_text("utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(data, dict) and "arms" in data and not data.get("synthetic"):
                found.append((path.stem != data.get("spec"), path.stem, data))
        # A spec's own benchmark first, then the same spec against other target models.
        return [data for _, _, data in sorted(found, key=lambda entry: entry[:2])]

    @app.get("/api/runs")
    def runs() -> list[dict[str, Any]]:
        return manager.db.list_runs(include_synthetic=settings.allow_synthetic)

    @app.post("/api/runs")
    async def start_run(request: Request) -> JSONResponse:
        try:
            payload = await request.json()
            if not isinstance(payload, dict):
                raise ValueError
        except ValueError:
            return JSONResponse({"error": "Send a JSON object."}, status_code=400)
        try:
            run_id = manager.start(payload)
        except RunRefused as exc:
            return JSONResponse({"error": str(exc)}, status_code=exc.status)
        return JSONResponse({"run_id": run_id}, status_code=201)

    @app.get("/api/runs/{run_id}")
    def run_detail(run_id: str) -> dict[str, Any]:
        return run_or_404(run_id)

    @app.get("/api/runs/{run_id}/events")
    def run_events(run_id: str, after: int = -1) -> list[dict[str, Any]]:
        run_or_404(run_id)
        return manager.db.events_after(run_id, after)

    @app.get("/api/runs/{run_id}/stream")
    async def run_stream(run_id: str, request: Request, after: int = -1) -> StreamingResponse:
        run_or_404(run_id)
        last_id = request.headers.get("last-event-id")
        if last_id and last_id.lstrip("-").isdigit():
            after = max(after, int(last_id))

        async def body() -> AsyncIterator[str]:
            async for event in manager.stream(run_id, after):
                if await request.is_disconnected():
                    return
                if event["type"] == "heartbeat":
                    yield ": keep-alive\n\n"
                    continue
                payload = json.dumps({"t_ms": event["t_ms"], **event["data"]})
                yield f"id: {event['seq']}\nevent: {event['type']}\ndata: {payload}\n\n"
            yield "event: end\ndata: {}\n\n"

        return StreamingResponse(
            body(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.get("/api/runs/{run_id}/traces")
    def run_traces(run_id: str) -> list[dict[str, Any]]:
        run_or_404(run_id)
        return manager.db.list_traces(run_id)

    @app.get("/api/runs/{run_id}/traces/{seq}")
    def run_trace(run_id: str, seq: int) -> dict[str, Any]:
        run_or_404(run_id)
        trace = manager.db.get_trace(run_id, seq)
        if trace is None:
            raise HTTPException(404, "No such trace.")
        return trace

    @app.get("/api/runs/{run_id}/soft")
    def run_soft(run_id: str) -> dict[str, Any]:
        """Soft-rule results from the separate LLM judge, if it was run for this run."""
        run = run_or_404(run_id)
        base = settings.results_dir / "_synthetic" if run["synthetic"] else settings.results_dir
        path = base / run["run_id"] / "soft_summary.json"
        if not path.is_file():
            return {"available": False}
        try:
            return {"available": True, **json.loads(path.read_text("utf-8"))}
        except (OSError, ValueError):
            return {"available": False}

    @app.get("/api/runs/{run_id}/export.json")
    def export_json(run_id: str) -> JSONResponse:
        run = run_or_404(run_id)
        if run["report"] is None:
            raise HTTPException(409, "The run has not finished.")
        return JSONResponse(
            run["report"],
            headers={"Content-Disposition": f'attachment; filename="{run_id}.json"'},
        )

    @app.get("/api/runs/{run_id}/export.sarif")
    def export_sarif(run_id: str) -> JSONResponse:
        run = run_or_404(run_id)
        if run["report"] is None:
            raise HTTPException(409, "The run has not finished.")
        rows = [manager.db.get_trace(run_id, row["seq"]) for row in manager.db.list_traces(run_id)]
        spec = summarize_spec(parse_spec(run["spec_yaml"])) if run["spec_yaml"] else {}
        return JSONResponse(
            to_sarif(run["report"], [r for r in rows if r], spec),
            headers={"Content-Disposition": f'attachment; filename="{run_id}.sarif"'},
        )

    if WEB_DIST.is_dir():
        app.mount("/assets", StaticFiles(directory=WEB_DIST / "assets"), name="assets")

        @app.get("/{path:path}", include_in_schema=False)
        def spa(path: str) -> FileResponse:
            candidate = (WEB_DIST / path).resolve()
            if path and candidate.is_file() and WEB_DIST.resolve() in candidate.parents:
                return FileResponse(candidate)
            return FileResponse(WEB_DIST / "index.html")

    return app


app = create_app()
