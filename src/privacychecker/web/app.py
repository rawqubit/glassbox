from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from privacychecker.audit.scanner import run_audit
from privacychecker.audit.uploads import scan_repo_state_uploads
from privacychecker.brand import DESCRIPTION, NAME
from privacychecker.live.bus import EventBus
from privacychecker.live.monitor import LiveMonitor
from privacychecker.report.builder import build_markdown_report


def create_app(grok_home: Path, include_workspace: bool = False) -> FastAPI:
    bus = EventBus()
    monitor = LiveMonitor(grok_home, bus, include_workspace=include_workspace)
    static_dir = Path(__file__).parent / "static"

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        loop = asyncio.get_running_loop()
        bus.set_loop(loop)
        monitor.start()
        app.state.bus = bus
        app.state.monitor = monitor
        app.state.grok_home = grok_home
        yield
        monitor.stop()

    app = FastAPI(
        title=NAME,
        description=DESCRIPTION,
        version="0.1.0",
        lifespan=lifespan,
    )

    if static_dir.is_dir():
        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    @app.get("/", response_class=HTMLResponse)
    async def index() -> FileResponse:
        return FileResponse(static_dir / "index.html")

    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        return {
            "ok": True,
            "offline": True,
            "redaction": "off",
            "grok_home": str(grok_home),
        }

    @app.get("/api/audit")
    async def api_audit(redact: bool = Query(False)) -> JSONResponse:
        report = run_audit(grok_home, redacted=redact)
        return JSONResponse(report.model_dump(mode="json"))

    @app.get("/api/report.md")
    async def api_report_md(redact: bool = Query(False)) -> HTMLResponse:
        report = run_audit(grok_home, redacted=redact)
        md = build_markdown_report(report)
        return HTMLResponse(md, media_type="text/markdown")

    @app.get("/api/snapshot")
    async def api_snapshot() -> dict[str, Any]:
        return monitor.snapshot()

    @app.get("/api/traffic")
    async def api_traffic() -> dict[str, Any]:
        """Live process + per-project upload/download counters."""
        # refresh once on request for snappy UI
        try:
            return monitor.traffic.sample()
        except Exception:
            return monitor.traffic.snapshot()

    @app.get("/api/uploads")
    async def api_uploads(
        max_events: int = Query(500, ge=1, le=5000),
        include_related: bool = Query(True),
    ) -> dict[str, Any]:
        """
        Full-log repo_state.upload scan — same coverage as:
          rg 'repo_state\\.upload' ~/.grok/logs/unified.jsonl
        Live events also stream on /ws/events as kind=repo_upload.
        """
        return scan_repo_state_uploads(
            grok_home,
            include_related=include_related,
            max_events=max_events,
        )

    @app.get("/api/events")
    async def api_events(limit: int = Query(200, ge=1, le=2000)) -> dict[str, Any]:
        return {"events": [e.model_dump(mode="json") for e in bus.history(limit)]}

    @app.websocket("/ws/events")
    async def ws_events(ws: WebSocket) -> None:
        await ws.accept()
        # send history first
        for e in bus.history(150):
            await ws.send_json(e.model_dump(mode="json"))
        q = bus.subscribe_async()
        try:
            while True:
                event = await q.get()
                if event is None:
                    break
                await ws.send_json(event.model_dump(mode="json"))
        except WebSocketDisconnect:
            pass
        finally:
            bus.unsubscribe_async(q)

    return app
