"""FastAPI routes: dashboard, scan lifecycle, live SSE, findings, reports."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    RedirectResponse,
    StreamingResponse,
)
from fastapi.templating import Jinja2Templates
from sqlmodel import desc, select

from ..config import SETTINGS
from ..core.db import get_session
from ..core.models import Finding, Scan, Severity
from ..core.orchestrator import start_scan_background, subscribe
from ..core.scope import ScopeError
from ..report import generate_json_report, render_html_report

router = APIRouter()
_TEMPLATES = Path(__file__).parent / "templates"
templates = Jinja2Templates(directory=str(_TEMPLATES))


@router.get("/", response_class=HTMLResponse)
def dashboard(request: Request):
    with get_session() as s:
        scans = list(s.exec(select(Scan).order_by(desc(Scan.id)).limit(20)))
    return templates.TemplateResponse(
        request, "dashboard.html", {"targets": SETTINGS.targets, "scans": scans}
    )


@router.post("/scans")
async def new_scan(target: str = Form(...)):
    # Must be async: start_scan_background() schedules the scan via asyncio.create_task,
    # which needs a running event loop — a sync endpoint would run in a threadpool without one.
    try:
        scan_id = start_scan_background(target)
    except ScopeError as e:
        raise HTTPException(status_code=403, detail=str(e)) from e
    return RedirectResponse(url=f"/scans/{scan_id}", status_code=303)


@router.get("/scans/{scan_id}", response_class=HTMLResponse)
def scan_detail(request: Request, scan_id: int):
    with get_session() as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            raise HTTPException(404, "scan not found")
        findings = list(s.exec(select(Finding).where(Finding.scan_id == scan_id)))
    findings.sort(key=lambda f: (-Severity(f.severity).rank, f.tool))
    progress = json.loads(scan.progress_json or "{}")
    return templates.TemplateResponse(
        request, "scan.html", {"scan": scan, "progress": progress, "findings": findings}
    )


@router.get("/scans/{scan_id}/events")
async def scan_events(scan_id: int):
    """Server-Sent Events stream of live tool progress for a running scan."""
    queue = subscribe(scan_id)

    async def gen():
        # replay current status once, then stream
        yield "event: hello\ndata: {}\n\n"
        while True:
            try:
                event = await asyncio.wait_for(queue.get(), timeout=15)
            except TimeoutError:
                yield ": keep-alive\n\n"
                continue
            yield f"data: {json.dumps(event)}\n\n"
            if event.get("type") == "end":
                break

    return StreamingResponse(gen(), media_type="text/event-stream")


@router.get("/findings", response_class=HTMLResponse)
def all_findings(request: Request):
    with get_session() as s:
        findings = list(s.exec(select(Finding).order_by(desc(Finding.id)).limit(500)))
    findings.sort(key=lambda f: (-Severity(f.severity).rank, f.tool))
    return templates.TemplateResponse(request, "findings.html", {"findings": findings})


@router.get("/api/scans/{scan_id}")
def api_scan(scan_id: int):
    with get_session() as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            raise HTTPException(404, "scan not found")
        n = len(list(s.exec(select(Finding).where(Finding.scan_id == scan_id))))
    return JSONResponse(
        {
            "id": scan.id,
            "target": scan.target_name,
            "status": scan.status,
            "findings": n,
            "progress": json.loads(scan.progress_json or "{}"),
        }
    )


@router.get("/scans/{scan_id}/report.html")
def report_html(scan_id: int):
    path = render_html_report(scan_id)
    return FileResponse(path, media_type="text/html")


@router.get("/scans/{scan_id}/report.json")
def report_json(scan_id: int):
    path = generate_json_report(scan_id)
    return FileResponse(path, media_type="application/json")
