"""Scan orchestration.

Resolves a target through the scope gate, runs each applicable tool in pipeline
order, persists findings, and streams per-tool progress. Progress is exposed both
via the DB (`Scan.progress_json`) and an in-memory async queue the web layer
subscribes to for live SSE updates.
"""

from __future__ import annotations

import asyncio
import json
from collections import defaultdict
from datetime import UTC, datetime

from ..config import SETTINGS, Settings, Target
from ..tools import ALL_TOOLS
from .db import get_session
from .models import Finding, Scan, ScanStatus
from .scope import resolve_target

# scan_id -> list of subscriber queues for live progress events
_subscribers: dict[int, list[asyncio.Queue]] = defaultdict(list)


def subscribe(scan_id: int) -> asyncio.Queue:
    q: asyncio.Queue = asyncio.Queue()
    _subscribers[scan_id].append(q)
    return q


def _emit(scan_id: int, event: dict) -> None:
    for q in _subscribers.get(scan_id, []):
        q.put_nowait(event)


def create_scan(target: Target) -> int:
    with get_session() as s:
        scan = Scan(
            target_name=target.name,
            target_host=target.host,
            status=ScanStatus.PENDING.value,
        )
        s.add(scan)
        s.commit()
        s.refresh(scan)
        return scan.id  # type: ignore[return-value]


async def run_scan(target_ref: str, settings: Settings | None = None) -> int:
    """Full pipeline for one target, run to completion. Returns the scan id."""
    settings = settings or SETTINGS
    target = resolve_target(target_ref, settings)  # raises ScopeError if off-scope
    scan_id = create_scan(target)
    await _execute(scan_id, target)
    return scan_id


def start_scan_background(target_ref: str, settings: Settings | None = None) -> int:
    """Resolve + create the scan synchronously, then run the pipeline as a task.

    Returns immediately with the scan id so the web layer can redirect to the live
    view. Raises ScopeError before scheduling if the target is off-scope.
    """
    settings = settings or SETTINGS
    target = resolve_target(target_ref, settings)
    scan_id = create_scan(target)

    async def _guarded() -> None:
        try:
            await _execute(scan_id, target)
        except Exception as exc:  # surface unexpected failures on the scan row
            _set_status(scan_id, ScanStatus.FAILED)
            _emit(scan_id, {"type": "scan_status", "status": "failed", "error": str(exc)})
            _emit(scan_id, {"type": "end"})

    asyncio.create_task(_guarded())
    return scan_id


async def _execute(scan_id: int, target: Target) -> None:
    progress: dict[str, dict] = {}
    _set_status(scan_id, ScanStatus.RUNNING)
    _emit(scan_id, {"type": "scan_status", "status": "running"})

    tools = [T() for T in ALL_TOOLS]
    for tool in tools:
        if not tool.applicable(target):
            progress[tool.name] = {"status": "skipped", "reason": "not applicable"}
            _persist_progress(scan_id, progress)
            _emit(scan_id, {"type": "tool", "tool": tool.name, "status": "skipped"})
            continue

        progress[tool.name] = {"status": "running"}
        _persist_progress(scan_id, progress)
        _emit(scan_id, {"type": "tool", "tool": tool.name, "status": "running"})

        result, findings = await tool.run(target)

        if result.missing:
            state = "missing"
        elif result.timed_out:
            state = "timeout"
        else:
            state = "done"

        for f in findings:
            f.scan_id = scan_id
        _save_findings(findings)

        progress[tool.name] = {
            "status": state,
            "returncode": result.returncode,
            "duration": round(result.duration, 1),
            "findings": len(findings),
            "command": result.command,
            "log_tail": (result.stdout or result.stderr)[-1200:],
        }
        _persist_progress(scan_id, progress)
        _emit(
            scan_id,
            {
                "type": "tool",
                "tool": tool.name,
                "status": state,
                "findings": len(findings),
                "command": result.command,
            },
        )

    _set_status(scan_id, ScanStatus.DONE)
    _emit(scan_id, {"type": "scan_status", "status": "done"})
    _emit(scan_id, {"type": "end"})


# --- persistence helpers ---------------------------------------------------


def _set_status(scan_id: int, status: ScanStatus) -> None:
    with get_session() as s:
        scan = s.get(Scan, scan_id)
        if scan:
            scan.status = status.value
            if status in (ScanStatus.DONE, ScanStatus.FAILED):
                scan.finished_at = datetime.now(UTC)
            s.add(scan)
            s.commit()


def _persist_progress(scan_id: int, progress: dict) -> None:
    with get_session() as s:
        scan = s.get(Scan, scan_id)
        if scan:
            scan.progress_json = json.dumps(progress)
            s.add(scan)
            s.commit()


def _save_findings(findings: list[Finding]) -> None:
    if not findings:
        return
    with get_session() as s:
        for f in findings:
            s.add(f)
        s.commit()
