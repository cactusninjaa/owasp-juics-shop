"""Report generation: self-contained HTML + machine-readable JSON."""

from __future__ import annotations

import json
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlmodel import select

from ..config import REPORT_DIR
from ..core.db import get_session
from ..core.models import Finding, Scan, Severity

_TEMPLATES = Path(__file__).parent / "templates"
_env = Environment(
    loader=FileSystemLoader(str(_TEMPLATES)),
    autoescape=select_autoescape(["html", "j2"]),
)

_SEV_ORDER = ["critical", "high", "medium", "low", "info"]


def _collect(scan_id: int) -> tuple[Scan, list[Finding]]:
    with get_session() as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            raise ValueError(f"scan {scan_id} not found")
        findings = list(s.exec(select(Finding).where(Finding.scan_id == scan_id)))
        findings.sort(key=lambda f: (-Severity(f.severity).rank, f.tool))
        return scan, findings


def _summary(findings: list[Finding]) -> dict[str, int]:
    counts = {sev: 0 for sev in _SEV_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def render_html_report(scan_id: int, out_dir: Path | None = None) -> Path:
    scan, findings = _collect(scan_id)
    html = _env.get_template("report.html.j2").render(
        scan=scan,
        findings=findings,
        summary=_summary(findings),
        sev_order=_SEV_ORDER,
        total=len(findings),
    )
    out_dir = out_dir or REPORT_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"scan-{scan_id}.html"
    path.write_text(html)
    return path


def generate_json_report(scan_id: int, out_dir: Path | None = None) -> Path:
    scan, findings = _collect(scan_id)
    payload = {
        "scan": {
            "id": scan.id,
            "target": scan.target_name,
            "host": scan.target_host,
            "status": scan.status,
            "started_at": scan.started_at.isoformat(),
            "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
        },
        "summary": _summary(findings),
        "findings": [
            {
                "tool": f.tool,
                "severity": f.severity,
                "title": f.title,
                "location": f.location,
                "evidence": f.evidence,
                "reference": f.reference,
            }
            for f in findings
        ],
    }
    out_dir = out_dir or REPORT_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"scan-{scan_id}.json"
    path.write_text(json.dumps(payload, indent=2))
    return path
