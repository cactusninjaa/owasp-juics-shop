"""Command-line interface.

pentaf targets                 list authorized targets
pentaf scan <target>           run the full pipeline (headless), print summary
pentaf report <scan_id>        (re)generate HTML + JSON reports
pentaf serve                   launch the web dashboard
"""

from __future__ import annotations

import argparse
import asyncio
import sys

from .config import SETTINGS
from .core.db import get_session, init_db
from .core.models import Finding, Severity
from .core.orchestrator import run_scan
from .core.scope import ScopeError
from .report import generate_json_report, render_html_report


def _cmd_targets(_: argparse.Namespace) -> int:
    for t in SETTINGS.targets:
        print(f"{t.name:12s} {t.base_url:32s} {t.kind:6s} {t.notes}")
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    init_db()
    try:
        scan_id = asyncio.run(run_scan(args.target))
    except ScopeError as e:
        print(f"[REFUSED] {e}", file=sys.stderr)
        return 2

    from sqlmodel import select

    with get_session() as s:
        findings = list(s.exec(select(Finding).where(Finding.scan_id == scan_id)))
    findings.sort(key=lambda f: -Severity(f.severity).rank)

    print(f"\nScan #{scan_id} — {args.target} — {len(findings)} findings")
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    print("  " + "  ".join(f"{k}:{v}" for k, v in counts.items()) or "  (none)")
    for f in findings[:25]:
        print(f"  [{f.severity:8s}] {f.tool:12s} {f.title}")

    html = render_html_report(scan_id)
    js = generate_json_report(scan_id)
    print(f"\nReports: {html}  |  {js}")
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    html = render_html_report(args.scan_id)
    js = generate_json_report(args.scan_id)
    print(f"{html}\n{js}")
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    uvicorn.run("pentaf.main:app", host=args.host, port=args.port, reload=False)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pentaf", description="Pentest Automation Framework")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("targets", help="list authorized targets").set_defaults(func=_cmd_targets)

    p_scan = sub.add_parser("scan", help="run the full pipeline against a target")
    p_scan.add_argument("target", help="target name or in-scope host/URL")
    p_scan.set_defaults(func=_cmd_scan)

    p_rep = sub.add_parser("report", help="regenerate reports for a scan id")
    p_rep.add_argument("scan_id", type=int)
    p_rep.set_defaults(func=_cmd_report)

    p_serve = sub.add_parser("serve", help="launch the web dashboard")
    p_serve.add_argument("--host", default="0.0.0.0")
    p_serve.add_argument("--port", type=int, default=8000)
    p_serve.set_defaults(func=_cmd_serve)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
