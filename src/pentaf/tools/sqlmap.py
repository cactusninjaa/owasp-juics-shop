"""sqlmap adapter — targeted SQL-injection confirmation.

This is the framework's one *exploitation* (not just detection) step, and it is
deliberately narrow: sqlmap needs a concrete injectable parameter. For DVWA the
classic target is the ?id= parameter on the SQLi page, which requires an
authenticated session cookie (PHPSESSID) plus security=low.

Provide the cookie via PENTAF_DVWA_COOKIE, e.g.:
    export PENTAF_DVWA_COOKIE="PHPSESSID=abc123; security=low"

If no injectable URL is known for a target, the adapter reports nothing — this is
itself a talking point about the limits of automated exploitation.
"""

from __future__ import annotations

import os

from ..config import Target
from ..core.models import Finding, Severity
from ..core.runner import CommandResult
from .base import Tool

# Per-target injectable endpoints. Extend as you learn a target.
INJECTABLE = {
    "dvwa": {
        "path": "/vulnerabilities/sqli/?id=1&Submit=Submit",
        "cookie_env": "PENTAF_DVWA_COOKIE",
    },
}


class SqlmapTool(Tool):
    name = "sqlmap"
    binary = "sqlmap"
    applies_to = ("web", "api")
    timeout = 900

    def _spec(self, target: Target) -> dict | None:
        return INJECTABLE.get(target.name)

    def applicable(self, target: Target) -> bool:
        return super().applicable(target) and self._spec(target) is not None

    def build_argv(self, target: Target) -> list[str]:
        spec = self._spec(target) or {}
        url = target.base_url + spec.get("path", "/")
        argv = [
            "sqlmap",
            "-u",
            url,
            "--batch",
            "--level",
            "1",
            "--risk",
            "1",
            "--technique",
            "BEU",
            "-p",
            "id",
        ]
        cookie = os.environ.get(spec.get("cookie_env", ""), "")
        if cookie:
            argv += ["--cookie", cookie]
        return argv

    def parse(self, result: CommandResult, target: Target) -> list[Finding]:
        out = result.stdout
        findings: list[Finding] = []
        # sqlmap announces a confirmed injection with these markers.
        confirmed = (
            "is vulnerable" in out
            or "Parameter:" in out
            or "sqlmap identified the following injection point" in out
        )
        if confirmed:
            evidence_lines = [
                ln
                for ln in out.splitlines()
                if any(k in ln for k in ("Parameter:", "Type:", "Title:", "Payload:"))
            ]
            findings.append(
                self._finding(
                    target,
                    severity=Severity.HIGH.value,
                    title="SQL injection confirmed (sqlmap)",
                    location=self.build_argv(target)[2],
                    evidence="\n".join(evidence_lines)
                    or "sqlmap reported the parameter as injectable",
                    reference="CWE-89",
                )
            )
        return findings
