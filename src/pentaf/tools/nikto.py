"""nikto adapter — web server misconfiguration checks.

nikto's machine-readable formats are brittle across versions, so we parse the
stable human output: every finding line begins with "+ ".
"""

from __future__ import annotations

from ..config import Target
from ..core.models import Finding, Severity
from ..core.runner import CommandResult
from .base import Tool

# Substrings that bump a nikto line above INFO.
_MEDIUM_HINTS = ("osvdb", "cve-", "sql", "xss", "traversal", "injection", "disclosure")


class NiktoTool(Tool):
    name = "nikto"
    binary = "nikto"
    applies_to = ("web",)
    timeout = 600

    def build_argv(self, target: Target) -> list[str]:
        return ["nikto", "-host", target.base_url, "-nointeractive", "-ask", "no"]

    def parse(self, result: CommandResult, target: Target) -> list[Finding]:
        findings: list[Finding] = []
        for raw in result.stdout.splitlines():
            line = raw.strip()
            if not line.startswith("+ "):
                continue
            msg = line[2:].strip()
            # skip banner/informational scaffolding lines
            if msg.lower().startswith(("target ", "start time", "end time", "server:")):
                continue
            low = msg.lower()
            sev = Severity.MEDIUM if any(h in low for h in _MEDIUM_HINTS) else Severity.INFO
            findings.append(
                self._finding(
                    target,
                    severity=sev.value,
                    title=msg[:180],
                    location=target.base_url,
                    evidence=msg,
                )
            )
        return findings
