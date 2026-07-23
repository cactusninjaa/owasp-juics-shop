"""OWASP ZAP baseline adapter — passive web scan.

zap-baseline.py prints one summary line per alert prefixed WARN-NEW / FAIL-NEW /
PASS. We parse those; they are stable and don't require reading a report file.
"""

from __future__ import annotations

from ..config import Target
from ..core.models import Finding, Severity
from ..core.runner import CommandResult
from .base import Tool


class ZapBaselineTool(Tool):
    name = "zap-baseline"
    binary = "zap-baseline.py"
    applies_to = ("web",)
    timeout = 900

    def build_argv(self, target: Target) -> list[str]:
        # -I => don't fail the process on warnings; -m 2 => 2 min passive spider.
        return ["zap-baseline.py", "-t", target.base_url, "-I", "-m", "2"]

    def parse(self, result: CommandResult, target: Target) -> list[Finding]:
        findings: list[Finding] = []
        for raw in result.stdout.splitlines():
            line = raw.strip()
            if line.startswith("FAIL-NEW:") or line.startswith("FAIL-INPROG:"):
                sev = Severity.HIGH
            elif line.startswith("WARN-NEW:") or line.startswith("WARN-INPROG:"):
                sev = Severity.MEDIUM
            else:
                continue
            msg = line.split(":", 1)[1].strip()
            findings.append(
                self._finding(
                    target,
                    severity=sev.value,
                    title=msg[:180],
                    location=target.base_url,
                    evidence=line,
                    reference="OWASP-ZAP",
                )
            )
        return findings
