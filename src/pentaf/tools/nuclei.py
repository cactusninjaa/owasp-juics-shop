"""nuclei adapter — templated vulnerability/CVE detection via JSONL output."""

from __future__ import annotations

import json

from ..config import Target
from ..core.models import Finding, Severity
from ..core.runner import CommandResult
from .base import Tool

_SEV_MAP = {
    "info": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
    "unknown": Severity.INFO,
}


class NucleiTool(Tool):
    name = "nuclei"
    binary = "nuclei"
    applies_to = ("web", "api")
    timeout = 900

    def build_argv(self, target: Target) -> list[str]:
        return ["nuclei", "-u", target.base_url, "-jsonl", "-silent", "-nc"]

    def parse(self, result: CommandResult, target: Target) -> list[Finding]:
        findings: list[Finding] = []
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            info = ev.get("info", {})
            sev = _SEV_MAP.get(str(info.get("severity", "info")).lower(), Severity.INFO)
            refs = info.get("reference") or []
            classification = info.get("classification") or {}
            cve = classification.get("cve-id")
            reference = cve[0] if isinstance(cve, list) and cve else ev.get("template-id", "")
            findings.append(
                self._finding(
                    target,
                    severity=sev.value,
                    title=info.get("name", ev.get("template-id", "nuclei match")),
                    location=ev.get("matched-at", target.base_url),
                    evidence=(", ".join(refs) if isinstance(refs, list) else str(refs))[:400],
                    reference=str(reference),
                )
            )
        return findings
