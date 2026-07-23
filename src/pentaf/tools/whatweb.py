"""whatweb adapter — technology fingerprinting via JSON output."""

from __future__ import annotations

import json

from ..config import Target
from ..core.models import Finding, Severity
from ..core.runner import CommandResult
from .base import Tool


class WhatWebTool(Tool):
    name = "whatweb"
    binary = "whatweb"
    applies_to = ("web", "api")
    timeout = 180

    def build_argv(self, target: Target) -> list[str]:
        return ["whatweb", "-a", "3", "--log-json=-", "--no-errors", target.base_url]

    def parse(self, result: CommandResult, target: Target) -> list[Finding]:
        findings: list[Finding] = []
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            plugins = entry.get("plugins", {})
            techs = sorted(plugins.keys())
            if not techs:
                continue
            findings.append(
                self._finding(
                    target,
                    severity=Severity.INFO.value,
                    title=f"Technologies detected: {', '.join(techs[:12])}"
                    + (" …" if len(techs) > 12 else ""),
                    location=entry.get("target", target.base_url),
                    evidence=", ".join(techs),
                )
            )
        return findings
