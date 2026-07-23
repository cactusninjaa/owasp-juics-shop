"""ffuf adapter — content/directory discovery, JSON output parsed for hits."""

from __future__ import annotations

import json
import os

from ..config import Target
from ..core.models import Finding, Severity
from ..core.runner import CommandResult
from .base import Tool

# A small built-in wordlist keeps the framework self-contained; override with
# PENTAF_WORDLIST to point at e.g. /usr/share/seclists/... on Kali.
DEFAULT_WORDLIST = os.environ.get("PENTAF_WORDLIST", "/usr/share/wordlists/dirb/common.txt")


class FfufTool(Tool):
    name = "ffuf"
    binary = "ffuf"
    applies_to = ("web", "api")
    timeout = 420

    def build_argv(self, target: Target) -> list[str]:
        return [
            "ffuf",
            "-u",
            f"{target.base_url}/FUZZ",
            "-w",
            DEFAULT_WORDLIST,
            "-mc",
            "200,204,301,302,307,401,403",
            "-of",
            "json",
            "-o",
            "/dev/stdout",
            "-s",
        ]

    def parse(self, result: CommandResult, target: Target) -> list[Finding]:
        findings: list[Finding] = []
        try:
            data = json.loads(result.stdout or "{}")
        except json.JSONDecodeError:
            return findings
        for r in data.get("results", []):
            status = r.get("status")
            url = r.get("url", "")
            sev = Severity.LOW if status in (401, 403) else Severity.INFO
            findings.append(
                self._finding(
                    target,
                    severity=sev.value,
                    title=f"Discovered path [{status}]: {r.get('input', {}).get('FUZZ', url)}",
                    location=url,
                    evidence=f"status={status} length={r.get('length')} words={r.get('words')}",
                )
            )
        return findings
