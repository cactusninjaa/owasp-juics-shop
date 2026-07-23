"""nmap adapter — service/version discovery, parsed from XML output."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from ..config import Target
from ..core.models import Finding, Severity
from ..core.runner import CommandResult
from .base import Tool


class NmapTool(Tool):
    name = "nmap"
    binary = "nmap"
    timeout = 600

    def build_argv(self, target: Target) -> list[str]:
        # -sV service detection, -T4 timing, XML to stdout for reliable parsing.
        return ["nmap", "-Pn", "-sV", "-T4", "-oX", "-", target.host]

    def parse(self, result: CommandResult, target: Target) -> list[Finding]:
        findings: list[Finding] = []
        root = ET.fromstring(result.stdout)
        for host in root.findall("host"):
            for port in host.findall("./ports/port"):
                state = port.find("state")
                if state is None or state.get("state") != "open":
                    continue
                portid = port.get("portid", "?")
                proto = port.get("protocol", "tcp")
                svc = port.find("service")
                name = svc.get("name", "unknown") if svc is not None else "unknown"
                product = svc.get("product", "") if svc is not None else ""
                version = svc.get("version", "") if svc is not None else ""
                banner = " ".join(x for x in (product, version) if x)
                findings.append(
                    self._finding(
                        target,
                        severity=Severity.INFO.value,
                        title=f"Open port {portid}/{proto} — {name}"
                        + (f" ({banner})" if banner else ""),
                        location=f"{target.host}:{portid}",
                        evidence=banner or name,
                    )
                )
        return findings
