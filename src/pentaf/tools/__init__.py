"""Tool adapters. Each wraps a Kali CLI and normalizes output into Findings."""

from __future__ import annotations

from .base import Tool
from .ffuf import FfufTool
from .nikto import NiktoTool
from .nmap import NmapTool
from .nuclei import NucleiTool
from .sqlmap import SqlmapTool
from .whatweb import WhatWebTool
from .zap_baseline import ZapBaselineTool

# Registry in pipeline order. The orchestrator iterates this list.
ALL_TOOLS: list[type[Tool]] = [
    NmapTool,
    WhatWebTool,
    FfufTool,
    NiktoTool,
    NucleiTool,
    ZapBaselineTool,
    SqlmapTool,
]

__all__ = ["Tool", "ALL_TOOLS"]
