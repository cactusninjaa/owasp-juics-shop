"""Common interface for every tool adapter.

An adapter is responsible for two things, kept separate so parsing is unit-testable
without running the real binary:

  * `build_argv(target)`  -> the command line to execute
  * `parse(result, target)` -> list[Finding] from a CommandResult

`run(target)` glues them together via the async runner.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from ..config import Target
from ..core.models import Finding, Severity
from ..core.runner import CommandResult, run_command


class Tool(ABC):
    #: short id used in the registry, DB rows and UI
    name: str = "tool"
    #: the binary that must exist on PATH
    binary: str = ""
    #: only run against targets of these kinds ("web", "api", ...); empty = any
    applies_to: tuple[str, ...] = ()
    #: per-tool timeout override (seconds); None -> settings default
    timeout: int | None = None

    @abstractmethod
    def build_argv(self, target: Target) -> list[str]: ...

    @abstractmethod
    def parse(self, result: CommandResult, target: Target) -> list[Finding]: ...

    def applicable(self, target: Target) -> bool:
        return not self.applies_to or target.kind in self.applies_to

    async def run(self, target: Target) -> tuple[CommandResult, list[Finding]]:
        argv = self.build_argv(target)
        result = await run_command(argv, timeout=self.timeout)
        if not result.ok:
            return result, []
        try:
            findings = self.parse(result, target)
        except Exception as exc:  # a parser bug must not kill the whole scan
            findings = [
                Finding(
                    scan_id=0,
                    tool=self.name,
                    severity=Severity.INFO.value,
                    title=f"{self.name}: parser error ({exc})",
                    target=target.name,
                )
            ]
        return result, findings

    # small helper for adapters
    def _finding(self, target: Target, **kw) -> Finding:
        kw.setdefault("target", target.name)
        return Finding(scan_id=0, tool=self.name, **kw)
