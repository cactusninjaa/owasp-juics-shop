"""Async subprocess runner: the one place external tools are executed.

Every tool goes through `run_command`, which enforces a timeout, captures
stdout/stderr, and reports cleanly when a binary is missing (so a Kali box
without, say, nuclei degrades gracefully instead of crashing a scan).
"""

from __future__ import annotations

import asyncio
import shutil
import time
from dataclasses import dataclass

from ..config import SETTINGS


@dataclass
class CommandResult:
    argv: list[str]
    returncode: int
    stdout: str
    stderr: str
    duration: float
    timed_out: bool = False
    missing: bool = False  # binary not found on PATH

    @property
    def command(self) -> str:
        return " ".join(self.argv)

    @property
    def ok(self) -> bool:
        return not self.missing and not self.timed_out


def tool_available(binary: str) -> bool:
    return shutil.which(binary) is not None


async def run_command(
    argv: list[str],
    timeout: int | None = None,
    input_text: str | None = None,
) -> CommandResult:
    """Run argv, capturing output with a wall-clock timeout."""
    timeout = timeout or SETTINGS.default_timeout
    binary = argv[0]

    if not tool_available(binary):
        return CommandResult(
            argv=argv,
            returncode=127,
            stdout="",
            stderr=f"{binary}: not found on PATH",
            duration=0.0,
            missing=True,
        )

    start = time.monotonic()
    proc = await asyncio.create_subprocess_exec(
        *argv,
        stdin=asyncio.subprocess.PIPE if input_text else None,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(input_text.encode() if input_text else None),
            timeout=timeout,
        )
    except TimeoutError:
        proc.kill()
        await proc.wait()
        return CommandResult(
            argv=argv,
            returncode=-9,
            stdout="",
            stderr=f"timed out after {timeout}s",
            duration=time.monotonic() - start,
            timed_out=True,
        )

    return CommandResult(
        argv=argv,
        returncode=proc.returncode if proc.returncode is not None else -1,
        stdout=stdout.decode(errors="replace"),
        stderr=stderr.decode(errors="replace"),
        duration=time.monotonic() - start,
    )
