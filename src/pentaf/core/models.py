"""Persistence models: Scan and Finding, plus lightweight enums."""

from __future__ import annotations

import enum
from datetime import UTC, datetime

from sqlmodel import Field, SQLModel


def _utcnow() -> datetime:
    return datetime.now(UTC)


class Severity(enum.StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[self.value]


class ScanStatus(enum.StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"


class Scan(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    target_name: str
    target_host: str
    status: str = Field(default=ScanStatus.PENDING.value)
    started_at: datetime = Field(default_factory=_utcnow)
    finished_at: datetime | None = None
    # JSON blob of per-tool progress: {tool: {"status":..., "returncode":..., "log_tail":...}}
    progress_json: str = Field(default="{}")
    error: str | None = None


class Finding(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    scan_id: int = Field(foreign_key="scan.id", index=True)
    tool: str
    severity: str = Field(default=Severity.INFO.value)
    title: str
    target: str = ""
    location: str = ""  # URL / port / parameter the finding applies to
    evidence: str = ""  # raw excerpt proving the finding
    reference: str = ""  # CVE / CWE / template id
    created_at: datetime = Field(default_factory=_utcnow)
