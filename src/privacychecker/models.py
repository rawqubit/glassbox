from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class RiskLevel(str, Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class Finding(BaseModel):
    id: str
    category: str
    severity: RiskLevel
    title: str
    summary: str
    path: str | None = None
    evidence: Any = None
    recommendation: str | None = None


class LiveEvent(BaseModel):
    ts: datetime = Field(default_factory=utc_now)
    kind: str  # session_tool | session_update | fs_change | socket | process | log | system
    source: str
    summary: str
    data: dict[str, Any] = Field(default_factory=dict)
    session_id: str | None = None


class SessionInfo(BaseModel):
    session_id: str
    cwd: str | None = None
    pid: int | None = None
    opened_at: str | None = None
    summary: str | None = None
    num_messages: int | None = None
    path: str | None = None
    updated_at: str | None = None
    size_bytes: int | None = None


class SocketInfo(BaseModel):
    pid: int
    process: str | None = None
    family: str
    type: str
    laddr: str | None = None
    raddr: str | None = None
    status: str | None = None


class ProcessInfo(BaseModel):
    pid: int
    name: str
    cmdline: list[str] = Field(default_factory=list)
    cwd: str | None = None
    cpu_percent: float | None = None
    memory_rss: int | None = None
    create_time: float | None = None
    status: str | None = None


class InventoryItem(BaseModel):
    path: str
    kind: str
    size_bytes: int
    mtime: float | None = None
    note: str | None = None


class AuditReport(BaseModel):
    generated_at: datetime = Field(default_factory=utc_now)
    grok_home: str
    score: int = 0  # 0-100 higher = more privacy exposure / activity surface
    score_label: str = "unknown"
    findings: list[Finding] = Field(default_factory=list)
    sessions: list[SessionInfo] = Field(default_factory=list)
    inventory: list[InventoryItem] = Field(default_factory=list)
    secrets: list[dict[str, Any]] = Field(default_factory=list)
    config_snapshot: dict[str, Any] = Field(default_factory=dict)
    totals: dict[str, Any] = Field(default_factory=dict)
    recommendations: list[str] = Field(default_factory=list)
    redacted: bool = False
