"""Модели данных анализатора (Pydantic v2).

Модели повторяют схему отчёта агента ``dockcis.report/v1`` и добавляют
результаты анализа: рекомендации, оценку соответствия, сравнение сканов.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

REPORT_SCHEMA = "dockcis.report/v1"


class Status(StrEnum):
    PASS = "PASS"  # noqa: S105 — статус проверки, не пароль  # nosec B105
    FAIL = "FAIL"
    WARN = "WARN"
    INFO = "INFO"
    NA = "NA"
    WAIVED = "WAIVED"
    ERROR = "ERROR"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        return {"critical": 4, "high": 3, "medium": 2, "low": 1}[self.value]

    @property
    def label(self) -> str:
        return {"critical": "критическая", "high": "высокая", "medium": "средняя", "low": "низкая"}[
            self.value
        ]


TargetKind = Literal["daemon", "image", "container", "dockerfile"]


class Target(BaseModel):
    kind: TargetKind
    id: str = ""
    name: str


class Finding(BaseModel):
    rule_id: str
    title: str
    section: str
    severity: Severity
    status: Status
    target: Target
    evidence: str = ""
    remediation: str = ""
    fix: str = ""
    line: int | None = None  # строка Dockerfile для линтера
    source: Literal["agent", "analyzer"] = "agent"

    @property
    def key(self) -> tuple[str, str, str]:
        """Ключ для сопоставления результатов разных сканирований."""
        return (self.rule_id, self.target.kind, self.target.name)


class HostInfo(BaseModel):
    name: str = ""
    server_version: str = ""
    api_version: str = ""
    operating_system: str = ""
    os_type: str = ""
    kernel: str = ""
    endpoint: str = ""
    transport: str = ""
    tls: bool = False
    security_options: list[str] | None = None


class ImageInfo(BaseModel):
    id: str
    name: str = ""
    tags: list[str] | None = None
    created: str = ""
    size_bytes: int = 0
    os: str = ""
    architecture: str = ""
    user: str = ""
    os_release: dict[str, str] | None = None
    os_release_error: str = ""


class ContainerInfo(BaseModel):
    id: str
    name: str
    image: str = ""
    image_id: str = ""
    state: str = ""
    running: bool = False


class Inventory(BaseModel):
    images: list[ImageInfo] = Field(default_factory=list)
    containers: list[ContainerInfo] = Field(default_factory=list)


class ToolInfo(BaseModel):
    name: str
    version: str


class AgentReport(BaseModel):
    """Отчёт Go-агента, дополняемый анализатором."""

    model_config = ConfigDict(populate_by_name=True)

    schema_id: str = Field(alias="schema")
    tool: ToolInfo
    benchmark: str
    started_at: datetime
    finished_at: datetime
    duration_ms: int = 0
    host: HostInfo = Field(default_factory=HostInfo)
    inventory: Inventory = Field(default_factory=Inventory)
    summary: dict[str, int] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)

    @field_validator("schema_id")
    @classmethod
    def _known_schema(cls, v: str) -> str:
        if v != REPORT_SCHEMA:
            raise ValueError(f"неподдерживаемая схема отчёта: {v!r}, ожидается {REPORT_SCHEMA}")
        return v


class SectionScore(BaseModel):
    section: str
    compliance: float
    passed: int
    failed: int
    warned: int


class TargetScore(BaseModel):
    kind: TargetKind
    name: str
    compliance: float
    failed: int
    worst: Severity | None = None


class Score(BaseModel):
    compliance: float  # 0..100
    grade: Literal["A", "B", "C", "D", "F"]
    risk: int  # сумма весов нарушений
    by_status: dict[str, int]
    failed_by_severity: dict[str, int]
    sections: list[SectionScore]
    targets: list[TargetScore]


class ScanResult(BaseModel):
    """Проанализированный скан — то, что хранится и показывается пользователю."""

    id: int | None = None
    analyzed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    report: AgentReport
    score: Score

    def failures(self) -> list[Finding]:
        fails = [f for f in self.report.findings if f.status == Status.FAIL]
        return sorted(fails, key=lambda f: (-f.severity.rank, f.target.kind, f.target.name))


class ScanSummary(BaseModel):
    id: int
    analyzed_at: datetime
    host: str
    docker_version: str
    compliance: float
    grade: str
    failed: int
    critical: int
    images: int
    containers: int


class DiffEntry(BaseModel):
    rule_id: str
    title: str
    severity: Severity
    target: Target
    evidence: str = ""


class ScanDiff(BaseModel):
    base_id: int
    head_id: int
    compliance_delta: float
    new_failures: list[DiffEntry]
    fixed: list[DiffEntry]
    still_failing: int
