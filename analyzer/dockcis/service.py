"""Фасад анализатора: проверка отчёта, обогащение, оценка, сохранение."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, date, datetime
from typing import Any

from pydantic import ValidationError

from dockcis import scoring
from dockcis.agent import Agent, ScanOptions
from dockcis.catalog import Catalog
from dockcis.enrich import enrich
from dockcis.eol import EolDatabase
from dockcis.models import AgentReport, ScanResult
from dockcis.storage import ScanStore


class ReportError(ValueError):
    """Отчёт агента не соответствует схеме."""


class Analyzer:
    def __init__(
        self,
        catalog: Catalog | None = None,
        eol: EolDatabase | None = None,
        warn_days: int = 90,
        today: Callable[[], date] = date.today,
    ):
        self.catalog = catalog or Catalog.load()
        self.eol = eol or EolDatabase.load()
        self.warn_days = warn_days
        self._today = today

    def parse(self, raw: dict[str, Any] | str | bytes) -> AgentReport:
        try:
            if isinstance(raw, dict):
                return AgentReport.model_validate(raw)
            return AgentReport.model_validate_json(raw)
        except ValidationError as exc:
            raise ReportError(
                f"некорректный отчёт агента: {exc.error_count()} ошибок; {exc.errors()[0]['msg']}"
            ) from exc

    def analyze(self, raw: dict[str, Any] | str | bytes | AgentReport) -> ScanResult:
        report = raw if isinstance(raw, AgentReport) else self.parse(raw)
        enriched = enrich(report, self.catalog, self.eol, self._today(), self.warn_days)
        return ScanResult(
            analyzed_at=datetime.now(UTC), report=enriched, score=scoring.compute(enriched.findings)
        )


class ScanService:
    def __init__(self, analyzer: Analyzer, store: ScanStore, agent: Agent | None = None):
        self.analyzer = analyzer
        self.store = store
        self.agent = agent

    def run_scan(self, opts: ScanOptions | None = None) -> ScanResult:
        if self.agent is None:
            raise RuntimeError("агент не настроен: задайте DOCKCIS_AGENT_URL или DOCKCIS_AGENT_BIN")
        raw = self.agent.scan(opts or ScanOptions())
        return self.import_report(raw)

    def import_report(self, raw: dict[str, Any] | str | bytes) -> ScanResult:
        result = self.analyzer.analyze(raw)
        scan_id = self.store.add(result)
        return result.model_copy(update={"id": scan_id})
