"""Обогащение отчёта агента: рекомендации из каталога и проверки версий.

Анализатор добавляет к результатам агента две проверки «уязвимых версий»:
EXT-1 — срок поддержки базового дистрибутива образа (по /etc/os-release),
EXT-2 — срок поддержки ветки Docker Engine демона.
"""

from __future__ import annotations

from datetime import date

from dockcis.catalog import Catalog, CatalogEntry
from dockcis.eol import OS_ID_TO_PRODUCT, EolDatabase, SupportState
from dockcis.models import AgentReport, Finding, Severity, Status, Target

STATE_TO_STATUS = {
    SupportState.EOL: Status.FAIL,
    SupportState.EXPIRING: Status.WARN,
    SupportState.SUPPORTED: Status.PASS,
    SupportState.UNKNOWN: Status.NA,
}


def _ext_finding(entry: CatalogEntry, target: Target, status: Status, evidence: str) -> Finding:
    return Finding(
        rule_id=entry.rule_id,
        title=entry.title,
        section=entry.section,
        severity=entry.severity or Severity.HIGH,
        status=status,
        target=target,
        evidence=evidence,
        remediation=entry.remediation,
        fix=entry.fix,
        source="analyzer",
    )


def check_base_images(
    report: AgentReport, catalog: Catalog, eol: EolDatabase, today: date, warn_days: int
) -> list[Finding]:
    entry = catalog.get("EXT-1")
    if entry is None:
        return []
    out = []
    for img in report.inventory.images:
        target = Target(kind="image", id=img.id, name=img.name or img.id[:19])
        osr = img.os_release or {}
        os_id, version = osr.get("ID", ""), osr.get("VERSION_ID", "")
        if not osr:
            reason = img.os_release_error or "сканирование выполнено без --deep"
            out.append(_ext_finding(entry, target, Status.NA, f"os-release недоступен: {reason}"))
            continue
        product = OS_ID_TO_PRODUCT.get(os_id)
        if product is None or not version:
            pretty = osr.get("PRETTY_NAME", os_id or "неизвестный дистрибутив")
            out.append(
                _ext_finding(entry, target, Status.NA, f"{pretty}: нет данных о сроках поддержки")
            )
            continue
        st = eol.status(product, version, today, warn_days)
        out.append(_ext_finding(entry, target, STATE_TO_STATUS[st.state], st.describe()))
    return out


def check_engine(
    report: AgentReport, catalog: Catalog, eol: EolDatabase, today: date, warn_days: int
) -> list[Finding]:
    entry = catalog.get("EXT-2")
    if entry is None or not report.host.server_version:
        return []
    target = Target(kind="daemon", id="", name=report.host.name or "docker-daemon")
    for f in report.findings:
        if f.target.kind == "daemon":
            target = f.target
            break
    st = eol.status("docker-engine", report.host.server_version, today, warn_days)
    return [_ext_finding(entry, target, STATE_TO_STATUS[st.state], st.describe())]


def enrich(
    report: AgentReport,
    catalog: Catalog,
    eol: EolDatabase,
    today: date | None = None,
    warn_days: int = 90,
) -> AgentReport:
    """Возвращает копию отчёта с рекомендациями и проверками EXT-1/EXT-2."""
    today = today or date.today()
    findings = []
    for f in report.findings:
        if f.source == "analyzer":
            continue  # повторный анализ не дублирует собственные проверки
        entry = catalog.get(f.rule_id)
        if entry is not None:
            f = f.model_copy(update={"remediation": entry.remediation, "fix": entry.fix})
        findings.append(f)
    findings += check_engine(report, catalog, eol, today, warn_days)
    findings += check_base_images(report, catalog, eol, today, warn_days)

    summary: dict[str, int] = {}
    for f in findings:
        summary[f.status.value] = summary.get(f.status.value, 0) + 1
    return report.model_copy(update={"findings": findings, "summary": summary})
