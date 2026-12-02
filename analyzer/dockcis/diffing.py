"""Сравнение двух сканирований: новые и устранённые нарушения."""

from __future__ import annotations

from dockcis.models import DiffEntry, Finding, ScanDiff, ScanResult, Status


def _entry(f: Finding) -> DiffEntry:
    return DiffEntry(
        rule_id=f.rule_id, title=f.title, severity=f.severity, target=f.target, evidence=f.evidence
    )


def diff(base: ScanResult, head: ScanResult) -> ScanDiff:
    base_fail = {f.key: f for f in base.report.findings if f.status == Status.FAIL}
    head_fail = {f.key: f for f in head.report.findings if f.status == Status.FAIL}
    head_pass = {f.key for f in head.report.findings if f.status == Status.PASS}

    new = [_entry(f) for k, f in head_fail.items() if k not in base_fail]
    # устранённым считается только переход FAIL → PASS: NA (остановленный контейнер,
    # скан без --deep), WAIVED и ERROR — не исправление, как и исчезнувший объект
    fixed = [_entry(f) for k, f in base_fail.items() if k in head_pass]
    order = lambda e: (-e.severity.rank, e.target.kind, e.target.name, e.rule_id)  # noqa: E731
    return ScanDiff(
        base_id=base.id or 0,
        head_id=head.id or 0,
        compliance_delta=round(head.score.compliance - base.score.compliance, 1),
        new_failures=sorted(new, key=order),
        fixed=sorted(fixed, key=order),
        still_failing=len(base_fail.keys() & head_fail.keys()),
    )
