"""Количественная оценка соответствия бенчмарку.

Соответствие считается как взвешенная доля выполненных требований:

    compliance = 100 * (Σw(PASS) + 0.5·Σw(WARN)) / Σw(PASS ∪ WARN ∪ FAIL),

где вес w зависит от критичности правила. Статусы INFO, NA, WAIVED и ERROR
в расчёт не входят: они не говорят ни о выполнении, ни о нарушении.
Риск — сумма весов нарушенных требований. Наличие хотя бы одного
критического нарушения ограничивает итоговую оценку уровнем D.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable

from dockcis.models import Finding, Score, SectionScore, Severity, Status, TargetScore

WEIGHTS = {Severity.CRITICAL: 10, Severity.HIGH: 6, Severity.MEDIUM: 3, Severity.LOW: 1}
WARN_CREDIT = 0.5
GRADE_THRESHOLDS = (("A", 90.0), ("B", 80.0), ("C", 70.0), ("D", 60.0))
EVALUATED = {Status.PASS, Status.WARN, Status.FAIL}


def compliance(findings: Iterable[Finding]) -> float:
    total = earned = 0.0
    for f in findings:
        if f.status not in EVALUATED:
            continue
        w = WEIGHTS[f.severity]
        total += w
        if f.status == Status.PASS:
            earned += w
        elif f.status == Status.WARN:
            earned += w * WARN_CREDIT
    return round(100.0 * earned / total, 1) if total else 100.0


def grade(value: float, has_critical: bool) -> str:
    letter = "F"
    for g, threshold in GRADE_THRESHOLDS:
        if value >= threshold:
            letter = g
            break
    if has_critical and letter in ("A", "B", "C"):
        letter = "D"
    return letter


def compute(findings: list[Finding]) -> Score:
    by_status: dict[str, int] = defaultdict(int)
    failed_by_sev: dict[str, int] = {s.value: 0 for s in Severity}
    risk = 0
    sections: dict[str, list[Finding]] = defaultdict(list)
    targets: dict[tuple[str, str], list[Finding]] = defaultdict(list)

    for f in findings:
        by_status[f.status.value] += 1
        sections[f.section].append(f)
        targets[(f.target.kind, f.target.name)].append(f)
        if f.status == Status.FAIL:
            failed_by_sev[f.severity.value] += 1
            risk += WEIGHTS[f.severity]

    section_scores = [
        SectionScore(
            section=name,
            compliance=compliance(items),
            passed=sum(f.status == Status.PASS for f in items),
            failed=sum(f.status == Status.FAIL for f in items),
            warned=sum(f.status == Status.WARN for f in items),
        )
        for name, items in sorted(sections.items(), key=lambda kv: _section_order(kv[0]))
    ]

    target_scores = []
    for (kind, name), items in targets.items():
        fails = [f for f in items if f.status == Status.FAIL]
        worst = max((f.severity for f in fails), key=lambda s: s.rank, default=None)
        target_scores.append(
            TargetScore(
                kind=kind, name=name, compliance=compliance(items), failed=len(fails), worst=worst
            )
        )
    kind_order = {"daemon": 0, "image": 1, "container": 2, "dockerfile": 3}
    target_scores.sort(key=lambda t: (kind_order[t.kind], t.compliance, t.name))

    value = compliance(findings)
    return Score(
        compliance=value,
        grade=grade(value, failed_by_sev[Severity.CRITICAL.value] > 0),
        risk=risk,
        by_status=dict(by_status),
        failed_by_severity=failed_by_sev,
        sections=section_scores,
        targets=target_scores,
    )


def _section_order(section: str) -> tuple[int, str]:
    head = section.split(" ", 1)[0]
    return (int(head), section) if head.isdigit() else (99, section)
