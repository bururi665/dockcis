"""Каталог, сроки поддержки, обогащение, оценка и сравнение сканов."""

from __future__ import annotations

from datetime import date

import pytest

from dockcis.catalog import Catalog
from dockcis.diffing import diff
from dockcis.eol import EolDatabase, SupportState
from dockcis.models import Finding, Severity, Status, Target
from dockcis.scoring import compliance, compute, grade
from dockcis.service import ReportError

from .conftest import TODAY

AGENT_RULE_IDS = {
    "2.1",
    "2.2",
    "2.3",
    "2.5",
    "2.6",
    "2.7",
    "2.9",
    "2.12",
    "2.13",
    "2.15",
    "2.18",
    "4.1",
    "4.4",
    "4.5",
    "4.6",
    "4.7",
    "4.9",
    "4.10",
    "5.1",
    "5.2",
    "5.3",
    "5.4",
    "5.5",
    "5.6",
    "5.7",
    "5.8",
    "5.9",
    "5.10",
    "5.11",
    "5.12",
    "5.13",
    "5.14",
    "5.15",
    "5.16",
    "5.17",
    "5.18",
    "5.19",
    "5.20",
    "5.21",
    "5.22",
    "5.25",
    "5.26",
    "5.27",
    "5.29",
    "5.30",
    "5.31",
    "5.32",
    "EXT-3",
    "EXT-4",
}


def test_catalog_covers_all_agent_rules(catalog: Catalog) -> None:
    missing = AGENT_RULE_IDS - catalog.ids()
    assert not missing, f"нет рекомендаций для правил {sorted(missing)}"
    for rid in catalog.ids():
        assert catalog.get(rid).remediation, rid


def test_catalog_analyzer_rules_fully_described(catalog: Catalog) -> None:
    for rid in ("EXT-1", "EXT-2"):
        e = catalog.get(rid)
        assert e.title and e.section and e.severity == Severity.HIGH


@pytest.mark.parametrize(
    ("product", "version", "cycle", "state"),
    [
        ("debian", "10", "10", SupportState.EOL),
        ("debian", "12", "12", SupportState.SUPPORTED),
        ("alpine-linux", "3.20.3", "3.20", SupportState.EOL),
        ("alpine-linux", "3.21.2", "3.21", SupportState.EXPIRING),  # EOL 2026-11-01
        ("alpine-linux", "3.22.1", "3.22", SupportState.SUPPORTED),
        ("ubuntu", "20.04", "20.04", SupportState.EOL),
        ("docker-engine", "29.1.3", "29", SupportState.SUPPORTED),
        ("docker-engine", "26.1.4", "26.1", SupportState.EOL),
    ],
)
def test_eol_status(
    eol_db: EolDatabase, product: str, version: str, cycle: str, state: SupportState
) -> None:
    st = eol_db.status(product, version, TODAY, warn_days=90)
    assert st.cycle is not None and st.cycle.cycle == cycle
    assert st.state == state
    assert version in st.describe()


def test_eol_unknown_and_prefix_safety(eol_db: EolDatabase) -> None:
    assert eol_db.status("debian", "99", TODAY).state == SupportState.UNKNOWN
    # 3.2 не должен совпадать с 3.20.x
    assert eol_db.find_cycle("alpine-linux", "3.20.1").cycle == "3.20"
    assert eol_db.latest_cycle("debian").cycle == "13"


def test_eol_from_dict_handles_boolean() -> None:
    db = EolDatabase.from_dict({"products": {"x": [{"cycle": "1", "eol": False}]}})
    st = db.status("x", "1.5", date(2030, 1, 1))
    assert st.state == SupportState.SUPPORTED and "не объявлен" in st.describe()


def test_analyze_enriches_and_adds_version_checks(analyzer) -> None:
    from .conftest import BASE_REPORT

    result = analyzer.analyze(BASE_REPORT)
    by_key = {(f.rule_id, f.target.name): f for f in result.report.findings}

    assert by_key[("5.5", "legacy-web")].remediation.startswith("Не используйте --privileged")
    ext1_legacy = by_key[("EXT-1", "legacy/web:latest")]
    assert ext1_legacy.status == Status.FAIL and "2024-06-30" in ext1_legacy.evidence
    assert by_key[("EXT-1", "shop/api:1.4.2")].status == Status.PASS
    assert by_key[("EXT-1", "distroless/app:1")].status == Status.NA
    ext2 = by_key[("EXT-2", "docker-desktop")]
    assert ext2.status == Status.FAIL and ext2.source == "analyzer"  # ветка 28 — EOL 2026-05-13
    assert result.report.summary["FAIL"] == 6


def test_reanalysis_is_idempotent(analyzer, raw_report) -> None:
    first = analyzer.analyze(raw_report)
    second = analyzer.analyze(first.report)
    assert len(second.report.findings) == len(first.report.findings)


def test_invalid_report_rejected(analyzer, raw_report) -> None:
    raw_report["schema"] = "other/v9"
    with pytest.raises(ReportError, match="схема"):
        analyzer.analyze(raw_report)
    with pytest.raises(ReportError):
        analyzer.analyze(b"{not json")


def _f(status: Status, sev: Severity, name: str = "x", section: str = "5 Среда") -> Finding:
    return Finding(
        rule_id="5.1",
        title="t",
        section=section,
        severity=sev,
        status=status,
        target=Target(kind="container", name=name),
    )


def test_compliance_formula() -> None:
    items = [
        _f(Status.PASS, Severity.CRITICAL),
        _f(Status.FAIL, Severity.LOW),
        _f(Status.WARN, Severity.MEDIUM),
        _f(Status.NA, Severity.HIGH),
        _f(Status.WAIVED, Severity.CRITICAL),
    ]
    # (10 + 0.5*3) / (10 + 1 + 3) = 82.1 %
    assert compliance(items) == pytest.approx(82.1)
    assert compliance([]) == 100.0


def test_grade_capped_by_critical() -> None:
    assert grade(95.0, has_critical=False) == "A"
    assert grade(95.0, has_critical=True) == "D"
    assert grade(55.0, has_critical=False) == "F"
    assert grade(72.0, has_critical=False) == "C"


def test_compute_score(analyzer, raw_report) -> None:
    score = analyzer.analyze(raw_report).score
    assert score.failed_by_severity["critical"] == 1
    assert score.grade in ("D", "F")
    assert score.risk == 10 + 6 + 3 + 3 + 6 + 6  # 5.5, 4.1, 5.11, 2.2, EXT-1, EXT-2
    names = [s.section for s in score.sections]
    assert names[0].startswith("2") and names[-1].startswith("EXT")
    worst = {t.name: t.worst for t in score.targets}
    assert worst["legacy-web"] == Severity.CRITICAL and worst["api"] is None


def test_compute_counts_statuses() -> None:
    s = compute([_f(Status.PASS, Severity.LOW), _f(Status.INFO, Severity.LOW)])
    assert s.by_status == {"PASS": 1, "INFO": 1} and s.compliance == 100.0


def test_diff_detects_new_and_fixed(analyzer, raw_report) -> None:
    base = analyzer.analyze(raw_report).model_copy(update={"id": 1})
    for f in raw_report["findings"]:
        if f["rule_id"] == "5.11" and f["target"]["name"] == "legacy-web":
            f["status"] = "PASS"  # исправили лимит памяти
        if f["rule_id"] == "5.13" and f["target"]["name"] == "api":
            f["status"] = "FAIL"  # появилось нарушение
    head = analyzer.analyze(raw_report).model_copy(update={"id": 2})
    d = diff(base, head)
    assert [e.rule_id for e in d.new_failures] == ["5.13"]
    assert [e.rule_id for e in d.fixed] == ["5.11"]
    assert d.base_id == 1 and d.head_id == 2


def test_diff_removed_container_not_counted_as_fixed(analyzer, raw_report) -> None:
    base = analyzer.analyze(raw_report)
    raw_report["findings"] = [
        f for f in raw_report["findings"] if f["target"]["name"] != "legacy-web"
    ]
    d = diff(base, analyzer.analyze(raw_report))
    assert not any(e.target.name == "legacy-web" for e in d.fixed)


def test_diff_fixed_requires_pass(analyzer, raw_report) -> None:
    base = analyzer.analyze(raw_report)
    for f in raw_report["findings"]:
        if f["rule_id"] == "5.11" and f["target"]["name"] == "legacy-web":
            f["status"] = "NA"  # контейнер остановлен — это не исправление
        if f["rule_id"] == "5.5":
            f["status"] = "WAIVED"
    d = diff(base, analyzer.analyze(raw_report))
    assert not d.fixed


def test_eol_true_means_ended() -> None:
    db = EolDatabase.from_dict({"products": {"x": [{"cycle": "1", "eol": True}]}})
    st = db.status("x", "1.2", date(2020, 1, 1))
    assert st.state == SupportState.EOL and "завершена" in st.describe()
