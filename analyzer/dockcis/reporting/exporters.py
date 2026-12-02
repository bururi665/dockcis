"""Экспорт результатов: HTML, JSON, SARIF 2.1.0, CSV и текст для консоли."""

from __future__ import annotations

import csv
import io
import json
from typing import Any

from jinja2 import Environment, PackageLoader, select_autoescape

from dockcis import __version__
from dockcis.models import Finding, ScanResult, Severity, Status
from dockcis.reporting import charts

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}
FORMATS = ("text", "json", "html", "sarif", "csv")

_env = Environment(
    loader=PackageLoader("dockcis.reporting", "templates"),
    autoescape=select_autoescape(["html", "j2"]),
    trim_blocks=True,
    lstrip_blocks=True,
)


def render_html(result: ScanResult) -> str:
    tpl = _env.get_template("report.html.j2")
    by_target: dict[tuple[str, str], list[Finding]] = {}
    for f in result.report.findings:
        by_target.setdefault((f.target.kind, f.target.name), []).append(f)
    return tpl.render(
        r=result,
        version=__version__,
        failures=result.failures(),
        by_target=by_target,
        donut=charts.donut(result.score.by_status),
        bars=charts.section_bars(result.score.sections),
        colors=charts.STATUS_COLORS,
    )


def to_json(result: ScanResult) -> str:
    return result.model_dump_json(indent=2, by_alias=True)


def to_sarif(result: ScanResult) -> dict[str, Any]:
    """SARIF для GitHub Code Scanning: FAIL → error/warning/note, WARN → note."""
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for f in result.report.findings:
        if f.status not in (Status.FAIL, Status.WARN):
            continue
        if f.rule_id not in rules:
            rules[f.rule_id] = {
                "id": f.rule_id,
                "name": "CIS" + f.rule_id.replace(".", "_").replace("-", "_"),
                "shortDescription": {"text": f.title},
                "help": {"text": f"{f.remediation}\n{f.fix}".strip()},
                "properties": {
                    "security-severity": _security_severity(f.severity),
                    "tags": ["security", "docker", "cis"],
                },
            }
        res: dict[str, Any] = {
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL[f.severity] if f.status == Status.FAIL else "note",
            "message": {"text": f"[{f.target.kind}:{f.target.name}] {f.evidence}"},
        }
        if f.target.kind == "dockerfile":
            res["locations"] = [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.target.name},
                        "region": {"startLine": f.line or 1},
                    }
                }
            ]
        else:
            res["locations"] = [
                {
                    "logicalLocations": [
                        {
                            "name": f.target.name,
                            "kind": f.target.kind,
                            "fullyQualifiedName": f.target.id,
                        }
                    ]
                }
            ]
        results.append(res)
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "dockcis",
                        "version": __version__,
                        "informationUri": "https://www.cisecurity.org/benchmark/docker",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def _security_severity(sev: Severity) -> str:
    return {"critical": "9.5", "high": "7.5", "medium": "5.0", "low": "2.0"}[sev.value]


def to_csv(result: ScanResult) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";")
    w.writerow(
        [
            "rule_id",
            "title",
            "severity",
            "status",
            "target_kind",
            "target",
            "evidence",
            "remediation",
        ]
    )
    for f in result.report.findings:
        w.writerow(
            [
                f.rule_id,
                f.title,
                f.severity.value,
                f.status.value,
                f.target.kind,
                f.target.name,
                f.evidence,
                f.remediation,
            ]
        )
    return buf.getvalue()


def to_text(result: ScanResult, show_all: bool = False) -> str:
    r, s = result.report, result.score
    lines = [
        f"DockCIS {__version__} — {r.benchmark}",
        f"Хост: {r.host.name}  Docker {r.host.server_version}  ({r.host.operating_system})",
        f"Образов: {len(r.inventory.images)}  контейнеров: {len(r.inventory.containers)}",
        f"Соответствие: {s.compliance:.1f}%   оценка: {s.grade}   риск: {s.risk}",
        "Нарушения: " + ", ".join(f"{k} {v}" for k, v in s.failed_by_severity.items()),
        "",
    ]
    items = r.findings if show_all else result.failures()
    if not items:
        lines.append("Нарушений не обнаружено.")
    for f in items:
        where = f"{f.target.kind}:{f.target.name}"
        if f.line:
            where += f":{f.line}"
        lines.append(f"[{f.status.value:<4}] {f.rule_id:<6} {f.severity.value:<8} {where}")
        lines.append(f"         {f.title}")
        if f.evidence:
            lines.append(f"         ↳ {f.evidence}")
        if f.status == Status.FAIL and f.remediation:
            lines.append(f"         ✎ {f.remediation}")
    return "\n".join(lines) + "\n"


def export(result: ScanResult, fmt: str) -> str:
    if fmt == "text":
        return to_text(result)
    if fmt == "json":
        return to_json(result)
    if fmt == "html":
        return render_html(result)
    if fmt == "sarif":
        return json.dumps(to_sarif(result), ensure_ascii=False, indent=2)
    if fmt == "csv":
        return to_csv(result)
    raise ValueError(f"неизвестный формат {fmt!r}; доступны: {', '.join(FORMATS)}")
