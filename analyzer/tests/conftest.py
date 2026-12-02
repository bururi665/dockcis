"""Общие фикстуры: отчёт агента в формате dockcis.report/v1 и фиксированная дата."""

from __future__ import annotations

import copy
from datetime import date
from typing import Any

import pytest

from dockcis.catalog import Catalog
from dockcis.eol import EolDatabase
from dockcis.service import Analyzer

TODAY = date(2026, 10, 1)


def _finding(
    rule: str,
    title: str,
    section: str,
    sev: str,
    status: str,
    kind: str,
    name: str,
    evidence: str = "",
) -> dict[str, Any]:
    return {
        "rule_id": rule,
        "title": title,
        "section": section,
        "severity": sev,
        "status": status,
        "target": {"kind": kind, "id": f"id-{name}", "name": name},
        "evidence": evidence,
    }


SEC_D = "2 Конфигурация демона Docker"
SEC_I = "4 Образы контейнеров и файлы сборки"
SEC_R = "5 Среда выполнения контейнеров"

BASE_REPORT: dict[str, Any] = {
    "schema": "dockcis.report/v1",
    "tool": {"name": "dockcis-agent", "version": "1.0.0"},
    "benchmark": "CIS Docker Benchmark v1.6.0",
    "started_at": "2026-10-01T10:00:00Z",
    "finished_at": "2026-10-01T10:00:01.250Z",
    "duration_ms": 1250,
    "host": {
        "name": "docker-desktop",
        "server_version": "28.4.0",
        "api_version": "1.47",
        "operating_system": "Docker Desktop",
        "transport": "npipe",
    },
    "inventory": {
        "images": [
            {
                "id": "sha256:aaa",
                "name": "legacy/web:latest",
                "tags": ["legacy/web:latest"],
                "os_release": {
                    "ID": "debian",
                    "VERSION_ID": "10",
                    "PRETTY_NAME": "Debian GNU/Linux 10",
                },
            },
            {
                "id": "sha256:bbb",
                "name": "shop/api:1.4.2",
                "tags": ["shop/api:1.4.2"],
                "user": "app",
                "os_release": {"ID": "alpine", "VERSION_ID": "3.22.1"},
            },
            {"id": "sha256:ccc", "name": "distroless/app:1", "os_release_error": "no such file"},
        ],
        "containers": [
            {
                "id": "c1",
                "name": "legacy-web",
                "image": "legacy/web:latest",
                "state": "running",
                "running": True,
            },
            {
                "id": "c2",
                "name": "api",
                "image": "shop/api:1.4.2",
                "state": "running",
                "running": True,
            },
        ],
    },
    "summary": {},
    "findings": [
        _finding(
            "2.2", "ICC", SEC_D, "medium", "FAIL", "daemon", "docker-desktop", "enable_icc=true"
        ),
        _finding("2.3", "debug", SEC_D, "low", "PASS", "daemon", "docker-desktop"),
        _finding("2.7", "TLS", SEC_D, "critical", "INFO", "daemon", "docker-desktop"),
        _finding(
            "4.1", "USER", SEC_I, "high", "FAIL", "image", "legacy/web:latest", "USER не задан"
        ),
        _finding("4.1", "USER", SEC_I, "high", "PASS", "image", "shop/api:1.4.2", "USER app"),
        _finding("4.6", "HEALTHCHECK", SEC_I, "medium", "WARN", "image", "legacy/web:latest"),
        _finding("5.5", "privileged", SEC_R, "critical", "FAIL", "container", "legacy-web"),
        _finding("5.11", "memory", SEC_R, "medium", "FAIL", "container", "legacy-web"),
        _finding("5.11", "memory", SEC_R, "medium", "PASS", "container", "api"),
        _finding("5.13", "ro", SEC_R, "medium", "PASS", "container", "api"),
        _finding("5.32", "sock", SEC_R, "critical", "WAIVED", "container", "api"),
        _finding("5.7", "sshd", SEC_R, "medium", "NA", "container", "api"),
    ],
    "errors": [],
}


@pytest.fixture
def raw_report() -> dict[str, Any]:
    return copy.deepcopy(BASE_REPORT)


@pytest.fixture(scope="session")
def catalog() -> Catalog:
    return Catalog.load()


@pytest.fixture(scope="session")
def eol_db() -> EolDatabase:
    return EolDatabase.load()


@pytest.fixture
def analyzer(catalog: Catalog, eol_db: EolDatabase) -> Analyzer:
    return Analyzer(catalog, eol_db, warn_days=90, today=lambda: TODAY)
