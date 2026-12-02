"""REST API и HTML-страницы (FastAPI TestClient с подменённым агентом)."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest
from fastapi.testclient import TestClient

from dockcis.agent import AgentError, ScanOptions
from dockcis.config import Settings
from dockcis.service import ScanService
from dockcis.storage import ScanStore
from dockcis.web.app import create_app

from .conftest import BASE_REPORT


class FakeAgent:
    def __init__(self, fail: bool = False):
        self.fail = fail
        self.calls: list[ScanOptions] = []

    def scan(self, opts: ScanOptions) -> dict[str, Any]:
        self.calls.append(opts)
        if self.fail:
            raise AgentError("демон Docker недоступен")
        return copy.deepcopy(BASE_REPORT)

    def rules(self) -> list[dict[str, Any]]:
        return [{"id": "5.5", "title": "privileged", "section": "5", "severity": "critical"}]

    def describe(self) -> str:
        return "fake"


@pytest.fixture
def make_client(analyzer):
    def factory(token: str | None = None, agent: Any = None) -> TestClient:
        service = ScanService(
            analyzer, ScanStore(":memory:"), agent if agent is not None else FakeAgent()
        )
        app = create_app(Settings(api_token=token), service)
        return TestClient(app)

    return factory


def test_empty_dashboard_and_health(make_client) -> None:
    with make_client() as c:
        page = c.get("/")
        assert page.status_code == 200 and "Сканирований пока нет" in page.text
        h = c.get("/api/health").json()
        assert h["status"] == "ok" and h["agent"] == "fake" and h["eol_data"]


def test_run_scan_flow(make_client) -> None:
    with make_client() as c:
        created = c.post("/api/scans", json={"deep": True, "image_refs": ["shop/api:1.4.2"]})
        assert created.status_code == 201
        body = created.json()
        assert body["id"] == 1 and body["failed"] == 6 and body["grade"] in "DF"

        assert c.get("/api/scans").json()[0]["id"] == 1
        full = c.get("/api/scans/1").json()
        assert full["report"]["host"]["name"] == "docker-desktop"

        page = c.get("/")
        assert "Динамика соответствия" in page.text and "legacy-web" in page.text
        scan = c.get("/scans/1?status=FAIL&severity=critical")
        assert scan.status_code == 200 and "5.5" in scan.text and "Как исправить" in scan.text
        assert c.get("/scans/1?q=api").status_code == 200


@pytest.mark.parametrize(
    ("fmt", "ctype"),
    [
        ("html", "text/html"),
        ("json", "application/json"),
        ("sarif", "application/sarif+json"),
        ("csv", "text/csv"),
    ],
)
def test_downloads(make_client, fmt: str, ctype: str) -> None:
    with make_client() as c:
        c.post("/api/scans", json={})
        r = c.get(f"/scans/1/report.{fmt}")
        assert r.status_code == 200 and r.headers["content-type"].startswith(ctype)
        if fmt == "sarif":
            assert json.loads(r.text)["version"] == "2.1.0"
        assert c.get("/scans/1/report.exe").status_code == 404


def test_token_protects_mutations(make_client) -> None:
    with make_client(token="t0ken") as c:
        assert c.post("/api/scans", json={}).status_code == 401
        assert c.post("/api/scans", json={}, headers={"X-API-Key": "bad"}).status_code == 401
        assert c.post("/api/scans", json={}, headers={"X-API-Key": "t0ken"}).status_code == 201
        assert c.post("/api/scans/import", json=BASE_REPORT).status_code == 401
        # чтение и линтер открыты
        assert c.get("/api/scans").status_code == 200


def test_agent_failure_returns_502(make_client) -> None:
    with make_client(agent=FakeAgent(fail=True)) as c:
        r = c.post("/api/scans", json={})
        assert r.status_code == 502 and "недоступен" in r.json()["detail"]


def test_import_and_diff(make_client) -> None:
    with make_client() as c:
        assert c.post("/api/scans/import", json=BASE_REPORT).status_code == 201
        changed = copy.deepcopy(BASE_REPORT)
        changed["findings"][6]["status"] = "PASS"  # 5.5 legacy-web исправлен
        assert c.post("/api/scans/import", json=changed).status_code == 201
        d = c.get("/api/scans/1/diff/2").json()
        assert [e["rule_id"] for e in d["fixed"]] == ["5.5"] and d["compliance_delta"] > 0
        assert "Устранённые нарушения" in c.get("/diff?base=1&head=2").text


def test_import_invalid_report(make_client) -> None:
    with make_client() as c:
        r = c.post("/api/scans/import", json={"schema": "bad"})
        assert r.status_code == 422


def test_missing_scan_404(make_client) -> None:
    with make_client() as c:
        assert c.get("/api/scans/42").status_code == 404
        assert c.get("/scans/42").status_code == 404


def test_rules_endpoint_merges_catalog(make_client) -> None:
    with make_client() as c:
        rules = {r["id"]: r for r in c.get("/api/rules").json()}
        assert rules["5.5"]["remediation"] and "EXT-1" in rules and "EXT-2" in rules


def test_dockerfile_lint_api(make_client) -> None:
    with make_client() as c:
        assert "Проверка Dockerfile" in c.get("/dockerfile").text
        r = c.post("/api/dockerfile/lint", json={"content": "FROM alpine\nUSER root\n"})
        data = r.json()
        assert r.status_code == 200 and data["score"]["by_status"]["FAIL"] >= 2
        bad = c.post("/api/dockerfile/lint", json={"content": "RUN true"})
        assert bad.status_code == 422


def test_no_agent_configured(analyzer) -> None:
    service = ScanService(analyzer, ScanStore(":memory:"), None)
    with TestClient(create_app(Settings(), service)) as c:
        assert c.post("/api/scans", json={}).status_code == 503
        assert "не настроен" in c.get("/").text


def test_static_assets(make_client) -> None:
    with make_client() as c:
        assert c.get("/static/style.css").status_code == 200
        assert "data-run-scan" in c.get("/static/app.js").text


def test_default_scan_scope_from_settings(analyzer) -> None:
    agent = FakeAgent()
    service = ScanService(analyzer, ScanStore(":memory:"), agent)
    settings = Settings(scan_containers="demo-web, demo-api", scan_images="demo/web:1")
    with TestClient(create_app(settings, service)) as c:
        assert c.post("/api/scans", json={}).status_code == 201
        assert c.post("/api/scans", json={"container_names": ["x"]}).status_code == 201
    assert agent.calls[0].container_names == ["demo-web", "demo-api"]
    assert agent.calls[0].image_refs == ["demo/web:1"]
    assert agent.calls[1].container_names == ["x"]


def test_csrf_protection(make_client) -> None:
    with make_client() as c:
        form = c.post("/api/scans", data={"x": "1"})
        assert form.status_code == 415
        foreign = c.post("/api/scans", json={}, headers={"Origin": "http://evil.example"})
        assert foreign.status_code == 403
        own = c.post("/api/scans", json={}, headers={"Origin": "http://testserver"})
        assert own.status_code == 201


def test_deep_default_from_settings(analyzer) -> None:
    agent = FakeAgent()
    service = ScanService(analyzer, ScanStore(":memory:"), agent)
    with TestClient(create_app(Settings(deep_scan=False), service)) as c:
        c.post("/api/scans", json={})
        c.post("/api/scans", json={"deep": True})
    assert [call.deep for call in agent.calls] == [False, True]
