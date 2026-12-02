"""Хранилище, экспорт отчётов, клиенты агента и командная строка."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import httpx
import pytest

from dockcis import cli
from dockcis.agent import AgentError, HttpAgent, ScanOptions, SubprocessAgent, make_agent
from dockcis.reporting.exporters import export, to_sarif, to_text
from dockcis.storage import ScanStore

from .conftest import BASE_REPORT


def test_store_roundtrip(tmp_path: Path, analyzer) -> None:
    store = ScanStore(tmp_path / "db" / "scans.db")
    first = store.add(analyzer.analyze(BASE_REPORT))
    second = store.add(analyzer.analyze(BASE_REPORT))
    assert (first, second) == (1, 2) and store.latest_id() == 2
    loaded = store.get(1)
    assert loaded.id == 1 and loaded.report.host.name == "docker-desktop"
    rows = store.list()
    assert [r.id for r in rows] == [2, 1] and rows[0].critical == 1 and rows[0].images == 3
    assert store.get(99) is None
    store.close()


def test_text_and_html_export(analyzer) -> None:
    result = analyzer.analyze(BASE_REPORT)
    text = to_text(result)
    assert "оценка" in text and "5.5" in text and "✎" in text
    html = export(result, "html")
    assert "<!doctype html>" in html and "Нарушения и рекомендации" in html
    assert "Debian GNU/Linux 10" in html  # инвентаризация
    csv_text = export(result, "csv")
    assert csv_text.splitlines()[0].startswith("rule_id;title")
    with pytest.raises(ValueError):
        export(result, "pdf")


def test_html_escapes_untrusted_values(analyzer) -> None:
    raw = json.loads(json.dumps(BASE_REPORT))
    raw["findings"][0]["evidence"] = "<script>alert(1)</script>"
    html = export(analyzer.analyze(raw), "html")
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html


def test_sarif_structure(analyzer) -> None:
    sarif = to_sarif(analyzer.analyze(BASE_REPORT))
    run = sarif["runs"][0]
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert {"5.5", "EXT-1"} <= rule_ids
    levels = {r["ruleId"]: r["level"] for r in run["results"]}
    assert levels["5.5"] == "error" and levels["4.6"] == "note"
    assert all("PASS" not in r["message"]["text"] for r in run["results"])


def test_http_agent_with_mock_transport() -> None:
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["auth"] = request.headers.get("authorization")
        if request.url.path == "/v1/scan":
            seen["body"] = json.loads(request.content)
            return httpx.Response(200, json=BASE_REPORT)
        if request.url.path == "/v1/rules":
            return httpx.Response(200, json=[{"id": "5.5"}])
        return httpx.Response(404)

    agent = HttpAgent("http://agent:8081", token="abc", transport=httpx.MockTransport(handler))
    report = agent.scan(ScanOptions(deep=False, container_names=["web"]))
    assert report["schema"] == "dockcis.report/v1" and seen["auth"] == "Bearer abc"
    assert seen["body"] == {
        "images": True,
        "containers": True,
        "deep": False,
        "container_names": ["web"],
    }
    assert agent.rules() == [{"id": "5.5"}]


def test_http_agent_errors() -> None:
    busy = HttpAgent(
        "http://agent",
        transport=httpx.MockTransport(
            lambda r: httpx.Response(429, json={"error": "сканирование уже выполняется"})
        ),
    )
    with pytest.raises(AgentError, match="уже выполняется"):
        busy.scan(ScanOptions())

    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    with pytest.raises(AgentError, match="недоступен"):
        HttpAgent("http://agent", transport=httpx.MockTransport(boom)).rules()


def test_scan_options_args() -> None:
    opts = ScanOptions(images=False, deep=True, image_refs=["a:1"], container_names=["c"])
    assert opts.as_args() == ["--no-images", "--deep", "--image", "a:1", "--container", "c"]


def _fake_agent_script(tmp_path: Path, body: str, code: int = 0) -> str:
    """Создаёт исполняемую заглушку агента: python-скрипт, печатающий JSON."""
    script = tmp_path / "fake_agent.py"
    script.write_text(f"import sys\nsys.stdout.write({body!r})\nsys.exit({code})\n", "utf-8")
    if sys.platform == "win32":
        launcher = tmp_path / "fake-agent.cmd"
        launcher.write_text(f'@"{sys.executable}" "{script}" %*\n', "utf-8")
    else:
        launcher = tmp_path / "fake-agent"
        launcher.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n', "utf-8")
        launcher.chmod(0o755)
    return str(launcher)


def test_subprocess_agent(tmp_path: Path) -> None:
    ok = SubprocessAgent(_fake_agent_script(tmp_path, json.dumps(BASE_REPORT)))
    assert ok.scan(ScanOptions())["tool"]["name"] == "dockcis-agent"
    bad = SubprocessAgent(_fake_agent_script(tmp_path, "not json"))
    with pytest.raises(AgentError, match="JSON"):
        bad.scan(ScanOptions())
    with pytest.raises(AgentError, match="не найден"):
        SubprocessAgent(str(tmp_path / "missing-binary"))


def test_make_agent_prefers_url() -> None:
    assert isinstance(make_agent("http://a:1", None, "nope"), HttpAgent)


def test_cli_analyze_and_lint(tmp_path: Path, capsys, monkeypatch) -> None:
    monkeypatch.setenv("DOCKCIS_DB_PATH", str(tmp_path / "h.db"))
    report = tmp_path / "report.json"
    report.write_text(json.dumps(BASE_REPORT), "utf-8")
    out = tmp_path / "r.html"
    assert cli.main(["analyze", str(report), "-f", "html", "-o", str(out)]) == 0
    assert out.read_text("utf-8").startswith("<!doctype html>")
    assert cli.main(["analyze", str(report), "--fail-on", "critical"]) == 2
    assert cli.main(["analyze", str(tmp_path / "none.json")]) == 1

    df = tmp_path / "Dockerfile"
    df.write_text("FROM alpine:3.22\nUSER app\nHEALTHCHECK CMD true\n", "utf-8")
    assert cli.main(["lint-dockerfile", str(df), "--fail-on", "high"]) == 0
    assert (
        cli.main(["lint-dockerfile", str(df), "-f", "sarif", "-o", str(tmp_path / "d.sarif")]) == 0
    )
    sarif = json.loads((tmp_path / "d.sarif").read_text("utf-8"))
    assert sarif["runs"][0]["results"] == []
    df.write_text("FROM ubuntu\n", "utf-8")
    assert cli.main(["lint-dockerfile", str(df), "--fail-on", "high"]) == 2
    assert cli.main(["history"]) == 0
    assert "история пуста" in capsys.readouterr().out


def test_cli_scan_save_history_diff(tmp_path: Path, capsys, monkeypatch) -> None:
    monkeypatch.setenv("DOCKCIS_DB_PATH", str(tmp_path / "h.db"))
    fake = _fake_agent_script(tmp_path, json.dumps(BASE_REPORT))
    for _ in range(2):
        assert (
            cli.main(
                [
                    "scan",
                    "--agent-bin",
                    fake,
                    "--save",
                    "-f",
                    "json",
                    "-o",
                    str(tmp_path / "s.json"),
                ]
            )
            == 0
        )
    assert cli.main(["history"]) == 0
    assert cli.main(["diff", "1", "2"]) == 0
    out = capsys.readouterr().out
    assert "Новые нарушения: 0" in out
    assert cli.main(["diff", "1", "9"]) == 1
    assert cli.main(["scan", "--agent-bin", str(tmp_path / "nope")]) == 1
