"""Командная строка анализатора: dockcis <команда>."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from dockcis import __version__
from dockcis.agent import AgentError, ScanOptions, make_agent
from dockcis.config import Settings
from dockcis.diffing import diff
from dockcis.dockerfile import DockerfileLinter
from dockcis.eol import fetch_snapshot
from dockcis.models import AgentReport, Finding, ScanResult, Score, Severity, Status, ToolInfo
from dockcis.reporting.exporters import FORMATS, export, to_sarif
from dockcis.scoring import compute
from dockcis.service import Analyzer, ReportError
from dockcis.storage import ScanStore

EXIT_OK, EXIT_ERROR, EXIT_VIOLATIONS = 0, 1, 2


def _write(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8")
        print(f"отчёт сохранён: {output}", file=sys.stderr)
    else:
        sys.stdout.write(text)


def _violations(result: ScanResult, threshold: str | None) -> bool:
    if not threshold:
        return False
    rank = Severity(threshold).rank
    return any(f.status == Status.FAIL and f.severity.rank >= rank for f in result.report.findings)


def cmd_scan(args: argparse.Namespace, settings: Settings) -> int:
    try:
        agent = make_agent(
            args.agent_url or settings.agent_url,
            settings.agent_token,
            args.agent_bin or settings.agent_bin,
            args.host or settings.docker_host,
        )
        raw = agent.scan(
            ScanOptions(
                images=not args.no_images,
                containers=not args.no_containers,
                deep=not args.no_deep,
                image_refs=args.image,
                container_names=args.container,
            )
        )
        result = Analyzer(warn_days=settings.eol_warn_days).analyze(raw)
    except (AgentError, ReportError) as exc:
        print(f"ошибка: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if args.save:
        store = ScanStore(settings.db_path)
        result = result.model_copy(update={"id": store.add(result)})
        store.close()
        print(f"скан сохранён под номером {result.id}", file=sys.stderr)
    _write(export(result, args.format), args.output)
    return EXIT_VIOLATIONS if _violations(result, args.fail_on) else EXIT_OK


def cmd_analyze(args: argparse.Namespace, settings: Settings) -> int:
    try:
        raw = Path(args.report).read_text(encoding="utf-8-sig")
        result = Analyzer(warn_days=settings.eol_warn_days).analyze(raw)
    except (OSError, ReportError) as exc:
        print(f"ошибка: {exc}", file=sys.stderr)
        return EXIT_ERROR
    _write(export(result, args.format), args.output)
    return EXIT_VIOLATIONS if _violations(result, args.fail_on) else EXIT_OK


def cmd_lint(args: argparse.Namespace, settings: Settings) -> int:
    path = Path(args.dockerfile)
    try:
        text = path.read_text(encoding="utf-8")
        findings = DockerfileLinter(Analyzer().catalog).lint(text, name=path.as_posix())
    except (OSError, ValueError) as exc:
        print(f"ошибка: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if args.format == "json":
        out = json.dumps(
            [f.model_dump(mode="json") for f in findings], ensure_ascii=False, indent=2
        )
    elif args.format == "sarif":
        stub = _lint_result(findings, compute(findings))
        out = json.dumps(to_sarif(stub), ensure_ascii=False, indent=2)
    else:
        lines = [f"Проверка {path.as_posix()}:"]
        for f in findings:
            line = f":{f.line}" if f.line else ""
            lines.append(
                f"  [{f.status.value:<4}] {f.rule_id:<6} {f.severity.value:<8}"
                f" {path.name}{line} — {f.evidence}"
            )
        out = "\n".join(lines) + "\n"
    _write(out, args.output)
    threshold = args.fail_on
    if threshold and any(
        f.status == Status.FAIL and f.severity.rank >= Severity(threshold).rank for f in findings
    ):
        return EXIT_VIOLATIONS
    return EXIT_OK


def _lint_result(findings: list[Finding], score: Score) -> ScanResult:
    """Оборачивает результаты линтера в ScanResult, чтобы переиспользовать экспорт SARIF."""
    now = datetime.now(UTC)
    report = AgentReport(
        schema="dockcis.report/v1",
        tool=ToolInfo(name="dockcis", version=__version__),
        benchmark="CIS Docker Benchmark v1.6.0",
        started_at=now,
        finished_at=now,
        findings=findings,
    )
    return ScanResult(report=report, score=score)


def cmd_serve(args: argparse.Namespace, settings: Settings) -> int:
    import uvicorn

    from dockcis.web.app import create_app

    uvicorn.run(create_app(settings), host=args.bind, port=args.port, log_level="info")
    return EXIT_OK


def cmd_history(args: argparse.Namespace, settings: Settings) -> int:
    store = ScanStore(settings.db_path)
    rows = store.list(args.limit)
    store.close()
    if not rows:
        print("история пуста")
        return EXIT_OK
    print(f"{'№':>4}  {'время (UTC)':<17} {'хост':<20} {'оценка':<6} {'соотв.':>7} {'FAIL':>5}")
    for s in rows:
        print(
            f"{s.id:>4}  {s.analyzed_at:%d.%m.%Y %H:%M} {s.host[:20]:<20} {s.grade:<6} "
            f"{s.compliance:>6.1f}% {s.failed:>5}"
        )
    return EXIT_OK


def cmd_diff(args: argparse.Namespace, settings: Settings) -> int:
    store = ScanStore(settings.db_path)
    base, head = store.get(args.base), store.get(args.head)
    store.close()
    if base is None or head is None:
        print("ошибка: скан не найден", file=sys.stderr)
        return EXIT_ERROR
    d = diff(base, head)
    print(f"Скан #{d.base_id} → #{d.head_id}: соответствие {d.compliance_delta:+.1f} п.п.")
    print(
        f"Новые нарушения: {len(d.new_failures)}; устранено: {len(d.fixed)}; "
        f"остались: {d.still_failing}"
    )
    for title, rows in (("+", d.new_failures), ("-", d.fixed)):
        for e in rows:
            print(
                f"  {title} {e.rule_id:<6} {e.severity.value:<8} {e.target.kind}:{e.target.name}"
                f" — {e.title}"
            )
    return EXIT_OK


def cmd_eol_update(args: argparse.Namespace, settings: Settings) -> int:
    try:
        data = fetch_snapshot()
    except Exception as exc:  # noqa: BLE001 — сетевые ошибки любого рода
        print(f"ошибка загрузки: {exc}", file=sys.stderr)
        return EXIT_ERROR
    Path(args.output).write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    counts = ", ".join(f"{k}: {len(v)}" for k, v in data["products"].items())
    print(f"снимок сохранён в {args.output} ({counts})")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="dockcis", description="Аудит Docker по CIS Docker Benchmark")
    p.add_argument("--version", action="version", version=f"dockcis {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def add_output(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("-f", "--format", choices=FORMATS, default="text")
        sp.add_argument("-o", "--output", help="файл отчёта (по умолчанию stdout)")
        sp.add_argument(
            "--fail-on",
            choices=[s.value for s in Severity],
            help="код 2 при нарушениях не ниже указанной критичности",
        )

    sp = sub.add_parser("scan", help="просканировать Docker через агент и проанализировать")
    sp.add_argument("--agent-url", help="адрес агента в режиме serve")
    sp.add_argument("--agent-bin", help="путь к dockcis-agent")
    sp.add_argument("--host", help="DOCKER_HOST для агента-подпроцесса")
    sp.add_argument("--image", action="append", default=[], help="проверить только этот образ")
    sp.add_argument("--container", action="append", default=[], help="только этот контейнер")
    sp.add_argument("--no-images", action="store_true")
    sp.add_argument("--no-containers", action="store_true")
    sp.add_argument("--no-deep", action="store_true", help="не читать os-release образов")
    sp.add_argument("--save", action="store_true", help="сохранить результат в историю")
    add_output(sp)
    sp.set_defaults(func=cmd_scan)

    sp = sub.add_parser("analyze", help="проанализировать готовый JSON-отчёт агента")
    sp.add_argument("report")
    add_output(sp)
    sp.set_defaults(func=cmd_analyze)

    sp = sub.add_parser("lint-dockerfile", help="проверить Dockerfile до сборки")
    sp.add_argument("dockerfile")
    sp.add_argument("-f", "--format", choices=("text", "json", "sarif"), default="text")
    sp.add_argument("-o", "--output")
    sp.add_argument("--fail-on", choices=[s.value for s in Severity])
    sp.set_defaults(func=cmd_lint)

    sp = sub.add_parser("serve", help="запустить веб-интерфейс и API")
    sp.add_argument("--bind", default="127.0.0.1")
    sp.add_argument("--port", type=int, default=8080)
    sp.set_defaults(func=cmd_serve)

    sp = sub.add_parser("history", help="история сканирований")
    sp.add_argument("--limit", type=int, default=20)
    sp.set_defaults(func=cmd_history)

    sp = sub.add_parser("diff", help="сравнить два сохранённых скана")
    sp.add_argument("base", type=int)
    sp.add_argument("head", type=int)
    sp.set_defaults(func=cmd_diff)

    sp = sub.add_parser("eol-update", help="обновить снимок сроков поддержки с endoflife.date")
    sp.add_argument("-o", "--output", default="eol_snapshot.json")
    sp.set_defaults(func=cmd_eol_update)
    return p


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")  # консоль Windows по умолчанию в cp1251
    args = build_parser().parse_args(argv)
    return args.func(args, Settings())
