"""Веб-интерфейс (дашборд) и REST API анализатора на FastAPI."""

from __future__ import annotations

import secrets
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated, Any
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from jinja2 import Environment, PackageLoader, select_autoescape
from pydantic import BaseModel, Field

from dockcis import __version__, scoring
from dockcis.agent import AgentError, ScanOptions, make_agent
from dockcis.config import Settings
from dockcis.diffing import diff
from dockcis.dockerfile import DockerfileLinter
from dockcis.models import Finding, ScanDiff, ScanResult, ScanSummary, Score, Severity, Status
from dockcis.reporting import charts
from dockcis.reporting.exporters import export
from dockcis.service import Analyzer, ReportError, ScanService
from dockcis.storage import ScanStore

MEDIA_TYPES = {
    "html": "text/html; charset=utf-8",
    "json": "application/json",
    "sarif": "application/sarif+json",
    "csv": "text/csv; charset=utf-8",
}
MAX_DOCKERFILE = 256 * 1024


class ScanRequest(BaseModel):
    images: bool = True
    containers: bool = True
    deep: bool | None = None  # None — значение из настройки DOCKCIS_DEEP_SCAN
    image_refs: list[str] = Field(default_factory=list, max_length=100)
    container_names: list[str] = Field(default_factory=list, max_length=100)


class ScanCreated(BaseModel):
    id: int
    compliance: float
    grade: str
    failed: int


class LintRequest(BaseModel):
    content: str = Field(max_length=MAX_DOCKERFILE)
    name: str = "Dockerfile"


class LintResponse(BaseModel):
    findings: list[Finding]
    score: Score


def build_service(settings: Settings) -> ScanService:
    analyzer = Analyzer(warn_days=settings.eol_warn_days)
    store = ScanStore(settings.db_path)
    try:
        agent = make_agent(
            settings.agent_url, settings.agent_token, settings.agent_bin, settings.docker_host
        )
    except AgentError:
        agent = None  # дашборд и импорт отчётов работают и без агента
    return ScanService(analyzer, store, agent)


def create_app(settings: Settings | None = None, service: ScanService | None = None) -> FastAPI:
    settings = settings or Settings()
    service = service or build_service(settings)
    linter = DockerfileLinter(service.analyzer.catalog)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        service.store.close()

    app = FastAPI(
        title="DockCIS",
        version=__version__,
        description="Анализ конфигураций Docker-образов и контейнеров на соответствие "
        "CIS Docker Benchmark v1.6.0",
        lifespan=lifespan,
    )
    app.state.service = service
    env = Environment(
        loader=PackageLoader("dockcis.web", "templates"), autoescape=select_autoescape(["html"])
    )
    env.globals.update(version=__version__, colors=charts.STATUS_COLORS)
    templates = Jinja2Templates(env=env)
    app.mount("/static", StaticFiles(packages=[("dockcis.web", "static")]), name="static")

    def same_origin_json(request: Request) -> None:
        """Защита от CSRF: браузер отправляет кросс-доменную форму без предварительного
        запроса, а JSON — только после CORS-проверки, которую сервер не разрешает."""
        ctype = request.headers.get("content-type", "")
        if not ctype.startswith("application/json"):
            raise HTTPException(status_code=415, detail="ожидается Content-Type: application/json")
        origin = request.headers.get("origin")
        if origin and urlsplit(origin).netloc != request.headers.get("host", ""):
            raise HTTPException(status_code=403, detail="запрос с чужого источника отклонён")

    def require_token(x_api_key: Annotated[str | None, Header()] = None) -> None:
        if settings.api_token and not secrets.compare_digest(x_api_key or "", settings.api_token):
            raise HTTPException(status_code=401, detail="требуется заголовок X-API-Key")

    mutating = [Depends(same_origin_json), Depends(require_token)]

    def load_scan(scan_id: int) -> ScanResult:
        result = service.store.get(scan_id)
        if result is None:
            raise HTTPException(status_code=404, detail=f"скан {scan_id} не найден")
        return result

    # ------------------------------------------------------------------ HTML

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def dashboard(request: Request) -> Response:
        scans = service.store.list(limit=20)
        latest = service.store.get(scans[0].id) if scans else None
        ctx: dict[str, Any] = {
            "scans": scans,
            "latest": latest,
            "agent": service.agent.describe() if service.agent else None,
        }
        if latest:
            ctx.update(
                donut=charts.donut(latest.score.by_status),
                bars=charts.section_bars(latest.score.sections),
                trend=charts.trend([(f"#{s.id}", s.compliance) for s in reversed(scans)]),
                failures=latest.failures()[:10],
            )
        return templates.TemplateResponse(request, "dashboard.html", ctx)

    @app.get("/scans/{scan_id}", response_class=HTMLResponse, include_in_schema=False)
    def scan_page(
        request: Request,
        scan_id: int,
        status: str = "",
        severity: str = "",
        kind: str = "",
        q: str = "",
    ) -> Response:
        result = load_scan(scan_id)
        items = result.report.findings
        if status:
            items = [f for f in items if f.status.value == status]
        if severity:
            items = [f for f in items if f.severity.value == severity]
        if kind:
            items = [f for f in items if f.target.kind == kind]
        if q:
            ql = q.lower()
            items = [
                f
                for f in items
                if ql in f.title.lower() or ql in f.target.name.lower() or ql in f.rule_id
            ]
        items = sorted(
            items,
            key=lambda f: (f.status != Status.FAIL, -f.severity.rank, f.target.kind, f.target.name),
        )
        return templates.TemplateResponse(
            request,
            "scan.html",
            {
                "r": result,
                "items": items,
                "filters": {"status": status, "severity": severity, "kind": kind, "q": q},
                "statuses": [s.value for s in Status],
                "severities": [s.value for s in Severity],
                "donut": charts.donut(result.score.by_status),
                "bars": charts.section_bars(result.score.sections),
            },
        )

    @app.get("/scans/{scan_id}/report.{fmt}", include_in_schema=False)
    def download(scan_id: int, fmt: str) -> Response:
        if fmt not in MEDIA_TYPES:
            raise HTTPException(status_code=404, detail="неизвестный формат")
        body = export(load_scan(scan_id), fmt)
        headers = {}
        if fmt != "html":
            headers["Content-Disposition"] = f'attachment; filename="dockcis-{scan_id}.{fmt}"'
        return Response(body, media_type=MEDIA_TYPES[fmt], headers=headers)

    @app.get("/diff", response_class=HTMLResponse, include_in_schema=False)
    def diff_page(request: Request, base: int, head: int) -> Response:
        d = diff(load_scan(base), load_scan(head))
        return templates.TemplateResponse(request, "diff.html", {"d": d})

    @app.get("/dockerfile", response_class=HTMLResponse, include_in_schema=False)
    def dockerfile_page(request: Request) -> Response:
        return templates.TemplateResponse(request, "dockerfile.html", {})

    # ------------------------------------------------------------------- API

    @app.get("/api/health", tags=["service"])
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "agent": service.agent.describe() if service.agent else None,
            "eol_data": service.analyzer.eol.fetched_at,
        }

    @app.get("/api/rules", tags=["rules"])
    def list_rules() -> list[dict[str, Any]]:
        """Правила агента, дополненные рекомендациями из каталога."""
        rules: list[dict[str, Any]] = []
        if service.agent is not None:
            try:
                rules = service.agent.rules()
            except AgentError:
                rules = []
        known = {r["id"] for r in rules}
        cat = service.analyzer.catalog
        for rid in sorted(cat.ids() - known):
            e = cat.get(rid)
            if e and e.title:
                rules.append(
                    {
                        "id": rid,
                        "title": e.title,
                        "section": e.section,
                        "severity": e.severity.value if e.severity else "",
                        "scope": e.scope,
                    }
                )
        for r in rules:
            e = cat.get(r["id"])
            r["remediation"] = e.remediation if e else ""
            r["fix"] = e.fix if e else ""
        return rules

    @app.get("/api/scans", tags=["scans"])
    def list_scans(limit: Annotated[int, Query(ge=1, le=500)] = 50) -> list[ScanSummary]:
        return service.store.list(limit)

    @app.get("/api/scans/{scan_id}", tags=["scans"])
    def get_scan(scan_id: int) -> ScanResult:
        return load_scan(scan_id)

    @app.post("/api/scans", status_code=201, tags=["scans"], dependencies=mutating)
    def run_scan(req: ScanRequest | None = None) -> ScanCreated:
        """Запускает сканирование через агент и сохраняет результат."""
        req = req or ScanRequest()
        data = req.model_dump()
        if data["deep"] is None:
            data["deep"] = settings.deep_scan
        opts = ScanOptions(**data)
        # область сканирования по умолчанию задаётся администратором в настройках
        if not opts.container_names:
            opts.container_names = settings.default_containers()
        if not opts.image_refs:
            opts.image_refs = settings.default_images()
        try:
            result = service.run_scan(opts)
        except AgentError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        except ReportError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        return _created(result)

    @app.post("/api/scans/import", status_code=201, tags=["scans"], dependencies=mutating)
    def import_scan(report: dict[str, Any]) -> ScanCreated:
        """Импорт JSON-отчёта, полученного от агента вне сервиса (например, в CI)."""
        try:
            result = service.import_report(report)
        except ReportError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return _created(result)

    @app.get("/api/scans/{base_id}/diff/{head_id}", tags=["scans"])
    def get_diff(base_id: int, head_id: int) -> ScanDiff:
        return diff(load_scan(base_id), load_scan(head_id))

    @app.post("/api/dockerfile/lint", tags=["dockerfile"], dependencies=[Depends(same_origin_json)])
    def lint_dockerfile(req: LintRequest) -> LintResponse:
        try:
            findings = linter.lint(req.content, req.name)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return LintResponse(findings=findings, score=scoring.compute(findings))

    return app


def _created(result: ScanResult) -> ScanCreated:
    return ScanCreated(
        id=result.id or 0,
        compliance=result.score.compliance,
        grade=result.score.grade,
        failed=result.score.by_status.get("FAIL", 0),
    )
