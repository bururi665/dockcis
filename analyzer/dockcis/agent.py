"""Взаимодействие с Go-агентом: по HTTP (docker compose) или подпроцессом (CLI)."""

from __future__ import annotations

import json
import shutil
import subprocess  # запускается только бинарник агента без оболочки  # nosec B404
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import httpx

# больше предельного времени сканирования в агенте (5 мин), чтобы получить
# его ответ об ошибке, а не обрыв соединения
DEFAULT_TIMEOUT = 330.0


class AgentError(RuntimeError):
    """Агент недоступен или вернул ошибку."""


@dataclass
class ScanOptions:
    images: bool = True
    containers: bool = True
    deep: bool = True
    image_refs: list[str] = field(default_factory=list)
    container_names: list[str] = field(default_factory=list)

    def as_request(self) -> dict[str, Any]:
        body: dict[str, Any] = {
            "images": self.images,
            "containers": self.containers,
            "deep": self.deep,
        }
        if self.image_refs:
            body["image_refs"] = self.image_refs
        if self.container_names:
            body["container_names"] = self.container_names
        return body

    def as_args(self) -> list[str]:
        args = []
        if not self.images:
            args.append("--no-images")
        if not self.containers:
            args.append("--no-containers")
        if self.deep:
            args.append("--deep")
        for ref in self.image_refs:
            args += ["--image", ref]
        for name in self.container_names:
            args += ["--container", name]
        return args


class Agent(Protocol):
    def scan(self, opts: ScanOptions) -> dict[str, Any]: ...

    def rules(self) -> list[dict[str, Any]]: ...

    def describe(self) -> str: ...


class HttpAgent:
    """Агент в режиме serve (отдельный контейнер с доступом к сокету Docker)."""

    def __init__(
        self,
        base_url: str,
        token: str | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        transport: httpx.BaseTransport | None = None,
    ):
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        self._client = httpx.Client(
            base_url=base_url.rstrip("/"), headers=headers, timeout=timeout, transport=transport
        )
        self.base_url = base_url

    def _request(self, method: str, path: str, **kw: Any) -> Any:
        try:
            resp = self._client.request(method, path, **kw)
        except httpx.HTTPError as exc:
            raise AgentError(f"агент {self.base_url} недоступен: {exc}") from exc
        if resp.status_code >= 400:
            try:
                msg = resp.json().get("error", resp.text)
            except ValueError:
                msg = resp.text
            raise AgentError(f"агент вернул {resp.status_code}: {msg}")
        return resp.json()

    def scan(self, opts: ScanOptions) -> dict[str, Any]:
        return self._request("POST", "/v1/scan", json=opts.as_request())

    def rules(self) -> list[dict[str, Any]]:
        return self._request("GET", "/v1/rules")

    def describe(self) -> str:
        return f"HTTP {self.base_url}"


class SubprocessAgent:
    """Агент как исполняемый файл (локальный запуск и CI)."""

    def __init__(
        self,
        binary: str = "dockcis-agent",
        timeout: float = DEFAULT_TIMEOUT,
        host: str | None = None,
    ):
        resolved = shutil.which(binary) or (binary if Path(binary).exists() else None)
        if resolved is None:
            raise AgentError(f"исполняемый файл агента не найден: {binary}")
        self.binary = resolved
        self.timeout = timeout
        self.host = host

    def _run(self, args: list[str]) -> Any:
        cmd = [self.binary, *args]
        try:
            proc = subprocess.run(  # аргументы формирует программа  # nosec B603
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=self.timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise AgentError(f"не удалось выполнить агент: {exc}") from exc
        if proc.returncode not in (0, 2):
            raise AgentError(proc.stderr.strip() or f"агент завершился с кодом {proc.returncode}")
        try:
            return json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise AgentError(f"агент вернул некорректный JSON: {exc}") from exc

    def scan(self, opts: ScanOptions) -> dict[str, Any]:
        args = ["scan", "--format", "json", *opts.as_args()]
        if self.host:
            args += ["--host", self.host]
        return self._run(args)

    def rules(self) -> list[dict[str, Any]]:
        return self._run(["rules"])

    def describe(self) -> str:
        return f"подпроцесс {self.binary}"


def make_agent(url: str | None, token: str | None, binary: str, host: str | None = None) -> Agent:
    if url:
        return HttpAgent(url, token)
    return SubprocessAgent(binary, host=host)
