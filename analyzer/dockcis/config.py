"""Настройки анализатора из переменных окружения DOCKCIS_*."""

from __future__ import annotations

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="DOCKCIS_", env_file=".env", extra="ignore")

    agent_url: str | None = None  # http://agent:8081 — HTTP-режим агента
    agent_token: str | None = None  # токен для POST /v1/scan агента
    agent_bin: str = "dockcis-agent"  # исполняемый файл для режима подпроцесса
    docker_host: str | None = None  # передаётся агенту в режиме подпроцесса
    db_path: Path = Path("data/dockcis.db")
    api_token: str | None = None  # защищает изменяющие запросы веб-API
    deep_scan: bool = True  # читать os-release образов (нужно для EXT-1)
    eol_warn_days: int = 90  # за сколько дней до окончания поддержки предупреждать
    scan_containers: str = ""  # область по умолчанию: имена контейнеров через запятую
    scan_images: str = ""  # область по умолчанию: образы через запятую

    def default_containers(self) -> list[str]:
        return _split(self.scan_containers)

    def default_images(self) -> list[str]:
        return _split(self.scan_images)


def _split(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]
