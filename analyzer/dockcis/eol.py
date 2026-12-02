"""Сроки поддержки дистрибутивов и Docker Engine (данные endoflife.date).

В пакет встроен снимок данных (data/eol_snapshot.json), поэтому анализ
работает без сети; команда ``dockcis eol-update`` обновляет снимок.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date
from enum import StrEnum
from importlib import resources
from pathlib import Path
from typing import Any

import httpx

API_URL = "https://endoflife.date/api/{product}.json"
PRODUCTS = (
    "alpine-linux",
    "debian",
    "ubuntu",
    "oracle-linux",
    "rocky-linux",
    "almalinux",
    "centos",
    "amazon-linux",
    "docker-engine",
)

# ID из /etc/os-release -> продукт endoflife.date
OS_ID_TO_PRODUCT = {
    "alpine": "alpine-linux",
    "debian": "debian",
    "ubuntu": "ubuntu",
    "ol": "oracle-linux",
    "rocky": "rocky-linux",
    "almalinux": "almalinux",
    "centos": "centos",
    "amzn": "amazon-linux",
}

PRODUCT_NAMES = {
    "alpine-linux": "Alpine Linux",
    "debian": "Debian",
    "ubuntu": "Ubuntu",
    "oracle-linux": "Oracle Linux",
    "rocky-linux": "Rocky Linux",
    "almalinux": "AlmaLinux",
    "centos": "CentOS",
    "amazon-linux": "Amazon Linux",
    "docker-engine": "Docker Engine",
}


class SupportState(StrEnum):
    SUPPORTED = "supported"
    EXPIRING = "expiring"
    EOL = "eol"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Cycle:
    product: str
    cycle: str
    eol: date | None  # None — дата окончания поддержки не объявлена
    latest: str = ""
    ended: bool = False  # в API eol=true: поддержка завершена, дата не указана


@dataclass(frozen=True)
class SupportStatus:
    state: SupportState
    product: str
    version: str
    cycle: Cycle | None = None
    days_left: int | None = None

    def describe(self) -> str:
        name = PRODUCT_NAMES.get(self.product, self.product)
        if self.cycle is None:
            return f"{name} {self.version}: ветка не найдена в базе сроков поддержки"
        c = self.cycle
        latest = f", последний выпуск ветки {c.latest}" if c.latest else ""
        if self.state == SupportState.EOL:
            when = f" {c.eol}" if c.eol else ""
            return f"{name} {self.version} (ветка {c.cycle}): поддержка завершена{when}{latest}"
        if self.state == SupportState.EXPIRING:
            return (
                f"{name} {self.version} (ветка {c.cycle}): поддержка заканчивается {c.eol}, "
                f"осталось {self.days_left} дн.{latest}"
            )
        until = f"до {c.eol}" if c.eol else "срок окончания не объявлен"
        return f"{name} {self.version} (ветка {c.cycle}): поддерживается, {until}{latest}"


def _parse_eol(value: Any) -> date | None:
    """В API поле eol — дата или булево (false: поддержка продолжается)."""
    if isinstance(value, str):
        return date.fromisoformat(value)
    return None


def _version_key(cycle: str) -> tuple[int, ...]:
    parts = []
    for p in cycle.split("."):
        digits = "".join(ch for ch in p if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts)


class EolDatabase:
    def __init__(self, cycles: dict[str, list[Cycle]], fetched_at: str = ""):
        self._cycles = cycles
        self.fetched_at = fetched_at

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EolDatabase:
        cycles: dict[str, list[Cycle]] = {}
        for product, rows in data.get("products", {}).items():
            cycles[product] = [
                Cycle(
                    product,
                    str(r["cycle"]),
                    _parse_eol(r.get("eol")),
                    str(r.get("latest") or ""),
                    ended=r.get("eol") is True,
                )
                for r in rows
            ]
        return cls(cycles, data.get("fetched_at", ""))

    @classmethod
    def load(cls, path: Path | None = None) -> EolDatabase:
        if path is not None:
            text = path.read_text("utf-8")
        else:
            text = resources.files("dockcis.data").joinpath("eol_snapshot.json").read_text("utf-8")
        return cls.from_dict(json.loads(text))

    def products(self) -> list[str]:
        return sorted(self._cycles)

    def find_cycle(self, product: str, version: str) -> Cycle | None:
        """Ищет самую специфичную ветку: 3.20.3 -> 3.20, 26.1.4 -> 26.1, 27.3.1 -> 27."""
        version = version.strip().lstrip("v")
        best: Cycle | None = None
        for c in self._cycles.get(product, []):
            matches = version == c.cycle or version.startswith(c.cycle + ".")
            if matches and (best is None or len(c.cycle) > len(best.cycle)):
                best = c
        return best

    def status(self, product: str, version: str, today: date, warn_days: int = 90) -> SupportStatus:
        cycle = self.find_cycle(product, version)
        if cycle is None:
            return SupportStatus(SupportState.UNKNOWN, product, version)
        if cycle.ended:
            return SupportStatus(SupportState.EOL, product, version, cycle)
        if cycle.eol is None:
            return SupportStatus(SupportState.SUPPORTED, product, version, cycle)
        days_left = (cycle.eol - today).days
        if days_left < 0:
            state = SupportState.EOL
        elif days_left <= warn_days:
            state = SupportState.EXPIRING
        else:
            state = SupportState.SUPPORTED
        return SupportStatus(state, product, version, cycle, days_left)

    def latest_cycle(self, product: str) -> Cycle | None:
        cycles = self._cycles.get(product, [])
        return max(cycles, key=lambda c: _version_key(c.cycle)) if cycles else None


def fetch_snapshot(client: httpx.Client | None = None, today: date | None = None) -> dict[str, Any]:
    """Загружает актуальные данные с endoflife.date для всех продуктов."""
    own = client is None
    client = client or httpx.Client(timeout=15.0)
    try:
        products = {}
        for product in PRODUCTS:
            resp = client.get(API_URL.format(product=product))
            resp.raise_for_status()
            products[product] = [
                {
                    "cycle": r["cycle"],
                    "release": r.get("releaseDate"),
                    "eol": r.get("eol"),
                    "latest": r.get("latest"),
                }
                for r in resp.json()
            ]
    finally:
        if own:
            client.close()
    return {
        "source": "https://endoflife.date/api",
        "fetched_at": (today or date.today()).isoformat(),
        "products": products,
    }
