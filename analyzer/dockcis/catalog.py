"""Каталог рекомендаций по исправлению (data/catalog.toml)."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from importlib import resources

from dockcis.models import Severity


@dataclass(frozen=True)
class CatalogEntry:
    rule_id: str
    remediation: str
    fix: str = ""
    # заполняются только для правил анализатора (EXT-1, EXT-2)
    title: str = ""
    section: str = ""
    severity: Severity | None = None
    scope: str = ""


class Catalog:
    def __init__(self, entries: dict[str, CatalogEntry]):
        self._entries = entries

    @classmethod
    def load(cls, text: str | None = None) -> Catalog:
        if text is None:
            text = resources.files("dockcis.data").joinpath("catalog.toml").read_text("utf-8")
        raw = tomllib.loads(text).get("rules", {})
        entries = {}
        for rule_id, data in raw.items():
            sev = data.get("severity")
            entries[rule_id] = CatalogEntry(
                rule_id=rule_id,
                remediation=data.get("remediation", ""),
                fix=data.get("fix", ""),
                title=data.get("title", ""),
                section=data.get("section", ""),
                severity=Severity(sev) if sev else None,
                scope=data.get("scope", ""),
            )
        return cls(entries)

    def get(self, rule_id: str) -> CatalogEntry | None:
        return self._entries.get(rule_id)

    def ids(self) -> set[str]:
        return set(self._entries)

    def __len__(self) -> int:
        return len(self._entries)
