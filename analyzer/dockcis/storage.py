"""Хранилище истории сканирований (SQLite)."""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path

from dockcis.models import ScanResult, ScanSummary

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    analyzed_at    TEXT    NOT NULL,
    host           TEXT    NOT NULL,
    docker_version TEXT    NOT NULL,
    compliance     REAL    NOT NULL,
    grade          TEXT    NOT NULL,
    failed         INTEGER NOT NULL,
    critical       INTEGER NOT NULL,
    images         INTEGER NOT NULL,
    containers     INTEGER NOT NULL,
    result_json    TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_time ON scans(analyzed_at);
"""


class ScanStore:
    """Потокобезопасное хранилище: FastAPI вызывает синхронные обработчики из пула."""

    def __init__(self, path: Path | str):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._conn.executescript(SCHEMA)

    def add(self, result: ScanResult) -> int:
        s, r = result.score, result.report
        with self._lock, self._conn:
            cur = self._conn.execute(
                "INSERT INTO scans (analyzed_at, host, docker_version, compliance, grade, failed,"
                " critical, images, containers, result_json) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    result.analyzed_at.isoformat(),
                    r.host.name,
                    r.host.server_version,
                    s.compliance,
                    s.grade,
                    sum(s.failed_by_severity.values()),
                    s.failed_by_severity.get("critical", 0),
                    len(r.inventory.images),
                    len(r.inventory.containers),
                    "",
                ),
            )
            scan_id = int(cur.lastrowid or 0)
            stored = result.model_copy(update={"id": scan_id})
            self._conn.execute(
                "UPDATE scans SET result_json = ? WHERE id = ?",
                (stored.model_dump_json(by_alias=True), scan_id),
            )
        return scan_id

    def get(self, scan_id: int) -> ScanResult | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT result_json FROM scans WHERE id = ?", (scan_id,)
            ).fetchone()
        return ScanResult.model_validate_json(row["result_json"]) if row else None

    def list(self, limit: int = 50) -> list[ScanSummary]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, analyzed_at, host, docker_version, compliance, grade, failed, critical,"
                " images, containers FROM scans ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [ScanSummary(**dict(r)) for r in rows]

    def latest_id(self) -> int | None:
        with self._lock:
            row = self._conn.execute("SELECT MAX(id) AS id FROM scans").fetchone()
        return row["id"] if row and row["id"] is not None else None

    def close(self) -> None:
        with self._lock:
            self._conn.close()
