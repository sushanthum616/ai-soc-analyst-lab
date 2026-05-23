"""
database.py -- SQLite persistence for AI SOC Analyst Lab.

Stores analysis runs and generated alerts so the CLI/API can behave more
like a real SOC backend instead of a one-shot script.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from .alert import Alert


@dataclass
class AnalysisRecord:
    analysis_id: int
    log_source: str
    entries_parsed: int
    alert_count: int
    created_at: str
    report_path: str | None = None


class SocDatabase:
    """Tiny SQLite storage layer for analysis runs and alerts."""

    def __init__(self, db_path: str | Path = "data/soclab.db"):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS analyses (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    log_source TEXT NOT NULL,
                    entries_parsed INTEGER NOT NULL,
                    alert_count INTEGER NOT NULL,
                    report_path TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    analysis_id INTEGER NOT NULL,
                    alert_id TEXT NOT NULL,
                    alert_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    source_ip TEXT,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    FOREIGN KEY (analysis_id) REFERENCES analyses(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_alerts_analysis_id ON alerts(analysis_id);
                CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
                CREATE INDEX IF NOT EXISTS idx_alerts_type ON alerts(alert_type);
                """
            )

    def save_analysis(
        self,
        *,
        log_source: str,
        entries_parsed: int,
        alerts: list[Alert],
        report_path: str | None = None,
    ) -> int:
        """Persist one analysis run and its alerts. Returns analysis id."""
        created_at = datetime.now().isoformat(timespec="seconds")
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO analyses (log_source, entries_parsed, alert_count, report_path, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (log_source, entries_parsed, len(alerts), report_path, created_at),
            )
            analysis_id = int(cur.lastrowid)

            conn.executemany(
                """
                INSERT INTO alerts (
                    analysis_id, alert_id, alert_type, severity, title,
                    source_ip, first_seen, last_seen, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        analysis_id,
                        alert.alert_id,
                        alert.alert_type.value,
                        alert.severity.value,
                        alert.title,
                        alert.source_ip,
                        alert.first_seen.isoformat(),
                        alert.last_seen.isoformat(),
                        json.dumps(alert.to_dict()),
                    )
                    for alert in alerts
                ],
            )
        return analysis_id

    def list_analyses(self, limit: int = 25) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT id, log_source, entries_parsed, alert_count, report_path, created_at
                FROM analyses
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_analysis(self, analysis_id: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT id, log_source, entries_parsed, alert_count, report_path, created_at
                FROM analyses
                WHERE id = ?
                """,
                (analysis_id,),
            ).fetchone()
        return dict(row) if row else None

    def list_alerts(
        self,
        *,
        analysis_id: int | None = None,
        severity: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        query = "SELECT payload_json FROM alerts"
        clauses: list[str] = []
        params: list[Any] = []

        if analysis_id is not None:
            clauses.append("analysis_id = ?")
            params.append(analysis_id)
        if severity is not None:
            clauses.append("severity = ?")
            params.append(severity.upper())

        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)

        with self.connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [json.loads(row["payload_json"]) for row in rows]
