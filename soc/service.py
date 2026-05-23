"""
service.py -- Application service layer for analysis workflows.

Keeps the CLI, API, database, and report generation tied together without
putting business logic directly in FastAPI route handlers.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .database import SocDatabase
from .ai_analyst import AIAnalyst
from .detector import DetectionConfig, DetectionEngine
from .parser import LogParser
from .reporter import Reporter


@dataclass
class AnalysisResult:
    analysis_id: int | None
    log_source: str
    entries_parsed: int
    alert_count: int
    alerts: list[dict[str, Any]]
    report_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "analysis_id": self.analysis_id,
            "log_source": self.log_source,
            "entries_parsed": self.entries_parsed,
            "alert_count": self.alert_count,
            "report_path": self.report_path,
            "alerts": self.alerts,
        }


def analyze_log_file(
    log_path: str | Path,
    *,
    threshold: int = 5,
    year: int | None = None,
    persist: bool = True,
    save_report: bool = True,
    enable_ai: bool = False,
    db_path: str | Path = "data/soclab.db",
    reports_dir: str | Path = "reports",
) -> AnalysisResult:
    """Parse a log file, run detections, optionally save report + DB rows."""
    path = Path(log_path)
    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {path}")

    parser = LogParser(year=year)
    entries = list(parser.parse_file(path))

    config = DetectionConfig(brute_force_threshold=threshold)
    engine = DetectionEngine(config=config)
    alerts = engine.analyze(entries)

    if enable_ai:
        AIAnalyst().explain_all(alerts)

    report_path: str | None = None
    if save_report:
        reporter = Reporter(output_dir=reports_dir)
        report_path = str(reporter.save_markdown(alerts, str(path), len(entries)))

    analysis_id: int | None = None
    if persist:
        db = SocDatabase(db_path=db_path)
        analysis_id = db.save_analysis(
            log_source=str(path),
            entries_parsed=len(entries),
            alerts=alerts,
            report_path=report_path,
        )

    return AnalysisResult(
        analysis_id=analysis_id,
        log_source=str(path),
        entries_parsed=len(entries),
        alert_count=len(alerts),
        alerts=[alert.to_dict() for alert in alerts],
        report_path=report_path,
    )
