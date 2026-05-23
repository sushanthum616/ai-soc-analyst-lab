"""
FastAPI backend for AI SOC Analyst Lab.

Run locally:
    uvicorn api:app --reload

Then open:
    http://127.0.0.1:8000
    http://127.0.0.1:8000/docs
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from soc.database import SocDatabase
from soc.service import analyze_log_file


APP_NAME = "AI SOC Analyst Lab API"
DB_PATH = Path("data/soclab.db")
REPORTS_DIR = Path("reports")
WEB_DIR = Path("web")
UPLOADS_DIR = Path("uploads")

app = FastAPI(
    title=APP_NAME,
    version="0.4.0",
    description="SOC backend: analyze logs, persist alerts in SQLite, enrich findings with AI/MITRE, and serve a dashboard.",
)

if WEB_DIR.exists():
    app.mount("/static", StaticFiles(directory=WEB_DIR), name="static")


class AnalyzeRequest(BaseModel):
    log_path: str = Field(..., examples=["samples/auth.log"])
    threshold: int = Field(5, ge=1, le=100, description="Failed-login threshold for brute-force alerts")
    year: int | None = Field(None, examples=[2026])
    save_report: bool = True
    persist: bool = True
    enable_ai: bool = Field(True, description="Add AI analyst explanations and MITRE ATT&CK mappings")


class AnalyzeUploadRequest(BaseModel):
    filename: str = Field(..., examples=["auth.log"], description="Original client-side filename")
    content: str = Field(..., min_length=1, description="Plain-text log file content uploaded from the browser")
    threshold: int = Field(5, ge=1, le=100, description="Failed-login threshold for brute-force alerts")
    year: int | None = Field(None, examples=[2026])
    save_report: bool = True
    persist: bool = True
    enable_ai: bool = Field(True, description="Add AI analyst explanations and MITRE ATT&CK mappings")


def _safe_upload_name(filename: str) -> str:
    """Return a safe local filename while preserving useful context from the upload."""
    base = Path(filename).name.strip() or "uploaded.log"
    base = re.sub(r"[^A-Za-z0-9._-]+", "_", base)
    timestamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
    return f"{timestamp}_{base}"


@app.get("/")
def dashboard() -> FileResponse:
    index = WEB_DIR / "index.html"
    if not index.exists():
        raise HTTPException(status_code=404, detail="Dashboard assets not found")
    return FileResponse(index)


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": APP_NAME, "version": "0.4.0"}


@app.post("/analyze")
def analyze(request: AnalyzeRequest) -> dict:
    try:
        result = analyze_log_file(
            request.log_path,
            threshold=request.threshold,
            year=request.year,
            persist=request.persist,
            save_report=request.save_report,
            enable_ai=request.enable_ai,
            db_path=DB_PATH,
            reports_dir=REPORTS_DIR,
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Analysis failed: {exc}") from exc
    return result.to_dict()


@app.post("/analyze-upload")
def analyze_upload(request: AnalyzeUploadRequest) -> dict:
    """Save a browser-uploaded plain-text log file, then run the normal analyzer."""
    UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
    upload_path = UPLOADS_DIR / _safe_upload_name(request.filename)
    upload_path.write_text(request.content, encoding="utf-8", errors="replace")

    try:
        result = analyze_log_file(
            upload_path,
            threshold=request.threshold,
            year=request.year,
            persist=request.persist,
            save_report=request.save_report,
            enable_ai=request.enable_ai,
            db_path=DB_PATH,
            reports_dir=REPORTS_DIR,
        )
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Uploaded log analysis failed: {exc}") from exc

    payload = result.to_dict()
    payload["uploaded_filename"] = request.filename
    payload["saved_upload_path"] = str(upload_path)
    return payload


@app.get("/analyses")
def list_analyses(limit: int = Query(25, ge=1, le=100)) -> dict:
    db = SocDatabase(DB_PATH)
    return {"analyses": db.list_analyses(limit=limit)}


@app.get("/analyses/{analysis_id}")
def get_analysis(analysis_id: int) -> dict:
    db = SocDatabase(DB_PATH)
    analysis = db.get_analysis(analysis_id)
    if analysis is None:
        raise HTTPException(status_code=404, detail="Analysis not found")
    alerts = db.list_alerts(analysis_id=analysis_id, limit=500)
    return {"analysis": analysis, "alerts": alerts}


@app.get("/alerts")
def list_alerts(
    analysis_id: int | None = None,
    severity: str | None = None,
    limit: int = Query(100, ge=1, le=500),
) -> dict:
    db = SocDatabase(DB_PATH)
    return {"alerts": db.list_alerts(analysis_id=analysis_id, severity=severity, limit=limit)}


@app.get("/reports/{analysis_id}", response_class=PlainTextResponse)
def get_report(analysis_id: int) -> str:
    db = SocDatabase(DB_PATH)
    analysis = db.get_analysis(analysis_id)
    if analysis is None:
        raise HTTPException(status_code=404, detail="Analysis not found")

    report_path = analysis.get("report_path")
    if not report_path:
        raise HTTPException(status_code=404, detail="No report was saved for this analysis")

    path = Path(report_path)
    if not path.exists():
        raise HTTPException(status_code=404, detail=f"Report file missing: {path}")
    return path.read_text(encoding="utf-8")
