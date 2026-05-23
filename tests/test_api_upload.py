from pathlib import Path

from fastapi.testclient import TestClient

import api


def test_analyze_upload_saves_and_analyzes_log(tmp_path, monkeypatch):
    monkeypatch.setattr(api, "DB_PATH", tmp_path / "soclab.db")
    monkeypatch.setattr(api, "REPORTS_DIR", tmp_path / "reports")
    monkeypatch.setattr(api, "UPLOADS_DIR", tmp_path / "uploads")

    client = TestClient(api.app)
    sample = Path("samples/auth.log").read_text(encoding="utf-8")

    response = client.post(
        "/analyze-upload",
        json={
            "filename": "auth.log",
            "content": sample,
            "threshold": 5,
            "year": 2026,
            "save_report": True,
            "persist": True,
            "enable_ai": True,
        },
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["uploaded_filename"] == "auth.log"
    assert payload["saved_upload_path"].startswith(str(tmp_path / "uploads"))
    assert Path(payload["saved_upload_path"]).exists()
    assert payload["entries_parsed"] == 72
    assert payload["alert_count"] >= 5
    assert payload["analysis_id"] is not None
