from pathlib import Path

from soc.database import SocDatabase
from soc.service import analyze_log_file


def test_analyze_log_file_persists_alerts(tmp_path):
    db_path = tmp_path / "soclab.db"
    reports_dir = tmp_path / "reports"

    result = analyze_log_file(
        Path("samples/auth.log"),
        threshold=5,
        year=2026,
        db_path=db_path,
        reports_dir=reports_dir,
        enable_ai=True,
    )

    assert result.analysis_id is not None
    assert result.entries_parsed == 72
    assert result.alert_count >= 5
    assert result.report_path is not None
    assert Path(result.report_path).exists()

    db = SocDatabase(db_path)
    analyses = db.list_analyses()
    alerts = db.list_alerts(analysis_id=result.analysis_id)

    assert len(analyses) == 1
    assert len(alerts) == result.alert_count
    assert any(alert["alert_type"] == "SSH_BRUTE_FORCE" for alert in alerts)
    assert any(alert["severity"] == "CRITICAL" for alert in alerts)
    assert all(alert["ai_explanation"] for alert in alerts)
    assert all(alert["mitre_techniques"] for alert in alerts)
