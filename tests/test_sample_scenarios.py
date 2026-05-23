from pathlib import Path

from soc.service import analyze_log_file


def analyze_sample(name: str, tmp_path):
    return analyze_log_file(
        Path("samples") / name,
        threshold=5,
        year=2026,
        persist=False,
        save_report=False,
        enable_ai=True,
        reports_dir=tmp_path / "reports",
    )


def alert_types(result):
    return {alert["alert_type"] for alert in result.alerts}


def severities(result):
    return {alert["severity"] for alert in result.alerts}


def test_clean_baseline_has_no_alerts(tmp_path):
    result = analyze_sample("clean-business-hours.log", tmp_path)
    assert result.entries_parsed == 9
    assert result.alert_count == 0


def test_brute_force_sample_detects_high_alert(tmp_path):
    result = analyze_sample("brute-force-only.log", tmp_path)
    assert "SSH_BRUTE_FORCE" in alert_types(result)
    assert "HIGH" in severities(result)


def test_password_spray_sample_detects_spray(tmp_path):
    result = analyze_sample("password-spray.log", tmp_path)
    assert "PASSWORD_SPRAY" in alert_types(result)


def test_compromise_sample_detects_critical_post_failure_success(tmp_path):
    result = analyze_sample("compromise-after-bruteforce.log", tmp_path)
    assert "POST_FAILURE_SUCCESS" in alert_types(result)
    assert "CRITICAL" in severities(result)


def test_user_enumeration_sample_detects_enumeration(tmp_path):
    result = analyze_sample("user-enumeration.log", tmp_path)
    assert "USER_ENUMERATION" in alert_types(result)
