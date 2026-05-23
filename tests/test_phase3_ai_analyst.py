from pathlib import Path

from soc.ai_analyst import AIAnalyst
from soc.detector import DetectionEngine
from soc.parser import LogParser


def test_local_ai_fallback_adds_explanation_and_mitre():
    entries = list(LogParser(year=2026).parse_file(Path("samples/auth.log")))
    alerts = DetectionEngine().analyze(entries)

    AIAnalyst(prefer_llm=False).explain_all(alerts)

    assert alerts
    assert all(alert.ai_explanation for alert in alerts)
    assert all(alert.mitre_techniques for alert in alerts)
    assert any("T1110" in " ".join(alert.mitre_techniques) for alert in alerts)
