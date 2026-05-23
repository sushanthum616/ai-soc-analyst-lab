"""
reporter.py -- Markdown and JSON report generator.

Produces clean, SOC-analyst-style incident reports from a list of Alert objects.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from .alert import Alert, Severity


# ANSI escape codes (work on Windows 10+ with colorama or via ENABLE_VIRTUAL_TERMINAL_PROCESSING)
_RESET = "\033[0m"
_BOLD  = "\033[1m"
_DIM   = "\033[2m"
_GREEN = "\033[92m"
_CYAN  = "\033[96m"
_WHITE = "\033[97m"


class Reporter:
    """Generates terminal output, Markdown reports, and JSON exports."""

    def __init__(self, output_dir: str | Path = "reports"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)

    # -- Terminal display --

    def print_banner(self, log_path: str, entry_count: int) -> None:
        w = 62
        print(_BOLD + _WHITE)
        print("+" + "=" * w + "+")
        print("|" + "  AI SOC ANALYST LAB -- THREAT ANALYSIS REPORT  ".center(w) + "|")
        print("+" + "=" * w + "+")
        print("|" + f"  Log File : {log_path}".ljust(w) + "|")
        print("|" + f"  Parsed   : {entry_count:,} log entries".ljust(w) + "|")
        print("|" + f"  Run At   : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}".ljust(w) + "|")
        print("+" + "=" * w + "+" + _RESET)
        print()

    def print_summary(self, alerts: list[Alert]) -> None:
        if not alerts:
            print(_GREEN + _BOLD + "  [OK] No suspicious activity detected." + _RESET)
            return

        sev_counts: dict[str, int] = {}
        for a in alerts:
            sev_counts[a.severity.value] = sev_counts.get(a.severity.value, 0) + 1

        print(_BOLD + _CYAN + f"  [!] {len(alerts)} Alert(s) Generated" + _RESET)
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            count = sev_counts.get(sev, 0)
            if count:
                color = Severity(sev).color_code()
                print(f"     {color}{sev:10s}{_RESET} : {count}")
        print()

    def print_alerts(self, alerts: list[Alert], verbose: bool = False) -> None:
        for alert in alerts:
            color = alert.severity.color_code()
            sep = "-" * 60
            print(_BOLD + color + f"+-- [{alert.alert_type.value}]" + _RESET + _BOLD + f"  {alert.title}" + _RESET)
            print(f"|  Alert ID  : {alert.alert_id}")
            print(f"|  Severity  : {color}{_BOLD}{alert.severity.value}{_RESET}")
            print(f"|  Source IP : {alert.source_ip or '(distributed)'}")
            if alert.target_usernames:
                print(f"|  Targets   : {', '.join(alert.target_usernames[:8])}")
            print(f"|  Failures  : {alert.failed_count}   |   Successes: {alert.success_count}")
            print(f"|  Window    : {alert.first_seen.strftime('%Y-%m-%d %H:%M:%S')} -> {alert.last_seen.strftime('%H:%M:%S')} ({alert.duration_str()})")
            print(f"|")
            print(f"|  Evidence:")
            for line in alert.evidence:
                print(f"|    * {line}")
            if verbose:
                print(f"|")
                print(f"|  Analyst Next Steps:")
                for i, step in enumerate(alert.recommended_steps, 1):
                    print(f"|    {i}. {step}")
            if alert.ai_explanation:
                print(f"|")
                print(f"|  [AI] Explanation:")
                for line in alert.ai_explanation.splitlines():
                    print(f"|    {line}")
            print("+" + sep)
            print()

    # -- Markdown report --

    def save_markdown(self, alerts: list[Alert], log_path: str, entry_count: int) -> Path:
        ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = self.output_dir / f"incident_report_{ts}.md"

        lines = [
            "# SOC Incident Report",
            "",
            f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  ",
            f"**Log Source:** `{log_path}`  ",
            f"**Entries Parsed:** {entry_count:,}  ",
            f"**Alerts Generated:** {len(alerts)}  ",
            "",
            "---",
            "",
        ]

        if not alerts:
            lines += ["## No Suspicious Activity Detected", ""]
        else:
            lines += ["## Alert Summary", ""]
            lines += ["| # | Alert ID | Type | Severity | Source IP | Failures | Window |"]
            lines += ["|---|----------|------|----------|-----------|----------|--------|"]
            for i, a in enumerate(alerts, 1):
                lines.append(
                    f"| {i} | `{a.alert_id}` | {a.alert_type.value} | **{a.severity.value}** "
                    f"| {a.source_ip or 'distributed'} | {a.failed_count} "
                    f"| {a.first_seen.strftime('%H:%M:%S')}--{a.last_seen.strftime('%H:%M:%S')} |"
                )
            lines += ["", "---", ""]

            lines += ["## Detailed Findings", ""]
            for i, a in enumerate(alerts, 1):
                lines += [
                    f"### Alert {i} -- {a.title}",
                    "",
                    f"| Field | Value |",
                    f"|-------|-------|",
                    f"| **Alert ID** | `{a.alert_id}` |",
                    f"| **Type** | `{a.alert_type.value}` |",
                    f"| **Severity** | `{a.severity.value}` |",
                    f"| **Source IP** | `{a.source_ip or 'distributed'}` |",
                    f"| **Targets** | {', '.join(f'`{u}`' for u in a.target_usernames) or '--'} |",
                    f"| **Failed Logins** | {a.failed_count} |",
                    f"| **Successful Logins** | {a.success_count} |",
                    f"| **First Seen** | `{a.first_seen.strftime('%Y-%m-%d %H:%M:%S')}` |",
                    f"| **Last Seen** | `{a.last_seen.strftime('%Y-%m-%d %H:%M:%S')}` |",
                    f"| **Duration** | {a.duration_str()} |",
                    "",
                    "**Evidence:**",
                    "",
                ]
                for ev in a.evidence:
                    lines.append(f"- {ev}")
                lines += ["", "**Recommended Analyst Steps:**", ""]
                for j, step in enumerate(a.recommended_steps, 1):
                    lines.append(f"{j}. {step}")
                if a.ai_explanation:
                    lines += ["", "**AI Analyst Explanation:**", "", a.ai_explanation]
                if a.mitre_techniques:
                    lines += ["", "**MITRE ATT&CK:**", ""]
                    for t in a.mitre_techniques:
                        lines.append(f"- `{t}`")
                lines += ["", "---", ""]

        path.write_text("\n".join(lines), encoding="utf-8")
        return path

    # -- JSON export --

    def save_json(self, alerts: list[Alert], log_path: str, entry_count: int) -> Path:
        ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = self.output_dir / f"alerts_{ts}.json"

        payload = {
            "generated_at":   datetime.now().isoformat(),
            "log_source":     log_path,
            "entries_parsed": entry_count,
            "alert_count":    len(alerts),
            "alerts":         [a.to_dict() for a in alerts],
        }
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return path
