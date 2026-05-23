"""
detector.py — Detection rules engine.

Consumes a list of LogEntry objects and produces Alert objects
based on configurable thresholds and rule logic.

Rules implemented (Phase 1):
  1. SSH Brute-Force        — ≥ N failed logins from same IP
  2. User Enumeration       — many "invalid user" attempts from same IP
  3. Post-Failure Success   — successful login from IP with prior failures
  4. Suspicious Login Time  — successful login during off-hours window
  5. Password Spray         — many different IPs each targeting same user
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime

from .parser import LogEntry
from .alert import (
    Alert,
    build_brute_force_alert,
    build_user_enum_alert,
    build_post_failure_success_alert,
    build_suspicious_time_alert,
    build_password_spray_alert,
)


@dataclass
class DetectionConfig:
    """Tunable thresholds for each detection rule."""
    brute_force_threshold:    int = 5    # min failed logins from one IP
    enum_threshold:           int = 3    # min invalid-user hits from one IP
    spray_threshold:          int = 3    # min distinct IPs targeting one user
    off_hours_start:          int = 0    # 00:00  (24-h)
    off_hours_end:            int = 6    # 06:00  (exclusive)


class DetectionEngine:
    """
    Rule-based detection engine.

    Usage:
        engine = DetectionEngine()
        alerts = engine.analyze(log_entries)
    """

    def __init__(self, config: DetectionConfig | None = None):
        self.config = config or DetectionConfig()

    # ─────────────────────────────────────────────────────────────────────────
    # Public API
    # ─────────────────────────────────────────────────────────────────────────

    def analyze(self, entries: list[LogEntry]) -> list[Alert]:
        """Run all detection rules against the provided log entries."""
        alerts: list[Alert] = []
        alerts.extend(self._detect_brute_force(entries))
        alerts.extend(self._detect_user_enumeration(entries))
        alerts.extend(self._detect_post_failure_success(entries))
        alerts.extend(self._detect_suspicious_time(entries))
        alerts.extend(self._detect_password_spray(entries))
        # Sort by severity (critical first) then by first_seen
        _sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        alerts.sort(key=lambda a: (_sev_order.get(a.severity.value, 9), a.first_seen))
        return alerts

    # ─────────────────────────────────────────────────────────────────────────
    # Rule 1 — SSH Brute-Force
    # ─────────────────────────────────────────────────────────────────────────

    def _detect_brute_force(self, entries: list[LogEntry]) -> list[Alert]:
        """Detect IPs with >= threshold failed password attempts."""
        cfg = self.config

        # Group failed events by source IP
        by_ip: dict[str, list[LogEntry]] = defaultdict(list)
        for e in entries:
            if e.event_type in ("FAILED_PASSWORD", "PAM_FAILURE") and e.source_ip:
                by_ip[e.source_ip].append(e)

        alerts = []
        for ip, events in by_ip.items():
            if len(events) < cfg.brute_force_threshold:
                continue

            usernames = sorted({e.username for e in events if e.username})
            first = min(e.timestamp for e in events)
            last  = max(e.timestamp for e in events)

            evidence = [
                f"{len(events)} failed login attempt(s) from {ip}",
                f"Targeted accounts: {', '.join(usernames) if usernames else 'unknown'}",
                f"Time window: {first.strftime('%Y-%m-%d %H:%M:%S')} -> {last.strftime('%H:%M:%S')}",
                f"Sample: {events[0].message[:120]}",
            ]
            raw_events = [
                {"ts": e.timestamp.isoformat(), "msg": e.message} for e in events[:20]
            ]

            alerts.append(build_brute_force_alert(
                source_ip=ip,
                target_usernames=usernames,
                failed_count=len(events),
                first_seen=first,
                last_seen=last,
                evidence=evidence,
                raw_events=raw_events,
            ))

        return alerts

    # ─────────────────────────────────────────────────────────────────────────
    # Rule 2 — User Enumeration
    # ─────────────────────────────────────────────────────────────────────────

    def _detect_user_enumeration(self, entries: list[LogEntry]) -> list[Alert]:
        """Detect IPs probing many invalid/non-existent usernames."""
        cfg = self.config

        by_ip: dict[str, list[LogEntry]] = defaultdict(list)
        for e in entries:
            if e.event_type == "INVALID_USER" and e.source_ip:
                by_ip[e.source_ip].append(e)

        alerts = []
        for ip, events in by_ip.items():
            invalid_users = sorted({e.username for e in events if e.username})
            if len(events) < cfg.enum_threshold:
                continue

            first = min(e.timestamp for e in events)
            last  = max(e.timestamp for e in events)

            evidence = [
                f"{len(events)} 'Invalid user' log entries from {ip}",
                f"Non-existent accounts probed: {', '.join(invalid_users[:10])}",
                f"Time window: {first.strftime('%Y-%m-%d %H:%M:%S')} -> {last.strftime('%H:%M:%S')}",
            ]
            raw_events = [
                {"ts": e.timestamp.isoformat(), "msg": e.message} for e in events[:20]
            ]

            alerts.append(build_user_enum_alert(
                source_ip=ip,
                invalid_users=invalid_users,
                attempt_count=len(events),
                first_seen=first,
                last_seen=last,
                evidence=evidence,
                raw_events=raw_events,
            ))

        return alerts

    # ─────────────────────────────────────────────────────────────────────────
    # Rule 3 — Post-Failure Success
    # ─────────────────────────────────────────────────────────────────────────

    def _detect_post_failure_success(self, entries: list[LogEntry]) -> list[Alert]:
        """Detect successful logins from IPs that had prior failures (same user)."""
        # Collect failures per IP
        failures: dict[str, list[LogEntry]] = defaultdict(list)
        for e in entries:
            if e.event_type in ("FAILED_PASSWORD", "PAM_FAILURE") and e.source_ip:
                failures[e.source_ip].append(e)

        # Find successes
        alerts = []
        for e in entries:
            if e.event_type != "ACCEPTED" or not e.source_ip:
                continue
            prior = failures.get(e.source_ip, [])
            # Filter failures for the same user
            same_user_fails = [f for f in prior if f.username == e.username and f.timestamp < e.timestamp]
            if not same_user_fails:
                continue

            first = min(f.timestamp for f in same_user_fails)
            evidence = [
                f"IP {e.source_ip} had {len(same_user_fails)} failed login(s) before succeeding.",
                f"Successful login for user '{e.username}' at {e.timestamp.strftime('%Y-%m-%d %H:%M:%S')}.",
                f"First failure at: {first.strftime('%Y-%m-%d %H:%M:%S')}.",
                f"Success log: {e.message[:120]}",
            ]
            raw_events = [
                {"ts": f.timestamp.isoformat(), "msg": f.message} for f in same_user_fails[:10]
            ] + [{"ts": e.timestamp.isoformat(), "msg": e.message, "type": "SUCCESS"}]

            alerts.append(build_post_failure_success_alert(
                source_ip=e.source_ip,
                username=e.username,
                failed_count=len(same_user_fails),
                success_time=e.timestamp,
                first_seen=first,
                evidence=evidence,
                raw_events=raw_events,
            ))

        return alerts

    # ─────────────────────────────────────────────────────────────────────────
    # Rule 4 — Suspicious Login Time
    # ─────────────────────────────────────────────────────────────────────────

    def _detect_suspicious_time(self, entries: list[LogEntry]) -> list[Alert]:
        """Flag successful logins during configured off-hours window."""
        cfg = self.config
        alerts = []

        for e in entries:
            if e.event_type != "ACCEPTED" or not e.source_ip:
                continue
            hour = e.timestamp.hour
            if cfg.off_hours_start <= hour < cfg.off_hours_end:
                evidence = [
                    f"Successful SSH login at {e.timestamp.strftime('%H:%M:%S')} "
                    f"(off-hours window: {cfg.off_hours_start:02d}:00-{cfg.off_hours_end:02d}:00).",
                    f"User '{e.username}' logged in from {e.source_ip}.",
                    f"Log: {e.message[:120]}",
                ]
                alerts.append(build_suspicious_time_alert(
                    source_ip=e.source_ip,
                    username=e.username,
                    login_time=e.timestamp,
                    evidence=evidence,
                    raw_events=[{"ts": e.timestamp.isoformat(), "msg": e.message}],
                ))

        return alerts

    # ─────────────────────────────────────────────────────────────────────────
    # Rule 5 — Password Spray
    # ─────────────────────────────────────────────────────────────────────────

    def _detect_password_spray(self, entries: list[LogEntry]) -> list[Alert]:
        """
        Detect password spray: many different source IPs each failing once (or a few
        times) against the same username — classic low-and-slow spray pattern.
        """
        cfg = self.config

        # Map target_user → set of source IPs that failed against it
        user_ips: dict[str, set[str]] = defaultdict(set)
        user_events: dict[str, list[LogEntry]] = defaultdict(list)
        for e in entries:
            if e.event_type in ("FAILED_PASSWORD", "PAM_FAILURE") and e.source_ip and e.username:
                user_ips[e.username].add(e.source_ip)
                user_events[e.username].append(e)

        alerts = []
        for username, ips in user_ips.items():
            if len(ips) < cfg.spray_threshold:
                continue

            events = user_events[username]
            first = min(e.timestamp for e in events)
            last  = max(e.timestamp for e in events)
            ip_list = sorted(ips)

            evidence = [
                f"{len(ips)} distinct source IPs failed to authenticate as '{username}'.",
                f"Source IPs (sample): {', '.join(ip_list[:8])}{'...' if len(ip_list) > 8 else ''}",
                f"Total failed attempts: {len(events)}",
                f"Time window: {first.strftime('%Y-%m-%d %H:%M:%S')} -> {last.strftime('%H:%M:%S')}",
            ]
            raw_events = [
                {"ts": e.timestamp.isoformat(), "ip": e.source_ip, "msg": e.message}
                for e in events[:20]
            ]

            alerts.append(build_password_spray_alert(
                source_ips=ip_list,
                target_username=username,
                attempt_count=len(events),
                first_seen=first,
                last_seen=last,
                evidence=evidence,
                raw_events=raw_events,
            ))

        return alerts
