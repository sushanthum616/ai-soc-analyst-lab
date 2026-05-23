"""
alert.py -- Alert data models and builder.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    INFO     = "INFO"

    def color_code(self) -> str:
        return {
            "CRITICAL": "\033[95m",
            "HIGH":     "\033[91m",
            "MEDIUM":   "\033[93m",
            "LOW":      "\033[94m",
            "INFO":     "\033[96m",
        }.get(self.value, "\033[0m")


class AlertType(str, Enum):
    SSH_BRUTE_FORCE       = "SSH_BRUTE_FORCE"
    USER_ENUMERATION      = "USER_ENUMERATION"
    POST_FAILURE_SUCCESS  = "POST_FAILURE_SUCCESS"
    SUSPICIOUS_LOGIN_TIME = "SUSPICIOUS_LOGIN_TIME"
    PASSWORD_SPRAY        = "PASSWORD_SPRAY"


@dataclass
class Alert:
    alert_id:          str
    alert_type:        AlertType
    severity:          Severity
    title:             str
    source_ip:         str | None
    target_usernames:  list[str]
    failed_count:      int
    success_count:     int
    first_seen:        datetime
    last_seen:         datetime
    evidence:          list[str]
    raw_events:        list[dict]
    recommended_steps: list[str]
    ai_explanation:    str | None = None
    mitre_techniques:  list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_id":          self.alert_id,
            "alert_type":        self.alert_type.value,
            "severity":          self.severity.value,
            "title":             self.title,
            "source_ip":         self.source_ip,
            "target_usernames":  self.target_usernames,
            "failed_count":      self.failed_count,
            "success_count":     self.success_count,
            "first_seen":        self.first_seen.isoformat(),
            "last_seen":         self.last_seen.isoformat(),
            "duration_seconds":  int((self.last_seen - self.first_seen).total_seconds()),
            "evidence":          self.evidence,
            "raw_events":        self.raw_events,
            "recommended_steps": self.recommended_steps,
            "ai_explanation":    self.ai_explanation,
            "mitre_techniques":  self.mitre_techniques,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    def duration_str(self) -> str:
        secs = int((self.last_seen - self.first_seen).total_seconds())
        if secs < 60:
            return f"{secs}s"
        return f"{secs // 60}m {secs % 60}s"


_counter = 0

def _next_id(prefix: str) -> str:
    global _counter
    _counter += 1
    return f"{prefix}-{_counter:04d}"


def build_brute_force_alert(source_ip, target_usernames, failed_count,
                             first_seen, last_seen, evidence, raw_events) -> Alert:
    return Alert(
        alert_id=_next_id("BF"),
        alert_type=AlertType.SSH_BRUTE_FORCE,
        severity=Severity.HIGH,
        title=f"SSH Brute-Force Attack from {source_ip}",
        source_ip=source_ip,
        target_usernames=target_usernames,
        failed_count=failed_count,
        success_count=0,
        first_seen=first_seen,
        last_seen=last_seen,
        evidence=evidence,
        raw_events=raw_events,
        recommended_steps=[
            f"Block source IP {source_ip} at the firewall immediately.",
            "Review /var/log/auth.log for additional activity from this IP.",
            "Check if any accounts were successfully compromised.",
            "Enable fail2ban or equivalent rate-limiting on SSH.",
            "Consider moving SSH to a non-standard port.",
        ],
    )


def build_user_enum_alert(source_ip, invalid_users, attempt_count,
                           first_seen, last_seen, evidence, raw_events) -> Alert:
    return Alert(
        alert_id=_next_id("UE"),
        alert_type=AlertType.USER_ENUMERATION,
        severity=Severity.MEDIUM,
        title=f"User Enumeration Attempt from {source_ip}",
        source_ip=source_ip,
        target_usernames=invalid_users,
        failed_count=attempt_count,
        success_count=0,
        first_seen=first_seen,
        last_seen=last_seen,
        evidence=evidence,
        raw_events=raw_events,
        recommended_steps=[
            f"Rate-limit or block {source_ip} at the firewall.",
            "Review all invalid usernames probed -- attacker may be profiling the system.",
            "Ensure SSH does not leak valid vs. invalid user information.",
            "Correlate with other alerts -- enumeration often precedes brute-force.",
        ],
    )


def build_post_failure_success_alert(source_ip, username, failed_count,
                                      success_time, first_seen, evidence, raw_events) -> Alert:
    return Alert(
        alert_id=_next_id("PFS"),
        alert_type=AlertType.POST_FAILURE_SUCCESS,
        severity=Severity.CRITICAL,
        title=f"Successful Login After Failures -- {username}@{source_ip}",
        source_ip=source_ip,
        target_usernames=[username],
        failed_count=failed_count,
        success_count=1,
        first_seen=first_seen,
        last_seen=success_time,
        evidence=evidence,
        raw_events=raw_events,
        recommended_steps=[
            f"IMMEDIATE: Audit active session from {source_ip}.",
            f"Force-rotate credentials for '{username}' immediately.",
            "Check for commands run, files accessed, or persistence installed.",
            "Consider isolating the host if compromise is confirmed.",
        ],
    )


def build_suspicious_time_alert(source_ip, username, login_time,
                                  evidence, raw_events) -> Alert:
    return Alert(
        alert_id=_next_id("ST"),
        alert_type=AlertType.SUSPICIOUS_LOGIN_TIME,
        severity=Severity.MEDIUM,
        title=f"Off-Hours Login -- {username} at {login_time.strftime('%H:%M')}",
        source_ip=source_ip,
        target_usernames=[username],
        failed_count=0,
        success_count=1,
        first_seen=login_time,
        last_seen=login_time,
        evidence=evidence,
        raw_events=raw_events,
        recommended_steps=[
            f"Verify with '{username}' whether this login was intentional.",
            "Review session activity for commands run and files accessed.",
            "Correlate with VPN logs or badge access.",
        ],
    )


def build_password_spray_alert(source_ips, target_username, attempt_count,
                                 first_seen, last_seen, evidence, raw_events) -> Alert:
    return Alert(
        alert_id=_next_id("PS"),
        alert_type=AlertType.PASSWORD_SPRAY,
        severity=Severity.MEDIUM,
        title=f"Password Spray Attack Targeting '{target_username}'",
        source_ip=None,
        target_usernames=[target_username],
        failed_count=attempt_count,
        success_count=0,
        first_seen=first_seen,
        last_seen=last_seen,
        evidence=evidence,
        raw_events=raw_events,
        recommended_steps=[
            f"Block all {len(source_ips)} source IPs at the firewall.",
            f"Review account '{target_username}' for any successful authentication.",
            "Enforce account lockout policies and MFA.",
        ],
    )
