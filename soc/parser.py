"""
parser.py — Log file parsing and normalization.

Parses Linux /var/log/auth.log format into structured LogEntry objects.
Handles multiple syslog timestamp formats and SSH authentication patterns.
"""

import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Generator


# ── Compiled regex patterns ────────────────────────────────────────────────────

# Standard syslog timestamp: "Jan 15 03:12:44"
_SYSLOG_TS = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})"
)

# SSH failed password: "Failed password for [invalid user] <user> from <ip> port <p>"
_FAILED_PASSWORD = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+) port \d+"
)

# SSH invalid user (user enumeration): "Invalid user <user> from <ip>"
_INVALID_USER = re.compile(
    r"Invalid user (?P<user>\S+) from (?P<ip>[\d.]+)"
)

# SSH accepted: "Accepted password for <user> from <ip>"  or  "Accepted publickey ..."
_ACCEPTED = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d.]+)"
)

# Connection closed / disconnected
_DISCONNECTED = re.compile(
    r"(?:Connection closed|Disconnected from)(?: invalid user (?P<user>\S+))? (?P<ip>[\d.]+)"
)

# pam_unix authentication failure (local logins, su, sudo)
_PAM_FAILURE = re.compile(
    r"pam_unix\(sshd:auth\): authentication failure.*?rhost=(?P<ip>[\d.]+)(?:\s+user=(?P<user>\S+))?"
)

# MONTH abbreviation → number mapping (syslog has no year)
_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4,
    "May": 5, "Jun": 6, "Jul": 7, "Aug": 8,
    "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


# ── Data model ────────────────────────────────────────────────────────────────

@dataclass
class LogEntry:
    """A single normalized log line."""

    raw:        str             # original raw line
    timestamp:  datetime        # parsed timestamp (current year assumed)
    host:       str             # hostname from log
    process:    str             # process name (e.g. "sshd")
    pid:        int | None      # process ID if present
    message:    str             # the message portion of the log line
    event_type: str             # one of: FAILED_PASSWORD, INVALID_USER,
                                #         ACCEPTED, DISCONNECTED, PAM_FAILURE, UNKNOWN
    source_ip:  str | None      # attacker/remote IP
    username:   str | None      # targeted username


# ── Parser ────────────────────────────────────────────────────────────────────

class LogParser:
    """
    Parses Linux auth.log / syslog files into LogEntry objects.

    Usage:
        parser = LogParser()
        entries = list(parser.parse_file("samples/auth.log"))
    """

    def __init__(self, year: int | None = None):
        # syslog lines don't include the year; default to current year
        self._year = year or datetime.now().year

    # ── Public API ────────────────────────────────────────────────────────────

    def parse_file(self, path: str | Path) -> Generator[LogEntry, None, None]:
        """
        Lazily parse a log file, yielding one LogEntry per line.
        Silently skips lines that cannot be parsed.
        """
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"Log file not found: {path}")

        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for raw_line in fh:
                entry = self._parse_line(raw_line.rstrip("\n"))
                if entry is not None:
                    yield entry

    def parse_lines(self, lines: list[str]) -> list[LogEntry]:
        """Parse a list of raw log lines (useful for testing)."""
        results = []
        for line in lines:
            entry = self._parse_line(line)
            if entry is not None:
                results.append(entry)
        return results

    # ── Internal ──────────────────────────────────────────────────────────────

    def _parse_line(self, raw: str) -> LogEntry | None:
        """Parse a single raw log line into a LogEntry, or None if unparseable."""

        # ── 1. Timestamp ──────────────────────────────────────────────────────
        ts_match = _SYSLOG_TS.match(raw)
        if not ts_match:
            return None  # not a valid syslog line

        month = _MONTHS.get(ts_match.group("month"))
        if not month:
            return None

        day  = int(ts_match.group("day"))
        h, m, s = map(int, ts_match.group("time").split(":"))
        try:
            timestamp = datetime(self._year, month, day, h, m, s)
        except ValueError:
            return None

        # Remainder after the timestamp
        rest = raw[ts_match.end():].strip()

        # ── 2. Host + process + pid ───────────────────────────────────────────
        # Pattern: "<host> <process>[<pid>]: <message>"  or  "<host> <process>: <message>"
        host_proc = re.match(
            r"(?P<host>\S+)\s+(?P<proc>\S+?)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)",
            rest,
        )
        if not host_proc:
            return None

        host    = host_proc.group("host")
        process = host_proc.group("proc")
        pid     = int(host_proc.group("pid")) if host_proc.group("pid") else None
        message = host_proc.group("msg")

        # ── 3. Event classification ───────────────────────────────────────────
        event_type, source_ip, username = self._classify(message)

        return LogEntry(
            raw=raw,
            timestamp=timestamp,
            host=host,
            process=process,
            pid=pid,
            message=message,
            event_type=event_type,
            source_ip=source_ip,
            username=username,
        )

    @staticmethod
    def _classify(message: str) -> tuple[str, str | None, str | None]:
        """
        Classify a log message into an event type and extract IP + username.
        Returns (event_type, source_ip, username).
        """

        # Failed password
        m = _FAILED_PASSWORD.search(message)
        if m:
            return "FAILED_PASSWORD", m.group("ip"), m.group("user")

        # Invalid user (enumeration)
        m = _INVALID_USER.search(message)
        if m:
            return "INVALID_USER", m.group("ip"), m.group("user")

        # Accepted / successful login
        m = _ACCEPTED.search(message)
        if m:
            return "ACCEPTED", m.group("ip"), m.group("user")

        # Disconnected
        m = _DISCONNECTED.search(message)
        if m:
            return "DISCONNECTED", m.group("ip"), m.group("user")

        # PAM authentication failure
        m = _PAM_FAILURE.search(message)
        if m:
            return "PAM_FAILURE", m.group("ip"), m.group("user")

        return "UNKNOWN", None, None
