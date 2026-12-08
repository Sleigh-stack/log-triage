"""Turn SSH authentication log lines into :class:`Event` values.

Two formats are supported because they are the two that exist in practice:

* **syslog** — ``Dec  8 10:14:02 host sshd[1234]: Failed password for ...``.
  These lines carry no year, so one is inferred against a reference timestamp.
* **journald/ISO** — ``2026-12-08T10:14:02.123456+00:00 host sshd[1234]: ...``.

Anything else is skipped rather than guessed at: a parser that invents data is
worse than one that reports what it could not read.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Iterable, List, Optional, Tuple

from .models import Event

__all__ = ["parse_line", "parse_lines", "ParseStats", "SYSLOG_RE", "ISO_RE"]

SYSLOG_RE = re.compile(
    r"^(?P<stamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<program>[\w./-]+?)(?:\[\d+\])?:\s+"
    r"(?P<message>.*)$"
)

ISO_RE = re.compile(
    r"^(?P<stamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<program>[\w./-]+?)(?:\[\d+\])?:\s+"
    r"(?P<message>.*)$"
)

_FAILED = re.compile(
    r"Failed (?P<method>password|publickey|keyboard-interactive/\S+) for "
    r"(?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+) port (?P<port>\d+)"
)
_ACCEPTED = re.compile(
    r"Accepted (?P<method>password|publickey|keyboard-interactive/\S+) for "
    r"(?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+) port (?P<port>\d+)"
)
_INVALID_USER = re.compile(
    r"Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+) port (?P<port>\d+)?"
)
_DISCONNECTED = re.compile(
    r"Disconnected from (?:invalid |authenticating )?user (?P<user>\S+) "
    r"(?P<ip>[0-9a-fA-F.:]+) port (?P<port>\d+)"
)

_MONTHS = {
    name: index
    for index, name in enumerate(
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"],
        start=1,
    )
}


class ParseStats:
    """Counts what happened while reading, so silent data loss is visible."""

    def __init__(self) -> None:
        self.lines = 0
        self.events = 0
        self.skipped = 0

    def as_dict(self) -> dict:
        return {"lines": self.lines, "events": self.events, "skipped": self.skipped}

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"ParseStats(lines={self.lines}, events={self.events}, skipped={self.skipped})"


def _infer_year(month: int, day: int, clock: str, reference: datetime) -> datetime:
    """Syslog omits the year; pick the one that puts the line in the past."""
    hour, minute, second = (int(part) for part in clock.split(":"))
    candidate = datetime(reference.year, month, day, hour, minute, second, tzinfo=reference.tzinfo)
    if candidate - reference > timedelta(days=1):
        candidate = candidate.replace(year=reference.year - 1)
    return candidate


def _timestamp(stamp: str, reference: datetime) -> Optional[datetime]:
    if "T" in stamp:
        text = stamp.replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    parts = stamp.split()
    if len(parts) != 3 or parts[0] not in _MONTHS:
        return None
    try:
        return _infer_year(_MONTHS[parts[0]], int(parts[1]), parts[2], reference)
    except ValueError:
        return None


def parse_line(line: str, reference: Optional[datetime] = None) -> Optional[Event]:
    """Parse one line, or return ``None`` when it is not an auth event."""
    reference = reference or datetime.now(timezone.utc)
    match = ISO_RE.match(line) or SYSLOG_RE.match(line)
    if not match:
        return None

    parts = match.groupdict()
    timestamp = _timestamp(parts["stamp"], reference)
    if timestamp is None:
        return None

    message = parts["message"]
    for pattern, success, method_group in (
        (_FAILED, False, "method"),
        (_ACCEPTED, True, "method"),
    ):
        found = pattern.search(message)
        if found:
            return Event(
                timestamp=timestamp,
                host=parts["host"],
                user=found.group("user"),
                source_ip=found.group("ip"),
                port=int(found.group("port")),
                method=found.group(method_group),
                success=success,
                raw=line.strip(),
            )

    # "Invalid user" and "Disconnected" are failures with no method; they are
    # still evidence of enumeration, so they are kept as failing events.
    for pattern in (_INVALID_USER, _DISCONNECTED):
        found = pattern.search(message)
        if found:
            port = found.group("port")
            return Event(
                timestamp=timestamp,
                host=parts["host"],
                user=found.group("user"),
                source_ip=found.group("ip"),
                port=int(port) if port else 0,
                method="none",
                success=False,
                raw=line.strip(),
            )
    return None


def parse_lines(
    lines: Iterable[str], reference: Optional[datetime] = None, stats: Optional[ParseStats] = None
) -> List[Event]:
    """Parse many lines, preserving order and recording skip counts."""
    events: List[Event] = []
    for line in lines:
        if stats is not None:
            stats.lines += 1
        if not line.strip():
            continue
        event = parse_line(line, reference)
        if event is None:
            if stats is not None:
                stats.skipped += 1
            continue
        events.append(event)
        if stats is not None:
            stats.events += 1
    return events
