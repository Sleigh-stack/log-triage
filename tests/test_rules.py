from __future__ import annotations

from datetime import datetime, timezone

from logtriage.models import Event, Severity
from logtriage.parsers import parse_lines
from logtriage.rules import (
    all_findings,
    brute_force,
    distributed_spray,
    off_hours_success,
    success_after_failures,
    user_enumeration,
)

from conftest import (
    BRUTE_FORCE_LINES,
    ENUMERATION_LINES,
    OFF_HOURS_LINES,
    SPRAY_LINES,
    SUCCESS_AFTER_FAILURE_LINES,
)


def _events(lines: list[str], reference: datetime) -> list[Event]:
    return parse_lines(lines, reference)


def test_brute_force_triggers_above_threshold(reference: datetime) -> None:
    findings = brute_force(_events(BRUTE_FORCE_LINES, reference), threshold=5, window_minutes=10)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule == "brute_force"
    assert finding.count == 6
    assert finding.severity is Severity.MEDIUM
    assert "203.0.113.9" in finding.title
    assert finding.duration_seconds == 5


def test_brute_force_respects_threshold(reference: datetime) -> None:
    findings = brute_force(_events(BRUTE_FORCE_LINES, reference), threshold=7)

    assert findings == []


def test_brute_force_separates_distant_bursts(reference: datetime) -> None:
    lines = [
        *BRUTE_FORCE_LINES[:3],
        "Dec  8 14:00:00 web01 sshd[199]: Failed password for root from 203.0.113.9 port 51099 ssh2",
        "Dec  8 14:00:20 web01 sshd[200]: Failed password for root from 203.0.113.9 port 51100 ssh2",
        "Dec  8 14:00:40 web01 sshd[201]: Failed password for root from 203.0.113.9 port 51101 ssh2",
    ]
    findings = brute_force(_events(lines, reference), threshold=3, window_minutes=10)

    assert len(findings) == 2
    assert findings[0].last_seen.hour == 10
    assert findings[1].first_seen.hour == 14


def test_brute_force_escalates_with_volume(reference: datetime) -> None:
    findings = brute_force(_events(BRUTE_FORCE_LINES, reference), threshold=1)

    assert findings[0].severity is Severity.CRITICAL


def test_distributed_spray_requires_many_addresses(reference: datetime) -> None:
    findings = distributed_spray(_events(SPRAY_LINES, reference), min_ips=4, window_minutes=15)

    assert len(findings) == 1
    assert findings[0].severity is Severity.HIGH
    assert findings[0].count == 4
    assert "carol" in findings[0].title


def test_distributed_spray_ignores_a_noisy_single_address(reference: datetime) -> None:
    findings = distributed_spray(_events(BRUTE_FORCE_LINES, reference), min_ips=4)

    assert findings == []


def test_success_after_failures_is_critical(reference: datetime) -> None:
    findings = success_after_failures(_events(SUCCESS_AFTER_FAILURE_LINES, reference), threshold=3)

    assert len(findings) == 1
    assert findings[0].severity is Severity.CRITICAL
    assert findings[0].count == 7
    assert "suspected compromise" in findings[0].detail


def test_success_after_failures_ignores_slow_sequences(reference: datetime) -> None:
    lines = [
        "Dec  8 08:00:00 web01 sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2",
        "Dec  8 08:01:00 web01 sshd[2]: Failed password for root from 203.0.113.9 port 2 ssh2",
        "Dec  8 08:02:00 web01 sshd[3]: Failed password for root from 203.0.113.9 port 3 ssh2",
        "Dec  8 10:30:00 web01 sshd[4]: Accepted password for root from 203.0.113.9 port 4 ssh2",
    ]
    findings = success_after_failures(_events(lines, reference), threshold=3, lookback_minutes=30)

    assert findings == []


def test_user_enumeration(reference: datetime) -> None:
    findings = user_enumeration(_events(ENUMERATION_LINES, reference), min_users=5)

    assert len(findings) == 1
    assert findings[0].severity is Severity.MEDIUM
    assert findings[0].count == 5
    assert "198.51.100.7" in findings[0].title


def test_off_hours_success_default_window(reference: datetime) -> None:
    findings = off_hours_success(_events(OFF_HOURS_LINES, reference))

    assert len(findings) == 1
    assert findings[0].severity is Severity.LOW
    assert findings[0].events[0].user == "bob"


def test_off_hours_window_wraps_midnight(reference: datetime) -> None:
    lines = [
        "Dec  8 23:30:00 web01 sshd[1]: Accepted password for bob from 192.0.2.51 port 33 ssh2",
        "Dec  8 12:00:00 web01 sshd[2]: Accepted password for bob from 192.0.2.51 port 34 ssh2",
    ]
    findings = off_hours_success(_events(lines, reference), start_hour=22, end_hour=2)

    assert len(findings) == 1
    assert findings[0].count == 1


def test_all_findings_sorted_by_severity(reference: datetime) -> None:
    lines = BRUTE_FORCE_LINES + ENUMERATION_LINES + SPRAY_LINES + OFF_HOURS_LINES + [
        "Dec  8 10:00:30 web01 sshd[110]: Accepted password for deploy from 203.0.113.9 port 51020 ssh2"
    ]
    findings = all_findings(_events(lines, reference))

    ranks = [finding.severity.rank for finding in findings]
    assert ranks == sorted(ranks, reverse=True)
    assert findings[0].severity is Severity.CRITICAL


def test_all_findings_on_a_clean_log(reference: datetime) -> None:
    clean = ["Dec  8 14:00:00 web01 sshd[1]: Accepted publickey for alice from 192.0.2.50 port 22 ssh2"]
    assert all_findings(_events(clean, reference)) == []
