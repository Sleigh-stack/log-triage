from __future__ import annotations

from datetime import datetime, timezone

from logtriage.parsers import ParseStats, parse_line, parse_lines


def test_parses_syslog_failure(reference: datetime) -> None:
    event = parse_line(
        "Dec  8 10:00:01 web01 sshd[100]: Failed password for root from 203.0.113.9 port 51001 ssh2",
        reference,
    )

    assert event is not None
    assert event.timestamp == datetime(2026, 12, 8, 10, 0, 1, tzinfo=timezone.utc)
    assert event.host == "web01"
    assert (event.user, event.source_ip, event.port) == ("root", "203.0.113.9", 51001)
    assert event.success is False
    assert event.method == "password"


def test_parses_accepted_publickey(reference: datetime) -> None:
    event = parse_line(
        "Dec  8 10:00:30 web01 sshd[110]: Accepted publickey for deploy from 203.0.113.9 port 51020 ssh2",
        reference,
    )

    assert event is not None and event.success is True
    assert event.method == "publickey"
    assert event.user == "deploy"


def test_infers_the_previous_year_for_a_future_month(reference: datetime) -> None:
    event = parse_line(
        "Dec 30 23:59:00 web01 sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2",
        datetime(2026, 1, 5, tzinfo=timezone.utc),
    )

    assert event is not None
    assert event.timestamp.year == 2025


def test_parses_iso_timestamps() -> None:
    event = parse_line(
        "2026-12-08T10:00:01.123456+00:00 web01 sshd[100]: "
        "Failed password for root from 203.0.113.9 port 51001 ssh2"
    )
    zulu = parse_line(
        "2026-08-14T22:31:07Z web01 sshd[101]: Accepted password for alice from 192.0.2.50 port 4412 ssh2"
    )

    assert event is not None and event.timestamp.year == 2026
    assert zulu is not None and zulu.timestamp.tzinfo is not None
    assert zulu.success is True


def test_invalid_user_counts_as_a_failure(reference: datetime) -> None:
    event = parse_line("Dec  8 11:00:00 web01 sshd[200]: Invalid user admin from 198.51.100.7 port 4200", reference)

    assert event is not None
    assert event.user == "admin"
    assert event.success is False
    assert event.method == "none"


def test_parses_disconnect_without_a_preposition(reference: datetime) -> None:
    event = parse_line(
        "Dec  8 11:30:00 web01 sshd[250]: Disconnected from authenticating user root 192.0.2.5 port 4444",
        reference,
    )

    assert event is not None
    assert (event.user, event.source_ip, event.port) == ("root", "192.0.2.5", 4444)


def test_unrelated_lines_return_none(reference: datetime) -> None:
    for line in (
        "Dec  8 11:30:00 web01 systemd[1]: Started Daily apt upgrade.",
        "not a log line at all",
        "",
        "Dec 32 10:00:00 web01 sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2",
    ):
        assert parse_line(line, reference) is None


def test_parse_lines_records_skips(reference: datetime, brute_force_lines: list[str]) -> None:
    stats = ParseStats()
    events = parse_lines(["", *brute_force_lines, "noise"], reference, stats)

    assert len(events) == 6
    assert stats.lines == 8
    assert stats.events == 6
    assert stats.skipped == 1
