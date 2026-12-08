from __future__ import annotations

from datetime import datetime, timezone

import pytest

REFERENCE = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)

BRUTE_FORCE_LINES = [
    "Dec  8 10:00:01 web01 sshd[100]: Failed password for root from 203.0.113.9 port 51001 ssh2",
    "Dec  8 10:00:02 web01 sshd[101]: Failed password for root from 203.0.113.9 port 51002 ssh2",
    "Dec  8 10:00:03 web01 sshd[102]: Failed password for admin from 203.0.113.9 port 51003 ssh2",
    "Dec  8 10:00:04 web01 sshd[103]: Failed password for root from 203.0.113.9 port 51004 ssh2",
    "Dec  8 10:00:05 web01 sshd[104]: Failed password for oracle from 203.0.113.9 port 51005 ssh2",
    "Dec  8 10:00:06 web01 sshd[105]: Failed password for root from 203.0.113.9 port 51006 ssh2",
]

ENUMERATION_LINES = [
    "Dec  8 11:00:00 web01 sshd[200]: Invalid user admin from 198.51.100.7 port 4200",
    "Dec  8 11:00:05 web01 sshd[201]: Invalid user test from 198.51.100.7 port 4201",
    "Dec  8 11:00:10 web01 sshd[202]: Invalid user git from 198.51.100.7 port 4202",
    "Dec  8 11:00:15 web01 sshd[203]: Invalid user deploy from 198.51.100.7 port 4203",
    "Dec  8 11:00:20 web01 sshd[204]: Invalid user ubuntu from 198.51.100.7 port 4204",
]

SPRAY_LINES = [
    "Dec  8 12:00:00 web01 sshd[300]: Failed password for carol from 192.0.2.10 port 3300 ssh2",
    "Dec  8 12:01:00 web01 sshd[301]: Failed password for carol from 192.0.2.11 port 3301 ssh2",
    "Dec  8 12:02:00 web01 sshd[302]: Failed password for carol from 192.0.2.12 port 3302 ssh2",
    "Dec  8 12:03:00 web01 sshd[303]: Failed password for carol from 192.0.2.13 port 3303 ssh2",
]

OFF_HOURS_LINES = [
    "Dec  8 03:15:00 web01 sshd[400]: Accepted password for bob from 192.0.2.51 port 3301 ssh2",
]

SUCCESS_AFTER_FAILURE_LINES = BRUTE_FORCE_LINES + [
    "Dec  8 10:00:30 web01 sshd[110]: Accepted publickey for deploy from 203.0.113.9 port 51020 ssh2",
]

ISO_LINES = [
    "2026-12-08T10:00:01.123456+00:00 web01 sshd[100]: Failed password for root from 203.0.113.9 port 51001 ssh2",
    "2026-08-14T22:31:07Z web01 sshd[101]: Accepted password for alice from 192.0.2.50 port 4412 ssh2",
]


@pytest.fixture
def reference() -> datetime:
    return REFERENCE


@pytest.fixture
def brute_force_lines() -> list[str]:
    return list(BRUTE_FORCE_LINES)


@pytest.fixture
def enumeration_lines() -> list[str]:
    return list(ENUMERATION_LINES)
