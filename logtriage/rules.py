"""Detection rules over a sequence of :class:`Event` values.

Each rule is an independent pure function so it can be tested with a handful of
events instead of a log file. Thresholds are explicit parameters with defaults,
because "too many failures" is a policy decision, not a constant.

The rules deliberately describe *behaviour that is visible in the log*. They do
not claim to detect compromise — a success after failures is a hypothesis to
investigate, and the report says so.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import timedelta
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from .models import Event, Finding, Severity

__all__ = [
    "brute_force",
    "distributed_spray",
    "success_after_failures",
    "user_enumeration",
    "off_hours_success",
    "successful_logins",
    "all_findings",
    "Rules",
]


def _window(pairs: Sequence[Event], max_gap: timedelta) -> List[List[Event]]:
    """Split time-ordered events into bursts where consecutive gaps fit the window."""
    bursts: List[List[Event]] = []
    current: List[Event] = []
    for event in pairs:
        if current and event.timestamp - current[-1].timestamp > max_gap:
            bursts.append(current)
            current = []
        current.append(event)
    if current:
        bursts.append(current)
    return bursts


def brute_force(
    events: Iterable[Event], threshold: int = 5, window_minutes: int = 10
) -> List[Finding]:
    """Repeated failures from one address inside a sliding window."""
    by_ip: Dict[str, List[Event]] = defaultdict(list)
    for event in events:
        if not event.success:
            by_ip[event.source_ip].append(event)

    max_gap = timedelta(minutes=window_minutes)
    findings: List[Finding] = []
    for ip, failures in sorted(by_ip.items()):
        failures.sort(key=lambda event: event.timestamp)
        for burst in _window(failures, max_gap):
            if len(burst) < threshold:
                continue
            users = len({event.user for event in burst})
            severity = _escalate(len(burst), threshold)
            findings.append(
                Finding(
                    rule="brute_force",
                    severity=severity,
                    title=f"{len(burst)} failed logins from {ip}",
                    detail=(
                        f"{len(burst)} failures against {users} account(s) within "
                        f"{window_minutes} minutes."
                    ),
                    count=len(burst),
                    first_seen=burst[0].timestamp,
                    last_seen=burst[-1].timestamp,
                    events=tuple(burst),
                )
            )
    return findings


def distributed_spray(
    events: Iterable[Event], min_ips: int = 4, window_minutes: int = 15, max_failures_per_ip: int = 4
) -> List[Finding]:
    """Many addresses, each failing a few times, against the same account.

    Distinct from brute force: the per-address rate stays below any single-source
    threshold, which is exactly why it defeats naive rate limiting.
    """
    by_user: Dict[str, List[Event]] = defaultdict(list)
    for event in events:
        if not event.success:
            by_user[event.user].append(event)

    max_gap = timedelta(minutes=window_minutes)
    findings: List[Finding] = []
    for user, failures in sorted(by_user.items()):
        failures.sort(key=lambda event: event.timestamp)
        for burst in _window(failures, max_gap):
            per_ip = Counter(event.source_ip for event in burst)
            quiet_ips = {ip: count for ip, count in per_ip.items() if count <= max_failures_per_ip}
            if len(quiet_ips) < min_ips:
                continue
            findings.append(
                Finding(
                    rule="distributed_spray",
                    severity=Severity.HIGH,
                    title=f"Password spray against '{user}'",
                    detail=(
                        f"{len(quiet_ips)} distinct addresses failed against one account within "
                        f"{window_minutes} minutes, none above {max_failures_per_ip} attempts."
                    ),
                    count=len(quiet_ips),
                    first_seen=burst[0].timestamp,
                    last_seen=burst[-1].timestamp,
                    events=tuple(burst),
                )
            )
    return findings


def success_after_failures(
    events: Iterable[Event], threshold: int = 3, lookback_minutes: int = 30
) -> List[Finding]:
    """A successful login from an address that was failing just before it."""
    ordered = sorted(events, key=lambda event: event.timestamp)
    failures: Dict[str, List[Event]] = defaultdict(list)
    findings: List[Finding] = []
    lookback = timedelta(minutes=lookback_minutes)

    for event in ordered:
        if not event.success:
            failures[event.source_ip].append(event)
            continue

        recent = [item for item in failures.get(event.source_ip, [])
                  if event.timestamp - item.timestamp <= lookback]
        if len(recent) < threshold:
            continue

        findings.append(
            Finding(
                rule="success_after_failures",
                severity=Severity.CRITICAL,
                title=f"Successful login after {len(recent)} failures from {event.source_ip}",
                detail=(
                    f"'{event.user}' authenticated with {event.method} after "
                    f"{len(recent)} failures from the same address in {lookback_minutes} minutes. "
                    "Treat as suspected compromise until proven otherwise."
                ),
                count=len(recent) + 1,
                first_seen=recent[0].timestamp,
                last_seen=event.timestamp,
                events=tuple(recent) + (event,),
            )
        )
    return findings


def user_enumeration(
    events: Iterable[Event], min_users: int = 5, window_minutes: int = 20
) -> List[Finding]:
    """One address probing many account names."""
    by_ip: Dict[str, List[Event]] = defaultdict(list)
    for event in events:
        if not event.success:
            by_ip[event.source_ip].append(event)

    max_gap = timedelta(minutes=window_minutes)
    findings: List[Finding] = []
    for ip, failures in sorted(by_ip.items()):
        failures.sort(key=lambda event: event.timestamp)
        for burst in _window(failures, max_gap):
            users = {event.user for event in burst}
            if len(users) < min_users:
                continue
            sample = ", ".join(sorted(users)[:5])
            findings.append(
                Finding(
                    rule="user_enumeration",
                    severity=Severity.MEDIUM,
                    title=f"{len(users)} account names probed from {ip}",
                    detail=f"Attempted: {sample}{', …' if len(users) > 5 else ''}.",
                    count=len(users),
                    first_seen=burst[0].timestamp,
                    last_seen=burst[-1].timestamp,
                    events=tuple(burst),
                )
            )
    return findings


def off_hours_success(
    events: Iterable[Event], start_hour: int = 0, end_hour: int = 6
) -> List[Finding]:
    """Successful logins inside a quiet window, grouped per account."""
    quiet = [
        event
        for event in events
        if event.success and _in_quiet_hours(event.hour, start_hour, end_hour)
    ]
    grouped: Dict[str, List[Event]] = defaultdict(list)
    for event in quiet:
        grouped[event.user].append(event)

    findings: List[Finding] = []
    for user, matches in sorted(grouped.items()):
        matches.sort(key=lambda event: event.timestamp)
        findings.append(
            Finding(
                rule="off_hours_success",
                severity=Severity.LOW,
                title=f"Off-hours login for '{user}'",
                detail=(
                    f"{len(matches)} successful login(s) between {start_hour:02d}:00 and "
                    f"{end_hour:02d}:00."
                ),
                count=len(matches),
                first_seen=matches[0].timestamp,
                last_seen=matches[-1].timestamp,
                events=tuple(matches),
            )
        )
    return findings


def _in_quiet_hours(hour: int, start_hour: int, end_hour: int) -> bool:
    if start_hour == end_hour:
        return False
    if start_hour < end_hour:
        return start_hour <= hour < end_hour
    return hour >= start_hour or hour < end_hour  # window wraps midnight


def _escalate(count: int, threshold: int) -> Severity:
    if count >= threshold * 4:
        return Severity.CRITICAL
    if count >= threshold * 2:
        return Severity.HIGH
    return Severity.MEDIUM


class Rules:
    """Thresholds for a single analysis run."""

    def __init__(
        self,
        fail_threshold: int = 5,
        window_minutes: int = 10,
        spray_min_ips: int = 4,
        enumeration_min_users: int = 5,
        quiet_start_hour: int = 0,
        quiet_end_hour: int = 6,
    ) -> None:
        self.fail_threshold = fail_threshold
        self.window_minutes = window_minutes
        self.spray_min_ips = spray_min_ips
        self.enumeration_min_users = enumeration_min_users
        self.quiet_start_hour = quiet_start_hour
        self.quiet_end_hour = quiet_end_hour


def successful_logins(events: Iterable[Event]) -> List[Event]:
    return [event for event in events if event.success]


def all_findings(events: Iterable[Event], rules: Optional[Rules] = None) -> List[Finding]:
    """Run every rule and return findings most severe first."""
    rules = rules or Rules()
    materialised = list(events)
    findings: List[Finding] = []
    findings += brute_force(materialised, rules.fail_threshold, rules.window_minutes)
    findings += distributed_spray(materialised, rules.spray_min_ips, rules.window_minutes)
    findings += success_after_failures(materialised, max(2, rules.fail_threshold - 2), rules.window_minutes * 3)
    findings += user_enumeration(materialised, rules.enumeration_min_users, rules.window_minutes * 2)
    findings += off_hours_success(materialised, rules.quiet_start_hour, rules.quiet_end_hour)
    findings.sort(key=lambda finding: (-finding.severity.rank, finding.first_seen))
    return findings
