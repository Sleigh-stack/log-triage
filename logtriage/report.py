"""Render an analysis for humans or for machines."""

from __future__ import annotations

from collections import Counter
from typing import Any, Dict, Iterable, List, Sequence

from .models import Event, Finding, Severity

__all__ = ["render_report", "as_dict"]

_SEVERITY_LABEL = {
    Severity.CRITICAL: "CRITICAL",
    Severity.HIGH: "HIGH",
    Severity.MEDIUM: "MEDIUM",
    Severity.LOW: "LOW",
    Severity.INFO: "INFO",
}


def _table(headers: Sequence[str], rows: Iterable[Sequence[Any]]) -> str:
    materialised = [[str(cell) for cell in row] for row in rows]
    widths = [len(header) for header in headers]
    for row in materialised:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))
    lines = [
        "  ".join(header.ljust(widths[index]) for index, header in enumerate(headers)),
        "  ".join("-" * width for width in widths),
    ]
    lines += [
        "  ".join(cell.ljust(widths[index]) for index, cell in enumerate(row))
        for row in materialised
    ]
    return "\n".join(lines)


def render_report(
    events: Sequence[Event],
    findings: Sequence[Finding],
    *,
    stats: Dict[str, int] | None = None,
    top: int = 5,
) -> str:
    """A full text report: totals, findings, and the busiest actors."""
    failures = [event for event in events if not event.success]
    successes = [event for event in events if event.success]
    blocks: List[str] = []

    header = [
        "Authentication triage",
        "=====================",
        f"  events       {len(events)} ({len(successes)} successful, {len(failures)} failed)",
        f"  accounts     {len({event.user for event in events})}",
        f"  sources      {len({event.source_ip for event in events})}",
    ]
    if stats:
        header.append(f"  lines read   {stats.get('lines', 0)} ({stats.get('skipped', 0)} not auth events)")
    blocks.append("\n".join(header))

    if not findings:
        blocks.append("No findings. Failure counts stayed under the configured thresholds.")
    else:
        counts = Counter(finding.severity for finding in findings)
        summary = ", ".join(
            f"{_SEVERITY_LABEL[severity]} {counts[severity]}"
            for severity in sorted(counts, key=lambda value: -value.rank)
        )
        blocks.append(f"Findings: {len(findings)} ({summary})")
        for finding in findings:
            stamp = finding.first_seen.strftime("%Y-%m-%d %H:%M:%S")
            blocks.append(
                "\n".join(
                    [
                        f"[{_SEVERITY_LABEL[finding.severity]}] {finding.title}",
                        f"  rule      {finding.rule}",
                        f"  when      {stamp} -> {finding.last_seen.strftime('%H:%M:%S')} "
                        f"({finding.duration_seconds:.0f}s)",
                        f"  detail    {finding.detail}",
                    ]
                )
            )

    if failures:
        per_ip = Counter(event.source_ip for event in failures)
        rows = [(ip, count) for ip, count in per_ip.most_common(top)]
        blocks.append("Busiest failing sources\n\n" + _table(["source", "failures"], rows))

    targeted = Counter(event.user for event in failures)
    if targeted:
        rows = [(user, count) for user, count in targeted.most_common(top)]
        blocks.append("Most targeted accounts\n\n" + _table(["account", "failures"], rows))

    return "\n\n".join(blocks)


def as_dict(
    events: Sequence[Event], findings: Sequence[Finding], stats: Dict[str, int] | None = None
) -> Dict[str, Any]:
    """Machine-readable analysis."""
    failures = [event for event in events if not event.success]
    return {
        "stats": stats or {},
        "totals": {
            "events": len(events),
            "failed": len(failures),
            "succeeded": len(events) - len(failures),
            "accounts": len({event.user for event in events}),
            "sources": len({event.source_ip for event in events}),
        },
        "findings": [
            {
                "rule": finding.rule,
                "severity": finding.severity.value,
                "title": finding.title,
                "detail": finding.detail,
                "count": finding.count,
                "first_seen": finding.first_seen.isoformat(),
                "last_seen": finding.last_seen.isoformat(),
            }
            for finding in findings
        ],
        "top_sources": [
            {"source": ip, "failures": count}
            for ip, count in Counter(event.source_ip for event in failures).most_common(10)
        ],
        "top_accounts": [
            {"account": user, "failures": count}
            for user, count in Counter(event.user for event in failures).most_common(10)
        ],
    }
