"""Command line entry point for log-triage."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Sequence

from .models import Event
from .parsers import ParseStats, parse_lines
from .report import as_dict, render_report
from .rules import Rules, all_findings

__all__ = ["build_parser", "main", "EXIT_FINDINGS"]


EXIT_OK = 0
EXIT_FINDINGS = 3
EXIT_USAGE = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-triage",
        description="Read SSH authentication logs and report credential attacks.",
    )
    parser.add_argument("paths", nargs="*", default=["-"], help="log files, or - for stdin (default)")
    parser.add_argument("--json", action="store_true", help="emit JSON")
    parser.add_argument("--top", type=int, default=5, help="rows in the actor tables (default: 5)")
    parser.add_argument("--fail-threshold", type=int, default=5, help="failures that make a burst (default: 5)")
    parser.add_argument("--window", type=int, default=10, help="burst window in minutes (default: 10)")
    parser.add_argument("--spray-min-ips", type=int, default=4, help="addresses that make a spray (default: 4)")
    parser.add_argument("--min-users", type=int, default=5, help="names that make enumeration (default: 5)")
    parser.add_argument("--quiet-start", type=int, default=0, help="quiet window start hour (default: 0)")
    parser.add_argument("--quiet-end", type=int, default=6, help="quiet window end hour (default: 6)")
    parser.add_argument(
        "--reference",
        default=None,
        help="ISO timestamp used to infer the year on syslog lines (default: now)",
    )
    parser.add_argument(
        "--fail-on",
        choices=["never", "any", "high"],
        default="never",
        help="exit non-zero when findings exist (useful in CI)",
    )
    return parser


def _read(paths: Sequence[str]) -> List[str]:
    lines: List[str] = []
    for path in paths:
        if path == "-":
            lines.extend(sys.stdin.read().splitlines())
            continue
        file = Path(path)
        if not file.exists():
            raise FileNotFoundError(f"no such file: {path}")
        lines.extend(file.read_text(encoding="utf-8", errors="replace").splitlines())
    return lines


def _safe_stdout() -> None:
    """Use UTF-8 where possible: account names and hostnames are not ASCII."""
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):  # pragma: no cover
        pass


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    _safe_stdout()

    reference = datetime.now(timezone.utc)
    if args.reference:
        try:
            reference = datetime.fromisoformat(args.reference.replace("Z", "+00:00"))
        except ValueError:
            print(f"error: --reference is not an ISO timestamp: {args.reference}", file=sys.stderr)
            return EXIT_USAGE
        if reference.tzinfo is None:
            reference = reference.replace(tzinfo=timezone.utc)

    try:
        lines = _read(args.paths or ["-"])
    except (FileNotFoundError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_USAGE

    stats = ParseStats()
    events: List[Event] = parse_lines(lines, reference, stats)

    if not events:
        print("No authentication events found.", file=sys.stderr)
        return EXIT_USAGE

    rules = Rules(
        fail_threshold=args.fail_threshold,
        window_minutes=args.window,
        spray_min_ips=args.spray_min_ips,
        enumeration_min_users=args.min_users,
        quiet_start_hour=args.quiet_start,
        quiet_end_hour=args.quiet_end,
    )
    findings = all_findings(events, rules)

    if args.json:
        print(json.dumps(as_dict(events, findings, stats.as_dict()), indent=2))
    else:
        print(render_report(events, findings, stats=stats.as_dict(), top=args.top))

    if args.fail_on == "any" and findings:
        return EXIT_FINDINGS
    if args.fail_on == "high" and any(finding.severity.rank >= 3 for finding in findings):
        return EXIT_FINDINGS
    return EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
