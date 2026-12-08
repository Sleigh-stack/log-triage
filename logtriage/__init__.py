"""log-triage — read SSH authentication logs and report credential attacks."""

from __future__ import annotations

from .models import Event, Finding, Severity
from .parsers import ParseStats, parse_line, parse_lines
from .rules import Rules, all_findings

__version__ = "1.0.0"

__all__ = [
    "Event",
    "Finding",
    "Severity",
    "ParseStats",
    "parse_line",
    "parse_lines",
    "Rules",
    "all_findings",
    "__version__",
]
