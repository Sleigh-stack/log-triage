"""Normalised authentication events and the findings derived from them."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Tuple

__all__ = ["Event", "Severity", "Finding"]


class Severity(str, Enum):
    """Ordered from least to most urgent."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return ("info", "low", "medium", "high", "critical").index(self.value)


@dataclass(frozen=True)
class Event:
    """One authentication line, reduced to what analysis needs."""

    timestamp: datetime
    host: str
    user: str
    source_ip: str
    port: int
    method: str
    success: bool
    raw: str

    @property
    def hour(self) -> int:
        return self.timestamp.hour


@dataclass(frozen=True)
class Finding:
    """A rule match, with the evidence that produced it."""

    rule: str
    severity: Severity
    title: str
    detail: str
    count: int
    first_seen: datetime
    last_seen: datetime
    events: Tuple[Event, ...] = field(default=(), repr=False)

    @property
    def duration_seconds(self) -> float:
        return (self.last_seen - self.first_seen).total_seconds()
