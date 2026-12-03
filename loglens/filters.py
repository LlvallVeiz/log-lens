"""Record filtering for log-lens.

Filters combine with logical AND: a record must satisfy every
configured filter to be kept.

Time-range semantics
--------------------
``--since`` is inclusive (``timestamp >= since``) and ``--until`` is
inclusive (``timestamp <= until``).  A date-only value
(``YYYY-MM-DD``) means the start of that day for ``--since`` and the
end of that day (23:59:59.999999 UTC) for ``--until``, so
``--since 2026-12-03 --until 2026-12-03`` covers the whole day.
Records without a timestamp never match a time filter.

The ``--grep`` pattern is a Python regular expression applied to the
*raw* line (not just the message), so it can match IPs, paths, or
status codes as written.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, time, timedelta, timezone
from typing import List, Optional, Set

from .models import LogRecord
from .parsers import normalize_level, parse_iso_timestamp


def parse_datetime_arg(value: str, *, end_of_day: bool = False) -> datetime:
    """Parse a ``--since`` / ``--until`` argument.

    Accepts ``YYYY-MM-DD`` or an ISO-8601 datetime.  Raises
    ``ValueError`` with a clear message on bad input.
    """
    text = value.strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        day = datetime.strptime(text, "%Y-%m-%d").date()
        if end_of_day:
            return datetime.combine(day, time(23, 59, 59, 999999), tzinfo=timezone.utc)
        return datetime.combine(day, time.min, tzinfo=timezone.utc)
    parsed = parse_iso_timestamp(text)
    if parsed is None:
        raise ValueError(f"invalid datetime: {value!r} (expected YYYY-MM-DD or ISO 8601)")
    return parsed


@dataclass
class StatusFilter:
    """Parsed ``--status`` value: exact codes and/or classes (``5xx``)."""

    exact: Set[int] = field(default_factory=set)
    classes: Set[int] = field(default_factory=set)  # e.g. {5} for 5xx

    def matches(self, status: Optional[int]) -> bool:
        if status is None:
            return False
        if status in self.exact:
            return True
        return (status // 100) in self.classes

    @property
    def empty(self) -> bool:
        return not self.exact and not self.classes


def parse_status_filter(value: Optional[str]) -> StatusFilter:
    """Parse ``"5xx"``, ``"404"``, or ``"404,5xx"`` into a filter."""
    result = StatusFilter()
    if not value:
        return result
    for token in value.split(","):
        token = token.strip().lower()
        if not token:
            continue
        match = re.fullmatch(r"([1-5])xx", token)
        if match:
            result.classes.add(int(match.group(1)))
        elif token.isdigit():
            result.exact.add(int(token))
        else:
            raise ValueError(f"invalid status filter: {token!r} (expected e.g. 404 or 5xx)")
    return result


def parse_level_filter(value: Optional[str]) -> Set[str]:
    """Parse ``"ERROR,WARN"`` into a set of canonical levels."""
    levels: Set[str] = set()
    if not value:
        return levels
    for token in value.split(","):
        canonical = normalize_level(token)
        if canonical:
            levels.add(canonical)
    return levels


@dataclass
class FilterSpec:
    """All active filters for one run.  Empty fields match everything."""

    since: Optional[datetime] = None
    until: Optional[datetime] = None
    levels: Set[str] = field(default_factory=set)
    status: StatusFilter = field(default_factory=StatusFilter)
    grep: Optional[re.Pattern] = None
    ip: Optional[str] = None

    @classmethod
    def from_args(
        cls,
        since: Optional[str] = None,
        until: Optional[str] = None,
        level: Optional[str] = None,
        status: Optional[str] = None,
        grep: Optional[str] = None,
        ip: Optional[str] = None,
    ) -> "FilterSpec":
        """Build a spec from CLI-style strings (raises ``ValueError``)."""
        pattern = None
        if grep:
            try:
                pattern = re.compile(grep)
            except re.error as exc:
                raise ValueError(f"invalid --grep pattern: {exc}") from exc
        return cls(
            since=parse_datetime_arg(since) if since else None,
            until=parse_datetime_arg(until, end_of_day=True) if until else None,
            levels=parse_level_filter(level),
            status=parse_status_filter(status),
            grep=pattern,
            ip=ip.strip() if ip else None,
        )

    def matches(self, record: LogRecord) -> bool:
        """Return True when the record satisfies every active filter."""
        if self.since is not None or self.until is not None:
            if record.timestamp is None:
                return False
            if self.since is not None and record.timestamp < self.since:
                return False
            if self.until is not None and record.timestamp > self.until:
                return False
        if self.levels and record.level not in self.levels:
            return False
        if not self.status.empty and not self.status.matches(record.status):
            return False
        if self.grep is not None and not self.grep.search(record.raw):
            return False
        if self.ip is not None and record.ip != self.ip:
            return False
        return True


def apply_filters(records: List[LogRecord], spec: FilterSpec) -> List[LogRecord]:
    """Return the records matching ``spec`` (input order preserved)."""
    return [record for record in records if spec.matches(record)]
