"""Aggregation and statistics for log-lens.

Definitions (also documented in the README):

* **Percentiles** use linear interpolation between closest ranks —
  the same method as NumPy's default (``method="linear"``).  For a
  sorted list of ``n`` values and percentile ``p`` (0-100), the rank
  is ``r = p / 100 * (n - 1)``; the result interpolates between the
  values at ``floor(r)`` and ``ceil(r)``.  Example: for
  ``[1, 2, ..., 100]``, p50 = 50.5, p95 = 95.05, p99 = 99.01.
* **Error** records are those whose canonical level is ``ERROR``,
  ``CRITICAL``, or ``FATAL``, or whose HTTP status is >= 500.  The
  error rate of a time bucket is ``errors / total`` in that bucket.
* **Top-N** lists are ordered by count descending, then by key
  ascending (lexicographic), so ties are deterministic.
* Records without a timestamp are excluded from per-hour counts and
  error-rate buckets (counted separately as ``without_timestamp``);
  records without a level count under ``UNKNOWN`` in level counts.
"""

from __future__ import annotations

import math
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Sequence

from .models import LogRecord

ERROR_LEVELS = {"ERROR", "CRITICAL", "FATAL"}


def is_error(record: LogRecord) -> bool:
    """True when a record counts as an error (see module docstring)."""
    if record.level in ERROR_LEVELS:
        return True
    return record.status is not None and record.status >= 500


def percentile(values: Sequence[float], p: float) -> Optional[float]:
    """Linear-interpolation percentile (NumPy ``linear`` equivalent).

    ``rank = p / 100 * (n - 1)`` over the sorted values.  Returns
    ``None`` for an empty input; a single value is its own percentile
    at every ``p``.
    """
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    rank = (p / 100.0) * (len(ordered) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return float(ordered[int(rank)])
    fraction = rank - low
    return float(ordered[low] + (ordered[high] - ordered[low]) * fraction)


def latency_stats(durations: Sequence[float]) -> Dict:
    """Summary statistics over duration values (milliseconds)."""
    values = [float(v) for v in durations]
    if not values:
        return {
            "count": 0,
            "mean": None,
            "min": None,
            "max": None,
            "p50": None,
            "p95": None,
            "p99": None,
        }
    return {
        "count": len(values),
        "mean": sum(values) / len(values),
        "min": min(values),
        "max": max(values),
        "p50": percentile(values, 50),
        "p95": percentile(values, 95),
        "p99": percentile(values, 99),
    }


def top_n(counter: Counter, n: int) -> List[Dict]:
    """Top ``n`` entries: count desc, then key asc (deterministic)."""
    ordered = sorted(counter.items(), key=lambda item: (-item[1], str(item[0])))
    return [{"key": str(key), "count": count} for key, count in ordered[:n]]


def _bucket_start(timestamp: datetime, bucket_minutes: int) -> datetime:
    """Floor a timestamp to the start of its bucket (UTC-based)."""
    epoch = timestamp.timestamp()
    bucket_seconds = bucket_minutes * 60
    floored = math.floor(epoch / bucket_seconds) * bucket_seconds
    return datetime.fromtimestamp(floored, tz=timezone.utc)


def error_rate_buckets(records: List[LogRecord], bucket_minutes: int = 60) -> List[Dict]:
    """Per-bucket error rates: ``[{bucket, total, errors, rate}, ...]``."""
    totals: Counter = Counter()
    errors: Counter = Counter()
    for record in records:
        if record.timestamp is None:
            continue
        bucket = _bucket_start(record.timestamp, bucket_minutes)
        totals[bucket] += 1
        if is_error(record):
            errors[bucket] += 1
    result = []
    for bucket in sorted(totals):
        total = totals[bucket]
        error_count = errors.get(bucket, 0)
        result.append(
            {
                "bucket": bucket.isoformat(),
                "total": total,
                "errors": error_count,
                "rate": (error_count / total) if total else 0.0,
            }
        )
    return result


def compute_stats(
    records: List[LogRecord],
    total_lines: int,
    malformed_count: int,
    malformed_samples: List[str],
    top: int = 10,
    bucket_minutes: int = 60,
) -> Dict:
    """Compute the full statistics dict consumed by the reporters.

    ``records`` are the (already filtered) parsed records;
    ``total_lines`` counts every non-blank input line (parsed +
    malformed, before filtering).
    """
    level_counts: Counter = Counter()
    status_counts: Counter = Counter()
    class_counts: Counter = Counter()
    hour_counts: Counter = Counter()
    ip_counts: Counter = Counter()
    path_counts: Counter = Counter()
    ua_counts: Counter = Counter()
    durations: List[float] = []
    timestamps: List[datetime] = []

    for record in records:
        level_counts[record.level or "UNKNOWN"] += 1
        if record.status is not None:
            status_counts[str(record.status)] += 1
            class_counts[f"{record.status // 100}xx"] += 1
        if record.timestamp is not None:
            timestamps.append(record.timestamp)
            hour_counts[record.timestamp.strftime("%Y-%m-%d %H:00")] += 1
        if record.ip:
            ip_counts[record.ip] += 1
        if record.path:
            path_counts[record.path] += 1
        if record.user_agent:
            ua_counts[record.user_agent] += 1
        if record.duration_ms is not None:
            durations.append(record.duration_ms)

    error_total = sum(1 for record in records if is_error(record))

    return {
        "total_lines": total_lines,
        "parsed": total_lines - malformed_count,
        "matched": len(records),
        "malformed": malformed_count,
        "malformed_samples": list(malformed_samples),
        "without_timestamp": sum(1 for r in records if r.timestamp is None),
        "time_span": {
            "first": min(timestamps).isoformat() if timestamps else None,
            "last": max(timestamps).isoformat() if timestamps else None,
        },
        "levels": dict(sorted(level_counts.items())),
        "status_codes": dict(sorted(status_counts.items())),
        "status_classes": dict(sorted(class_counts.items())),
        "per_hour": dict(sorted(hour_counts.items())),
        "top_ips": top_n(ip_counts, top),
        "top_paths": top_n(path_counts, top),
        "top_user_agents": top_n(ua_counts, top),
        "errors": error_total,
        "error_rate": (error_total / len(records)) if records else 0.0,
        "error_rate_buckets": error_rate_buckets(records, bucket_minutes),
        "bucket_minutes": bucket_minutes,
        "latency_ms": latency_stats(durations),
    }
