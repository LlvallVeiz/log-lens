"""Normalized log record model for log-lens.

Every parser (Apache/Nginx access logs, generic timestamp+level lines,
JSON lines) produces a :class:`LogRecord`.  Keeping one model lets the
filtering, statistics, and reporting layers stay format-agnostic.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Optional


@dataclass
class LogRecord:
    """One parsed log line, normalized across input formats.

    Attributes:
        timestamp: Timezone-aware datetime when the line carries a
            timestamp, otherwise ``None``.  Naive timestamps found in
            generic / JSON logs are interpreted as UTC (documented
            convention) so that all records are comparable.
        level: Canonical level, one of ``DEBUG``, ``INFO``, ``WARN``,
            ``ERROR``, ``CRITICAL``, ``FATAL``, ``TRACE`` (see
            :func:`loglens.parsers.normalize_level`).  ``None`` when the
            line has no level and none could be derived.
        level_raw: The level text exactly as written in the source
            line (before normalization), or ``None``.
        status: HTTP status code when present, otherwise ``None``.
        ip: Client IP address when present.
        method: HTTP method (``GET``, ``POST``, ...) when present.
        path: Request path / URL path when present.
        message: Human-readable message.  For access logs this is the
            request line (``"GET /index.html HTTP/1.1"``).
        duration_ms: Request duration in milliseconds when present.
        raw: The original line, without its trailing newline.
        source_format: Which parser produced the record: ``combined``,
            ``common``, ``generic``, ``syslog``, or ``json``.
        user_agent: User-Agent string when present.
        referrer: Referrer string when present (combined format).
        bytes_sent: Response size in bytes when present; the ``-``
            placeholder in access logs becomes ``None``.
        protocol: HTTP protocol token (``HTTP/1.1``) when present.
        user: Authenticated user from access logs (``-`` becomes
            ``None``).
    """

    timestamp: Optional[datetime]
    level: Optional[str]
    status: Optional[int]
    ip: Optional[str]
    method: Optional[str]
    path: Optional[str]
    message: Optional[str]
    duration_ms: Optional[float]
    raw: str
    source_format: str
    level_raw: Optional[str] = None
    user_agent: Optional[str] = None
    referrer: Optional[str] = None
    bytes_sent: Optional[int] = None
    protocol: Optional[str] = None
    user: Optional[str] = None

    def to_dict(self) -> dict:
        """Return a JSON-serializable dict of the normalized record.

        Used by ``loglens filter --json-lines``.  Timestamps are
        rendered as ISO 8601 strings; ``None`` values are kept so the
        output schema is stable.
        """
        return {
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "level": self.level,
            "level_raw": self.level_raw,
            "status": self.status,
            "ip": self.ip,
            "method": self.method,
            "path": self.path,
            "message": self.message,
            "duration_ms": self.duration_ms,
            "user_agent": self.user_agent,
            "referrer": self.referrer,
            "bytes_sent": self.bytes_sent,
            "protocol": self.protocol,
            "user": self.user,
            "source_format": self.source_format,
            "raw": self.raw,
        }
