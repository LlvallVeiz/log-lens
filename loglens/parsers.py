"""Log line parsers for log-lens.

Three families of input are supported, auto-detected per line:

1. **Apache/Nginx access logs** — combined and common formats, with an
   optional trailing request-time field (seconds) that becomes
   ``duration_ms``.  This trailing field is a common extension
   (``$request_time`` in Nginx ``log_format``); it is documented in
   the README.
2. **Generic timestamp + level lines** — ISO-8601 timestamps (``T``
   separator with ``Z``/offset, or space separator), an optional
   ``[module]`` tag, and a message; plus syslog-style lines
   (``Dec  3 09:44:00 host app: message``).
3. **JSON lines** — one JSON object per line, with flexible key
   names for timestamp / level / message / HTTP fields.

Level normalization
-------------------
Levels are matched case-insensitively and stored twice: ``level_raw``
keeps the original text, ``level`` holds the canonical form.
Canonicalization uppercases the level and maps ``WARNING`` -> ``WARN``
and ``ERR`` -> ``ERROR``, ``CRIT`` -> ``CRITICAL``.  ``FATAL`` stays
``FATAL`` (it is not folded into ``CRITICAL``) because the error-rate
definition lists it separately.  Access logs have no level text, so a
level is *derived* from the status code: ``>= 500`` -> ``ERROR``,
``400-499`` -> ``WARN``, otherwise ``INFO``.  JSON records without a
level get the same derivation when a status is present.

Malformed lines never raise: :func:`parse_line` returns ``None`` and
the caller counts the line as malformed.  Blank lines are ignored by
:func:`parse_lines` (they are not counted at all).
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Iterable, List, Optional, Tuple

from .models import LogRecord

#: Levels recognized in generic log lines (case-insensitive).
KNOWN_LEVELS = {
    "TRACE",
    "DEBUG",
    "INFO",
    "WARN",
    "WARNING",
    "ERROR",
    "ERR",
    "CRITICAL",
    "CRIT",
    "FATAL",
    "NOTICE",
}

_LEVEL_CANONICAL = {
    "WARNING": "WARN",
    "ERR": "ERROR",
    "CRIT": "CRITICAL",
    "NOTICE": "INFO",
}

#: Syslog numeric severities (RFC 5424) -> canonical level.
_SYSLOG_SEVERITY = {
    0: "CRITICAL",  # Emergency
    1: "CRITICAL",  # Alert
    2: "CRITICAL",  # Critical
    3: "ERROR",  # Error
    4: "WARN",  # Warning
    5: "INFO",  # Notice
    6: "INFO",  # Informational
    7: "DEBUG",  # Debug
}


def normalize_level(raw: Optional[str]) -> Optional[str]:
    """Return the canonical form of a level string, or ``None``.

    >>> normalize_level("warning")
    'WARN'
    >>> normalize_level("Error")
    'ERROR'
    >>> normalize_level(None) is None
    True
    """
    if raw is None:
        return None
    text = str(raw).strip().strip("[]").upper()
    if not text:
        return None
    return _LEVEL_CANONICAL.get(text, text)


def level_from_status(status: Optional[int]) -> Optional[str]:
    """Derive a canonical level from an HTTP status code."""
    if status is None:
        return None
    if status >= 500:
        return "ERROR"
    if status >= 400:
        return "WARN"
    return "INFO"


def parse_iso_timestamp(value) -> Optional[datetime]:
    """Parse an ISO-8601 string or epoch number into an aware datetime.

    Strings may use ``Z`` or a numeric offset; naive strings are
    treated as UTC.  Numbers are epoch seconds, or epoch milliseconds
    when the magnitude is >= 1e12.  Returns ``None`` on failure.
    """
    if value is None:
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return _epoch_to_datetime(float(value))
    text = str(value).strip()
    if not text:
        return None
    # Purely numeric strings are treated as epoch values.
    try:
        return _epoch_to_datetime(float(text))
    except ValueError:
        pass
    candidate = text.replace("Z", "+00:00") if text.endswith("Z") else text
    # Allow a space separator and fractional seconds via fromisoformat.
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _epoch_to_datetime(value: float) -> Optional[datetime]:
    try:
        if abs(value) >= 1e12:  # milliseconds since epoch
            return datetime.fromtimestamp(value / 1000.0, tz=timezone.utc)
        return datetime.fromtimestamp(value, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


# ---------------------------------------------------------------------------
# Apache / Nginx access logs (combined + common)
# ---------------------------------------------------------------------------

_ACCESS_RE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] '
    r'"(?P<request>[^"]*)" (?P<status>\d{3}) (?P<bytes>\S+)'
    r'(?: "(?P<referrer>[^"]*)" "(?P<ua>[^"]*)")?'
    r'(?: (?P<reqtime>\d+(?:\.\d+)?))?\s*$'
)


def parse_access_log(line: str) -> Optional[LogRecord]:
    """Parse one Apache/Nginx combined or common log line.

    Returns ``None`` when the line does not match.  The optional
    trailing request-time field (seconds, e.g. ``0.123``) is converted
    to ``duration_ms``.  A bytes value of ``-`` becomes ``None``.
    """
    match = _ACCESS_RE.match(line.strip())
    if not match:
        return None
    try:
        timestamp = datetime.strptime(match.group("ts"), "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None

    request = match.group("request")
    method = path = protocol = None
    parts = request.split(" ")
    if len(parts) >= 3:
        method, protocol = parts[0], parts[-1]
        path = " ".join(parts[1:-1])
    elif len(parts) == 2:
        method, path = parts
    elif parts and parts[0] not in ("-", ""):
        method = parts[0]

    status = int(match.group("status"))
    bytes_raw = match.group("bytes")
    try:
        bytes_sent = int(bytes_raw) if bytes_raw != "-" else None
    except ValueError:
        bytes_sent = None

    referrer = match.group("referrer")
    user_agent = match.group("ua")
    reqtime = match.group("reqtime")
    duration_ms = float(reqtime) * 1000.0 if reqtime is not None else None
    user = match.group("user")
    if user == "-":
        user = None
    if referrer == "-":
        referrer = None
    if user_agent == "-":
        user_agent = None

    return LogRecord(
        timestamp=timestamp,
        level=level_from_status(status),
        level_raw=None,
        status=status,
        ip=match.group("ip"),
        method=method,
        path=path,
        message=request,
        duration_ms=duration_ms,
        raw=line.rstrip("\n"),
        source_format="combined" if user_agent is not None or referrer is not None else "common",
        user_agent=user_agent,
        referrer=referrer,
        bytes_sent=bytes_sent,
        protocol=protocol,
        user=user,
    )


# ---------------------------------------------------------------------------
# Generic timestamp + level lines (and syslog)
# ---------------------------------------------------------------------------

_LEVEL_ALT = r"TRACE|DEBUG|INFO|WARN|WARNING|ERROR|ERR|CRITICAL|CRIT|FATAL|NOTICE"

_GENERIC_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?"
    r"(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"\[?(?P<level>" + _LEVEL_ALT + r")\]?\b[:\s]*"
    r"(?:\[(?P<module>[^\]]+)\]\s*)?"
    r"(?P<msg>.*)$",
    re.IGNORECASE,
)

_SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<app>[^:\s\[]+)(?:\[\d+\])?:\s*(?P<msg>.*)$"
)

_MONTHS = {
    name: index
    for index, name in enumerate(
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"],
        start=1,
    )
}


def parse_generic(line: str) -> Optional[LogRecord]:
    """Parse a generic ``timestamp LEVEL message`` line (or syslog)."""
    stripped = line.strip()
    match = _GENERIC_RE.match(stripped)
    if match:
        timestamp = parse_iso_timestamp(match.group("ts").replace(",", "."))
        if timestamp is None:
            return None
        level_raw = match.group("level")
        message = match.group("msg").strip()
        module = match.group("module")
        if module:
            message = f"[{module}] {message}" if message else f"[{module}]"
        return LogRecord(
            timestamp=timestamp,
            level=normalize_level(level_raw),
            level_raw=level_raw,
            status=None,
            ip=None,
            method=None,
            path=None,
            message=message,
            duration_ms=None,
            raw=line.rstrip("\n"),
            source_format="generic",
        )

    syslog = _SYSLOG_RE.match(stripped)
    if syslog and syslog.group("mon") in _MONTHS:
        # Syslog lines carry no year; use the current UTC year and
        # treat the time as UTC (documented convention).
        now = datetime.now(timezone.utc)
        try:
            hour, minute, second = (int(part) for part in syslog.group("time").split(":"))
            timestamp = datetime(
                now.year,
                _MONTHS[syslog.group("mon")],
                int(syslog.group("day")),
                hour,
                minute,
                second,
                tzinfo=timezone.utc,
            )
        except ValueError:
            return None
        message = syslog.group("msg").strip()
        level_raw = None
        level = None
        first_word = message.split(" ", 1)[0].strip("[]:").upper() if message else ""
        if first_word in KNOWN_LEVELS:
            level_raw = first_word
            level = normalize_level(first_word)
            message = message.split(" ", 1)[1].strip() if " " in message else ""
        app = syslog.group("app")
        full_message = f"{app}: {message}" if message else app
        return LogRecord(
            timestamp=timestamp,
            level=level,
            level_raw=level_raw,
            status=None,
            ip=None,
            method=None,
            path=None,
            message=full_message,
            duration_ms=None,
            raw=line.rstrip("\n"),
            source_format="syslog",
        )
    return None


# ---------------------------------------------------------------------------
# JSON lines
# ---------------------------------------------------------------------------

_TS_KEYS = ("ts", "time", "timestamp", "@timestamp")
_LEVEL_KEYS = ("level", "severity")
_MESSAGE_KEYS = ("msg", "message")
_STATUS_KEYS = ("status", "status_code")
_IP_KEYS = ("ip", "client_ip", "remote_addr")
_PATH_KEYS = ("path", "url", "request_path")
_METHOD_KEYS = ("method", "request_method")
_UA_KEYS = ("user_agent", "ua", "user-agent", "userAgent")


def _first(obj: dict, keys) -> object:
    for key in keys:
        if key in obj and obj[key] is not None:
            return obj[key]
    return None


def _json_duration_ms(obj: dict) -> Optional[float]:
    for key in ("duration_ms", "latency_ms"):
        value = obj.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return float(value)
    for key in ("duration", "latency", "request_time", "elapsed"):
        value = obj.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return float(value) * 1000.0  # seconds -> milliseconds
    return None


def parse_json_line(line: str) -> Optional[LogRecord]:
    """Parse one JSON-lines record.  Non-JSON lines return ``None``."""
    stripped = line.strip()
    if not stripped.startswith("{"):
        return None
    try:
        obj = json.loads(stripped)
    except (json.JSONDecodeError, ValueError):
        return None
    if not isinstance(obj, dict):
        return None

    timestamp = parse_iso_timestamp(_first(obj, _TS_KEYS))

    level_value = _first(obj, _LEVEL_KEYS)
    level_raw = None
    level = None
    if isinstance(level_value, bool):
        level_value = None
    if isinstance(level_value, (int, float)):
        level = _SYSLOG_SEVERITY.get(int(level_value))
        level_raw = str(level_value)
    elif level_value is not None:
        level_raw = str(level_value)
        level = normalize_level(level_raw)

    status_value = _first(obj, _STATUS_KEYS)
    status = None
    if isinstance(status_value, (int, float)) and not isinstance(status_value, bool):
        status = int(status_value)
    elif isinstance(status_value, str) and status_value.strip().isdigit():
        status = int(status_value.strip())

    if level is None:
        level = level_from_status(status)

    message_value = _first(obj, _MESSAGE_KEYS)
    message = str(message_value) if message_value is not None else ""
    ip_value = _first(obj, _IP_KEYS)
    path_value = _first(obj, _PATH_KEYS)
    method_value = _first(obj, _METHOD_KEYS)
    ua_value = _first(obj, _UA_KEYS)

    return LogRecord(
        timestamp=timestamp,
        level=level,
        level_raw=level_raw,
        status=status,
        ip=str(ip_value) if ip_value is not None else None,
        method=str(method_value) if method_value is not None else None,
        path=str(path_value) if path_value is not None else None,
        message=message,
        duration_ms=_json_duration_ms(obj),
        raw=line.rstrip("\n"),
        source_format="json",
        user_agent=str(ua_value) if ua_value is not None else None,
    )


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------

#: Formats accepted by ``--format``.  ``combined`` forces the access
#: parser (which also accepts the common subset).
FORMATS = ("auto", "combined", "generic", "json")


def parse_line(line: str, fmt: str = "auto") -> Optional[LogRecord]:
    """Parse one line with the given format, or auto-detect.

    Auto-detection order: JSON (line starts with ``{``), then access
    log, then generic/syslog.  Returns ``None`` for malformed lines.
    """
    stripped = line.strip()
    if not stripped:
        return None
    if fmt == "json":
        return parse_json_line(line)
    if fmt == "combined":
        return parse_access_log(line)
    if fmt == "generic":
        return parse_generic(line)
    # auto
    if stripped.startswith("{"):
        return parse_json_line(line)
    record = parse_access_log(line)
    if record is not None:
        return record
    return parse_generic(line)


def parse_lines(
    lines: Iterable[str], fmt: str = "auto", sample_size: int = 5
) -> Tuple[List[LogRecord], int, List[str]]:
    """Parse an iterable of lines.

    Returns ``(records, malformed_count, malformed_samples)`` where
    ``malformed_samples`` holds the first ``sample_size`` malformed
    lines (for display in reports).  Blank lines are ignored entirely.
    """
    records: List[LogRecord] = []
    malformed = 0
    samples: List[str] = []
    for line in lines:
        if not line.strip():
            continue
        record = parse_line(line, fmt=fmt)
        if record is None:
            malformed += 1
            if len(samples) < sample_size:
                samples.append(line.rstrip("\n"))
        else:
            records.append(record)
    return records, malformed, samples
