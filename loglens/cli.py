"""Command-line interface for log-lens.

Subcommands:

* ``analyze FILE...`` — full report (text by default, ``--json`` for
  machine-readable output, ``--out FILE`` to write to a file).
* ``filter FILE...`` — print matching lines (raw, or normalized JSON
  with ``--json-lines``).
* ``top FILE...`` — quick top-N for ``--by ip|path|status|level|ua``.

Use ``-`` as a file name to read from stdin.  Multiple files are
concatenated in order.  Exit codes: ``0`` on success (including
empty / no-match input, which still produces a valid empty report),
``2`` on usage or file errors (with a clear message on stderr).
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from typing import List, Optional, Sequence

from .filters import FilterSpec, apply_filters
from .parsers import FORMATS, parse_lines
from .report import render_json_report, render_text_report
from .stats import compute_stats, top_n


def _add_common_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("files", nargs="+", help="log files to read ('-' for stdin)")
    parser.add_argument(
        "--format",
        choices=list(FORMATS),
        default="auto",
        help="input format: auto (default), combined, generic, or json",
    )
    parser.add_argument("--since", help="keep records at/after this time (ISO date or datetime)")
    parser.add_argument("--until", help="keep records at/before this time (ISO date or datetime)")
    parser.add_argument("--level", help="comma-separated levels, e.g. ERROR,WARN")
    parser.add_argument("--status", help="status filter, e.g. 5xx or 404 or 404,5xx")
    parser.add_argument("--grep", help="regex applied to the raw line")
    parser.add_argument("--ip", help="keep only records from this IP")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="loglens",
        description="Analyze Apache/Nginx, generic, and JSON log files.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze = subparsers.add_parser("analyze", help="full statistics report")
    _add_common_arguments(analyze)
    analyze.add_argument("--top", type=int, default=10, help="top-N size (default 10)")
    analyze.add_argument(
        "--bucket-minutes", type=int, default=60, help="error-rate bucket size (default 60)"
    )
    analyze.add_argument("--json", action="store_true", help="emit the JSON report")
    analyze.add_argument("--out", help="write the report to this file instead of stdout")

    filter_cmd = subparsers.add_parser("filter", help="print matching lines")
    _add_common_arguments(filter_cmd)
    filter_cmd.add_argument(
        "--json-lines",
        action="store_true",
        help="print normalized JSON records instead of raw lines",
    )

    top_cmd = subparsers.add_parser("top", help="quick top-N listing")
    _add_common_arguments(top_cmd)
    top_cmd.add_argument(
        "--by",
        choices=["ip", "path", "status", "level", "ua"],
        default="ip",
        help="field to rank by (default ip)",
    )
    top_cmd.add_argument("--top", type=int, default=10, help="top-N size (default 10)")
    top_cmd.add_argument("--json", action="store_true", help="emit JSON")
    return parser


def _read_lines(files: Sequence[str]) -> List[str]:
    """Read all input lines; raises OSError with a clear message."""
    lines: List[str] = []
    for name in files:
        if name == "-":
            lines.extend(sys.stdin.read().splitlines())
            continue
        try:
            with open(name, "r", encoding="utf-8", errors="replace") as handle:
                lines.extend(handle.read().splitlines())
        except OSError as exc:
            raise OSError(f"cannot read {name}: {exc.strerror or exc}") from exc
    return lines


def _load(args) -> tuple:
    """Read + parse + filter; returns (records, total, malformed, samples)."""
    lines = _read_lines(args.files)
    records, malformed, samples = parse_lines(lines, fmt=args.format)
    total = sum(1 for line in lines if line.strip())
    spec = FilterSpec.from_args(
        since=args.since,
        until=args.until,
        level=args.level,
        status=args.status,
        grep=args.grep,
        ip=args.ip,
    )
    return apply_filters(records, spec), total, malformed, samples


def _cmd_analyze(args) -> int:
    if args.top < 1:
        print("error: --top must be >= 1", file=sys.stderr)
        return 2
    if args.bucket_minutes < 1:
        print("error: --bucket-minutes must be >= 1", file=sys.stderr)
        return 2
    records, total, malformed, samples = _load(args)
    stats = compute_stats(
        records, total, malformed, samples, top=args.top, bucket_minutes=args.bucket_minutes
    )
    output = render_json_report(stats) if args.json else render_text_report(stats)
    if args.out:
        try:
            with open(args.out, "w", encoding="utf-8") as handle:
                handle.write(output)
        except OSError as exc:
            print(f"error: cannot write {args.out}: {exc.strerror or exc}", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(output)
    return 0


def _cmd_filter(args) -> int:
    records, _total, _malformed, _samples = _load(args)
    for record in records:
        if args.json_lines:
            print(json.dumps(record.to_dict()))
        else:
            print(record.raw)
    return 0


def _cmd_top(args) -> int:
    if args.top < 1:
        print("error: --top must be >= 1", file=sys.stderr)
        return 2
    records, _total, _malformed, _samples = _load(args)
    counter: Counter = Counter()
    for record in records:
        if args.by == "ip" and record.ip:
            counter[record.ip] += 1
        elif args.by == "path" and record.path:
            counter[record.path] += 1
        elif args.by == "status" and record.status is not None:
            counter[str(record.status)] += 1
        elif args.by == "level" and record.level:
            counter[record.level] += 1
        elif args.by == "ua" and record.user_agent:
            counter[record.user_agent] += 1
    entries = top_n(counter, args.top)
    if args.json:
        print(json.dumps(entries, indent=2))
    else:
        for entry in entries:
            print(f"{entry['count']:>6}  {entry['key']}")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "analyze":
            return _cmd_analyze(args)
        if args.command == "filter":
            return _cmd_filter(args)
        if args.command == "top":
            return _cmd_top(args)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
