"""Report rendering for log-lens: readable text tables and JSON."""

from __future__ import annotations

import json
from typing import Dict, List


def _fmt_ms(value) -> str:
    if value is None:
        return "-"
    return f"{value:.2f}"


def _table(rows: List[List[str]], headers: List[str]) -> List[str]:
    """Render a small aligned text table (header + rows)."""
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))
    lines = []
    header_line = "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))
    lines.append(header_line)
    lines.append("  ".join("-" * widths[i] for i in range(len(headers))))
    for row in rows:
        lines.append("  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)))
    return lines


def _counts_section(title: str, counts: Dict[str, int]) -> List[str]:
    lines = [title, "-" * len(title)]
    if not counts:
        lines.append("(none)")
        return lines
    rows = [[key, str(count)] for key, count in counts.items()]
    lines.extend(_table(rows, ["key", "count"]))
    return lines


def _top_section(title: str, entries: List[Dict]) -> List[str]:
    lines = [title, "-" * len(title)]
    if not entries:
        lines.append("(none)")
        return lines
    rows = [[entry["key"], str(entry["count"])] for entry in entries]
    lines.extend(_table(rows, ["key", "count"]))
    return lines


def render_text_report(stats: Dict) -> str:
    """Render the full human-readable analysis report."""
    lines: List[str] = []
    lines.append("log-lens analysis report")
    lines.append("========================")
    lines.append("")
    lines.append("Overview")
    lines.append("--------")
    lines.append(f"Total lines (non-blank) : {stats['total_lines']}")
    lines.append(f"Parsed                  : {stats['parsed']}")
    lines.append(f"Malformed               : {stats['malformed']}")
    lines.append(f"Matched (after filters) : {stats['matched']}")
    span = stats["time_span"]
    lines.append(f"Time span               : {span['first'] or '-'} .. {span['last'] or '-'}")
    lines.append(f"Errors                  : {stats['errors']} (rate {stats['error_rate']:.2%})")
    lines.append("")

    lines.extend(_counts_section("Counts per level", stats["levels"]))
    lines.append("")
    lines.extend(_counts_section("Counts per status code", stats["status_codes"]))
    lines.append("")
    lines.extend(_counts_section("Counts per status class", stats["status_classes"]))
    lines.append("")
    lines.extend(_counts_section("Counts per hour", stats["per_hour"]))
    lines.append("")
    lines.extend(_top_section("Top IPs", stats["top_ips"]))
    lines.append("")
    lines.extend(_top_section("Top paths", stats["top_paths"]))
    lines.append("")
    lines.extend(_top_section("Top user agents", stats["top_user_agents"]))
    lines.append("")

    bucket_title = f"Error rate per {stats['bucket_minutes']}-minute bucket"
    lines.append(bucket_title)
    lines.append("-" * len(bucket_title))
    buckets = stats["error_rate_buckets"]
    if not buckets:
        lines.append("(none)")
    else:
        rows = [
            [b["bucket"], str(b["total"]), str(b["errors"]), f"{b['rate']:.2%}"]
            for b in buckets
        ]
        lines.extend(_table(rows, ["bucket", "total", "errors", "rate"]))
    lines.append("")

    latency = stats["latency_ms"]
    lines.append("Latency (ms)")
    lines.append("------------")
    lines.append(f"count : {latency['count']}")
    lines.append(f"mean  : {_fmt_ms(latency['mean'])}")
    lines.append(f"min   : {_fmt_ms(latency['min'])}")
    lines.append(f"max   : {_fmt_ms(latency['max'])}")
    lines.append(f"p50   : {_fmt_ms(latency['p50'])}")
    lines.append(f"p95   : {_fmt_ms(latency['p95'])}")
    lines.append(f"p99   : {_fmt_ms(latency['p99'])}")
    lines.append("")

    if stats["malformed_samples"]:
        lines.append("Malformed line samples")
        lines.append("----------------------")
        for sample in stats["malformed_samples"]:
            lines.append(f"  {sample}")
        lines.append("")

    return "\n".join(lines)


def render_json_report(stats: Dict) -> str:
    """Render the machine-readable JSON report (stable key order)."""
    return json.dumps(stats, indent=2, sort_keys=False) + "\n"
