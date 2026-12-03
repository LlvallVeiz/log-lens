# log-lens

A log analysis CLI written in pure Python (standard library only, no
third-party dependencies). It parses three common log families —
Apache/Nginx access logs, generic timestamp+level application logs,
and JSON-lines logs — into one normalized record model, then filters,
aggregates, and reports on them.

## Features

- **Three parsers, auto-detected per line** (force one with `--format`):
  Apache/Nginx combined & common access logs, generic
  `timestamp LEVEL message` lines (plus syslog-style lines), and
  JSON lines with flexible key names.
- **Malformed-line tolerance**: bad lines never crash the tool; they
  are counted and a small sample is shown in the report.
- **Filters** that combine with AND: time range, level, HTTP status
  (exact or class like `5xx`), regex over the raw line, and client IP.
- **Statistics**: counts per level / hour / status code / status
  class, top IPs / paths / user agents, error rate over configurable
  time buckets, and latency percentiles (p50/p95/p99) with a
  documented interpolation method.
- **Reports**: a readable text report and a machine-readable JSON
  report; `filter` and `top` subcommands for quick questions.
- Reads multiple files at once and stdin via `-`.

## Requirements

Python 3.10+ (developed and tested on Python 3.12). No dependencies.

## Usage

Run from the repository root:

```bash
python3 -m loglens analyze samples/access.log
python3 -m loglens analyze --json samples/events.jsonl
python3 -m loglens filter --status 5xx samples/access.log
python3 -m loglens top --by ip --top 3 samples/access.log
cat samples/app.log | python3 -m loglens analyze -
```

### Subcommands

| Command | Purpose |
| --- | --- |
| `analyze FILE...` | Full report. Options: `--top N` (default 10), `--bucket-minutes M` (default 60), `--json`, `--out FILE`, plus all filters. |
| `filter FILE...` | Print matching lines. Raw lines by default; `--json-lines` prints one normalized JSON record per line. |
| `top FILE...` | Quick top-N listing. `--by ip\|path\|status\|level\|ua` (default `ip`), `--top N`, `--json`. |

Every subcommand accepts `--format auto|combined|generic|json`
(default `auto`) and the filters below. `-` reads stdin; multiple
files are concatenated in order.

**Exit codes:** `0` on success — including empty input or a filter
that matches nothing, which still produces a valid empty report.
`2` on usage errors (bad flag values) or file errors (missing /
unreadable file), with a clear message on stderr.

### Filters

Filters combine with logical **AND**.

| Flag | Meaning |
| --- | --- |
| `--since TIME` | Keep records with `timestamp >= TIME` (inclusive). |
| `--until TIME` | Keep records with `timestamp <= TIME` (inclusive). |
| `--level ERROR,WARN` | Keep records whose canonical level is in the list. |
| `--status 5xx` / `--status 404` / `--status 404,5xx` | Keep records matching any exact code or status class. |
| `--grep PATTERN` | Python regex applied to the **raw line** (so it can match IPs, paths, or codes as written). |
| `--ip 203.0.113.10` | Keep records from exactly this client IP. |

`TIME` is an ISO date (`2026-12-03`) or datetime
(`2026-12-03T10:00:00Z`). A date-only `--since` means the start of
that day (UTC); a date-only `--until` means the end of that day, so
`--since 2026-12-03 --until 2026-12-03` covers the whole day.
Records without a timestamp never match a time filter.

## Supported formats

### 1. Apache/Nginx access logs (combined & common)

```text
203.0.113.10 - frank [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326 "http://www.example.com/start.html" "Mozilla/4.08 [en] (Win98; I ;Nav)"
198.51.100.23 - - [03/Dec/2026:09:04:55 +0700] "POST /login HTTP/1.1" 302 0
```

Extracted: client IP, user, timezone-aware timestamp
(`%d/%b/%Y:%H:%M:%S %z`), method, path, protocol, status, bytes
(`-` becomes `None`), referrer, and user agent. The second line is
the *common* format (no referrer / user agent) and also parses.

**Extension:** an optional trailing request-time field in seconds
(as produced by Nginx `$request_time`) becomes `duration_ms`:

```text
192.0.2.55 - - [03/Dec/2026:08:05:01 +0700] "GET /products/42 HTTP/1.1" 200 - "-" "curl/8.4.0" 0.123
```

Here `0.123` seconds is stored as `duration_ms = 123.0`.

Access logs carry no level text, so a level is **derived** from the
status: `>= 500` → `ERROR`, `400–499` → `WARN`, otherwise `INFO`.

### 2. Generic timestamp + level lines

```text
2026-12-03T09:44:00Z INFO service started
2026-12-03 09:44:00 ERROR [db] connection lost
Dec  3 09:44:00 myhost myapp: worker ready
```

The ISO variants (with `T` or space separator, optional fractional
seconds and `Z`/offset) extract timestamp, level, optional
`[module]` tag, and message. The syslog variant has no year or
level: the current UTC year is assumed, the time is treated as UTC,
and a leading level word in the message is recognized when present.
Naive timestamps (no offset) are interpreted as UTC.

**Level normalization:** levels match case-insensitively. The record
keeps `level_raw` (as written) and `level` (canonical). Canonical
form uppercases and maps `WARNING` → `WARN`, `ERR` → `ERROR`,
`CRIT` → `CRITICAL`, `NOTICE` → `INFO`. `FATAL` stays `FATAL`.

### 3. JSON lines

One JSON object per line:

```json
{"ts": "2026-12-03T01:02:10Z", "level": "info", "msg": "request completed", "status": 200, "ip": "203.0.113.10", "path": "/", "duration_ms": 45.2}
```

Recognized keys (first present wins):

| Field | Keys |
| --- | --- |
| timestamp | `ts`, `time`, `timestamp`, `@timestamp` — ISO string, or epoch seconds / milliseconds number |
| level | `level`, `severity` — string, or syslog numeric severity 0–7 |
| message | `msg`, `message` |
| status | `status`, `status_code` |
| ip | `ip`, `client_ip`, `remote_addr` |
| path | `path`, `url`, `request_path` |
| method | `method`, `request_method` |
| user agent | `user_agent`, `ua`, `user-agent`, `userAgent` |
| duration | `duration_ms` / `latency_ms` (already ms), or `duration` / `latency` / `request_time` / `elapsed` (seconds → converted to ms) |

Missing fields are tolerated (they become `None`); a JSON record
without a level gets one derived from its status when present.
Non-JSON lines in JSON mode are malformed.

### Auto-detection

With `--format auto` (default), each line is classified
independently: lines starting with `{` go to the JSON parser, then
the access-log parser is tried, then the generic/syslog parser.
Blank lines are ignored entirely. Anything else is counted as
malformed (the first 5 samples are kept for the report).

## Statistics definitions

- **Counts per level**: by canonical level; records with no level
  count as `UNKNOWN`.
- **Counts per hour**: bucket label `YYYY-MM-DD HH:00` using the
  timestamp's wall-clock hour as written (its own timezone).
  Records without a timestamp are excluded (reported separately as
  `without_timestamp` in JSON).
- **Counts per status code / class**: exact codes (`200`, `404`, …)
  and classes (`2xx`, `3xx`, `4xx`, `5xx`).
- **Top N** (IPs, paths, user agents): ordered by count descending,
  then key ascending, so ties are deterministic.
- **Error rate**: a record is an *error* when its canonical level is
  `ERROR`, `CRITICAL`, or `FATAL`, **or** its status is `>= 500`.
  Records are grouped into buckets of `--bucket-minutes` minutes
  (aligned to the Unix epoch, shown in UTC); each bucket's rate is
  `errors / total`. The report also gives the overall error count
  and rate.
- **Latency percentiles** over `duration_ms` (count, mean, min, max,
  p50, p95, p99). Percentiles use **linear interpolation between
  closest ranks** — the same method as NumPy's default. For sorted
  values `v[0..n-1]` and percentile `p`, the rank is
  `r = p / 100 * (n - 1)`; the result interpolates between
  `v[floor(r)]` and `v[ceil(r)]`. Example: for `[1, 2, …, 100]`,
  p50 = 50.5, p95 = 95.05, p99 = 99.01. An empty set yields `None`
  (shown as `-` in text); a single value is its own percentile.
- **Time span**: earliest and latest timestamps among matched
  records.

The JSON report contains every statistic above in machine-readable
form (`total_lines`, `parsed`, `malformed`, `malformed_samples`,
`matched`, `levels`, `status_codes`, `status_classes`, `per_hour`,
`top_ips`, `top_paths`, `top_user_agents`, `errors`, `error_rate`,
`error_rate_buckets`, `latency_ms`, `time_span`, …).

## Examples

Analyze the bundled access-log sample:

```bash
$ python3 -m loglens analyze samples/access.log
```

```text
log-lens analysis report
========================

Overview
--------
Total lines (non-blank) : 32
Parsed                  : 32
Malformed               : 0
Matched (after filters) : 32
Time span               : 2026-12-03T08:01:12+07:00 .. 2026-12-03T11:12:36+07:00
Errors                  : 2 (rate 6.25%)

Counts per status class
-----------------------
key  count
---  -----
2xx  23
3xx  2
4xx  5
5xx  2

Top IPs
-------
key            count
-------------  -----
203.0.113.10   9
192.0.2.55     8
203.0.113.77   7
198.51.100.23  6
198.51.100.99  2

Latency (ms)
------------
count : 30
mean  : 191.27
min   : 3.00
max   : 1250.00
p50   : 84.00
p95   : 773.00
p99   : 1171.70
```

(The full report also includes per-level, per-status-code, per-hour,
top-path, top-user-agent, and error-rate-bucket tables.)

Find server errors and rank talkers:

```bash
$ python3 -m loglens filter --status 5xx samples/access.log
198.51.100.23 - - [03/Dec/2026:08:15:30 +0700] "GET /checkout HTTP/1.1" 500 - ...
192.0.2.55 - - [03/Dec/2026:09:12:03 +0700] "GET /api/orders HTTP/1.1" 500 - ...

$ python3 -m loglens top --by ip --top 3 samples/access.log
     9  203.0.113.10
     8  192.0.2.55
     7  203.0.113.77

$ python3 -m loglens analyze --json --level ERROR,CRITICAL samples/app.log
$ python3 -m loglens filter --json-lines --grep "gateway" samples/events.jsonl
$ python3 -m loglens analyze --since 2026-12-03T09:00:00+07:00 --until 2026-12-03T10:00:00+07:00 samples/access.log
```

## Sample data

- `samples/access.log` — 32 combined-format lines across four hours,
  with 404/403/500 responses and trailing request times (2 lines
  omit the request time). Parses with zero malformed lines.
- `samples/app.log` — 22 generic lines with mixed levels, plus
  **2 intentionally malformed lines** at the end (no structure, and
  an invalid timestamp) to demonstrate malformed-line tolerance.
- `samples/events.jsonl` — 14 JSON-lines records exercising ISO and
  epoch (seconds + milliseconds) timestamps, alternate key names,
  and second-based durations. Parses with zero malformed lines.

## Project layout

```text
log-lens/
├── loglens/
│   ├── __init__.py     # package metadata
│   ├── __main__.py     # python -m loglens entry point
│   ├── models.py       # LogRecord dataclass (normalized model)
│   ├── parsers.py      # access / generic / syslog / JSON parsers + auto-detection
│   ├── filters.py      # FilterSpec: time, level, status, regex, IP
│   ├── stats.py        # counts, top-N, error-rate buckets, percentiles
│   ├── report.py       # text and JSON report rendering
│   └── cli.py          # argparse CLI: analyze / filter / top
├── samples/            # access.log, app.log, events.jsonl
└── tests/              # unittest suite (parsers, filters/stats, CLI)
```

## Testing

```bash
python3 -m unittest discover
```

The suite covers: combined/common parsing (including timezone-aware
timestamps, `-` bytes, and trailing request times), generic and
syslog variants, level normalization, JSON key variants and epoch
timestamps, auto-detection and malformed counting, every filter
(inclusive time bounds, status classes, regex, IP, AND-combination),
percentile math on known cases (`[1..100]` → 50.5 / 95.05 / 99.01,
single-element, empty), top-N tie-breaking, error-rate buckets,
per-hour counts, and CLI behavior (JSON report keys, filter output,
exit codes, stdin).

## License

MIT — do what you like with it.
