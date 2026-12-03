"""Filter and statistics tests with known-answer cases."""

import unittest
from collections import Counter
from datetime import datetime, timezone

from loglens.filters import FilterSpec, apply_filters, parse_status_filter
from loglens.models import LogRecord
from loglens.stats import (
    compute_stats,
    error_rate_buckets,
    is_error,
    latency_stats,
    percentile,
    top_n,
)


def make_record(ts=None, level=None, status=None, ip=None, path=None, raw="", duration_ms=None, ua=None):
    return LogRecord(
        timestamp=ts,
        level=level,
        status=status,
        ip=ip,
        method="GET" if path else None,
        path=path,
        message="msg",
        duration_ms=duration_ms,
        raw=raw or "raw line",
        source_format="generic",
        user_agent=ua,
    )


def at(hour, minute=0):
    return datetime(2026, 12, 3, hour, minute, tzinfo=timezone.utc)


class TestTimeFilter(unittest.TestCase):
    def setUp(self):
        self.records = [
            make_record(ts=at(9, 59)),
            make_record(ts=at(10, 0)),
            make_record(ts=at(10, 30)),
            make_record(ts=at(11, 0)),
            make_record(ts=at(11, 1)),
            make_record(ts=None),
        ]

    def test_bounds_are_inclusive(self):
        spec = FilterSpec.from_args(
            since="2026-12-03T10:00:00Z", until="2026-12-03T11:00:00Z"
        )
        kept = apply_filters(self.records, spec)
        kept_times = [r.timestamp for r in kept]
        self.assertEqual(kept_times, [at(10, 0), at(10, 30), at(11, 0)])

    def test_date_only_until_covers_whole_day(self):
        spec = FilterSpec.from_args(since="2026-12-03", until="2026-12-03")
        kept = apply_filters(self.records, spec)
        # All five timestamped records fall on 2026-12-03; the
        # timestamp-less record never matches a time filter.
        self.assertEqual(len(kept), 5)

    def test_since_only(self):
        spec = FilterSpec.from_args(since="2026-12-03T11:00:00Z")
        kept = apply_filters(self.records, spec)
        self.assertEqual([r.timestamp for r in kept], [at(11, 0), at(11, 1)])


class TestOtherFilters(unittest.TestCase):
    def test_level_filter_uses_canonical_levels(self):
        records = [
            make_record(level="ERROR"),
            make_record(level="WARN"),
            make_record(level="INFO"),
        ]
        # "WARNING" in the filter must match canonical WARN records.
        spec = FilterSpec.from_args(level="ERROR,WARNING")
        kept = apply_filters(records, spec)
        self.assertEqual([r.level for r in kept], ["ERROR", "WARN"])

    def test_status_class_filter(self):
        records = [
            make_record(status=200),
            make_record(status=404),
            make_record(status=500),
            make_record(status=503),
            make_record(status=None),
        ]
        spec = FilterSpec.from_args(status="5xx")
        kept = apply_filters(records, spec)
        self.assertEqual([r.status for r in kept], [500, 503])

    def test_status_exact_and_class_combined(self):
        status_filter = parse_status_filter("404,5xx")
        self.assertTrue(status_filter.matches(404))
        self.assertTrue(status_filter.matches(502))
        self.assertFalse(status_filter.matches(200))
        self.assertFalse(status_filter.matches(None))

    def test_regex_filter_applies_to_raw_line(self):
        records = [
            make_record(raw="GET /products/42 HTTP/1.1 200"),
            make_record(raw="GET /checkout HTTP/1.1 500"),
        ]
        spec = FilterSpec.from_args(grep=r"/products/\d+")
        kept = apply_filters(records, spec)
        self.assertEqual(len(kept), 1)
        self.assertIn("/products/42", kept[0].raw)

    def test_ip_filter(self):
        records = [make_record(ip="203.0.113.10"), make_record(ip="192.0.2.55")]
        spec = FilterSpec.from_args(ip="203.0.113.10")
        kept = apply_filters(records, spec)
        self.assertEqual([r.ip for r in kept], ["203.0.113.10"])

    def test_filters_combine_with_and(self):
        records = [
            make_record(level="ERROR", status=500, ip="203.0.113.10"),
            make_record(level="ERROR", status=200, ip="203.0.113.10"),
            make_record(level="ERROR", status=500, ip="192.0.2.55"),
        ]
        spec = FilterSpec.from_args(level="ERROR", status="5xx", ip="203.0.113.10")
        kept = apply_filters(records, spec)
        self.assertEqual(len(kept), 1)

    def test_invalid_filter_values_raise(self):
        with self.assertRaises(ValueError):
            FilterSpec.from_args(status="banana")
        with self.assertRaises(ValueError):
            FilterSpec.from_args(grep="[unclosed")
        with self.assertRaises(ValueError):
            FilterSpec.from_args(since="not-a-date")


class TestPercentiles(unittest.TestCase):
    def test_known_case_1_to_100(self):
        values = list(range(1, 101))
        # Linear interpolation: rank = p/100 * (n-1).
        self.assertAlmostEqual(percentile(values, 50), 50.5)
        self.assertAlmostEqual(percentile(values, 95), 95.05)
        self.assertAlmostEqual(percentile(values, 99), 99.01)
        self.assertAlmostEqual(percentile(values, 0), 1.0)
        self.assertAlmostEqual(percentile(values, 100), 100.0)

    def test_two_values(self):
        self.assertAlmostEqual(percentile([10, 20], 50), 15.0)
        self.assertAlmostEqual(percentile([10, 20], 95), 19.5)

    def test_single_element(self):
        self.assertAlmostEqual(percentile([42.0], 50), 42.0)
        self.assertAlmostEqual(percentile([42.0], 99), 42.0)

    def test_empty_returns_none(self):
        self.assertIsNone(percentile([], 50))
        stats = latency_stats([])
        self.assertEqual(stats["count"], 0)
        self.assertIsNone(stats["p95"])

    def test_latency_stats_summary(self):
        stats = latency_stats([100.0, 200.0, 300.0])
        self.assertEqual(stats["count"], 3)
        self.assertAlmostEqual(stats["mean"], 200.0)
        self.assertAlmostEqual(stats["min"], 100.0)
        self.assertAlmostEqual(stats["max"], 300.0)
        self.assertAlmostEqual(stats["p50"], 200.0)


class TestTopN(unittest.TestCase):
    def test_ordering_count_desc_then_key_asc(self):
        counter = Counter({"b": 3, "a": 3, "c": 5, "d": 1})
        result = top_n(counter, 4)
        self.assertEqual(
            result,
            [
                {"key": "c", "count": 5},
                {"key": "a", "count": 3},  # tie: "a" before "b"
                {"key": "b", "count": 3},
                {"key": "d", "count": 1},
            ],
        )

    def test_top_n_truncates(self):
        counter = Counter({"x": 2, "y": 1, "z": 3})
        self.assertEqual(top_n(counter, 2), [{"key": "z", "count": 3}, {"key": "x", "count": 2}])


class TestErrorRate(unittest.TestCase):
    def test_is_error_definition(self):
        self.assertTrue(is_error(make_record(level="ERROR")))
        self.assertTrue(is_error(make_record(level="CRITICAL")))
        self.assertTrue(is_error(make_record(level="FATAL")))
        self.assertTrue(is_error(make_record(level="INFO", status=500)))
        self.assertFalse(is_error(make_record(level="WARN", status=404)))
        self.assertFalse(is_error(make_record(level="INFO", status=200)))

    def test_buckets_known_case(self):
        records = [
            make_record(ts=at(1, 10), level="INFO"),
            make_record(ts=at(1, 20), level="ERROR"),
            make_record(ts=at(1, 50), level="INFO", status=500),
            make_record(ts=at(2, 5), level="INFO"),
            make_record(ts=at(2, 15), level="INFO"),
        ]
        buckets = error_rate_buckets(records, bucket_minutes=60)
        self.assertEqual(len(buckets), 2)
        self.assertEqual(buckets[0]["bucket"], "2026-12-03T01:00:00+00:00")
        self.assertEqual(buckets[0]["total"], 3)
        self.assertEqual(buckets[0]["errors"], 2)
        self.assertAlmostEqual(buckets[0]["rate"], 2 / 3)
        self.assertEqual(buckets[1]["total"], 2)
        self.assertEqual(buckets[1]["errors"], 0)
        self.assertAlmostEqual(buckets[1]["rate"], 0.0)

    def test_custom_bucket_size(self):
        records = [
            make_record(ts=at(1, 5), level="ERROR"),
            make_record(ts=at(1, 20), level="INFO"),
            make_record(ts=at(1, 40), level="INFO"),
        ]
        buckets = error_rate_buckets(records, bucket_minutes=30)
        self.assertEqual(len(buckets), 2)
        self.assertEqual(buckets[0]["total"], 2)
        self.assertAlmostEqual(buckets[0]["rate"], 0.5)
        self.assertEqual(buckets[1]["total"], 1)


class TestComputeStats(unittest.TestCase):
    def test_per_hour_counts_known_case(self):
        records = [
            make_record(ts=at(8, 1), level="INFO", status=200),
            make_record(ts=at(8, 45), level="INFO", status=200),
            make_record(ts=at(9, 5), level="ERROR", status=500),
        ]
        stats = compute_stats(records, total_lines=3, malformed_count=0, malformed_samples=[])
        self.assertEqual(
            stats["per_hour"], {"2026-12-03 08:00": 2, "2026-12-03 09:00": 1}
        )
        self.assertEqual(stats["status_classes"], {"2xx": 2, "5xx": 1})
        self.assertEqual(stats["errors"], 1)
        self.assertAlmostEqual(stats["error_rate"], 1 / 3)
        self.assertEqual(stats["time_span"]["first"], "2026-12-03T08:01:00+00:00")
        self.assertEqual(stats["time_span"]["last"], "2026-12-03T09:05:00+00:00")

    def test_empty_stats(self):
        stats = compute_stats([], total_lines=0, malformed_count=0, malformed_samples=[])
        self.assertEqual(stats["matched"], 0)
        self.assertEqual(stats["levels"], {})
        self.assertIsNone(stats["time_span"]["first"])
        self.assertEqual(stats["latency_ms"]["count"], 0)
        self.assertEqual(stats["error_rate"], 0.0)


if __name__ == "__main__":
    unittest.main()
