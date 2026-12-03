"""Parser tests: access logs, generic lines, JSON lines, detection."""

import unittest
from datetime import datetime, timezone

from loglens.parsers import (
    normalize_level,
    parse_access_log,
    parse_generic,
    parse_json_line,
    parse_line,
    parse_lines,
)

COMBINED = (
    '203.0.113.10 - frank [10/Oct/2000:13:55:36 -0700] '
    '"GET /apache_pb.gif HTTP/1.0" 200 2326 '
    '"http://www.example.com/start.html" "Mozilla/4.08 [en] (Win98; I ;Nav)"'
)

COMBINED_REQ_TIME = (
    '192.0.2.55 - - [03/Dec/2026:08:05:01 +0700] '
    '"GET /products/42 HTTP/1.1" 200 - "-" "curl/8.4.0" 0.123'
)

COMMON = (
    '198.51.100.23 - - [03/Dec/2026:09:04:55 +0700] '
    '"POST /login HTTP/1.1" 302 0'
)


class TestAccessParser(unittest.TestCase):
    def test_combined_all_fields(self):
        record = parse_access_log(COMBINED)
        self.assertIsNotNone(record)
        self.assertEqual(record.ip, "203.0.113.10")
        self.assertEqual(record.user, "frank")
        self.assertEqual(record.method, "GET")
        self.assertEqual(record.path, "/apache_pb.gif")
        self.assertEqual(record.protocol, "HTTP/1.0")
        self.assertEqual(record.status, 200)
        self.assertEqual(record.bytes_sent, 2326)
        self.assertEqual(record.referrer, "http://www.example.com/start.html")
        self.assertEqual(record.user_agent, "Mozilla/4.08 [en] (Win98; I ;Nav)")
        self.assertEqual(record.source_format, "combined")
        self.assertIsNone(record.duration_ms)

    def test_combined_timestamp_is_timezone_aware(self):
        record = parse_access_log(COMBINED)
        self.assertIsNotNone(record.timestamp)
        self.assertIsNotNone(record.timestamp.tzinfo)
        # 13:55:36 at -0700 is 20:55:36 UTC.
        self.assertEqual(
            record.timestamp.astimezone(timezone.utc),
            datetime(2000, 10, 10, 20, 55, 36, tzinfo=timezone.utc),
        )

    def test_combined_bytes_dash_and_request_time(self):
        record = parse_access_log(COMBINED_REQ_TIME)
        self.assertIsNotNone(record)
        self.assertIsNone(record.bytes_sent)  # "-" -> None
        self.assertIsNone(record.user)  # "-" -> None
        self.assertIsNone(record.referrer)  # "-" -> None
        self.assertEqual(record.user_agent, "curl/8.4.0")
        self.assertAlmostEqual(record.duration_ms, 123.0)  # 0.123s -> 123ms

    def test_common_format_parses(self):
        record = parse_access_log(COMMON)
        self.assertIsNotNone(record)
        self.assertEqual(record.source_format, "common")
        self.assertEqual(record.method, "POST")
        self.assertEqual(record.path, "/login")
        self.assertEqual(record.status, 302)
        self.assertEqual(record.bytes_sent, 0)
        self.assertIsNone(record.referrer)
        self.assertIsNone(record.user_agent)

    def test_access_level_derived_from_status(self):
        line = (
            '203.0.113.10 - - [03/Dec/2026:08:15:30 +0700] '
            '"GET /checkout HTTP/1.1" 500 0 "-" "curl/8.4.0"'
        )
        record = parse_access_log(line)
        self.assertEqual(record.level, "ERROR")
        warn = parse_access_log(COMMON.replace("302", "404"))
        self.assertEqual(warn.level, "WARN")
        ok = parse_access_log(COMMON.replace("302", "200"))
        self.assertEqual(ok.level, "INFO")

    def test_access_rejects_garbage(self):
        self.assertIsNone(parse_access_log("not a log line at all"))


class TestGenericParser(unittest.TestCase):
    def test_iso_t_z_variant(self):
        record = parse_generic("2026-12-03T09:44:00Z INFO service started")
        self.assertIsNotNone(record)
        self.assertEqual(record.level, "INFO")
        self.assertEqual(record.message, "service started")
        self.assertEqual(
            record.timestamp, datetime(2026, 12, 3, 9, 44, 0, tzinfo=timezone.utc)
        )
        self.assertEqual(record.source_format, "generic")

    def test_space_variant_with_module(self):
        record = parse_generic("2026-12-03 09:44:00 ERROR [db] connection lost")
        self.assertIsNotNone(record)
        self.assertEqual(record.level, "ERROR")
        self.assertIn("[db]", record.message)
        self.assertIn("connection lost", record.message)
        # Naive timestamps are interpreted as UTC.
        self.assertEqual(record.timestamp.tzinfo, timezone.utc)

    def test_level_normalization(self):
        self.assertEqual(normalize_level("warning"), "WARN")
        self.assertEqual(normalize_level("WARNING"), "WARN")
        self.assertEqual(normalize_level("Error"), "ERROR")
        self.assertEqual(normalize_level("err"), "ERROR")
        self.assertEqual(normalize_level("FATAL"), "FATAL")
        self.assertIsNone(normalize_level(None))
        record = parse_generic("2026-12-03T09:44:00Z warning disk almost full")
        self.assertEqual(record.level, "WARN")
        self.assertEqual(record.level_raw.lower(), "warning")

    def test_syslog_variant(self):
        record = parse_generic("Dec  3 09:44:00 myhost myapp: worker ready")
        self.assertIsNotNone(record)
        self.assertEqual(record.source_format, "syslog")
        self.assertEqual(record.timestamp.month, 12)
        self.assertEqual(record.timestamp.day, 3)
        self.assertIn("worker ready", record.message)

    def test_generic_rejects_missing_level(self):
        self.assertIsNone(parse_generic("2026-12-03T09:44:00Z just a message"))


class TestJsonParser(unittest.TestCase):
    def test_iso_timestamp_and_fields(self):
        line = (
            '{"ts": "2026-12-03T01:02:10Z", "level": "info", '
            '"msg": "request completed", "status": 200, '
            '"ip": "203.0.113.10", "path": "/", "duration_ms": 45.2}'
        )
        record = parse_json_line(line)
        self.assertIsNotNone(record)
        self.assertEqual(record.level, "INFO")
        self.assertEqual(record.status, 200)
        self.assertEqual(record.ip, "203.0.113.10")
        self.assertEqual(record.path, "/")
        self.assertAlmostEqual(record.duration_ms, 45.2)
        self.assertEqual(record.source_format, "json")

    def test_epoch_seconds_timestamp(self):
        record = parse_json_line('{"ts": 1796259780, "level": "info", "msg": "hi"}')
        self.assertIsNotNone(record)
        self.assertEqual(
            record.timestamp, datetime(2026, 12, 3, 1, 3, 0, tzinfo=timezone.utc)
        )

    def test_epoch_milliseconds_timestamp(self):
        record = parse_json_line('{"ts": 1796259840000, "level": "error", "msg": "boom"}')
        self.assertIsNotNone(record)
        self.assertEqual(
            record.timestamp, datetime(2026, 12, 3, 1, 4, 0, tzinfo=timezone.utc)
        )
        self.assertEqual(record.level, "ERROR")

    def test_duration_seconds_converted_to_ms(self):
        record = parse_json_line(
            '{"ts": "2026-12-03T01:03:01Z", "severity": "warning", '
            '"message": "slow query", "duration": 1.42}'
        )
        self.assertIsNotNone(record)
        self.assertAlmostEqual(record.duration_ms, 1420.0)
        self.assertEqual(record.level, "WARN")  # WARNING -> WARN
        self.assertEqual(record.message, "slow query")

    def test_alternate_key_names(self):
        line = (
            '{"@timestamp": "2026-12-03T01:05:00Z", "level": "info", '
            '"message": "user login", "client_ip": "203.0.113.77", '
            '"url": "/login", "status_code": 302, "latency_ms": 180.5}'
        )
        record = parse_json_line(line)
        self.assertIsNotNone(record)
        self.assertEqual(record.ip, "203.0.113.77")
        self.assertEqual(record.path, "/login")
        self.assertEqual(record.status, 302)
        self.assertAlmostEqual(record.duration_ms, 180.5)

    def test_missing_fields_tolerated(self):
        record = parse_json_line('{"msg": "bare minimum"}')
        self.assertIsNotNone(record)
        self.assertIsNone(record.timestamp)
        self.assertIsNone(record.status)
        self.assertIsNone(record.level)
        self.assertEqual(record.message, "bare minimum")

    def test_level_derived_from_status_when_absent(self):
        record = parse_json_line('{"msg": "oops", "status": 503}')
        self.assertEqual(record.level, "ERROR")

    def test_non_json_is_malformed(self):
        self.assertIsNone(parse_json_line("2026-12-03T09:44:00Z INFO not json"))
        self.assertIsNone(parse_json_line("{broken json"))
        self.assertIsNone(parse_json_line("[1, 2, 3]"))


class TestAutoDetection(unittest.TestCase):
    def test_detects_each_format(self):
        self.assertEqual(parse_line(COMBINED).source_format, "combined")
        self.assertEqual(parse_line(COMMON).source_format, "common")
        self.assertEqual(
            parse_line("2026-12-03T09:44:00Z INFO hello").source_format, "generic"
        )
        self.assertEqual(
            parse_line('{"ts": "2026-12-03T09:44:00Z", "msg": "hi"}').source_format,
            "json",
        )

    def test_forced_format(self):
        # A generic line is malformed when JSON is forced.
        self.assertIsNone(parse_line("2026-12-03T09:44:00Z INFO hello", fmt="json"))
        self.assertIsNotNone(
            parse_line('{"msg": "hi"}', fmt="json")
        )
        self.assertIsNone(parse_line('{"msg": "hi"}', fmt="combined"))

    def test_malformed_counted_not_crashed(self):
        lines = [
            "2026-12-03T09:44:00Z INFO good line",
            "total garbage with no structure",
            COMBINED,
            "2026-13-45T99:99:99Z INFO broken timestamp",
            "",  # blank lines are ignored entirely
        ]
        records, malformed, samples = parse_lines(lines)
        self.assertEqual(len(records), 2)
        self.assertEqual(malformed, 2)
        self.assertEqual(len(samples), 2)
        self.assertIn("total garbage", samples[0])


if __name__ == "__main__":
    unittest.main()
