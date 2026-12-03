"""CLI smoke tests: analyze / filter / top, exit codes, stdin."""

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from loglens.cli import main

ROOT = Path(__file__).resolve().parent.parent
ACCESS = ROOT / "samples" / "access.log"
APP = ROOT / "samples" / "app.log"
EVENTS = ROOT / "samples" / "events.jsonl"


def run_cli(argv):
    """Run main() capturing stdout/stderr; returns (code, out, err)."""
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class TestAnalyze(unittest.TestCase):
    def test_analyze_text_report(self):
        code, out, _err = run_cli(["analyze", str(ACCESS)])
        self.assertEqual(code, 0)
        self.assertIn("log-lens analysis report", out)
        self.assertIn("Top IPs", out)
        self.assertIn("Latency (ms)", out)

    def test_analyze_json_report_keys(self):
        code, out, _err = run_cli(["analyze", "--json", str(ACCESS)])
        self.assertEqual(code, 0)
        stats = json.loads(out)
        for key in (
            "total_lines",
            "parsed",
            "malformed",
            "matched",
            "levels",
            "status_codes",
            "status_classes",
            "per_hour",
            "top_ips",
            "top_paths",
            "top_user_agents",
            "error_rate_buckets",
            "latency_ms",
            "time_span",
        ):
            self.assertIn(key, stats)
        self.assertEqual(stats["total_lines"], 32)
        self.assertEqual(stats["malformed"], 0)
        self.assertEqual(stats["status_classes"]["5xx"], 2)
        self.assertGreater(stats["latency_ms"]["count"], 0)

    def test_analyze_app_log_counts_malformed(self):
        code, out, _err = run_cli(["analyze", "--json", str(APP)])
        self.assertEqual(code, 0)
        stats = json.loads(out)
        # samples/app.log intentionally contains 2 malformed lines.
        self.assertEqual(stats["malformed"], 2)
        self.assertEqual(len(stats["malformed_samples"]), 2)
        self.assertEqual(stats["parsed"], 22)

    def test_analyze_multiple_files(self):
        code, out, _err = run_cli(["analyze", "--json", str(ACCESS), str(EVENTS)])
        self.assertEqual(code, 0)
        stats = json.loads(out)
        self.assertEqual(stats["total_lines"], 46)

    def test_analyze_out_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "report.json"
            code, out, _err = run_cli(
                ["analyze", "--json", "--out", str(target), str(ACCESS)]
            )
            self.assertEqual(code, 0)
            self.assertEqual(out, "")
            stats = json.loads(target.read_text(encoding="utf-8"))
            self.assertEqual(stats["matched"], 32)

    def test_empty_input_is_valid_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty.log"
            empty.write_text("", encoding="utf-8")
            code, out, _err = run_cli(["analyze", "--json", str(empty)])
            self.assertEqual(code, 0)
            stats = json.loads(out)
            self.assertEqual(stats["total_lines"], 0)
            self.assertEqual(stats["matched"], 0)

    def test_no_match_filter_still_exit_zero(self):
        code, out, _err = run_cli(
            ["analyze", "--json", "--ip", "10.255.255.1", str(ACCESS)]
        )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["matched"], 0)


class TestFilter(unittest.TestCase):
    def test_filter_prints_only_matching_raw_lines(self):
        code, out, _err = run_cli(["filter", "--status", "5xx", str(ACCESS)])
        self.assertEqual(code, 0)
        lines = [line for line in out.splitlines() if line.strip()]
        self.assertEqual(len(lines), 2)  # the two 500s in the sample
        for line in lines:
            self.assertIn(" 500 ", line)

    def test_filter_json_lines_output(self):
        code, out, _err = run_cli(
            ["filter", "--json-lines", "--level", "ERROR", str(EVENTS)]
        )
        self.assertEqual(code, 0)
        records = [json.loads(line) for line in out.splitlines() if line.strip()]
        self.assertEqual(len(records), 2)
        for record in records:
            self.assertEqual(record["level"], "ERROR")
            self.assertEqual(record["source_format"], "json")

    def test_filter_grep(self):
        code, out, _err = run_cli(["filter", "--grep", "checkout", str(ACCESS)])
        self.assertEqual(code, 0)
        lines = [line for line in out.splitlines() if line.strip()]
        self.assertEqual(len(lines), 2)
        for line in lines:
            self.assertIn("checkout", line)


class TestTop(unittest.TestCase):
    def test_top_by_ip(self):
        code, out, _err = run_cli(["top", "--by", "ip", "--top", "3", str(ACCESS)])
        self.assertEqual(code, 0)
        lines = out.strip().splitlines()
        self.assertEqual(len(lines), 3)
        self.assertIn("203.0.113.10", lines[0])  # most frequent IP in sample

    def test_top_json(self):
        code, out, _err = run_cli(
            ["top", "--by", "status", "--json", str(ACCESS)]
        )
        self.assertEqual(code, 0)
        entries = json.loads(out)
        self.assertEqual(entries[0], {"key": "200", "count": 20})


class TestErrorsAndStdin(unittest.TestCase):
    def test_missing_file_exit_2(self):
        code, _out, err = run_cli(["analyze", "/nonexistent/nope.log"])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

    def test_bad_filter_exit_2(self):
        code, _out, err = run_cli(["analyze", "--status", "banana", str(ACCESS)])
        self.assertEqual(code, 2)
        self.assertIn("invalid status filter", err)

    def test_stdin_via_dash(self):
        proc = subprocess.run(
            [sys.executable, "-m", "loglens", "filter", "--level", "ERROR", "-"],
            input="2026-12-03T09:44:00Z INFO fine\n2026-12-03T09:45:00Z ERROR broken\n",
            capture_output=True,
            text=True,
            cwd=str(ROOT),
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("ERROR broken", proc.stdout)
        self.assertNotIn("INFO fine", proc.stdout)


if __name__ == "__main__":
    unittest.main()
