import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

import decoy


START = datetime(2026, 12, 11, 12, 23, tzinfo=timezone.utc)


class CounterTests(unittest.TestCase):
    def test_rollover_and_retention(self):
        counts = decoy.Counters(START)
        self.assertEqual(counts.report(START)["hours"], [])
        for i in range(25):
            now = START + timedelta(hours=i)
            for method in ["POST", "HEAD", "GET", "OPTIONS", "OTHER"]:
                counts.record(method, now)
        report = counts.report(now)
        self.assertLess(len(json.dumps(report)), 8192)
        self.assertEqual(len(report["hours"]), 24)
        self.assertEqual(report["hours"][0], {
            "hour": "2026-12-11T13:00:00Z", "get": 1, "post": 1, "head": 1, "other": 2
        })
        self.assertEqual(decoy.validated(report), report)
        self.assertEqual(counts.report(now + timedelta(days=1))["hours"], [])

    def test_clock_rollback(self):
        counts = decoy.Counters(START)
        counts.record("GET", START)
        report = counts.report(START - timedelta(minutes=1))
        self.assertEqual(report["hours"], [])
        self.assertEqual(report["started_at"], report["generated_at"])

    def test_bounded_request(self):
        conn = Mock()
        conn.recv.side_effect = [b"GE", b"T / HTTP/1.1\r\n\r\n"]
        self.assertEqual(decoy.read_method(conn), "GET")
        for line in (b"", b"bad\r\n\r\n", b"GET / HTTP/1.1\r\n"):
            conn.recv.side_effect = [line, b""]
            self.assertIsNone(decoy.read_method(conn))
        conn.recv.side_effect = [b"x" * 1024] * 8
        self.assertIsNone(decoy.read_method(conn))

    def test_report_sanitization(self):
        counts = decoy.Counters(START)
        counts.record("GET", START)
        report = counts.report(START)
        report["hours"][0]["unexpected"] = "value"
        self.assertEqual(decoy.validated(report), counts.report(START))
        for bad in [True, -3, 0.1, "1", 2**31, 0]:
            report["hours"][0]["get"] = bad
            with self.assertRaises(ValueError):
                decoy.validated(report)
        report = counts.report(START)
        report["hours"] *= 2
        with self.assertRaises(ValueError):
            decoy.validated(report)

    def test_public_directory_refused(self):
        with tempfile.TemporaryDirectory() as home:
            path = Path(home)
            decoy.check_directory(path)
            path.chmod(0o755)
            with self.assertRaises(PermissionError):
                decoy.check_directory(path)

    @unittest.skipUnless(os.environ.get("NEXUS_TEST_LOOPBACK") == "1", "opt-in loopback test")
    def test_loopback(self):
        with tempfile.TemporaryDirectory() as home:
            command = [sys.executable, decoy.__file__]
            env = dict(os.environ, HOME=home)
            with socket.create_server(("127.0.0.1", 0)) as available:
                address = available.getsockname()
            with subprocess.Popen(command + ["serve", "--port", str(address[1])],
                                  env=env, stderr=subprocess.PIPE, stdout=subprocess.PIPE) as server:
                try:
                    self.assertIn(b"127.0.0.1:", server.stderr.readline())
                    for target in [b"/", b"/private_value", b"/report"]:
                        with socket.create_connection(address, timeout=2) as conn:
                            conn.sendall(b"GET " + target + b" HTTP/1.1\r\nHost: localhost\r\n\r\n")
                            self.assertEqual(conn.makefile("rb").read(), decoy.RESPONSE)
                    raw = subprocess.check_output(command + ["report"], env=env, timeout=5)
                    self.assertNotIn(b"private_value", raw)
                    report = decoy.validated(json.loads(raw))
                    self.assertEqual(sum(row["get"] for row in report["hours"]), 3)
                finally:
                    server.terminate()
                    out, err = server.communicate(timeout=5)
                    self.assertEqual(out + err, b"")


if __name__ == "__main__":
    unittest.main()
