#!/usr/bin/env python3
"""
===============================================================================
File: test_run_report.py
Project: HonkSec / shared helper tests
Purpose:
  run_report: the summary a plugin sends and stores for good, degraded and failed
  runs, that private values stay out of it, and that reporting never raises.
  Offline, with invented hosts and secrets.

Usage:
  python3 honksec_common/tests/test_run_report.py
===============================================================================
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from honksec_common import run_report as rr  # noqa: E402
from honksec_common import sensor_health as sh  # noqa: E402

TARGET = "audit@server.example"
SETTINGS = (
    {"name": "DEMO_WINDOW_MIN", "label": "Minutes", "value": 15, "default": 15},
    {"name": "DEMO_SSH", "label": "Server", "value": TARGET, "sensitive": True},
)


class RunReports(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name) / "health.db"
        patcher = mock.patch.dict(os.environ, {"HONKSEC_HEALTH_DB": str(self.db)})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.run_ = rr.RunReport("demo", engine="rattle", settings=SETTINGS)

    def summary(self, error: BaseException | None = None) -> dict:
        return self.run_.metadata(error)["run_summary"]

    def test_a_good_run(self) -> None:
        self.run_.rows = 7
        summary = self.summary()
        self.assertEqual((summary["status"], summary["engine"], summary["rows_processed"], summary["error"]),
                         ("ok", "rattle", 7, ""))
        self.run_.record()
        self.assertEqual(sh.get_all_health()[0]["status"], "ok")
        self.assertEqual([s["name"] for s in self.run_.metadata()["plugin_settings"]], ["DEMO_WINDOW_MIN", "DEMO_SSH"])

    def test_problems_make_a_run_degraded(self) -> None:
        for i in range(7):
            self.run_.problem(f"log {i} is missing")
        summary = self.summary()
        self.assertEqual(summary["status"], "degraded")
        self.assertTrue(summary["error"].startswith("log 0 is missing; log 1"))
        self.assertTrue(summary["error"].endswith("and 2 more"))

    def test_a_failed_run_is_stored_and_sent(self) -> None:
        sent: list[dict] = []
        self.run_.failed(RuntimeError("scorer is missing"), sent.append)
        self.assertEqual(sent[0]["run_summary"]["status"], "error")
        row = sh.get_all_health()[0]
        self.assertEqual((row["status"], row["last_error"]), ("error", "RuntimeError: scorer is missing"))

    def test_nothing_is_sent_when_goosewatch_cannot_be_reached(self) -> None:
        send = mock.Mock()
        for error in (urllib.error.URLError("refused"), TimeoutError("timed out")):
            self.run_.failed(error, send)
        send.assert_not_called()
        self.assertEqual(sh.get_all_health()[0]["status"], "error")
        refused = urllib.error.HTTPError("http://192.0.2.1", 500, "Server Error", None, None)  # type: ignore[arg-type]
        self.run_.failed(refused, send)
        send.assert_called_once()

    def test_private_values_stay_out_of_error_texts(self) -> None:
        errors = (
            subprocess.CalledProcessError(255, ["ssh", TARGET, "demo-audit --classify"]),
            subprocess.TimeoutExpired(["ssh", TARGET], 30),
            RuntimeError(f"{TARGET}: Permission denied"),
            RuntimeError("ssh: connect to host server.example port 22: refused"),
            PermissionError(13, "Permission denied", "/home/someone/secret-key"),
            RuntimeError("GET http://admin:hunter2@192.0.2.1/ failed with token=q1w2e3"),
        )
        for error in errors:
            with self.subTest(error=error):
                text = json.dumps(self.run_.metadata(error))
                for private in (TARGET, "server.example", "/home/someone", "hunter2", "q1w2e3"):
                    self.assertNotIn(private, text)
        self.assertEqual(self.summary(errors[0])["error"], "ssh failed (exit code 255)")
        self.assertEqual(self.summary(errors[1])["error"], "ssh took longer than 30 s")

    def test_reporting_never_raises(self) -> None:
        def broken(_metadata: dict) -> None:
            raise OSError("no")

        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.run_.failed(RuntimeError("first"), broken)
            with mock.patch.object(sh, "record_heartbeat", side_effect=RuntimeError("second")):
                self.run_.record()
            with mock.patch.object(rr.plugin_settings, "report_settings", side_effect=RuntimeError("third")):
                self.assertEqual(self.run_.metadata(), {})
        self.assertIn("could not report the failed run", err.getvalue())
        self.assertIn("could not record sensor health", err.getvalue())

    def test_a_summary_from_elsewhere_is_checked(self) -> None:
        self.assertIsNone(sh.clean_run_summary("ok"))
        cleaned = sh.clean_run_summary({"status": "ok", "engine": "magic", "rows_processed": True, "duration_ms": -1,
                                        "error": "left over", "extra": "hunter2"})
        self.assertEqual(cleaned, {"status": "ok", "engine": "", "rows_processed": None, "duration_ms": None, "error": ""})
        self.assertEqual(sh.clean_run_summary({"status": "FAILED"})["status"], "degraded")


if __name__ == "__main__":
    unittest.main()
