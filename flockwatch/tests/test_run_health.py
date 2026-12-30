#!/usr/bin/env python3
"""
===============================================================================
File: test_run_health.py
Project: HonkSec / FlockWatch tests
Purpose:
  What FlockWatch says about its own runs: a good, a degraded and a failed run, the
  settings it may show, and that a broken or missing health helper never stops
  detection or delivery. Offline, with invented data.

Usage:
  python3 flockwatch/tests/test_run_health.py
===============================================================================
"""
from __future__ import annotations

import contextlib
import importlib.util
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

ROOT = Path(__file__).resolve().parents[2]


def load(name: str = "flockwatch_health_test"):
    """Import the sensor by path, as a fresh copy."""
    spec = importlib.util.spec_from_file_location(name, ROOT / "flockwatch" / "sensor" / "flockwatch.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


flock = load()
from honksec_common import sensor_health  # noqa: E402  (the sensor put the repository on the path)


class RunHealth(unittest.TestCase):
    def setUp(self) -> None:
        """Use a temporary folder and stand-ins for the host, the scorer and GooseWatch."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.posts: list[str] = []
        self.sent: list[tuple[list, dict]] = []  # what arrives at /api/ingest
        self.goosewatch_up = True
        self.feeds = {"demo": {"last_heartbeat_ms": 0, "status": "ONLINE", "metadata": {}}}
        env = mock.patch.dict(os.environ, {"HONKSEC_HEALTH_DB": str(self.base / "health.db")})
        env.start()
        self.addCleanup(env.stop)
        self.use(flock)

    def use(self, sensor) -> None:
        """Run the tests against this copy of the sensor."""
        self.sensor = sensor
        self.audit = mock.Mock(side_effect=self.healthy)
        vitals = {"active": True, "http_ok": True, "pid": 1, "rss_kb": 0, "rss_mb": 0.0, "cpu_pct": 0.0, "restarts_1h": 0}
        patcher = mock.patch.multiple(
            sensor, LOCK_PATH=self.base / "lock", STATE_DIR=self.base, STATE_PATH=self.base / "state.json",
            EVENTS_DB_PATH=self.base / "none.db", LOGS_DIR=self.base, read_registered_feeds=lambda: self.feeds,
            collect_goosewatch_service=lambda restarts: vitals, scan_active_honksec_procs=lambda: {},
            execute_bounded_heals=lambda **_kwargs: [], run_rattle_audit=self.audit, http_post_json=self.post)
        patcher.start()
        self.addCleanup(patcher.stop)

    @staticmethod
    def healthy(tsv: str):
        """Stand in for flockwatch-audit: every resource is healthy."""
        rows = [line.split("\t") for line in tsv.splitlines()[1:]]
        return [{"resource": r[0], "kind": r[1], "severity": "INFO", "classification": "healthy",
                 "recommended_action": "none", "actionable": False, "penalty": 0} for r in rows], {}

    def post(self, url, payload):
        """Stand in for GooseWatch."""
        if not self.goosewatch_up:
            raise urllib.error.URLError("connection refused")
        self.posts.append(url)
        if url.endswith("/api/ingest"):
            self.sent.append((payload["events"], payload["metadata"]))
        return {"ok": True}

    def run_sensor(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(self.sensor.main(), 0)

    def test_a_good_run(self) -> None:
        self.run_sensor()
        metadata = self.sent[-1][1]
        summary = metadata["run_summary"]
        self.assertEqual((summary["status"], summary["engine"], summary["rows_processed"]), ("ok", "rattle", 4))
        self.assertEqual((metadata["resources_evaluated"], len(self.posts)), (4, 2), "both posts are still sent")
        self.assertEqual(self.stored()["status"], "ok")

    def test_missing_plugins_or_verdicts_make_the_run_degraded(self) -> None:
        self.feeds = {}
        self.audit.side_effect = lambda tsv: (self.healthy(tsv)[0][:-1], {})
        self.run_sensor()
        summary = self.sent[-1][1]["run_summary"]
        self.assertEqual(summary["status"], "degraded")
        self.assertIn("no plugins were found", summary["error"])
        self.assertIn("no verdict for 1 of 3", summary["error"])

    def test_a_scorer_failure_is_reported_and_still_ends_the_run(self) -> None:
        self.audit.side_effect = subprocess.CalledProcessError(1, [flock.RATTLE_BIN, "--audit"])
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_sensor()
        events, metadata = self.sent[-1]
        self.assertEqual((events, metadata["run_summary"]["status"], len(self.posts)), ([], "error", 1))
        self.assertEqual(self.stored()["last_error"], "flockwatch-audit failed (exit code 1)")

    def test_a_delivery_failure_is_kept_locally(self) -> None:
        self.goosewatch_up = False
        with self.assertRaises(urllib.error.URLError):
            self.run_sensor()
        self.assertEqual((self.sent, self.stored()["status"]), ([], "error"))

    def stored(self) -> dict | None:
        """This plugin's row in the health database."""
        rows = sensor_health.get_all_health()
        return rows[0] if rows else None

    def test_only_approved_settings_are_reported(self) -> None:
        self.run_sensor()
        settings = {s["name"]: s for s in self.sent[-1][1]["plugin_settings"]}
        self.assertEqual(set(settings), {s["name"] for s in flock.REPORTED_SETTINGS})
        self.assertEqual({n for n, s in settings.items() if not s["sensitive"]}, {"FLOCKWATCH_SSH_TIMEOUT"})
        text = json.dumps(self.sent[-1][1])
        for private in (flock.GOOSEWATCH_BASE_URL,):
            self.assertNotIn(private, text)

    def test_every_reported_setting_is_one_the_sensor_reads(self) -> None:
        source = (ROOT / "flockwatch" / "sensor" / "flockwatch.py").read_text(encoding="utf-8")
        for setting in flock.REPORTED_SETTINGS:
            self.assertRegex(source, r'os\.environ\.get\(\s*"' + setting["name"] + '"')

    def test_a_broken_health_store_does_not_stop_delivery(self) -> None:
        for name in ("record_heartbeat", "clean_run_summary"):
            with self.subTest(name), mock.patch.object(sensor_health, name, side_effect=RuntimeError("broken")):
                self.sent.clear()
                self.run_sensor()
                self.assertEqual(len(self.sent), 1)

    def test_the_sensor_works_without_honksec_common(self) -> None:
        with mock.patch.dict(sys.modules, {"honksec_common.run_report": None}):
            alone = load("flockwatch_alone")
        self.assertEqual(alone.RunReport.__name__, "NoReport")
        self.use(alone)
        self.run_sensor()
        self.assertEqual(len(self.sent), 1)
        self.assertNotIn("run_summary", self.sent[-1][1])
        self.assertIsNone(self.stored())


if __name__ == "__main__":
    unittest.main()
