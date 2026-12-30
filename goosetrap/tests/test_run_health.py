#!/usr/bin/env python3
"""
===============================================================================
File: test_run_health.py
Project: HonkSec / GooseTrap tests
Purpose:
  What GooseTrap says about its own runs: a good, a degraded and a failed run, the
  settings it may show, and that a broken or missing health helper never stops
  detection or delivery. Offline, with invented data.

Usage:
  python3 goosetrap/tests/test_run_health.py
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


def load(name: str = "goosetrap_health_test"):
    """Import the sensor by path, as a fresh copy."""
    spec = importlib.util.spec_from_file_location(name, ROOT / "goosetrap" / "sensor" / "goosetrap.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


trap = load()
from honksec_common import sensor_health  # noqa: E402  (the sensor put the repository on the path)


class RunHealth(unittest.TestCase):
    def setUp(self) -> None:
        """Use temporary folders and stand-ins for the server, the scorer and GooseWatch."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.sent: list[tuple[list, dict]] = []
        self.goosewatch_up = self.server_up = True
        env = mock.patch.dict(os.environ, {"HONKSEC_HEALTH_DB": str(self.base / "health.db")})
        env.start()
        self.addCleanup(env.stop)
        self.use(trap)

    def use(self, sensor) -> None:
        """Run the tests against this copy of the sensor."""
        self.sensor = sensor
        self.classify = mock.Mock(side_effect=lambda cs: {c["id"]: (0, "INFO", 0, "none", 0, False) for c in cs})
        patcher = mock.patch.multiple(
            sensor, STATE_DIR=self.base, STATE_FILE=self.base / "state.json", LOCAL_DECOY_DIR=self.base / "decoys",
            stat_remote_decoys=lambda prev, first: ({}, self.server_up), collect_local_ssh_auth=lambda buckets: 0,
            collect_server_auth=lambda buckets: {"server_ssh_lines": 0, "container_auth_lines": 0, "containers_checked": 0},
            classify_via_rattle=self.classify, push_to_goosewatch=self.push)
        patcher.start()
        self.addCleanup(patcher.stop)

    def push(self, events, metadata):
        """Stand in for GooseWatch's /api/ingest."""
        if not self.goosewatch_up:
            raise urllib.error.URLError("connection refused")
        self.sent.append((events, metadata))
        return {"ok": True}

    def run_sensor(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(self.sensor.main(), 0)

    def test_a_good_run(self) -> None:
        self.run_sensor()
        summary = self.sent[-1][1]["run_summary"]
        self.assertEqual((summary["status"], summary["engine"], summary["rows_processed"]), ("ok", "rattle", 1))
        self.assertEqual(self.sent[-1][1]["rattle_core"], "goosetrap-audit", "the usual metadata is still sent")
        self.assertEqual(self.stored()["status"], "ok")

    def test_an_unreachable_server_makes_the_run_degraded(self) -> None:
        self.server_up = False
        self.run_sensor()
        self.assertEqual(self.sent[-1][1]["run_summary"]["status"], "degraded")
        self.assertIn("could not be reached", self.stored()["last_error"])
        self.server_up = True
        self.run_sensor()
        self.assertEqual(self.sent[-1][1]["run_summary"]["status"], "ok", "each run starts afresh")

    def test_a_missing_verdict_makes_the_run_degraded(self) -> None:
        self.classify.side_effect = lambda cs: {}
        self.run_sensor()
        self.assertIn("no verdict for 1", self.sent[-1][1]["run_summary"]["error"])

    def test_a_scorer_failure_is_reported_and_still_ends_the_run(self) -> None:
        self.classify.side_effect = subprocess.TimeoutExpired(["ssh", trap.SERVER_SSH_TARGET], 30)
        with self.assertRaises(subprocess.TimeoutExpired):
            self.run_sensor()
        events, metadata = self.sent[-1]
        self.assertEqual((events, metadata["run_summary"]["status"]), ([], "error"))
        self.assertEqual(self.stored()["last_error"], "ssh took longer than 30 s")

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
        self.assertEqual(set(settings), {s["name"] for s in trap.REPORTED_SETTINGS})
        self.assertEqual({n for n, s in settings.items() if not s["sensitive"]}, {"GOOSETRAP_WINDOW_MINUTES"})
        text = json.dumps(self.sent[-1][1])
        for private in (trap.SERVER_SSH_TARGET, trap.GOOSEWATCH_INGEST_URL, "caddy"):
            self.assertNotIn(private, text)

    def test_every_reported_setting_is_one_the_sensor_reads(self) -> None:
        source = (ROOT / "goosetrap" / "sensor" / "goosetrap.py").read_text(encoding="utf-8")
        for setting in trap.REPORTED_SETTINGS:
            self.assertRegex(source, r'os\.environ\.get\(\s*"' + setting["name"] + '"')

    def test_a_broken_health_store_does_not_stop_delivery(self) -> None:
        for name in ("record_heartbeat", "clean_run_summary"):
            with self.subTest(name), mock.patch.object(sensor_health, name, side_effect=RuntimeError("broken")):
                self.sent.clear()
                self.run_sensor()
                self.assertEqual(len(self.sent), 1)

    def test_the_sensor_works_without_honksec_common(self) -> None:
        with mock.patch.dict(sys.modules, {"honksec_common.run_report": None}):
            alone = load("goosetrap_alone")
        self.assertEqual(alone.RunReport.__name__, "NoReport")
        self.use(alone)
        self.run_sensor()
        self.assertEqual(len(self.sent), 1)
        self.assertNotIn("run_summary", self.sent[-1][1])
        self.assertIsNone(self.stored())


if __name__ == "__main__":
    unittest.main()
