#!/usr/bin/env python3
"""
===============================================================================
File: test_run_health.py
Project: HonkSec / GooseEye tests
Purpose:
  What GooseEye says about its own runs: a good, a degraded and a failed run, the
  settings it may show, and that a broken or missing health helper never stops
  detection or delivery. Offline, with invented data.

Usage:
  python3 gooseeye/tests/test_run_health.py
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


def load(name: str = "gooseeye_health_test"):
    """Import the sensor by path, as a fresh copy."""
    spec = importlib.util.spec_from_file_location(name, ROOT / "gooseeye" / "sensor" / "gooseeye.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


eye = load()
from honksec_common import sensor_health  # noqa: E402  (the sensor put the repository on the path)


class RunHealth(unittest.TestCase):
    def setUp(self) -> None:
        """Use a temporary folder and stand-ins for the logs, the scorer and GooseWatch."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.sent: list[tuple[list, dict]] = []
        self.goosewatch_up = True
        self.command_rc = 0
        env = mock.patch.dict(os.environ, {"HONKSEC_HEALTH_DB": str(self.base / "health.db")})
        env.start()
        self.addCleanup(env.stop)
        self.use(eye)

    def use(self, sensor) -> None:
        """Run the tests against this copy of the sensor."""
        self.sensor = sensor
        self.classify = mock.Mock(side_effect=lambda rows: {r["id"]: (2, "MEDIUM", 4, "arp_sweep", 1, 0) for r in rows})
        dedup = mock.Mock(group_events=lambda tool, events: (events, {"kept": len(events), "grouped": 0}))
        archive = self.base / "events.db"
        archive.touch()
        for patcher in (
            mock.patch.multiple(
                sensor, LOCK_PATH=str(self.base / "lock"), EYE_STATE_PATH=str(self.base / "state.json"),
                GOOSEWATCH_DB_PATH=str(archive), LOCAL_PIHOLE_DB=str(self.base / "none.db"),
                load_goosewatch_context=lambda: ({}, {}, False), collect_goosewatch_flow_recon=lambda signals, since: 0,
                detect_unknown_device_probes=lambda clients, since, now: [],
                classify_with_rattle=self.classify, push_to_goosewatch=self.push),
            mock.patch.object(sensor.subprocess, "run", side_effect=self.command),
            mock.patch.dict(sys.modules, {"honksec_dedup": dedup}),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def command(self, argv, **_kwargs):
        """Stand in for ssh, ip and ss. The local ARP table shows a sweep, so there is one finding."""
        sweep = "192.0.2.9 dev eth0 used 1/1/1 probes 6 FAILED\n" * eye.ARP_FAILED_THRESHOLD
        rc = self.command_rc if argv[0] == "ssh" else 0
        return subprocess.CompletedProcess(argv, rc, sweep if argv[0] == "ip" else "", "")

    def push(self, events, metadata):
        """Stand in for GooseWatch's /api/ingest."""
        if not self.goosewatch_up:
            raise urllib.error.URLError("connection refused")
        self.sent.append((events, metadata))
        return {"ok": True}

    def run_sensor(self, *args: str) -> None:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), \
                mock.patch.object(sys, "argv", ["gooseeye.py", *args]):
            self.assertEqual(self.sensor.main(), 0)

    def test_a_good_run(self) -> None:
        self.run_sensor()
        events, metadata = self.sent[-1]
        summary = metadata["run_summary"]
        self.assertEqual((len(events), summary["status"], summary["engine"], summary["rows_processed"]), (1, "ok", "rattle", 1))
        self.assertEqual(metadata["rattle_core"], "gooseeye-audit", "the usual metadata is still sent")
        self.assertEqual(self.stored()["status"], "ok")

    def test_an_unreachable_server_makes_the_run_degraded(self) -> None:
        self.command_rc = 255
        self.run_sensor()
        events, metadata = self.sent[-1]
        self.assertEqual((len(events), metadata["run_summary"]["status"]), (1, "degraded"))
        for part in ("Pi-hole log", "ARP table", "open connections"):
            self.assertIn(part, metadata["run_summary"]["error"])

    def test_a_missing_verdict_makes_the_run_degraded(self) -> None:
        self.classify.side_effect = lambda rows: {}
        self.run_sensor()
        self.assertIn("no verdict for 1", self.sent[-1][1]["run_summary"]["error"])

    def test_a_scorer_failure_is_reported_and_still_ends_the_run(self) -> None:
        self.classify.side_effect = subprocess.CalledProcessError(255, ["ssh", eye.SERVER_HOST, "x"])
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_sensor()
        events, metadata = self.sent[-1]
        self.assertEqual((events, metadata["run_summary"]["status"]), ([], "error"))
        self.assertEqual(self.stored()["last_error"], "ssh failed (exit code 255)")

    def test_a_delivery_failure_is_kept_locally(self) -> None:
        self.goosewatch_up = False
        with self.assertRaises(urllib.error.URLError):
            self.run_sensor()
        self.assertEqual((self.sent, self.stored()["status"]), ([], "error"))

    def test_a_dry_run_reports_nothing(self) -> None:
        self.run_sensor("--dry-run")
        self.classify.side_effect = RuntimeError("scorer is missing")
        with self.assertRaises(RuntimeError):
            self.run_sensor("--dry-run")
        self.assertEqual((self.sent, self.stored()), ([], None))

    def stored(self) -> dict | None:
        """This plugin's row in the health database."""
        rows = sensor_health.get_all_health()
        return rows[0] if rows else None

    def test_only_approved_settings_are_reported(self) -> None:
        self.run_sensor()
        settings = {s["name"]: s for s in self.sent[-1][1]["plugin_settings"]}
        self.assertEqual(set(settings), {s["name"] for s in eye.REPORTED_SETTINGS})
        self.assertEqual({n for n, s in settings.items() if not s["sensitive"]}, {
            "GOOSEEYE_WINDOW_MIN", "GOOSEEYE_RDNS_TARGETS", "GOOSEEYE_NXDOMAIN_TARGETS", "GOOSEEYE_INTERNAL_NX_TARGETS",
            "GOOSEEYE_PEER_FANOUT", "GOOSEEYE_DISCOVERY_EVENTS", "GOOSEEYE_ARP_FAILED"})
        text = json.dumps(self.sent[-1][1])
        for private in (eye.SERVER_HOST, eye.GOOSEWATCH_INGEST_URL):
            self.assertNotIn(private, text)

    def test_every_reported_setting_is_one_the_sensor_reads(self) -> None:
        source = (ROOT / "gooseeye" / "sensor" / "gooseeye.py").read_text(encoding="utf-8")
        for setting in eye.REPORTED_SETTINGS:
            self.assertRegex(source, r'os\.environ\.get\(\s*"' + setting["name"] + '"')

    def test_a_broken_health_store_does_not_stop_delivery(self) -> None:
        for name in ("record_heartbeat", "clean_run_summary"):
            with self.subTest(name), mock.patch.object(sensor_health, name, side_effect=RuntimeError("broken")):
                self.sent.clear()
                self.run_sensor()
                self.assertEqual(len(self.sent), 1)

    def test_the_sensor_works_without_honksec_common(self) -> None:
        with mock.patch.dict(sys.modules, {"honksec_common.run_report": None}):
            alone = load("gooseeye_alone")
        self.assertEqual(alone.RunReport.__name__, "NoReport")
        self.use(alone)
        self.run_sensor()
        self.assertEqual(len(self.sent), 1)
        self.assertNotIn("run_summary", self.sent[-1][1])
        self.assertIsNone(self.stored())


if __name__ == "__main__":
    unittest.main()
