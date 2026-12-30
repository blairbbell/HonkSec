#!/usr/bin/env python3
"""
===============================================================================
File: test_alert_delivery.py
Project: HonkSec / GooseTrap tests
Purpose:
  A tripped decoy alert is not lost when GooseWatch or the classifier is
  unavailable: it is raised again on the next run, and only once after that.
  Runs the sensor's main() with a temporary decoy folder. The classifier, the
  server and GooseWatch are stand-ins, so nothing leaves the machine.

Usage:
  python3 goosetrap/tests/test_alert_delivery.py
===============================================================================
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("goosetrap", ROOT / "goosetrap" / "sensor" / "goosetrap.py")
gt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gt)

DECOY, OTHER_DECOY = list(gt.DECOY_FILES)[:2]


def classify(candidates):
    """Stand in for goosetrap-audit: every candidate is CRITICAL."""
    return {c["id"]: (4, "CRITICAL", 2, "canary_modified", 1, True) for c in candidates}


class AlertDelivery(unittest.TestCase):
    def setUp(self) -> None:
        """Arm fresh decoys in a temporary folder."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.decoys = Path(tmp.name) / "decoys"
        self.sent: list[list[str]] = []  # src_name of each event, per accepted push
        self.goosewatch_up = True
        self.classify = mock.Mock(side_effect=classify)
        patcher = mock.patch.multiple(
            gt, STATE_DIR=Path(tmp.name), STATE_FILE=Path(tmp.name) / "state.json", LOCAL_DECOY_DIR=self.decoys,
            stat_remote_decoys=lambda prev, first: ({}, False), collect_local_ssh_auth=lambda buckets: 0,
            classify_via_rattle=self.classify, push_to_goosewatch=self.push)
        patcher.start()
        self.addCleanup(patcher.stop)
        health = mock.patch.dict(os.environ, {"HONKSEC_HEALTH_DB": str(Path(tmp.name) / "health.db")})
        health.start()
        self.addCleanup(health.stop)

    def push(self, events, metadata):
        """Stand in for GooseWatch's /api/ingest."""
        if not self.goosewatch_up:
            raise urllib.error.URLError("connection refused")
        self.sent.append([e["src_name"] for e in events])
        return {"ok": True}

    def run_sensor(self) -> None:
        """Run one GooseTrap cycle without its console output."""
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(gt.main(), 0)

    def tamper(self, name: str) -> None:
        """Change a decoy's content, with fixed times so the test never depends on the clock."""
        path = self.decoys / name
        before = os.stat(path)
        path.write_text(path.read_text(encoding="utf-8") + "changed\n", encoding="utf-8")
        os.utime(path, (before.st_atime, before.st_mtime + 60))

    def settle_atime(self, name: str) -> None:
        """Undo the access time that GooseTrap's own hash read may have set."""
        path = self.decoys / name
        saved = gt.load_state()["decoys"][f"local:{name}"]
        os.utime(path, (saved["atime"], os.stat(path).st_mtime))

    def test_alert_is_sent_once_goosewatch_is_back(self) -> None:
        self.run_sensor()
        self.tamper(DECOY)
        self.goosewatch_up = False
        for _ in range(2):
            with self.assertRaises(urllib.error.URLError):
                self.run_sensor()
        self.goosewatch_up = True
        self.run_sensor()
        self.assertEqual(self.sent[-1], [f"local:{DECOY}"])

    def test_alert_survives_a_classifier_failure(self) -> None:
        self.run_sensor()
        self.tamper(DECOY)
        self.classify.side_effect = RuntimeError("classifier unavailable")
        with self.assertRaises(RuntimeError):
            self.run_sensor()
        self.classify.side_effect = classify
        self.run_sensor()
        self.assertEqual(self.sent[-1], [f"local:{DECOY}"])

    def test_alert_survives_a_missing_verdict(self) -> None:
        self.run_sensor()
        self.tamper(DECOY)
        self.tamper(OTHER_DECOY)
        self.classify.side_effect = lambda cs: classify([c for c in cs if DECOY in c["id"]])
        self.run_sensor()
        self.assertEqual(self.sent[-1], [f"local:{DECOY}"])
        self.classify.side_effect = classify
        self.run_sensor()
        self.assertIn(f"local:{OTHER_DECOY}", self.sent[-1])

    def test_delivered_alert_updates_the_baseline(self) -> None:
        self.run_sensor()
        self.tamper(DECOY)
        self.run_sensor()
        self.assertEqual(self.sent[-1], [f"local:{DECOY}"])
        self.settle_atime(DECOY)
        self.run_sensor()
        self.assertEqual(self.sent[-1], [])

    def test_deleted_decoy_is_reported_after_an_outage(self) -> None:
        self.run_sensor()
        (self.decoys / DECOY).unlink()
        self.goosewatch_up = False
        with self.assertRaises(urllib.error.URLError):
            self.run_sensor()
        self.goosewatch_up = True
        self.run_sensor()
        self.assertEqual(self.sent[-1], [f"local:{DECOY}"])
        self.run_sensor()
        self.assertEqual(self.sent[-1], [])

    def test_first_run_arms_decoys_even_if_goosewatch_is_down(self) -> None:
        self.goosewatch_up = False
        with self.assertRaises(urllib.error.URLError):
            self.run_sensor()
        self.tamper(DECOY)
        self.goosewatch_up = True
        self.run_sensor()
        self.assertEqual(self.sent[-1], [f"local:{DECOY}"])


if __name__ == "__main__":
    unittest.main()
