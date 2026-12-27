#!/usr/bin/env python3
"""
===============================================================================
File: test_alert_delivery.py
Project: HonkSec / GooseSupply tests
Purpose:
  Container drift is not lost when GooseWatch or the classifier is unavailable:
  it is reported on a later run, and only once after that. A dry run never
  changes the baseline.
  Runs the sensor's main() with a temporary state file and invented containers.
  Docker, the classifier and GooseWatch are stand-ins.

Usage:
  python3 goosesupply/tests/test_alert_delivery.py
===============================================================================
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("goosesupply", ROOT / "goosesupply" / "sensor" / "goosesupply.py")
gs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gs)


def container(image_id: str) -> dict:
    """Return one invented container record, as collect_container_snapshot builds it."""
    return {"image_ref": "docker.io/example/app:1", "image_id": image_id, "repo_digest": "",
            "registry": "docker.io", "repo": "example/app", "unpinned_latest": False, "entrypoint": [],
            "cmd": [], "exposed_ports": [], "env_keys": [], "env_keys_sha256": "", "user": "app",
            "is_root_user": False, "running": True, "status": "running"}


def classify(candidates, *_):
    """Stand in for goosesupply-audit: every candidate is HIGH."""
    return {c["id"]: (3, "HIGH", 1, "digest-changed", 1, 1) for c in candidates}


class AlertDelivery(unittest.TestCase):
    def setUp(self) -> None:
        """Record a baseline of two containers."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name) / "state.json"
        self.containers = {"web": container("sha256:web-1"), "db": container("sha256:db-1")}
        self.goosewatch_up = True
        self.sent: list[str] = []  # container (or host label) named by each event of the last push
        self.classify = mock.Mock(side_effect=classify)
        patcher = mock.patch.multiple(
            gs, collect_container_snapshot=lambda ssh: dict(self.containers),
            classify_via_rattle=self.classify, push_to_goosewatch=self.push)
        patcher.start()
        self.addCleanup(patcher.stop)

    def push(self, url, events, metadata):
        """Stand in for GooseWatch's /api/ingest."""
        if not self.goosewatch_up:
            raise urllib.error.URLError("connection refused")
        self.sent = [e["src_name"] for e in events]
        return {"ok": True}

    def run_sensor(self, *flags: str) -> list[str]:
        """Run one cycle and return what the last accepted push named."""
        argv = ["goosesupply.py", "--state-path", str(self.state), *flags]
        with mock.patch.object(gs.sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(gs.main(), 0)
        return self.sent

    def fail_to_send(self) -> None:
        """Run one cycle while GooseWatch is down."""
        self.goosewatch_up = False
        with self.assertRaises(urllib.error.URLError):
            self.run_sensor()
        self.goosewatch_up = True

    def test_drift_is_reported_once_goosewatch_is_back(self) -> None:
        self.run_sensor()
        self.containers["web"] = container("sha256:web-2")
        self.fail_to_send()
        self.fail_to_send()
        self.assertEqual(self.run_sensor(), ["web"])
        self.assertEqual(self.run_sensor(), [])

    def test_new_container_is_reported_once_goosewatch_is_back(self) -> None:
        self.run_sensor()
        self.containers["extra"] = container("sha256:extra-1")
        self.fail_to_send()
        self.assertEqual(self.run_sensor(), ["extra"])
        self.assertEqual(self.run_sensor(), [])

    def test_drift_survives_a_missing_verdict(self) -> None:
        self.run_sensor()
        self.containers["web"] = container("sha256:web-2")
        self.containers["db"] = container("sha256:db-2")
        self.containers["extra"] = container("sha256:extra-1")
        self.classify.side_effect = lambda cs, *_: classify([c for c in cs if c["details"]["container"] == "web"])
        self.assertEqual(self.run_sensor(), ["web"])
        self.classify.side_effect = classify
        self.assertEqual(sorted(self.run_sensor()), ["db", "extra"])
        self.assertEqual(self.run_sensor(), [])

    def test_dry_run_does_not_change_the_baseline(self) -> None:
        self.run_sensor("--dry-run")
        self.assertFalse(self.state.exists())
        self.run_sensor()
        before = self.state.read_text(encoding="utf-8")
        self.containers["web"] = container("sha256:web-2")
        self.run_sensor("--dry-run")
        self.assertEqual(self.state.read_text(encoding="utf-8"), before)
        self.assertEqual(self.run_sensor(), ["web"])

    def test_first_run_records_the_baseline_even_if_sending_fails(self) -> None:
        self.fail_to_send()
        self.containers["web"] = container("sha256:web-2")
        self.assertEqual(self.run_sensor(), ["web"])

    def test_first_run_records_the_baseline_even_if_the_classifier_fails(self) -> None:
        self.classify.side_effect = RuntimeError("classifier unavailable")
        with self.assertRaises(RuntimeError):
            self.run_sensor()
        self.classify.side_effect = classify
        self.containers["web"] = container("sha256:web-2")
        self.assertEqual(self.run_sensor(), ["web"])

    def test_removed_container_leaves_the_baseline(self) -> None:
        self.run_sensor()
        del self.containers["db"]
        self.run_sensor()
        self.assertEqual(list(gs.load_state(self.state)["containers"]), ["web"])


if __name__ == "__main__":
    unittest.main()
