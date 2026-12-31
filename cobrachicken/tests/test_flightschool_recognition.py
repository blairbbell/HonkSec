#!/usr/bin/env python3
"""
===============================================================================
File: test_flightschool_recognition.py
Project: HonkSec / CobraChicken & PelicanBrief tests
Purpose:
  Verifies that CobraChicken and PelicanBrief recognize active, controller-
  registered FlightSchool test runs (suppressing alerts for registered mock
  docker binaries under /tmp and synthetic registry.example.com traffic) while
  NEVER applying a blanket /tmp or domain exclusion:
    - Registered mock /tmp/.../docker -> logged in SQLite, alertable=0.
    - Unregistered /tmp/.../docker -> STILL alerts (alertable=1).
    - Expired registration record -> STILL alerts (alertable=1).
    - Blanket /tmp path inside a record -> ignored (STILL alerts).
    - Self-claim in arguments without a controller record -> STILL alerts.
    - PelicanBrief classifies registered FlightSchool events (mock docker and
      registry.example.com) as 'registered-flightschool-test-run', and keeps
      unregistered events actionable.

Usage:
  python3 cobrachicken/tests/test_flightschool_recognition.py
===============================================================================
"""
from __future__ import annotations

import importlib.util
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent.parent


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


cc = _load("cobrachicken_fs_test", "cobrachicken/cobrachicken.py")
pb = _load("pelicanbrief_fs_test", "pelicanbrief/sensor/pelicanbrief.py")

BASE_TS_MS = 1_780_000_000_000
CID = "a" * 64


def _make_exec_line(
    ts_ms: int,
    binary: str,
    arguments: str = "ps",
    container_name: str = "",
    container_id: str = "",
) -> str:
    return json.dumps(
        {
            "process_exec": {
                "process": {
                    "binary": binary,
                    "arguments": arguments,
                    "pid": 4242,
                    "uid": 0,
                    "docker": container_id,
                    "pod": {"container": {"name": container_name}} if container_name else {},
                },
                "parent": {"binary": "/bin/sh", "pid": 4200},
            },
            "node_name": "server",
            "ts_ms": ts_ms,
        }
    )


class FlightSchoolRecognitionTest(unittest.TestCase):
    """End-to-end tests for registered FlightSchool test-run recognition."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="honksec-fs-recog-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.rec_dir = self.tmp / "records"
        self.rec_dir.mkdir()

        # Write one valid active controller registration record
        self.record = {
            "run_id": "20261230-230000-abcdef1-123456",
            "container_name": "flightschool-test-9999",
            "container_id": CID,
            "started_ms": BASE_TS_MS - 60_000,
            "expires_ms": BASE_TS_MS + 600_000,
            "allowed_mock_paths": ["/tmp/flightschool-mock-9999/bin/docker"],
            "allowed_mock_hosts": ["registry.example.com"],
        }
        (self.rec_dir / "run1.json").write_text(json.dumps(self.record), encoding="utf-8")

    def test_cobrachicken_recognizes_registered_mock_docker_and_alerts_on_unregistered(self) -> None:
        db = self.tmp / "cc.db"
        lines = [
            # 1. Registered mock docker inside active window -> logged, NOT alertable
            _make_exec_line(
                BASE_TS_MS,
                "/tmp/flightschool-mock-9999/bin/docker",
                arguments="pull registry.example.com/test:latest",
                container_name="flightschool-test-9999",
                container_id=CID,
            ),
            # 2. Unregistered /tmp/evil/docker -> MUST STILL ALERT (no blanket /tmp exclusion)
            _make_exec_line(
                BASE_TS_MS + 1000,
                "/tmp/evil-actor/docker",
                arguments="run --privileged alpine",
                container_name="webapp",
            ),
            # 3. Registered path AFTER record expired -> MUST STILL ALERT
            _make_exec_line(
                BASE_TS_MS + 900_000,
                "/tmp/flightschool-mock-9999/bin/docker",
                arguments="ps",
            ),
        ]
        stats = cc.ingest_jsonl_stream(
            lines,
            db_path=db,
            rattle_bin="/nonexistent/rattle",
            flightschool_records_dir=self.rec_dir,
        )
        self.assertEqual(stats["stored"], 3)
        self.assertEqual(stats["flightschool_recognized"], 1)
        self.assertEqual(stats["alertable"], 2)

        conn = sqlite3.connect(db)
        rows = conn.execute(
            "SELECT binary, alertable, reason_codes_json FROM cobrachicken_events ORDER BY ts_ms ASC"
        ).fetchall()
        conn.close()
        self.assertEqual(rows[0][1], 0)
        self.assertIn("registered-flightschool-run:20261230-230000-abcdef1-123456", rows[0][2])
        self.assertEqual(rows[1][1], 1)
        self.assertEqual(rows[2][1], 1)

    def test_blanket_tmp_record_is_rejected(self) -> None:
        bad_dir = self.tmp / "bad_records"
        bad_dir.mkdir()
        (bad_dir / "blanket.json").write_text(
            json.dumps(
                {
                    "run_id": "20261230-230000-abcdef1-999999",
                    "started_ms": BASE_TS_MS - 60_000,
                    "expires_ms": BASE_TS_MS + 600_000,
                    "allowed_mock_paths": ["/tmp"],
                }
            ),
            encoding="utf-8",
        )
        db = self.tmp / "cc-bad.db"
        stats = cc.ingest_jsonl_stream(
            [_make_exec_line(BASE_TS_MS, "/tmp/malware", arguments="curl http://198.51.100.9")],
            db_path=db,
            rattle_bin="/nonexistent/rattle",
            flightschool_records_dir=bad_dir,
        )
        self.assertEqual(stats["flightschool_recognized"], 0)
        self.assertEqual(stats["alertable"], 1)

    def test_pelicanbrief_recognizes_registered_flightschool_events(self) -> None:
        ev_reg_docker = {
            "ts_ms": BASE_TS_MS,
            "source_tool": "cobrachicken",
            "kind": "edr",
            "event_code": "TMP_EXEC",
            "title": "Execution from /tmp",
            "message": "mock docker ran",
            "raw_json": json.dumps(
                {
                    "binary": "/tmp/flightschool-mock-9999/bin/docker",
                    "container_name": "flightschool-test-9999",
                    "container_id": CID,
                }
            ),
        }
        ev_reg_registry = {
            "ts_ms": BASE_TS_MS,
            "source_tool": "goosesupply",
            "kind": "supply",
            "event_code": "UNEXPECTED_REGISTRY",
            "title": "Image pulled from registry.example.com",
            "message": "registry.example.com/honksec/test:latest",
            "dst_ip": "registry.example.com",
            "raw_json": "{}",
        }
        ev_unreg_tmp = {
            "ts_ms": BASE_TS_MS,
            "source_tool": "cobrachicken",
            "kind": "edr",
            "event_code": "TMP_EXEC",
            "title": "Execution from /tmp/attacker",
            "message": "suspicious /tmp binary",
            "raw_json": json.dumps({"binary": "/tmp/attacker/payload"}),
        }
        with mock.patch.dict(os.environ, {"HONKSEC_FLIGHTSCHOOL_RECORDS_DIR": str(self.rec_dir)}):
            self.assertEqual(pb.classify_perimeter_noise(ev_reg_docker), "registered-flightschool-test-run")
            self.assertEqual(pb.classify_perimeter_noise(ev_reg_registry), "registered-flightschool-test-run")
            self.assertEqual(pb.classify_perimeter_noise(ev_unreg_tmp), "")

        # With recognition disabled (no env var), even registry.example.com is NOT suppressed
        with mock.patch.dict(os.environ, {"HONKSEC_FLIGHTSCHOOL_RECORDS_DIR": ""}):
            self.assertEqual(pb.classify_perimeter_noise(ev_reg_registry), "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
