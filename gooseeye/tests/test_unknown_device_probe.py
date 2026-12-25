#!/usr/bin/env python3
"""
===============================================================================
File: test_unknown_device_probe.py
Project: HonkSec / GooseEye tests
Purpose:
  One unknown-device probe alerts once, also when the one-hour lookback crosses
  a clock hour, and a new probe alerts again.
  Offline, with temporary databases and invented data only.

Usage:
  python3 gooseeye/tests/test_unknown_device_probe.py
===============================================================================
"""
from __future__ import annotations

import importlib.util
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent.parent
TMP = Path(tempfile.mkdtemp(prefix="eye-probe-"))


def load(name: str, rel: str):
    """Import a sensor script by path."""
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


eye = load("gooseeye", "gooseeye/sensor/gooseeye.py")

HOUR = 3_600_000


class GooseEyeProbes(unittest.TestCase):
    def probe_ids(self, probe_ms: int, now_ms: int) -> list[str]:
        path = TMP / "eye.db"
        path.unlink(missing_ok=True)
        conn = sqlite3.connect(path)
        conn.execute("CREATE TABLE events (src_ip, dst_ip, dst_port, kind, event_code, source_tool, ts_ms)")
        conn.execute("INSERT INTO events VALUES ('192.0.2.77', '192.0.2.101', 22, 'honeypot', 'X', 'unifi', ?)", (probe_ms,))
        conn.commit()
        conn.close()
        with mock.patch.object(eye, "GOOSEWATCH_DB_PATH", str(path)):
            return [e["id"] for e in eye.detect_unknown_device_probes({}, now_ms - HOUR, now_ms)]

    def test_one_probe_alerts_once_and_a_new_probe_alerts_again(self) -> None:
        top = 500_000 * HOUR
        first = self.probe_ids(top - 600_000, top - 300_000)
        self.assertEqual(len(first), 1)
        self.assertEqual(self.probe_ids(top - 600_000, top + 300_000), first)
        self.assertNotEqual(self.probe_ids(top + 60_000, top + 300_000), first)


if __name__ == "__main__":
    unittest.main(verbosity=2)
