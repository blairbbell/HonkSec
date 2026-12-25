#!/usr/bin/env python3
"""
===============================================================================
File: test_nominal_events.py
Project: HonkSec / GooseIntel tests
Purpose:
  GooseBeacon events quieted as birdbrain-nominal still count toward
  destination reputation. Other known noise does not.
  Offline, with temporary databases and invented data only.

Usage:
  python3 gooseintel/tests/test_nominal_events.py
===============================================================================
"""
from __future__ import annotations

import importlib.util
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
TMP = Path(tempfile.mkdtemp(prefix="gooseintel-"))


def load(name: str, rel: str):
    """Import a sensor script by path."""
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


intel = load("gooseintel", "gooseintel/sensor/gooseintel.py")

NOW = 1_780_000_000_000  # fixed invented time (ms)


class NominalEvents(unittest.TestCase):
    def test_nominal_events_count_and_other_noise_does_not(self) -> None:
        path = TMP / "events.db"
        conn = sqlite3.connect(path)
        conn.execute(
            "CREATE TABLE events (ts_ms, source_tool, src_ip, dst_ip, risk_code, flags_csv, known_noise, noise_reason)"
        )
        conn.executemany(
            "INSERT INTO events VALUES (?, 'goosebeacon', '192.0.2.142', ?, 2, 'dga', ?, ?)",
            [
                (NOW, "loud.example", 0, ""),
                (NOW, "nominal.example", 1, "birdbrain-nominal"),
                (NOW, "noise.example", 1, "known-telemetry"),
            ],
        )
        conn.commit()
        conn.close()
        result = intel.enrich_passive_outbound_destinations(path, None, {}, NOW)
        self.assertEqual(set(result["destinations"]), {"loud.example", "nominal.example"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
