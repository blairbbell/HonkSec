#!/usr/bin/env python3
"""
===============================================================================
File: test_future_heartbeat.py
Project: HonkSec / honksec-status tests
Purpose:
  A sensor heartbeat dated in the future used to count as online, because its
  age came out negative. Now honksec-status follows GooseWatch's Rattle plugin
  health: up to 60 seconds of clock skew is still online, anything further
  ahead is reported stale. Offline, with a temporary database.

Usage:
  python3 honksec-status/tests/test_future_heartbeat.py
===============================================================================
"""
from __future__ import annotations

import importlib.util
import sqlite3
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))


def load(name: str, rel: str):
    """Import a script by path."""
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


hs = load("honksec_status", "honksec-status/honksec_status.py")
NOW = 1_780_000_000_000


class FutureHeartbeat(unittest.TestCase):
    def status_of(self, offset_ms: int) -> str:
        """Status of one sensor whose heartbeat is offset_ms from NOW (positive = future)."""
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        conn.executescript((ROOT / "flightschool" / "schema.sql").read_text(encoding="utf-8"))
        conn.execute(
            "INSERT INTO tool_feeds (tool_id, display_name, description, last_heartbeat_ms, metadata_json)"
            " VALUES ('goosetrap', 'x', 'x', ?, '{}')",
            (NOW + offset_ms,),
        )
        try:
            return hs.read_sensors(conn, NOW, set())["tools"]["goosetrap"]["status"]
        finally:
            conn.close()

    def test_recent_heartbeat_is_online(self) -> None:
        self.assertEqual(self.status_of(-60_000), "online")

    def test_small_future_skew_is_still_online(self) -> None:
        self.assertEqual(self.status_of(30_000), "online")
        self.assertEqual(self.status_of(60_000), "online")  # exactly the limit is allowed

    def test_far_future_heartbeat_is_not_online(self) -> None:
        self.assertEqual(self.status_of(60_001), "stale")
        self.assertEqual(self.status_of(24 * 3600_000), "stale")

    def test_old_heartbeat_is_still_stale(self) -> None:
        self.assertEqual(self.status_of(-2 * 3600_000), "stale")


if __name__ == "__main__":
    unittest.main()
