#!/usr/bin/env python3
"""
===============================================================================
File: test_app233_honksec_tile.py
Project: HonkSec - Homepage tile view tests
Purpose:
  Offline checks for the flat Homepage view added to honksec-status/honksec_status.py:
  latest PelicanBrief grade, last non-noise CRITICAL time, flat fields only,
  unknown values when the archive cannot be read, and no event text in the file.
  Uses a temporary archive built from the GooseWatch schema. No network.
Run: python3 honksec-status/tests/test_honksec_tile.py
===============================================================================
"""

from __future__ import annotations

import importlib.util
import json
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("honksec_status", ROOT / "honksec-status" / "honksec_status.py")
hs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hs)


class TileTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.db = self.dir / "events.db"
        conn = sqlite3.connect(self.db)
        conn.executescript((ROOT / "flightschool" / "schema.sql").read_text(encoding="utf-8"))
        conn.close()
        self.out = self.dir / "honksec-status.json"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def run_tile(self, db: Path | None = None) -> dict:
        rc = hs.main(["--homepage", "--db", str(db or self.db), "--output", str(self.out)])
        self.rc = rc
        return json.loads(self.out.read_text(encoding="utf-8"))

    def test_flat_fields_only(self) -> None:
        tile = self.run_tile()
        self.assertEqual(set(tile), {"health", "grade", "critical_24h", "high_24h", "stale_sensors",
                                     "last_critical", "updated"})
        self.assertEqual(self.rc, 0)

    def test_latest_grade_and_last_critical(self) -> None:
        now = int(time.time() * 1000)
        conn = sqlite3.connect(self.db)
        conn.execute("INSERT INTO pelican_briefs (brief_date, generated_ms, posture_grade, posture_status, summary_text)"
                     " VALUES ('2026-12-27', ?, 'B', 'YELLOW', 'private text')", (now,))
        conn.execute("INSERT INTO pelican_briefs (brief_date, generated_ms, posture_grade, posture_status, summary_text)"
                     " VALUES ('2026-12-28', ?, 'C', 'ORANGE', 'private text')", (now,))
        cols = {r[1] for r in conn.execute("PRAGMA table_info(events)")}
        base = {"event_id": "e1", "ts_ms": now - 3600_000, "kind": "x", "source_api": "ingest:test",
                "risk_code": 4, "risk_label": "CRITICAL", "flags_mask": 0, "flags_csv": "", "actionable": 1, "raw_json": "{}", "ingested_at": now, "title": "secret title"}
        base = {k: v for k, v in base.items() if k in cols}
        conn.execute(f"INSERT INTO events ({','.join(base)}) VALUES ({','.join('?' * len(base))})", list(base.values()))
        conn.commit()
        conn.close()
        tile = self.run_tile()
        self.assertEqual(tile["grade"], "C (2026-12-28)")
        self.assertNotEqual(tile["last_critical"], "none")
        self.assertNotIn("private text", self.out.read_text())
        self.assertNotIn("secret title", self.out.read_text())

    def test_noise_critical_is_ignored_for_last_critical(self) -> None:
        now = int(time.time() * 1000)
        conn = sqlite3.connect(self.db)
        cols = {r[1] for r in conn.execute("PRAGMA table_info(events)")}
        base = {"event_id": "n1", "ts_ms": now, "kind": "x", "source_api": "ingest:test", "risk_code": 4,
                "risk_label": "CRITICAL", "flags_mask": 0, "flags_csv": "", "actionable": 1, "raw_json": "{}", "ingested_at": now, "known_noise": 1}
        base = {k: v for k, v in base.items() if k in cols}
        conn.execute(f"INSERT INTO events ({','.join(base)}) VALUES ({','.join('?' * len(base))})", list(base.values()))
        conn.commit()
        conn.close()
        self.assertEqual(self.run_tile()["last_critical"], "none")

    def test_missing_archive_is_unknown(self) -> None:
        tile = self.run_tile(self.dir / "missing.db")
        self.assertEqual(tile["health"], "unknown")
        self.assertEqual(tile["critical_24h"], "unknown")
        self.assertEqual(self.rc, 1)

    def test_archive_is_not_modified(self) -> None:
        before = self.db.read_bytes()
        self.run_tile()
        self.assertEqual(before, self.db.read_bytes())


if __name__ == "__main__":
    unittest.main()
