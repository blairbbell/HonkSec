#!/usr/bin/env python3
"""
===============================================================================
File: test_sensor_health.py
Project: HonkSec / shared helper tests
Purpose:
  sensor_health: one row per plugin, stale plugins, cleaned error text, and
  missing, empty or damaged databases. Offline, with invented secrets.

Usage:
  python3 honksec_common/tests/test_sensor_health.py
===============================================================================
"""

from __future__ import annotations

import contextlib
import io
import os
import sqlite3
import stat
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from honksec_common import sensor_health as sh  # noqa: E402

NOW = 1_767_225_600


class SensorHealth(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name) / "health" / "sensor_health.db"

    def beat(self, name: str = "gooseedge", status: str = "ok", now: float = NOW, **extra) -> bool:
        return sh.record_heartbeat(name, status, now=now, db_path=self.db, **extra)

    def health(self, stale_after_sec=900, now: float = NOW) -> dict:
        return {entry["plugin_name"]: entry for entry in sh.get_all_health(stale_after_sec, db_path=self.db, now=now)}

    def test_a_new_run_replaces_the_last_one(self) -> None:
        self.assertTrue(self.beat(engine="rattle", rows_processed=12, duration_ms=340))
        self.assertTrue(self.beat(status="error", now=NOW + 60, engine="fallback", error=OSError("disk full")))
        self.beat("goosesupply", now=NOW + 60)
        health = self.health(now=NOW + 60)
        self.assertEqual(list(health), ["gooseedge", "goosesupply"])
        self.assertEqual(
            health["gooseedge"],
            {
                "plugin_name": "gooseedge", "last_run_ts": NOW + 60, "last_ok_ts": NOW, "status": "error",
                "engine": "fallback", "rows_processed": 0, "duration_ms": 0, "last_error": "disk full",
                "age_sec": 0, "stale": False,
            },
        )  # fmt: skip

    def test_a_good_run_clears_the_error(self) -> None:
        self.beat(status="degraded", error="controller offline")
        self.assertIsNone(self.health()["gooseedge"]["last_ok_ts"])
        self.beat(now=NOW + 60, error="left over")
        entry = self.health(now=NOW + 60)["gooseedge"]
        self.assertEqual((entry["status"], entry["last_ok_ts"], entry["last_error"]), ("ok", NOW + 60, ""))

    def test_stale_plugins(self) -> None:
        for name in ("gooseedge", "pelicanbrief"):
            self.beat(name)
        self.assertFalse(self.health(now=NOW + 900)["gooseedge"]["stale"])
        entry = self.health(now=NOW + 901)["gooseedge"]
        self.assertEqual((entry["stale"], entry["age_sec"], entry["status"]), (True, 901, "ok"))
        limits = {"pelicanbrief": 26 * 3600}
        health = self.health(limits, now=NOW + 3600)
        self.assertEqual((health["pelicanbrief"]["stale"], health["gooseedge"]["stale"]), (False, True))

    def test_a_run_in_the_future_is_stale(self) -> None:
        self.beat(now=NOW + 86400)
        self.assertTrue(self.health()["gooseedge"]["stale"])

    def test_secrets_never_reach_the_database(self) -> None:
        secrets = {
            "password=hunter2 failed": "hunter2",
            'login {"api_key": "abc \\" def", "user": "x"}': "def",
            "X-API-KEY: s3cr3tkey rejected": "s3cr3tkey",
            "Authorization: Basic dXNlcjpwYXNz": "dXNlcjpwYXNz",
            "Authorization: Token abc123": "abc123",
            "sent bearer abcdef.123456": "abcdef.123456",
            "GET https://admin:pa55@192.0.2.1/x failed": "pa55",
            "https://192.0.2.1/x?access_token=q1w2&page=2": "q1w2",
            "run tool --password letmein now": "letmein",
            "Set-Cookie: sid=1; unifises=zzz": "zzz",
            "key 0123456789abcdef0123456789abcdef refused": "0123456789abcdef",
            # Invented, and split so that secret scanners do not take them for real keys.
            "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIabc\n-----END RSA " + "PRIVATE KEY-----": "MIIabc",
            "-----BEGIN " + "PRIVATE KEY-----\nMIIabc": "MIIabc",
        }
        for text, secret in secrets.items():
            with self.subTest(text):
                self.beat(status="error", error=text)
                stored = self.health()["gooseedge"]["last_error"]
                self.assertIn("[REDACTED]", stored)
                self.assertNotIn(secret, stored)

    def test_useful_error_text_survives(self) -> None:
        text = "could not read /var/lib/honksec/honeypot-audit/events.db: unable to open database file (rc=14)"
        self.assertEqual(sh.redact(text), text)

    def test_error_text_is_cut_after_cleaning_and_kept_on_one_line(self) -> None:
        cleaned = sh.redact("a\nb\x1b[31m\t" + "word " * 100 + "password=hunter2")
        self.assertEqual(len(cleaned), sh.MAX_ERROR_CHARS)
        self.assertTrue(cleaned.startswith("a b [31m word") and cleaned.endswith("…"), cleaned)
        self.assertNotIn("hunt", sh.redact("x" * 20 + " " + "password=" + "hunter2" * 200, limit=40))

    def test_no_database_yet(self) -> None:
        self.assertEqual(sh.get_all_health(db_path=self.db), [])
        self.assertFalse(self.db.exists(), "reading must not create the file")

    def test_empty_database(self) -> None:
        self.db.parent.mkdir()
        self.db.touch()
        self.assertEqual(self.health(), {})
        sqlite3.connect(self.db).close()
        self.assertTrue(self.beat())
        self.assertEqual(len(self.health()), 1)

    def test_a_damaged_database_is_not_reported_as_empty(self) -> None:
        self.db.parent.mkdir()
        self.db.write_bytes(b"not a database " * 100)
        with self.assertRaises(sqlite3.Error):
            self.health()
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertFalse(self.beat(), "a broken store must not stop the plugin")
        self.assertIn("could not record sensor health", err.getvalue())

    def test_wrong_values_are_a_programming_error(self) -> None:
        for args in ({"name": "Goose Edge"}, {"status": "fine"}, {"engine": "magic"}):
            with self.subTest(args), self.assertRaises(ValueError):
                self.beat(**args)

    def test_file_mode_and_wal(self) -> None:
        old = os.umask(0o022)
        self.addCleanup(os.umask, old)
        self.beat()
        self.assertEqual(stat.S_IMODE(self.db.stat().st_mode), 0o640)
        with contextlib.closing(sqlite3.connect(self.db)) as conn:
            self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone()[0], "wal")

    @unittest.skipIf(os.geteuid() == 0, "root ignores folder permissions")
    def test_reading_from_a_read_only_folder(self) -> None:
        self.beat()
        self.db.parent.chmod(0o555)
        self.addCleanup(self.db.parent.chmod, 0o755)
        self.assertEqual(list(self.health()), ["gooseedge"])

    def test_plugins_can_write_at_the_same_time(self) -> None:
        names = [f"plugin{n}" for n in range(8)]
        for attempt in range(10):  # a new file each time, because creating it is the hard part
            self.db = self.db.with_name(f"{attempt}.db")
            threads = [threading.Thread(target=self.beat, args=(name,)) for name in names]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            self.assertEqual(sorted(self.health()), names)

    def test_path_from_the_environment(self) -> None:
        with mock.patch.dict(os.environ, {"HONKSEC_HEALTH_DB": str(self.db)}):
            self.assertTrue(sh.record_heartbeat("gooseeye"))
            self.assertEqual([entry["plugin_name"] for entry in sh.get_all_health()], ["gooseeye"])


if __name__ == "__main__":
    unittest.main()
