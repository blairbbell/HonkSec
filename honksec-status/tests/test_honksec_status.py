#!/usr/bin/env python3
"""
===============================================================================
File: test_honksec_status.py
Project: HonkSec / status exporter tests
Purpose:
  Checks the status.json layout, the counts and health rules, that no text from
  the archive reaches the file, and what happens with an empty, missing, or
  damaged archive. Archives are temporary and synthetic, and use only RFC 5737
  documentation addresses. No network access is needed.

Usage:
  python3 honksec-status/tests/test_honksec_status.py
===============================================================================
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


def load(name: str, path: Path):
    """Import a script by path."""
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


hs = load("honksec_status", ROOT / "honksec-status" / "honksec_status.py")

NOW_MS = 1767225600000  # 2026-01-01T00:00:00Z
HOUR = 3600 * 1000
MINUTE = 60 * 1000
BLOCK_KEYS = {"total", "firewall", "ips", "honeypot", "from_crowdsec_banned", "crowdsec_active_decisions"}
SECRETS = {
    "ip": "198.51.100.77",
    "mac": "02:00:00:aa:bb:cc",
    "device": "secret-laptop",
    "token": "tok_SYNTHETIC_DO_NOT_LEAK",
}


class StatusTest(unittest.TestCase):
    def setUp(self) -> None:
        """Create an empty archive with the bundled GooseWatch schema."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.db = self.dir / "events.db"
        self.out = self.dir / "public" / "status.json"
        self.conn = sqlite3.connect(self.db)
        self.addCleanup(self.conn.close)
        self.conn.execute("PRAGMA journal_mode = WAL")
        self.conn.executescript((ROOT / "flightschool" / "schema.sql").read_text(encoding="utf-8"))

    def add_event(self, risk: int = 0, *, age_ms: int = HOUR, actionable: int | None = None, noise: int = 0,
                  kind: str = "recon", code: str = "", api: str = "ingest:gooseeye", crowdsec: int = 0) -> None:
        """Insert one event whose text columns all hold values that must stay private."""
        n = self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        text = " ".join(SECRETS.values())
        self.conn.execute(
            """
            INSERT INTO events (event_id, ts_ms, kind, source_api, event_code, title, message, signature,
                policy_name, src_ip, src_mac, src_name, src_hostname, dst_ip, dst_name, noise_reason,
                crowdsec_reason, known_noise, crowdsec_blocked, risk_code, risk_label, flags_mask, flags_csv,
                actionable, raw_json, ingested_at, source_tool)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0,?,?,?,0,'gooseeye')
            """,
            (f"{text}:{n}", NOW_MS - age_ms, kind, api, code, text, text, text, text, SECRETS["ip"], SECRETS["mac"],
             SECRETS["device"], SECRETS["device"], SECRETS["ip"], SECRETS["device"], text, text, noise, crowdsec,
             risk, "X", text, int(risk >= 3) if actionable is None else actionable,
             json.dumps({"api_key": SECRETS["token"]})),
        )
        self.conn.commit()

    def add_sensor(self, tool_id: str, age_ms: int | None = 0) -> None:
        """Register a sensor that last ran age_ms ago, or never when age_ms is None."""
        text = " ".join(SECRETS.values())
        self.conn.execute(
            "INSERT INTO tool_feeds (tool_id, display_name, description, last_heartbeat_ms, metadata_json)"
            " VALUES (?,?,?,?,?)",
            (tool_id, text, text, 0 if age_ms is None else NOW_MS - age_ms, json.dumps({"note": text})),
        )
        self.conn.commit()

    def export(self, *args: str, db: Path | None = None, expect: int = 0) -> dict:
        """Run the exporter as the command line does and return the file it wrote."""
        with mock.patch.dict(os.environ, {}, clear=True), \
                mock.patch.object(hs.time, "time", return_value=NOW_MS / 1000), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            code = hs.main(["--db", str(db or self.db), "--output", str(self.out), *args])
        self.assertEqual(code, expect, err.getvalue())
        return json.loads(self.out.read_text(encoding="utf-8"))

    # --- Layout and privacy --------------------------------------------------
    def assert_layout(self, status: dict) -> None:
        """Every key and value must be one that the README describes."""
        self.assertEqual(set(status), {"schema_version", "generated_at", "window_hours", "health",
                                       "health_reasons", "alerts", "sensors", "blocks", "brief"})
        self.assertEqual(status["schema_version"], 1)
        self.assertEqual(status["generated_at"], "2026-01-01T00:00:00Z")
        self.assertIn(status["health"], {"ok", "warning", "critical", "unknown"})
        self.assertLessEqual(set(status["health_reasons"]), {
            "critical_alerts", "high_alerts", "stale_sensors", "no_sensors", "archive_unavailable"})
        self.assertEqual(set(status["alerts"]), {"critical", "high", "medium", "low"})
        self.assertEqual(set(status["sensors"]), {"total", "online", "stale", "tools"})
        self.assertEqual(set(status["blocks"]), BLOCK_KEYS)
        for tool in status["sensors"]["tools"].values():
            self.assertEqual(set(tool), {"status", "last_run"})
            self.assertIn(tool["status"], {"online", "stale"})
            self.assertRegex(tool["last_run"] or "2026-01-01T00:00:00Z", r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")

    def test_no_archive_text_reaches_the_file(self) -> None:
        self.add_sensor("gooseeye")
        self.add_sensor(f"{SECRETS['device']}@{SECRETS['ip']}")  # not a valid tool id
        for risk in range(5):
            self.add_event(risk)
        self.add_event(kind="flow", code="FLOW_BLOCKED", api="traffic-flows")
        self.conn.execute("INSERT INTO sync_state VALUES ('honeypot_ips', ?)", (SECRETS["ip"],))
        self.conn.execute("INSERT INTO sync_state VALUES ('crowdsec_active_count', ?)", (SECRETS["token"],))
        self.conn.commit()
        status = self.export()
        self.assert_layout(status)
        self.assertEqual(list(status["sensors"]["tools"]), ["gooseeye"])
        self.assertIsNone(status["blocks"]["crowdsec_active_decisions"])
        text = self.out.read_text(encoding="utf-8")
        for secret in (*SECRETS.values(), str(self.dir)):
            self.assertNotIn(secret, text)

    def test_file_is_readable_and_replaced_whole(self) -> None:
        self.add_sensor("gooseeye")
        self.export()
        self.export()
        self.assertEqual(self.out.stat().st_mode & 0o777, 0o644)
        self.assertEqual([p.name for p in self.out.parent.iterdir()], ["status.json"])

    def test_archive_is_not_changed(self) -> None:
        self.add_sensor("gooseeye")
        self.conn.close()
        before = self.db.read_bytes()
        self.export()
        self.assertEqual(self.db.read_bytes(), before)

    # --- Counts --------------------------------------------------------------
    def test_alerts_by_severity(self) -> None:
        self.add_sensor("gooseeye")
        for risk in (0, 1, 2, 2, 3, 4):
            self.add_event(risk)
        self.add_event(4, noise=1)              # suppressed
        self.add_event(4, actionable=0)         # not actionable
        self.add_event(4, age_ms=25 * HOUR)     # too old
        status = self.export()
        self.assertEqual(status["alerts"], {"critical": 1, "high": 1, "medium": 2, "low": 1})
        self.assertEqual(self.export("--window-hours", "48")["alerts"]["critical"], 2)

    def test_blocks(self) -> None:
        self.add_event(kind="flow", code="FLOW_BLOCKED", api="traffic-flows", noise=1, crowdsec=1)
        self.add_event(kind="firewall", code="BLOCKED", api="system-log")
        self.add_event(kind="ips", code="IPS_FLOW_BLOCKED", api="traffic-flows")
        self.add_event(kind="ips", code="THREAT_BLOCKED", api="system-log")
        self.add_event(kind="honeypot", code="HONEYPOT_FLOW_HIT", api="traffic-flows")
        self.add_event(kind="ips", code="THREAT_DETECTED", api="system-log")            # seen, not blocked
        self.add_event(kind="flow", code="FLOW_BLOCKED")                                # from a plugin
        self.add_event(kind="flow", code="FLOW_BLOCKED", api="traffic-flows", age_ms=25 * HOUR)
        self.conn.execute("INSERT INTO sync_state VALUES ('crowdsec_active_count', '12')")
        self.conn.commit()
        self.assertEqual(self.export()["blocks"], {
            "total": 5, "firewall": 2, "ips": 2, "honeypot": 1,
            "from_crowdsec_banned": 1, "crowdsec_active_decisions": 12,
        })

    def test_sensor_runs(self) -> None:
        self.add_sensor("gooseeye", 15 * MINUTE)
        self.add_sensor("goosetrap", 16 * MINUTE)
        self.add_sensor("pelicanbrief", 25 * HOUR)
        self.add_sensor("henhouse", None)
        sensors = self.export()["sensors"]
        self.assertEqual((sensors["total"], sensors["online"], sensors["stale"]), (4, 2, 2))
        self.assertEqual(sensors["tools"]["gooseeye"], {"status": "online", "last_run": "2025-12-31T23:45:00Z"})
        self.assertEqual(sensors["tools"]["goosetrap"]["status"], "stale")
        self.assertEqual(sensors["tools"]["henhouse"], {"status": "stale", "last_run": None})
        ignored = self.export("--ignore-tools", "GooseTrap, henhouse")
        self.assertEqual(set(ignored["sensors"]["tools"]), {"gooseeye", "pelicanbrief"})
        self.assertEqual(ignored["health"], "ok")

    def test_online_limits_match_the_dashboard(self) -> None:
        web = load("goosewatch_web", ROOT / "goosewatch" / "web" / "goosewatch-web.py")
        expected = {
            **dict.fromkeys(web.DAILY_SCHEDULE_TOOLS, web.DAILY_FEED_ONLINE_WINDOW_MS),
            **dict.fromkeys(web.HALF_HOUR_SCHEDULE_TOOLS, web.HALF_HOUR_FEED_ONLINE_WINDOW_MS),
            **dict.fromkeys(web.FIFTEEN_MIN_SCHEDULE_TOOLS, web.FIFTEEN_MIN_FEED_ONLINE_WINDOW_MS),
        }
        self.assertEqual(hs.FRESH_MS, expected)
        self.assertEqual(hs.DEFAULT_FRESH_MS, web.FEED_ONLINE_WINDOW_MS)
        self.assertEqual(hs.TOOL_ID_RE.pattern, web.TOOL_ID_RE.pattern.strip("^$"))

    # --- Health --------------------------------------------------------------
    def test_health(self) -> None:
        self.add_sensor("gooseeye")
        self.add_event(2)
        self.assertEqual((self.export()["health"], self.export()["health_reasons"]), ("ok", []))
        self.add_sensor("goosetrap", HOUR)
        status = self.export()
        self.assertEqual((status["health"], status["health_reasons"]), ("warning", ["stale_sensors"]))
        self.add_event(3)
        status = self.export()
        self.assertEqual((status["health"], status["health_reasons"]), ("warning", ["high_alerts", "stale_sensors"]))
        self.add_event(4)
        self.assertEqual(self.export()["health"], "critical")

    # --- Empty, missing, and damaged archives ----------------------------------
    def test_empty_archive_is_unknown_not_ok(self) -> None:
        status = self.export()
        self.assert_layout(status)
        self.assertEqual((status["health"], status["health_reasons"]), ("unknown", ["no_sensors"]))
        self.assertEqual(status["alerts"], {"critical": 0, "high": 0, "medium": 0, "low": 0})
        self.assertEqual(status["sensors"], {"total": 0, "online": 0, "stale": 0, "tools": {}})

    def test_archive_before_any_plugin(self) -> None:
        """An archive without the plugin and sync tables still gives a status."""
        self.conn.executescript("DROP TABLE tool_feeds; DROP TABLE sync_state;")
        status = self.export()
        self.assertEqual(status["health_reasons"], ["no_sensors"])
        self.assertIsNone(status["blocks"]["crowdsec_active_decisions"])

    def test_unreadable_archive_replaces_the_old_status(self) -> None:
        self.add_sensor("gooseeye")
        damaged, blank = self.dir / "damaged.db", self.dir / "blank.db"
        damaged.write_bytes(b"not a database" * 100)
        blank.touch()
        for db in (self.dir / "missing.db", damaged, blank):
            with self.subTest(db=db.name):
                self.assertEqual(self.export()["health"], "ok")
                status = self.export(db=db, expect=1)
                self.assert_layout(status)
                self.assertEqual((status["health"], status["health_reasons"]), ("unknown", ["archive_unavailable"]))
                self.assertIsNone(status["alerts"]["critical"])  # not a false zero
        self.assertFalse((self.dir / "missing.db").exists())

    # --- Read-only mounts ----------------------------------------------------
    def refuse_plain_open(self):
        """Act like a read-only mount, where only the immutable open works."""
        real = hs._connect

        def connect(db: Path, options: str) -> sqlite3.Connection:
            if "immutable" not in options:
                raise sqlite3.OperationalError("unable to open database file")
            return real(db, options)
        return mock.patch.object(hs, "_connect", side_effect=connect)

    def test_read_only_mount(self) -> None:
        self.add_sensor("gooseeye")
        with self.refuse_plain_open():
            self.export(expect=1)  # recent rows are still in the log, so do not report old numbers
            self.conn.close()      # the last close moves them into the main file
            self.assertEqual(self.export()["sensors"]["online"], 1)

    def test_read_only_mount_reads_again_after_a_change(self) -> None:
        self.add_sensor("gooseeye")
        self.conn.close()
        with self.refuse_plain_open() as opened:
            with mock.patch.object(hs, "_fingerprint", side_effect=[(1, 1, 1), (1, 1, 2), (1, 1, 2), (1, 1, 2)]):
                self.export()
            self.assertEqual(opened.call_count, 4)
            with mock.patch.object(hs, "_fingerprint", side_effect=[(1, 1, n) for n in range(6)]):
                self.export(expect=1)

    # --- Command line ----------------------------------------------------------
    def test_settings_from_the_environment(self) -> None:
        self.add_sensor("gooseeye")
        env = {"GOOSEWATCH_DB_PATH": str(self.db), "HONKSEC_STATUS_OUTPUT": "-", "HONKSEC_STATUS_WINDOW_HOURS": "6",
               "HONKSEC_STATUS_IGNORE_TOOLS": "gooseeye"}
        with mock.patch.dict(os.environ, env, clear=True), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(hs.main([]), 0)
        status = json.loads(out.getvalue())
        self.assertEqual((status["window_hours"], status["sensors"]["total"]), (6, 0))

    def test_bad_settings(self) -> None:
        for hours in ("0", "-1", "soon", "99999"):
            with self.subTest(hours=hours), contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as stop:
                hs.parse_args(["--window-hours", hours])
            self.assertEqual(stop.exception.code, 2)
        (self.dir / "file").touch()
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(hs.main(["--db", str(self.db), "--output", str(self.dir / "file" / "status.json")]), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
