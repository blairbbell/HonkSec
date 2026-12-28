#!/usr/bin/env python3
"""
===============================================================================
File: test_suppressions.py
Project: HonkSec / shared helper tests
Purpose:
  suppressions: matching, expiry, maintenance windows, the safety override, and
  mistakes in the rules file. Also compares the GooseWatch rules with GooseWatch's own
  POST /api/ingest, so the two cannot drift apart. Offline, with invented data that
  uses documentation addresses only.

Usage:
  python3 honksec_common/tests/test_suppressions.py
===============================================================================
"""

from __future__ import annotations

import contextlib
import importlib.util
import itertools
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from honksec_common import suppressions as sp  # noqa: E402

MAC = "02:00:00:00:00:01"
SCANNER = "192.0.2.33"


def at(text: str) -> int:
    """Epoch milliseconds of a UTC time. 2026-01-04 is a Sunday."""
    return int(datetime.fromisoformat(text).replace(tzinfo=timezone.utc).timestamp() * 1000)


class SuppressionTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name) / "events.db"
        self.file = Path(tmp.name) / "suppressions.json"
        env = mock.patch.dict(os.environ, {}, clear=True)
        env.start()
        self.addCleanup(env.stop)

    def checker(self, rules=(), windows=(), **options) -> sp.SuppressionChecker:
        """A checker for these file entries; ids and reasons are filled in."""
        data = {
            section: [{"id": f"r{n}", "reason": "test", **entry} for n, entry in enumerate(entries, 1)]
            for section, entries in (("rules", rules), ("windows", windows))
        }
        self.file.write_text(json.dumps(data), encoding="utf-8")
        return sp.SuppressionChecker(**{"events_db": self.db, "rules_file": self.file, "time_zone": "UTC", **options})

    def assert_matches(self, rule: dict, yes: list[dict], no: list[dict]) -> None:
        checker = self.checker([rule])
        self.assertEqual(checker.warnings, [])
        for event in yes:
            self.assertTrue(checker.check(event).suppressed, (rule, event))
        for event in no:
            self.assertFalse(checker.check(event).suppressed, (rule, event))

    # -- Fields -----------------------------------------------------------------
    def test_address_and_range(self) -> None:
        self.assert_matches({"src_ip": "192.0.2.7"}, [{"src_ip": "192.0.2.7"}, {"src_ip": "::ffff:192.0.2.7"}],
                            [{"src_ip": "192.0.2.70"}, {"src_ip": ""}, {}, {"dst_ip": "192.0.2.7"}])  # fmt: skip
        self.assert_matches({"src_ip": ["192.0.2.0/28", "2001:db8::/32"]},
                            [{"src_ip": "192.0.2.15"}, {"src_ip": "2001:db8::1"}],
                            [{"src_ip": "192.0.2.16"}, {"src_ip": "2001:db9::1"}, {"src_ip": "junk"}])  # fmt: skip

    def test_mac_port_container_kind_and_key(self) -> None:
        self.assert_matches({"src_mac": "02-00-00-00-00-01"}, [{"src_mac": MAC}], [{"src_mac": "02:00:00:00:00:02"}, {}])
        self.assert_matches({"dst_port": [22, 443]}, [{"dst_port": 443}, {"dst_port": "22"}], [{"dst_port": 80}, {}])
        self.assert_matches({"container": "web"}, [{"container": "web"}, {"container_name": "web"}], [{"container": "web2"}, {}])
        self.assert_matches({"kind": "Recon"}, [{"kind": "recon"}], [{"kind": "firewall"}, {}])
        self.assert_matches({"event_key": "DEMO_SCAN"}, [{"event_key": "DEMO_SCAN"}], [{"event_key": "DEMO_SCAN_2"}, {}])

    def test_every_field_has_to_match(self) -> None:
        self.assert_matches({"src_ip": "192.0.2.0/24", "dst_port": 22}, [{"src_ip": "192.0.2.7", "dst_port": 22}],
                            [{"src_ip": "192.0.2.7", "dst_port": 23}, {"src_ip": "198.51.100.7", "dst_port": 22}])  # fmt: skip

    # -- Results ----------------------------------------------------------------
    def test_result_always_has_a_reason(self) -> None:
        checker = self.checker([{"id": "printer", "reason": "known\nprinter", "dst_port": 9100}])
        hit, miss = checker.check({"dst_port": 9100}), checker.check({"dst_port": 1})
        self.assertEqual(hit, sp.SuppressionResult(True, "suppression:printer", "suppression:printer (known printer)"))
        self.assertEqual(miss, sp.SuppressionResult(False, None, sp.NO_MATCH))
        self.assertTrue(hit)
        self.assertFalse(miss, "a result must work in a plain `if`")

    def test_safety_override(self) -> None:
        checker = self.checker(windows=[{"src_ip": SCANNER, "schedule": "00:00-23:59"}])
        event = {"src_ip": SCANNER, "ts_ms": at("2026-01-04T02:00"), "risk_code": 4}
        self.assertTrue(checker.check(event))
        result = checker.check(event, allow_suppress=False)
        self.assertFalse(result.suppressed)
        self.assertEqual(result.rule_id, "window:r1")
        self.assertIn("protected; matched window:r1 (test)", result.reason)

    # -- Time -------------------------------------------------------------------
    def test_expired_rules_are_ignored(self) -> None:
        for expires in ("2026-01-04T12:00:00Z", "2026-01-04T13:00:00+01:00", "2026-01-04T12:00", at("2026-01-04T12:00") // 1000):
            with self.subTest(expires):
                checker = self.checker([{"dst_port": 22, "expires_at": expires}])
                self.assertTrue(checker.check({"dst_port": 22, "ts_ms": at("2026-01-04T11:59")}))
                self.assertFalse(checker.check({"dst_port": 22, "ts_ms": at("2026-01-04T12:00")}))
                self.assertFalse(checker.check({"dst_port": 22}, now=at("2026-01-04T12:00") / 1000))
                self.assertFalse(checker.check({"dst_port": 22}), "the current time is used without ts_ms")

    def check_window(self, window: dict, active: list[str], inactive: list[str], **options) -> None:
        checker = self.checker(windows=[{"src_ip": SCANNER, **window}], **options)
        self.assertEqual(checker.warnings, [])
        for expected, times in ((True, active), (False, inactive)):
            for text in times:
                result = checker.check({"src_ip": SCANNER, "ts_ms": at(text)})
                self.assertEqual(result.suppressed, expected, (window, text))
        self.assertFalse(checker.check({"src_ip": "192.0.2.99", "ts_ms": at(active[0])}), "another device")

    def test_one_time_window(self) -> None:
        self.check_window({"start": "2026-01-04T01:00Z", "end": "2026-01-04T05:00Z"},
                          ["2026-01-04T01:00", "2026-01-04T04:59"], ["2026-01-04T00:59", "2026-01-04T05:00"])  # fmt: skip

    def test_recurring_windows(self) -> None:
        self.check_window({"schedule": "Sun 01:00-Sun 05:00"}, ["2026-01-04T01:00", "2026-01-11T04:59"],
                          ["2026-01-04T00:59", "2026-01-04T05:00", "2026-01-05T02:00"])  # fmt: skip
        self.check_window({"schedule": "Sunday 23:00-Mon 01:00"}, ["2026-01-04T23:30", "2026-01-05T00:30"],
                          ["2026-01-05T01:00", "2026-01-04T00:30"])  # fmt: skip
        self.check_window({"schedule": ["23:30-01:00", "12:00-12:30"]},
                          ["2026-01-06T23:45", "2026-01-07T00:59", "2026-01-08T12:10"],
                          ["2026-01-06T01:00", "2026-01-06T12:30"])  # fmt: skip
        self.check_window({"schedule": "02:00-03:00", "start": "2026-01-05T00:00Z", "end": "2026-01-06T00:00Z"},
                          ["2026-01-05T02:30"], ["2026-01-04T02:30", "2026-01-06T02:30"])  # fmt: skip

    def test_schedules_use_the_configured_time_zone(self) -> None:
        self.check_window({"schedule": "Sun 01:00-Sun 05:00"}, ["2026-01-04T07:30"], ["2026-01-04T02:00"],
                          time_zone="America/Chicago")  # fmt: skip
        self.assertIn("unknown time zone", self.checker(time_zone="Mars/Base").warnings[0])

    def test_shared_scan_window_covers_only_the_scanner(self) -> None:
        env = {"HONKSEC_SCAN_WINDOW": "Sun 01:00-Sun 05:00", "SCANNER_IPS": f"{SCANNER}, 192.0.2.32", "SCANNER_MACS": MAC}
        during, later = at("2026-01-04T02:00"), at("2026-01-04T06:00")
        with mock.patch.dict(os.environ, env):
            checker = self.checker()
        self.assertEqual(checker.check({"src_ip": SCANNER, "ts_ms": during}).reason, "window:scan (vulnerability scan)")
        self.assertTrue(checker.check({"src_mac": MAC, "ts_ms": during}))
        self.assertFalse(checker.check({"src_ip": "192.0.2.99", "ts_ms": during}))
        self.assertFalse(checker.check({"src_ip": SCANNER, "ts_ms": later}))
        with mock.patch.dict(os.environ, {**env, "SCANNER_IPS": "", "SCANNER_MACS": ""}):
            self.assertFalse(self.checker().check({"src_ip": SCANNER, "ts_ms": during}), "no scanner is named")

    # -- Mistakes ---------------------------------------------------------------
    def test_a_rule_with_a_mistake_never_hides_anything(self) -> None:
        window = {"src_ip": SCANNER}
        cases = {
            "rules": [
                {}, {"dst_prt": 22, "src_ip": SCANNER}, {"src_ip": "192.0.2.1/24"}, {"src_ip": ""}, {"src_ip": []},
                {"src_ip": 3221225985}, {"src_mac": "02:00"}, {"dst_port": 0}, {"dst_port": "22"}, {"dst_port": True},
                {"container": ""}, {"dst_port": 22, "expires_at": "soon"}, {"dst_port": 22, "expires_at": None},
                {"dst_port": 22, "expires_at": at("2026-01-04T12:00")}, {"dst_port": 22, "id": "a b"},
                {"dst_port": 22, "reason": " "}, {"dst_port": 22, "schedule": "01:00-02:00"},
            ],
            "windows": [
                window, {"schedule": "01:00-02:00"}, {**window, "start": "2026-01-04T01:00Z"},
                {**window, "start": "2026-01-04T02:00Z", "end": "2026-01-04T01:00Z"},
                {**window, "schedule": "Sun 01:00"}, {**window, "schedule": "Xyz 01:00-Sun 02:00"},
                {**window, "schedule": "25:00-26:00"}, {**window, "schedule": "01:00-01:00"}, {**window, "schedule": 5},
            ],
        }  # fmt: skip
        event = {"src_ip": SCANNER, "src_mac": MAC, "dst_port": 22, "ts_ms": at("2026-01-04T01:30")}
        for section, entries in cases.items():
            for entry in entries:
                with self.subTest(section=section, entry=entry):
                    good = {"id": "good", "src_ip": "192.0.2.99", "dst_port": 1}
                    if section == "windows":
                        good["schedule"] = "00:00-23:59"
                    checker = self.checker(**{section: [entry, good]})
                    self.assertFalse(checker.check(event))
                    self.assertEqual(len(checker.warnings), 1, checker.warnings)
                    self.assertTrue(checker.check({**event, "src_ip": "192.0.2.99", "dst_port": 1}), "others still work")

    def test_broken_sources(self) -> None:
        self.db.write_bytes(b"not a database " * 100)
        for text in ("{broken", "[]", '{"rules": 5}', '{"rulez": []}'):
            with self.subTest(text):
                self.file.write_text(text, encoding="utf-8")
                checker = sp.SuppressionChecker(events_db=self.db, rules_file=self.file)
                self.assertFalse(checker.check({"src_ip": SCANNER}))
                self.assertEqual(len(checker.warnings), 2, checker.warnings)

    def test_nothing_configured(self) -> None:
        checker = sp.SuppressionChecker(events_db=self.db, rules_file=self.file)
        self.assertEqual(checker.check({"src_ip": SCANNER}).reason, sp.NO_MATCH)
        self.assertEqual(checker.warnings, [])

    # -- GooseWatch rules ---------------------------------------------------------
    def test_goosewatch_rules_match_like_goosewatch(self) -> None:
        """Every rule and event below gets the same verdict and reason from both."""
        spec = importlib.util.spec_from_file_location("goosewatch_web", ROOT / "goosewatch" / "web" / "goosewatch-web.py")
        web = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(web)
        with contextlib.closing(sqlite3.connect(self.db)) as conn, conn:
            conn.executescript((ROOT / "flightschool" / "schema.sql").read_text(encoding="utf-8"))
            web.ensure_commander_schema(conn)
        handler = web.HoneypotWebHandler.__new__(web.HoneypotWebHandler)
        handler.client_address = ("127.0.0.1", 0)
        replies = []
        handler.send_json = lambda payload, status=200: replies.append(payload)

        blank = {"src_mac": "", "src_ip": "", "kind": "", "dst_port": None, "policy_name": "", "note": ""}
        rules = [
            {"src_ip": "192.0.2.7", "note": "lab box"}, {"src_ip": "192.0.2.0/24"}, {"src_mac": MAC.upper()},
            {"kind": "Trap"}, {"dst_port": 22}, {"dst_port": 0}, {"policy_name": "DEMO"}, {"policy_name": "demo_probe"},
            {"src_ip": "192.0.2.7", "dst_port": 22},
        ]  # fmt: skip
        events = [
            {"src_ip": ip, "src_mac": mac, "kind": kind, "dst_port": port, "event_key": key}
            for ip, mac, kind, port, key in itertools.product(
                ("192.0.2.7", "192.0.2.8"), (MAC, ""), ("trap", "recon"), (22, 0), ("DEMO", "DEMO_PROBE")
            )
        ]
        for number, event in enumerate(events):
            event["id"] = f"e{number}"
        suppressed = 0
        with mock.patch.object(web, "DB_PATH", str(self.db)):
            for rule in rules:
                with contextlib.closing(sqlite3.connect(self.db)) as conn, conn:
                    conn.execute("DELETE FROM suppression_rules")
                    row = {**blank, **rule, "created_at": 0}
                    conn.execute(
                        f"INSERT INTO suppression_rules ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})",
                        tuple(row.values()),
                    )
                handler.handle_ingest({"tool_id": "goosetrap", "events": events})
                self.assertEqual(replies[-1].get("ingested"), len(events), replies[-1])
                with contextlib.closing(sqlite3.connect(self.db)) as conn:
                    stored = {row[0]: row[1:] for row in conn.execute("SELECT event_id, known_noise, noise_reason FROM events")}
                checker = sp.SuppressionChecker(events_db=self.db, rules_file=self.file)
                for event in events:
                    result = checker.check(event)
                    self.assertEqual((int(result.suppressed), result.reason if result else ""), stored[event["id"]], (rule, event))
                    suppressed += result.suppressed
        self.assertGreater(suppressed, 0)


if __name__ == "__main__":
    unittest.main()
