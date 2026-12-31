#!/usr/bin/env python3
"""
===============================================================================
File: test_suppression_matching.py
Project: HonkSec / GooseWatch tests
Purpose:
  Regression tests for consistent suppression-rule matching.

  POST /api/ingest (and honksec_common.suppressions, which copies it) suppresses
  a plugin event only when the rule's policy_name equals the event key exactly,
  with the same case. The dashboard's rule_matches_event() used to accept a
  case-insensitive substring instead, so:
    - the event detail view could say a rule "covers this event" when ingest
      had not suppressed it, and
    - deleting one rule could keep its events hidden under another rule whose
      policy_name was only a partial, differently-cased match.
  These tests pin rule_matches_event() to the ingest rule, and record the
  collector's current substring behavior so a later change to it is deliberate.

  Offline: a temporary database, a stand-in for ssh, and invented data that
  uses RFC 5737 documentation addresses only.

Usage:
  python3 goosewatch/tests/test_suppression_matching.py
===============================================================================
"""
from __future__ import annotations

import contextlib
import importlib.util
import sqlite3
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


def load(name: str, path: Path):
    """Import a module from a file path (the dashboard and collector are scripts)."""
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gw = load("goosewatch_web", ROOT / "goosewatch" / "web" / "goosewatch-web.py")
collector = load("goosewatch_collector", ROOT / "goosewatch" / "collector" / "goosewatch-collector.py")

HOST = "192.0.2.7"


def fake_ssh(cmd, input="", **kwargs):
    """Stand in for the ssh call to honeypot-audit: noise scores INFO, anything else HIGH."""
    out = []
    for line in input.splitlines():
        cols = line.split("\t")
        out.append("\t".join([cols[0], "0", "INFO", "0", "none", "0"] if cols[9] == "1"
                             else [cols[0], "3", "HIGH", "1", "rescored", "1"]))
    return subprocess.CompletedProcess(cmd, 0, "\n".join(out), "")


class DashboardAgreesWithIngest(unittest.TestCase):
    def setUp(self) -> None:
        """Start each test with an empty database and a working ssh stand-in."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = str(Path(tmp.name) / "events.db")
        conn = sqlite3.connect(self.db)
        conn.executescript((ROOT / "flightschool" / "schema.sql").read_text(encoding="utf-8"))
        gw.ensure_commander_schema(conn)
        conn.commit()
        conn.close()
        for patcher in (mock.patch.object(gw, "DB_PATH", self.db),
                        mock.patch.object(gw.subprocess, "run", side_effect=fake_ssh)):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.handler = gw.HoneypotWebHandler.__new__(gw.HoneypotWebHandler)
        self.handler.client_address = ("127.0.0.1", 0)
        self.replies: list[dict] = []
        self.handler.send_json = lambda payload, status=200: self.replies.append(payload)

    def sql(self, query: str, *args) -> list[tuple]:
        """Run one statement on the test database."""
        conn = sqlite3.connect(self.db)
        try:
            with conn:
                return conn.execute(query, args).fetchall()
        finally:
            conn.close()

    def ingest(self, event_id: str, event_key: str) -> None:
        """Send one plugin event through /api/ingest."""
        self.handler.handle_ingest({"tool_id": "goosetrap", "events": [{
            "id": event_id, "ts_ms": int(time.time() * 1000), "kind": "trap", "event_key": event_key,
            "title": "probe", "src_ip": HOST, "risk_code": 4, "risk_label": "CRITICAL", "actionable": 1}]})
        self.assertEqual(self.replies[-1].get("ingested"), 1, self.replies[-1])

    def add_rule(self, policy_name: str, **fields) -> int:
        """Insert a rule directly, so the test does not depend on how create applies it."""
        row = {"created_at": 0, "src_mac": "", "src_ip": "", "kind": "", "dst_port": None,
               "policy_name": policy_name, "note": "", **fields}
        conn = sqlite3.connect(self.db)
        try:
            with conn:
                cur = conn.execute(
                    f"INSERT INTO suppression_rules ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})",
                    tuple(row.values()))
                return int(cur.lastrowid)
        finally:
            conn.close()

    def noise(self, event_id: str) -> tuple[int, str]:
        """Return (known_noise, noise_reason) for one stored event."""
        return self.sql("SELECT known_noise, noise_reason FROM events WHERE event_id = ?", event_id)[0]

    def covers(self, event_id: str) -> dict[int, bool]:
        """Return {rule id: matches_event} from the event detail view."""
        self.handler.handle_event_detail({"id": [event_id]})
        return {r["id"]: r["matches_event"] for r in self.replies[-1]["source"]["rules"]}

    def test_rule_matches_event_uses_the_ingest_rule(self) -> None:
        base = {"src_mac": "", "src_ip": "", "kind": "", "dst_port": None, "policy_name": ""}
        ev = {"source_tool": "goosetrap", "src_mac": "", "src_ip": HOST, "kind": "trap", "dst_port": 8443,
              "policy_name": "probe_seen"}
        cases = {
            "probe_seen": True,      # exact
            "PROBE_SEEN": False,     # different case: ingest does not match
            "probe": False,          # substring: ingest does not match
            "probe_seen_extra": False,
            "": True,                # empty policy matches anything
        }
        for policy, expected in cases.items():
            with self.subTest(policy=policy):
                self.assertEqual(gw.rule_matches_event({**base, "policy_name": policy}, ev), expected)

    def test_other_fields_still_match_as_before(self) -> None:
        ev = {"source_tool": "goosetrap", "src_mac": "02:00:00:00:00:AA", "src_ip": HOST, "kind": "Trap", "dst_port": 22, "policy_name": "p"}
        rule = {"src_mac": "02:00:00:00:00:aa", "src_ip": HOST, "kind": "trap",
                "dst_port": 22, "policy_name": "p"}
        self.assertTrue(gw.rule_matches_event(rule, ev))
        self.assertFalse(gw.rule_matches_event({**rule, "dst_port": 23}, ev))
        self.assertFalse(gw.rule_matches_event({**rule, "src_ip": "192.0.2.8"}, ev))

    def test_event_detail_agrees_with_ingest(self) -> None:
        partial = self.add_rule("probe", src_ip=HOST)
        upper = self.add_rule("PROBE_SEEN", src_ip=HOST)
        exact = self.add_rule("probe_seen", src_ip=HOST)
        self.ingest("later", "probe_seen")
        # Ingest saw all three rules and suppressed only on the exact one.
        self.assertEqual(self.noise("later"), (1, f"rule:{exact}"))
        covers = self.covers("later")
        self.assertEqual(covers.get(partial, False), False)
        self.assertEqual(covers.get(upper, False), False)
        self.assertEqual(covers.get(exact), True)

    def test_delete_does_not_hand_events_to_a_partial_rule(self) -> None:
        self.ingest("e", "probe_seen")
        broad = self.add_rule("", src_ip=HOST)
        self.sql("UPDATE events SET known_noise = 1, noise_reason = ? WHERE event_id = 'e'", f"rule:{broad}")
        self.add_rule("PROBE", src_ip=HOST)  # partial and different case: ingest would not match
        self.handler.handle_delete_suppression(broad)
        self.assertEqual(self.noise("e"), (0, ""))

    def test_delete_keeps_events_hidden_under_an_exact_rule(self) -> None:
        self.ingest("e", "probe_seen")
        broad = self.add_rule("", src_ip=HOST)
        self.sql("UPDATE events SET known_noise = 1, noise_reason = ? WHERE event_id = 'e'", f"rule:{broad}")
        exact = self.add_rule("probe_seen", src_ip=HOST)
        self.handler.handle_delete_suppression(broad)
        self.assertEqual(self.noise("e"), (1, f"rule:{exact}"))


    def test_collector_events_keep_substring_matching(self) -> None:
        # GooseWatch's own events are matched by the collector with a substring,
        # so the dashboard keeps that rule for them (for example a flow whose
        # policy_name lists several policies joined with ", ").
        base = {"src_mac": "", "src_ip": "", "kind": "", "dst_port": None}
        ev = {"source_tool": "unifi", "src_mac": "", "src_ip": HOST, "kind": "flow", "dst_port": 443,
              "policy_name": "Block IoT, LAN to WAN"}
        self.assertTrue(gw.rule_matches_event({**base, "policy_name": "block iot"}, ev))
        self.assertFalse(gw.rule_matches_event({**base, "policy_name": "Guest"}, ev))


class CollectorSubstringIsUnchanged(unittest.TestCase):
    """The collector keeps substring matching on policy names (documented in matches_suppression)."""

    def test_joined_policy_names_still_match_one_policy(self) -> None:
        rules = [{"id": 1, "src_mac": "", "src_ip": "", "kind": "", "dst_port": None,
                  "policy_name": "Block IoT", "note": ""}]
        ev = {"src_mac": "", "src_ip": HOST, "kind": "flow", "dst_port": 443,
              "policy_name": "Block IoT, LAN to WAN"}
        self.assertEqual(collector.matches_suppression(ev, rules), "rule:1")


if __name__ == "__main__":
    unittest.main()
