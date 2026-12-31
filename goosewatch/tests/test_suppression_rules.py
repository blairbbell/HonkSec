#!/usr/bin/env python3
"""
===============================================================================
File: test_suppression_rules.py
Project: HonkSec / GooseWatch web tests
Purpose:
  Creating and deleting suppression rules (Issue #9):
    - deleting a rule un-hides the plugin events it hid, and only those;
    - events that were noise for another reason stay noise;
    - a failed re-score is a warning, not an error, once the rule is saved;
    - plugin events keep the risk score their plugin gave them.
  Offline: a temporary database, a stand-in for ssh, and invented data that
  uses RFC 5737 documentation addresses only.

Usage:
  python3 goosewatch/tests/test_suppression_rules.py
===============================================================================
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import sqlite3
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("goosewatch_web", ROOT / "goosewatch" / "web" / "goosewatch-web.py")
gw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gw)

HOST = "192.0.2.7"
OTHER_HOST = "192.0.2.8"


def fake_ssh(returncode: int = 0):
    """Stand in for the ssh call to honeypot-audit: noise scores INFO, anything else HIGH."""
    def run(cmd, input="", **kwargs):
        out = []
        for line in input.splitlines():
            cols = line.split("\t")
            out.append("\t".join([cols[0], "0", "INFO", "0", "none", "0"] if cols[9] == "1"
                                 else [cols[0], "3", "HIGH", "1", "rescored", "1"]))
        return subprocess.CompletedProcess(cmd, returncode, "\n".join(out), "stand-in failure" if returncode else "")
    return run


class SuppressionRules(unittest.TestCase):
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
        self.use(mock.patch.object(gw, "DB_PATH", self.db))
        self.use(mock.patch.object(gw.subprocess, "run", side_effect=fake_ssh()))
        # Call the request handlers directly, without a socket.
        self.handler = gw.HoneypotWebHandler.__new__(gw.HoneypotWebHandler)
        self.handler.client_address = ("127.0.0.1", 0)
        self.replies: list[tuple[dict, int]] = []
        self.handler.send_json = lambda payload, status=200: self.replies.append((payload, int(status)))

    def use(self, patcher):
        """Start a patch that is undone after the test."""
        self.addCleanup(patcher.stop)
        return patcher.start()

    def ingest(self, event_id: str, ip: str = HOST, **extra) -> None:
        """Send one plugin event through /api/ingest."""
        self.handler.handle_ingest({"tool_id": "goosetrap", "events": [{
            "id": event_id, "ts_ms": int(time.time() * 1000), "kind": "trap", "event_key": "probe_seen",
            "title": "probe", "src_ip": ip, "risk_code": 4, "risk_label": "CRITICAL", "actionable": 1, **extra}]})
        self.assertEqual(self.replies[-1][0].get("ingested"), 1, self.replies[-1])

    def native(self, event_id: str, ip: str = HOST) -> None:
        """Store one event the way GooseWatch's own collector does (source_tool "unifi")."""
        self.sql("INSERT INTO events (event_id, ts_ms, kind, source_api, source_tool, title, src_ip, risk_code,"
                 " risk_label, flags_mask, flags_csv, actionable, known_noise, raw_json, ingested_at)"
                 " VALUES (?, 1, 'firewall', 't', 'unifi', 't', ?, 2, 'MEDIUM', 0, '', 0, 0, '{}', 0)", event_id, ip)

    def sql(self, query: str, *args) -> list[tuple]:
        """Run one statement on the test database."""
        conn = sqlite3.connect(self.db)
        try:
            with conn:
                return conn.execute(query, args).fetchall()
        finally:
            conn.close()

    def create(self, **body) -> dict:
        """Create a rule and return the reply."""
        self.handler.handle_create_suppression(body)
        payload, status = self.replies[-1]
        self.assertEqual(status, 201, payload)
        return payload

    def delete(self, rule_id: int) -> dict:
        """Delete a rule and return the reply."""
        self.handler.handle_delete_suppression(rule_id)
        payload, status = self.replies[-1]
        self.assertEqual(status, 200, payload)
        return payload

    def noise(self, event_id: str) -> tuple:
        """Return (known_noise, noise_reason) of one event."""
        return self.sql("SELECT known_noise, noise_reason FROM events WHERE event_id = ?", event_id)[0]

    def score(self, event_id: str) -> tuple:
        """Return (risk_code, actionable) of one event."""
        return self.sql("SELECT risk_code, actionable FROM events WHERE event_id = ?", event_id)[0]

    def test_delete_unhides_events_from_before_and_after_the_rule(self) -> None:
        self.ingest("before")
        rule = self.create(src_ip=HOST, note="expected")["id"]
        self.ingest("after")
        for event_id in ("before", "after"):
            self.assertEqual(self.noise(event_id), (1, f"rule:{rule} (expected)"))
        self.delete(rule)
        for event_id in ("before", "after"):
            self.assertEqual(self.noise(event_id), (0, ""))
        self.assertEqual(self.sql("SELECT * FROM suppression_rules"), [])

    def test_rule_without_a_note(self) -> None:
        rule = self.create(src_ip=HOST)["id"]
        self.ingest("e")
        self.assertEqual(self.noise("e"), (1, f"rule:{rule}"))
        self.delete(rule)
        self.assertEqual(self.noise("e"), (0, ""))

    def test_deleting_rule_1_leaves_rule_10_alone(self) -> None:
        self.create(src_ip=HOST, note="one")
        for i in range(8):
            self.create(src_ip=f"198.51.100.{i + 1}")
        self.assertEqual(self.create(src_ip=OTHER_HOST, note="ten")["id"], 10)
        self.ingest("one")
        self.ingest("ten", ip=OTHER_HOST)
        self.delete(1)
        self.assertEqual(self.noise("one"), (0, ""))
        self.assertEqual(self.noise("ten"), (1, "rule:10 (ten)"))

    def test_events_already_noise_keep_their_reason(self) -> None:
        self.ingest("scan", known_noise=1, noise_reason="greenbone-scan")
        rule = self.create(src_ip=HOST)["id"]
        self.assertEqual(self.noise("scan"), (1, "greenbone-scan"))
        self.delete(rule)
        self.assertEqual(self.noise("scan"), (1, "greenbone-scan"))

    def test_event_stays_hidden_while_another_rule_matches(self) -> None:
        self.ingest("e", dst_port=8443)
        first = self.create(src_ip=HOST)["id"]
        # The second rule names the event key exactly, as ingest requires. A partial
        # policy_name ("PROBE") no longer counts; see test_suppression_matching.py.
        second = self.create(kind="trap", dst_port=8443, policy_name="probe_seen", note="also")["id"]
        self.delete(first)
        self.assertEqual(self.noise("e"), (1, f"rule:{second} (also)"))
        self.delete(second)
        self.assertEqual(self.noise("e"), (0, ""))

    def test_old_user_rule_tags_are_cleaned_up(self) -> None:
        # The dashboard fills in the same note for every rule, so two rules often share a tag.
        first = self.create(src_ip=HOST, note="User suppressed via UI")["id"]
        second = self.create(src_ip=OTHER_HOST, note="User suppressed via UI")["id"]
        self.ingest("mine")
        self.ingest("theirs", ip=OTHER_HOST)
        self.sql("UPDATE events SET noise_reason = 'user-rule:User suppressed via UI'")
        self.delete(first)
        self.assertEqual(self.noise("mine"), (0, ""))
        self.assertEqual(self.noise("theirs"), (1, f"rule:{second} (User suppressed via UI)"))

    def test_failed_rescore_is_a_warning(self) -> None:
        failures = {"exit code": fake_ssh(255), "no ssh": FileNotFoundError("ssh"),
                    "timeout": subprocess.TimeoutExpired("ssh", 60)}
        for i, (name, effect) in enumerate(failures.items()):
            with self.subTest(name), contextlib.redirect_stderr(io.StringIO()):
                gw.subprocess.run.side_effect = effect
                self.native(f"n{i}")
                reply = self.create(src_ip=HOST)
                self.assertTrue(reply["warning"])
                self.assertEqual(reply["rescored"], 0)
                self.assertEqual(self.noise(f"n{i}")[0], 1)
                self.assertTrue(self.delete(reply["id"])["warning"])
                self.assertEqual(self.noise(f"n{i}"), (0, ""))
                self.assertEqual(self.score(f"n{i}"), (2, 0))
                self.assertEqual(self.sql("SELECT * FROM suppression_rules"), [])

    def test_only_goosewatch_events_are_rescored(self) -> None:
        self.ingest("plugin")
        self.native("native")
        reply = self.create(src_ip=HOST)
        self.assertEqual((reply["rescored"], reply["warning"]), (1, ""))
        self.assertEqual(self.score("native"), (0, 0))
        self.assertEqual(self.score("plugin"), (4, 1))
        self.assertEqual(self.delete(reply["id"])["rescored"], 1)
        self.assertEqual(self.score("native"), (3, 1))
        self.assertEqual(self.score("plugin"), (4, 1))

    def test_rule_needs_a_match_field(self) -> None:
        self.handler.handle_create_suppression({"note": "matches everything"})
        self.assertEqual(self.replies[-1][1], 400)
        self.assertEqual(self.sql("SELECT * FROM suppression_rules"), [])


if __name__ == "__main__":
    unittest.main()
