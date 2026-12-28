#!/usr/bin/env python3
"""
===============================================================================
File: test_incident_view.py
Project: HonkSec / GooseWatch web tests
Purpose:
  The Incidents view (GET /api/incidents):
    - events are grouped by source, and a quiet gap starts a new incident;
    - opening an incident lists exactly the events it counted, for every kind of source;
    - one scorer call per request, with flags taken from GooseWatch's own events only;
    - filters, "Fold alerts", paging, the event limit, and an empty database;
    - it still groups without the scorer files.
  Offline: a temporary database and invented data that uses RFC 5737
  documentation addresses only.

Usage:
  python3 goosewatch/tests/test_incident_view.py
===============================================================================
"""
from __future__ import annotations

import importlib.util
import json
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("goosewatch_web", ROOT / "goosewatch" / "web" / "goosewatch-web.py")
gw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gw)
explain, words = gw.goosewatch_explain, gw.goosewatch_plain_english
MINUTE = 60 * 1000


class IncidentView(unittest.TestCase):
    def setUp(self) -> None:
        """Start each test with an empty database."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = str(Path(tmp.name) / "events.db")
        self.conn = sqlite3.connect(self.db)
        self.addCleanup(self.conn.close)
        self.conn.executescript((ROOT / "flightschool" / "schema.sql").read_text(encoding="utf-8"))
        gw.ensure_commander_schema(self.conn)
        patcher = mock.patch.object(gw, "DB_PATH", self.db)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.now = int(time.time() * 1000)

    def add(self, event_id: str, age_min: float, **extra) -> None:
        """Store one low-risk event of the given age in minutes."""
        row = {"event_id": event_id, "ts_ms": int(self.now - age_min * MINUTE), "kind": "flow", "source_api": "t",
               "source_tool": "unifi", "title": "Demo", "src_ip": "192.0.2.7", "dst_ip": "192.0.2.1", "dst_port": 80,
               "risk_code": 1, "risk_label": "LOW", "flags_mask": 0, "flags_csv": "none", "actionable": 0,
               "raw_json": "{}", "ingested_at": 0, **extra}
        with self.conn:
            self.conn.execute(f"INSERT INTO events ({','.join(row)}) VALUES ({','.join('?' * len(row))})",
                              list(row.values()))

    def call(self, handler_name: str, **query) -> dict:
        """Call one GET handler and return its JSON reply."""
        handler = gw.HoneypotWebHandler.__new__(gw.HoneypotWebHandler)
        replies: list[dict] = []
        handler.send_json = lambda payload, status=200: replies.append(payload)
        getattr(handler, handler_name)({k: [str(v)] for k, v in query.items()})
        return replies[-1]

    def opened(self, incident: dict, **query) -> set[str]:
        """List an incident's events the way the page does."""
        reply = self.call("handle_events", group=incident["group"], since=incident["first_ms"],
                          until=incident["last_ms"], limit=500, **query)
        self.assertEqual(reply["total"], incident["hits"])
        return {e["event_id"] for e in reply["events"]}

    def test_empty_database(self) -> None:
        d = self.call("handle_incidents")
        self.assertEqual((d["total"], d["incidents"], d["events_covered"]), (0, [], 0))

    def test_a_quiet_gap_starts_a_new_incident(self) -> None:
        for i, age in enumerate((5, 30, 59, 91)):  # gaps of 25, 29, and 32 minutes
            self.add(f"e{i}", age, dst_port=20 + i)
        self.add("other", 6, src_ip="192.0.2.8")
        found = self.call("handle_incidents")["incidents"]
        self.assertEqual([self.opened(i) for i in found], [{"e0", "e1", "e2"}, {"other"}, {"e3"}])
        first = found[0]
        self.assertEqual((first["hits"], first["distinct_ports"], first["port_min"], first["port_max"]), (3, 3, 20, 22))
        self.assertEqual((first["last_ms"] - first["first_ms"]) // MINUTE, 54)

    def test_opening_an_incident_matches_its_count_for_every_source_kind(self) -> None:
        mac = "02:00:00:00:00:01"
        self.add("lan", 1, src_mac=mac)
        self.add("wan1", 2, src_ip="198.51.100.9", src_mac=mac, wan_inbound=1)
        self.add("wan2", 3, src_ip="198.51.100.9", src_mac="", wan_inbound=1)
        self.add("ip-only", 4)
        self.add("container", 5, src_ip="", src_device="container:demo", source_tool="goosesentinel")
        self.add("tool", 6, src_ip="", source_tool="flockwatch")
        found = self.call("handle_incidents")["incidents"]
        self.assertEqual([self.opened(i) for i in found],
                         [{"lan"}, {"wan1", "wan2"}, {"ip-only"}, {"container"}, {"tool"}])
        self.assertEqual(found[3]["source"], "container:demo")

    def test_scorer_gets_one_batch_with_flags_from_own_events_only(self) -> None:
        self.add("a", 1, flags_mask=2 + 4, risk_code=3, dst_port=22)
        self.add("b", 3, source_tool="gooseeye", flags_mask=8 + 16, risk_code=2, dst_ip="192.0.2.2")
        self.add("c", 1, src_ip="192.0.2.8")
        with mock.patch.object(explain, "rollup_groups", wraps=explain.rollup_groups) as scorer:
            d = self.call("handle_incidents")
        self.assertEqual(scorer.call_count, 1)
        self.assertEqual(scorer.call_args.args[0][0], {
            "group_id": "0", "hit_count": 2, "distinct_ports": 2, "distinct_targets": 2, "max_risk_code": 3,
            "any_cross_vlan": 1, "any_lateral_port": 1, "any_unknown_device": 0, "span_minutes": 2, "any_wan_inbound": 0})
        top = d["incidents"][0]
        self.assertEqual((top["pattern"], top["needs_attention"], top["max_risk"]), ("cross_vlan_lateral", True, 3))
        self.assertGreaterEqual(top["priority"], 3)
        self.assertEqual(top["tools"], ["gooseeye", "unifi"])
        self.assertEqual(d["needs_attention"], 1)

    def test_highest_priority_first_then_newest(self) -> None:
        self.add("new-low", 1, src_ip="192.0.2.1", risk_code=0)
        self.add("old-critical", 500, src_ip="192.0.2.2", risk_code=4)
        self.add("newer-critical", 400, src_ip="192.0.2.3", risk_code=4)
        d = self.call("handle_incidents")
        self.assertEqual([i["src_ip"] for i in d["incidents"]], ["192.0.2.3", "192.0.2.2", "192.0.2.1"])
        page = self.call("handle_incidents", limit=1, offset=1)
        self.assertEqual((page["total"], page["incidents"][0]["src_ip"]), (3, "192.0.2.2"))

    def test_filters_and_noise(self) -> None:
        self.add("a", 1, port_sweep=1)
        self.add("b", 2)
        self.add("noise", 3, known_noise=1)
        self.assertEqual(self.call("handle_incidents")["incidents"][0]["hits"], 2)
        swept = self.call("handle_incidents", only="port_sweep")["incidents"][0]
        self.assertEqual(self.opened(swept, only="port_sweep"), {"a"})
        self.assertEqual(self.call("handle_incidents", hide_noise=0)["incidents"][0]["hits"], 3)

    def test_fold_alerts_still_works(self) -> None:
        self.add("chain", 1, source_tool="goosechain", kind="chain", risk_code=4, src_ip="192.0.2.99",
                 raw_json=json.dumps({"source_event_ids": ["a"]}))
        self.add("a", 2)
        self.add("b", 3)
        self.assertEqual([i["hits"] for i in self.call("handle_incidents")["incidents"]], [1, 2])
        folded = self.call("handle_incidents", rollup=1)["incidents"]
        self.assertEqual([self.opened(i, rollup=1) for i in folded], [{"chain"}, {"b"}])

    def test_event_limit_is_reported(self) -> None:
        for i in range(5):
            self.add(f"e{i}", i)
        with mock.patch.object(gw, "INCIDENT_MAX_EVENTS", 3):
            d = self.call("handle_incidents")
        self.assertEqual((d["events_covered"], d["events_matching"], d["incidents"][0]["hits"]), (3, 5, 3))

    def test_every_pattern_has_wording(self) -> None:
        self.assertEqual(set(words.PATTERN_TEXT), set(explain.PATTERNS.values()))

    def test_works_without_the_scorer_files(self) -> None:
        self.add("a", 1, risk_code=3)
        with mock.patch.object(gw, "goosewatch_explain", None):
            d = self.call("handle_incidents")
        self.assertEqual((d["engine"], d["incidents"][0]["priority"], d["incidents"][0]["pattern"]), ("", 3, ""))


if __name__ == "__main__":
    unittest.main()
