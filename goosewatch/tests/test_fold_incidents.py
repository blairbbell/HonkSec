#!/usr/bin/env python3
"""
===============================================================================
File: test_fold_incidents.py
Project: HonkSec / GooseWatch web tests
Purpose:
  "Fold alerts covered by GooseChain incidents" (GET /api/events?rollup=1):
    - alerts an incident lists are folded, and the counts and pages match;
    - an alert stays visible when its incident is filtered out, is known noise,
      or is less severe than the alert;
    - the dashboard sends the checkbox to the API.
  Offline: a temporary database and invented data that uses RFC 5737
  documentation addresses only.

Usage:
  python3 goosewatch/tests/test_fold_incidents.py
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


class FoldIncidents(unittest.TestCase):
    def setUp(self) -> None:
        """Start each test with an empty database."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = str(Path(tmp.name) / "events.db")
        conn = sqlite3.connect(self.db)
        conn.executescript((ROOT / "flightschool" / "schema.sql").read_text(encoding="utf-8"))
        gw.ensure_commander_schema(conn)
        conn.commit()
        conn.close()
        patcher = mock.patch.object(gw, "DB_PATH", self.db)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.age = 0
        # One fixed "now" for the whole test, so each event is exactly one second
        # older than the one before even when inserts are slow. Reading the wall
        # clock per insert made the expected newest-first order flaky.
        self.base_ms = int(time.time() * 1000)

    def add(self, event_id: str, tool: str = "gooseeye", risk: int = 3, raw: str = "{}", **extra) -> None:
        """Store one event; each is a second older than the one before."""
        self.age += 1000
        row = {"event_id": event_id, "ts_ms": self.base_ms - self.age, "kind": "recon", "source_api": "t",
               "source_tool": tool, "title": event_id, "src_ip": "192.0.2.7", "risk_code": risk, "risk_label": "X",
               "flags_mask": 0, "flags_csv": "", "actionable": 1, "known_noise": 0, "raw_json": raw,
               "ingested_at": 0, **extra}
        conn = sqlite3.connect(self.db)
        try:
            with conn:
                conn.execute(f"INSERT INTO events ({','.join(row)}) VALUES ({','.join('?' * len(row))})",
                             list(row.values()))
                conn.execute("INSERT INTO events_fts (event_id, src_ip) VALUES (?, ?)", (event_id, row["src_ip"]))
        finally:
            conn.close()

    def incident(self, event_id: str, covers: list[str], risk: int = 4, **extra) -> None:
        """Store one GooseChain incident that lists the given alerts."""
        self.add(event_id, "goosechain", risk, json.dumps({"source_event_ids": covers}), kind="chain", **extra)

    def get(self, **query) -> tuple[list[str], int, int]:
        """Call /api/events and return (event ids, total, folded_count)."""
        handler = gw.HoneypotWebHandler.__new__(gw.HoneypotWebHandler)
        replies: list[dict] = []
        handler.send_json = lambda payload, status=200: replies.append(payload)
        handler.handle_events({k: [str(v)] for k, v in query.items()})
        reply = replies[-1]
        return [e["event_id"] for e in reply["events"]], reply["total"], reply["folded_count"]

    def test_folds_only_when_asked(self) -> None:
        self.incident("inc", ["a", "b", "inc2"])
        self.incident("inc2", [])
        for eid in ("a", "b", "c"):
            self.add(eid)
        self.assertEqual(self.get(), (["inc", "inc2", "a", "b", "c"], 5, 0))
        self.assertEqual(self.get(rollup=1), (["inc", "inc2", "c"], 3, 2))

    def test_pages_and_counts_agree(self) -> None:
        self.incident("inc", ["n0", "n1", "n4"])
        for i in range(6):
            self.add(f"n{i}")
        pages = [self.get(rollup=1, limit=2, offset=o) for o in (0, 2)]
        self.assertEqual(pages, [(["inc", "n2"], 4, 3), (["n3", "n5"], 4, 3)])

    def test_alert_stays_when_its_incident_is_filtered_out(self) -> None:
        self.incident("inc", ["a"])
        self.add("a")
        for query in ({"risk": 3}, {"kind": "recon"}, {"source_tool": "gooseeye"}):
            self.assertEqual(self.get(rollup=1, **query), (["a"], 1, 0), query)

    def test_alert_stays_when_its_incident_is_noise_or_less_severe(self) -> None:
        self.incident("noisy", ["a"], known_noise=1)
        self.incident("medium", ["b", "c"], risk=2)
        self.add("a")
        self.add("b", risk=4)
        self.add("c", risk=2)
        self.assertEqual(self.get(rollup=1, hide_noise=0), (["noisy", "medium", "a", "b"], 4, 1))

    def test_search_folds_within_the_results(self) -> None:
        self.incident("inc", ["a"])
        self.add("a")
        self.add("b", src_ip="192.0.2.8")
        self.assertEqual(self.get(rollup=1, q="192.0.2.7"), (["inc"], 1, 1))

    def test_unreadable_incident_is_ignored(self) -> None:
        for i, raw in enumerate(("not json", "[]", '{"source_event_ids": 5}')):
            self.add(f"bad{i}", "goosechain", 4, raw)
        self.add("a")
        self.assertEqual(self.get(rollup=1)[1:], (4, 0))

    def test_dashboard_sends_the_checkbox(self) -> None:
        page = (ROOT / "goosewatch" / "web" / "goosewatch-web.py").read_text(encoding="utf-8")
        body = page.split("async function loadEvents(offset) {", 1)[1].split("\n}\n", 1)[0]
        self.assertIn('getElementById("f-rollup").checked', body)
        self.assertIn("streamParams(", body)
        params = page.split("function streamParams(table) {", 1)[1].split("\n}\n", 1)[0]
        self.assertIn('rollup: document.getElementById("f-rollup").checked', params)


if __name__ == "__main__":
    unittest.main()
