#!/usr/bin/env python3
"""
===============================================================================
File: test_event_triage.py
Project: HonkSec / GooseWatch web tests
Purpose:
  The event stream's triage controls:
    - GET /api/events?only=... (one-click filters), alone and combined;
    - GET /api/telemetry (24h/7d counts, trend, busiest sources and ports, last poll),
      also on an empty database;
    - the lateral-port list matches the verified Rattle core;
    - every filter button in the page is one the API knows.
  Offline: a temporary database and invented data that uses RFC 5737
  documentation addresses only.

Usage:
  python3 goosewatch/tests/test_event_triage.py
===============================================================================
"""
from __future__ import annotations

import importlib.util
import re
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
HOUR = 3600 * 1000


class EventTriage(unittest.TestCase):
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

    def add(self, event_id: str, age_h: float = 1, **extra) -> None:
        """Store one event of the given age."""
        row = {"event_id": event_id, "ts_ms": int(time.time() * 1000 - age_h * HOUR), "kind": "flow",
               "source_api": "t", "source_tool": "unifi", "src_ip": "192.0.2.7", "risk_code": 1, "risk_label": "LOW",
               "flags_mask": 0, "flags_csv": "none", "actionable": 0, "raw_json": "{}", "ingested_at": 0, **extra}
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

    def only(self, chips: str, **query) -> set[str]:
        reply = self.call("handle_events", only=chips, **query)
        ids = {e["event_id"] for e in reply["events"]}
        self.assertEqual(reply["total"], len(ids))
        return ids

    def test_each_filter(self) -> None:
        self.add("plain")
        self.add("act", actionable=1, risk_code=3)
        self.add("act-noise", actionable=1, risk_code=4, known_noise=1)
        self.add("hp", kind="honeypot")
        self.add("cross", src_vlan=10, dst_vlan=20)
        self.add("same-vlan", src_vlan=10, dst_vlan=10)
        self.add("vlan-unknown", src_vlan=10, dst_vlan=0)
        self.add("ssh", dst_port=22)
        self.add("https", dst_port=443)
        self.add("unk", unknown_device=1)
        self.add("wan", wan_inbound=1)
        self.add("sweep", port_sweep=1)
        # Plugins keep their own scorer's bits in flags_mask, so the mask must not decide.
        self.add("plugin", source_tool="gooseeye", kind="recon", flags_mask=255)
        for chip, want in {"actionable": {"act"}, "honeypot": {"hp"}, "cross_vlan": {"cross"},
                           "lateral_port": {"ssh"}, "unknown_device": {"unk"}, "wan_inbound": {"wan"},
                           "port_sweep": {"sweep"}, "suppressed": {"act-noise"}}.items():
            self.assertEqual(self.only(chip), want, chip)
        self.assertEqual(self.only("actionable", hide_noise=0), {"act"})

    def test_filters_combine_and_unknown_names_are_ignored(self) -> None:
        self.add("both", wan_inbound=1, port_sweep=1)
        self.add("one", wan_inbound=1)
        self.assertEqual(self.only("wan_inbound,port_sweep"), {"both"})
        self.assertEqual(self.only("wan_inbound,nonsense"), {"both", "one"})
        self.assertEqual(self.only(""), {"both", "one"})
        self.assertEqual(self.only("wan_inbound", source_tool="gooseeye"), set())

    def test_telemetry_on_an_empty_database(self) -> None:
        d = self.call("handle_telemetry")
        self.assertEqual((d["total_7d"], d["actionable_7d"], d["top_sources"], d["top_ports"]), (0, 0, [], []))
        self.assertEqual((d["last_poll_ms"], d["poll_stale"]), (0, True))
        self.assertEqual(d["actionable_trend"], [0] * 28)

    def test_telemetry_counts(self) -> None:
        self.add("now", 1, dst_port=22, src_name="demo-host", actionable=1)
        self.add("now2", 2, dst_port=22, src_name="demo-host")
        self.add("noise", 2, dst_port=53, src_ip="192.0.2.8", known_noise=1, actionable=1)
        self.add("week", 100, dst_port=80, src_ip="192.0.2.9", actionable=1)
        self.add("old", 24 * 8, actionable=1)
        self.add("plugin", 1, source_tool="gooseeye", src_ip="", src_mac="02:00:00:00:00:01", dst_port=99999)
        with self.conn:
            self.conn.execute("INSERT INTO sync_state VALUES ('last_sync_epoch', ?)", (str(int(time.time()) - 60),))
        d = self.call("handle_telemetry")
        self.assertEqual((d["total_24h"], d["actionable_24h"], d["total_7d"], d["actionable_7d"]), (4, 1, 5, 2))
        self.assertEqual(d["actionable_trend"][-1], 1)
        self.assertEqual(d["top_sources"], [{"label": "demo-host", "search": "192.0.2.7", "hits": 2},
                                            {"label": "02:00:00:00:00:01", "search": "02:00:00:00:00:01", "hits": 1}])
        self.assertEqual(d["top_ports"][0], {"dst_port": 22, "service": "SSH", "is_lateral": True, "hits": 2})
        self.assertFalse(d["poll_stale"])
        self.assertEqual(self.call("handle_telemetry", source_tool="gooseeye")["total_24h"], 1)

    def test_lateral_ports_match_the_verified_core(self) -> None:
        core = (ROOT / "goosewatch" / "rattle" / "core" / "src" / "lib.rt").read_text(encoding="utf-8")
        body = core.split("pub fn classify_port_sensitivity", 1)[1].split("\n}\n", 1)[0]
        self.assertEqual({int(p) for p in re.findall(r"port == (\d+)", body)}, gw.LATERAL_PORTS)

    def test_page_buttons_match_the_api(self) -> None:
        self.assertEqual(set(re.findall(r'data-chip="(\w+)"', gw.INDEX_HTML)), set(gw.EVENT_CHIP_SQL))


if __name__ == "__main__":
    unittest.main()
