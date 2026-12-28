#!/usr/bin/env python3
"""
===============================================================================
File: test_event_explanations.py
Project: HonkSec / GooseWatch web tests
Purpose:
  Plain-English explanations and the event detail drawer:
    - every reason, action, and service code of the scorer has wording;
    - GET /api/events?explain=1 makes one scorer call per page and explains only
      GooseWatch's own events; without explain=1 the reply is unchanged;
    - the 24-hour activity given to the scorer is counted per source and event;
    - GET /api/event returns the source's history and rules;
    - exact source, target, and VLAN filters;
    - the dashboard works without the explanation files;
    - inbound WAN events are keyed by IP for source history and suppression prefill.
  Offline: a temporary database and invented data that uses RFC 5737
  documentation addresses only. Suppression prefill for inbound WAN events
  uses the remote IP, not the gateway MAC.

Usage:
  python3 goosewatch/tests/test_event_explanations.py
===============================================================================
"""
from __future__ import annotations

import importlib.util
import json
import re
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
explain, words = gw.goosewatch_explain, gw.goosewatch_plain_english
HOUR = 3600 * 1000
MAC = "02:00:00:00:00:77"
GATEWAY_MAC = "02:00:00:00:00:01"
WAN_IP = "198.51.100.9"


class EventExplanations(unittest.TestCase):
    def setUp(self) -> None:
        """Start each test with an empty database."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = str(Path(tmp.name) / "events.db")
        self.conn = sqlite3.connect(self.db)
        self.conn.row_factory = sqlite3.Row
        self.addCleanup(self.conn.close)
        self.conn.executescript((ROOT / "flightschool" / "schema.sql").read_text(encoding="utf-8"))
        gw.ensure_commander_schema(self.conn)
        patcher = mock.patch.object(gw, "DB_PATH", self.db)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.now = int(time.time() * 1000)

    def add(self, event_id: str, age_h: float = 1, **extra) -> None:
        """Store one event; the default is an unknown device trying SSH on a honeypot across VLANs."""
        row = {"event_id": event_id, "ts_ms": int(self.now - age_h * HOUR), "kind": "honeypot", "source_api": "t",
               "source_tool": "unifi", "src_ip": "192.0.2.77", "src_mac": MAC, "src_vlan": 20, "unknown_device": 1,
               "dst_ip": "192.0.2.101", "dst_vlan": 1, "dst_port": 22, "protocol": "TCP", "risk_code": 4,
               "risk_label": "CRITICAL", "flags_mask": 1 + 2 + 4 + 16, "flags_csv": "", "actionable": 1,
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

    def test_every_code_has_wording(self) -> None:
        self.assertEqual(set(words.REASON_TEXT), set(explain.REASONS.values()))
        self.assertEqual(set(words.ACTION_TEXT), set(explain.ACTIONS.values()))
        self.assertEqual(set(words.CATEGORY_NOTES), set(explain.SERVICES.values()))
        self.assertLessEqual({tone for _, tone, _ in words.REASON_TEXT.values()}, {"danger", "warn", "info", "ok"})

    def test_honeypot_story(self) -> None:
        self.add("a")
        x = self.call("handle_event_detail", id="a")["event"]["explain"]
        self.assertEqual(x["summary"], "Unknown device 192.0.2.77 on VLAN 20 tried SSH (22/tcp) on the honeypot 192.0.2.101 on VLAN 1.")
        self.assertEqual(x["reasons"][0]["code"], "honeypot_touch")
        self.assertEqual((x["service"]["category"], x["action"]["code"]), ("remote_admin", "urgent_containment"))
        self.assertIn("take it off the network", " ".join(x["action"]["steps"]))

    def test_internet_source_is_not_told_to_isolate_a_device(self) -> None:
        self.add("w", src_ip="198.51.100.9", src_mac="", src_vlan=0, unknown_device=0, wan_inbound=1,
                 port_sweep=1, flags_mask=1 + 4 + 8 + 32)
        x = self.call("handle_event_detail", id="w")["event"]["explain"]
        self.assertEqual(x["action"]["code"], "urgent_containment")
        self.assertTrue(x["summary"].startswith("Internet address 198.51.100.9 tried SSH"))
        self.assertNotIn("off the network", " ".join(x["action"]["steps"]))

    def test_disagreeing_risk_and_flags_are_not_explained_away(self) -> None:
        self.add("odd", kind="flow", risk_code=4, flags_mask=0)
        x = self.call("handle_event_detail", id="odd")["event"]["explain"]
        self.assertFalse(x["consistent"])
        self.assertEqual(x["reasons"][0]["code"], "unexplained_verdict")

    def test_page_uses_one_scorer_call_for_its_own_events_only(self) -> None:
        for i in range(5):
            self.add(f"u{i}", i + 1)
        self.add("plugin", source_tool="gooseeye", kind="recon", title="Demo")
        with mock.patch.object(explain, "explain_events", wraps=explain.explain_events) as scorer:
            reply = self.call("handle_events", explain=1)
        self.assertEqual(scorer.call_count, 1)
        got = {e["event_id"]: e["explain"] for e in reply["events"]}
        self.assertIsNone(got.pop("plugin"))
        self.assertTrue(all(got.values()))
        self.assertIn(reply["explain_engine"], ("rattle", "python"))

    def test_events_reply_is_unchanged_without_explain(self) -> None:
        self.add("a")
        reply = self.call("handle_events")
        self.assertEqual(set(reply), {"total", "folded_count", "events"})
        self.assertNotIn("explain", reply["events"][0])

    def test_activity_counts_the_24_hours_up_to_each_event(self) -> None:
        for i, (age, port) in enumerate([(1, 22), (2, 23), (20, 22), (30, 80), (200, 443)]):
            self.add(f"e{i}", age, dst_port=port)
        self.add("noise", 3, dst_port=53, known_noise=1)
        self.add("other", 1.5, src_mac="02:00:00:00:00:01", src_ip="192.0.2.8", dst_port=9)
        events = [dict(r) for r in self.conn.execute("SELECT * FROM events")]
        got = gw.source_activity(self.conn, events)
        # e0: e0, e1, noise, e2. e1: e1, noise, e2. e2: e2, e3. e3 and e4 stand alone.
        self.assertEqual(got, {"e0": (4, 3), "e1": (3, 3), "noise": (2, 2), "e2": (2, 2),
                               "e3": (1, 1), "e4": (1, 1), "other": (1, 1)})

    def test_event_detail_source_and_rules(self) -> None:
        self.add("now", 1)
        self.add("mid", 100, dst_port=80)
        self.add("old", 24 * 20, dst_port=80)
        with self.conn:
            self.conn.executemany("INSERT INTO suppression_rules (created_at, src_mac, dst_port, kind) VALUES (0, ?, ?, ?)",
                                  [(MAC, 22, ""), (MAC, 9, ""), ("", None, "flow"), ("", None, "honeypot")])
        src = self.call("handle_event_detail", id="now")["source"]
        self.assertEqual((src["hits_24h"], src["hits_7d"], src["hits_total"]), (1, 2, 3))
        self.assertEqual((src["first_seen_ms"], src["last_seen_ms"]), (self.now - 480 * HOUR, self.now - HOUR))
        self.assertEqual([p["dst_port"] for p in src["top_ports"]], [80, 22])
        self.assertEqual([(r["id"], r["matches_event"]) for r in src["rules"]], [(1, True), (2, False), (4, True)])

    def test_event_detail_edge_cases(self) -> None:
        self.assertEqual(self.call("handle_event_detail", id="missing"), {"error": "no such event"})
        self.add("ctr", source_tool="goosesentinel", src_ip="", src_mac="", src_device="container:demo")
        d = self.call("handle_event_detail", id="ctr")
        self.assertIsNone(d["source"])
        self.assertIsNone(d["event"]["explain"])

    def test_exact_filters(self) -> None:
        self.add("a", src_ip="192.0.2.5", src_mac="", dst_ip="192.0.2.101")
        self.add("b", src_ip="192.0.2.52", dst_ip="192.0.2.10", dst_vlan=30)
        def ids(**q):
            return {e["event_id"] for e in self.call("handle_events", **q)["events"]}
        self.assertEqual(ids(src="192.0.2.5"), {"a"})
        self.assertEqual(ids(src=MAC.upper()), {"b"})
        self.assertEqual(ids(dst="192.0.2.10"), {"b"})
        self.assertEqual(ids(vlan=20, dst_vlan=30), {"b"})

    def test_works_without_the_explanation_files(self) -> None:
        self.add("a")
        with mock.patch.object(gw, "goosewatch_explain", None):
            self.assertIsNone(self.call("handle_events", explain=1)["events"][0]["explain"])
            self.assertIsNone(self.call("handle_event_detail", id="a")["event"]["explain"])
            self.assertEqual(self.call("handle_telemetry")["engine"]["engine"], "off")

    def test_source_key_uses_ip_for_inbound_wan(self) -> None:
        """Inbound WAN sources go by IP; LAN sources keep the MAC when one was recorded."""
        self.assertEqual(gw.event_source_key({
            "src_mac": GATEWAY_MAC, "src_ip": WAN_IP, "wan_inbound": 1,
        }), ("src_ip", WAN_IP))
        self.assertEqual(gw.event_source_key({
            "src_mac": MAC, "src_ip": "192.0.2.77", "wan_inbound": 0,
        }), ("src_mac", MAC))
        self.assertEqual(gw.event_source_key({
            "src_mac": GATEWAY_MAC, "src_ip": "", "wan_inbound": 1,
        }), ("src_mac", GATEWAY_MAC))
        self.assertEqual(gw.event_source_key({
            "src_mac": "", "src_ip": "192.0.2.77", "wan_inbound": 0,
        }), ("src_ip", "192.0.2.77"))

    def test_wan_event_detail_source_is_the_remote_ip(self) -> None:
        self.add("wan", src_ip=WAN_IP, src_mac=GATEWAY_MAC, src_vlan=0, unknown_device=0, wan_inbound=1)
        self.add("lan")
        wan = self.call("handle_event_detail", id="wan")
        lan = self.call("handle_event_detail", id="lan")
        self.assertEqual(wan["source"]["key"], WAN_IP)
        self.assertEqual(lan["source"]["key"], MAC)

    def test_suppression_prefill_uses_ip_for_inbound_wan(self) -> None:
        """The drawer form must prefill src_ip for inbound WAN events and src_mac for LAN events."""
        wan_html = suppression_form_html({
            "src_mac": GATEWAY_MAC, "src_ip": WAN_IP, "wan_inbound": 1,
            "kind": "honeypot", "dst_port": 22, "policy_name": "",
        })
        lan_html = suppression_form_html({
            "src_mac": MAC, "src_ip": "192.0.2.77", "wan_inbound": 0,
            "kind": "honeypot", "dst_port": 22, "policy_name": "",
        })
        mac_only_html = suppression_form_html({
            "src_mac": GATEWAY_MAC, "src_ip": "", "wan_inbound": 1,
            "kind": "flow", "dst_port": 23, "policy_name": "",
        })
        self.assertIn('name="src_ip"', wan_html)
        self.assertIn(WAN_IP, wan_html)
        self.assertNotIn('name="src_mac"', wan_html)
        self.assertNotIn(GATEWAY_MAC, wan_html)
        self.assertIn('name="src_mac"', lan_html)
        self.assertIn(MAC, lan_html)
        self.assertNotIn('name="src_ip"', lan_html)
        self.assertIn('name="src_mac"', mac_only_html)
        self.assertIn(GATEWAY_MAC, mac_only_html)


def dashboard_js_function(name: str) -> str:
    """Return one named function from the dashboard's inline JavaScript."""
    match = re.search(rf"function {name}\(.*?\n\}}", gw.INDEX_HTML, re.S)
    if not match:
        raise AssertionError(f"dashboard is missing function {name}")
    return match.group(0)


def suppression_form_html(event: dict) -> str:
    """Render the drawer's suppression form for one event, using the dashboard JavaScript."""
    script = "\n".join([
        "function esc(s) { return String(s == null ? '' : s); }",
        "function saveRule() {}",
        dashboard_js_function("eventSourceKey"),
        dashboard_js_function("showRuleForm"),
        "const form = { addEventListener() {}, elements: { note: { focus() {} } } };",
        "const slot = { _html: '', get firstChild() { return this._html ? form : null; },",
        "  set innerHTML(v) { this._html = v; }, get innerHTML() { return this._html; } };",
        "const document = { getElementById() { return slot; } };",
        f"let drawerEvent = {json.dumps(event)};",
        "showRuleForm();",
        "process.stdout.write(slot.innerHTML);",
    ])
    result = subprocess.run(["node", "-e", script], check=True, capture_output=True, text=True)
    return result.stdout


if __name__ == "__main__":
    unittest.main()
