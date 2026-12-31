#!/usr/bin/env python3
"""
===============================================================================
File: test_event_context.py
Project: HonkSec / GooseWatch web tests
Purpose:
  What the dashboard says about an event in relation to other tools
  (web/goosewatch_context.py and the page around it):
    - related events: source, target, container, time limits, order, the list
      limit, and no link between events that merely lack an address;
    - repeats and trends: day boundaries, and no query or scorer call per row;
    - GooseChain links in both directions, bursts, and rows of archived briefs;
    - cached facts: unknown stays unknown, and a broken lookup harms nothing else;
    - deep links, and escaping of hostile titles in the page's own JavaScript.
  Offline: a temporary database and invented data that uses RFC 5737
  documentation addresses only. The JavaScript tests need Node.

Usage:
  python3 goosewatch/tests/test_event_context.py
===============================================================================
"""
from __future__ import annotations

import importlib.util
import json
import os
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
context, explain = gw.goosewatch_context, gw.goosewatch_explain
HOUR = 3600 * 1000
MAC, GATEWAY_MAC = "02:00:00:00:00:77", "02:00:00:00:00:01"
LAN_IP, WAN_IP, DOCKER_IP = "192.0.2.77", "198.51.100.9", "192.0.2.34"
HOSTILE = "<img src=x onerror=alert(1)>\"'"


class Database(unittest.TestCase):
    """A temporary database, no cached files of other tools, and helpers."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.db = str(self.dir / "events.db")
        self.conn = sqlite3.connect(self.db)
        self.conn.row_factory = sqlite3.Row
        self.addCleanup(self.conn.close)
        self.conn.executescript((ROOT / "flightschool" / "schema.sql").read_text(encoding="utf-8"))
        gw.ensure_commander_schema(self.conn)
        nothing = str(self.dir / "missing.json")
        names = ("GOOSEEGGS_STATE_PATH", "GOOSESUPPLY_STATE_PATH", "GOOSEEDGE_STATE_PATH", "GOOSEINTEL_STATE_DIR",
                 "GOOSESUPPLY_TRIVY_REPORT_PATHS")
        for patcher in (mock.patch.object(gw, "DB_PATH", self.db),
                        mock.patch.object(gw, "GREENBONE_SNAPSHOT_PATH", self.dir / "missing.json"),
                        mock.patch.dict(gw._GREENBONE_CACHE, {"mtime": -1.0, "data": None}),
                        mock.patch.dict(os.environ, {**dict.fromkeys(names, nothing), "GOOSEWATCH_RATTLE_BIN": ""})):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.now = int(time.time() * 1000)

    def add(self, event_id: str, age_h: float = 1, **extra) -> None:
        """Store one event; the default comes from a LAN device with a MAC address."""
        row = {"event_id": event_id, "ts_ms": int(self.now - age_h * HOUR), "kind": "flow", "source_api": "t",
               "source_tool": "unifi", "event_code": "FLOW", "title": "Demo", "src_ip": LAN_IP, "src_mac": MAC,
               "dst_ip": "192.0.2.101", "dst_port": 22, "risk_code": 1, "risk_label": "LOW", "flags_mask": 0,
               "flags_csv": "none", "actionable": 0, "raw_json": "{}", "ingested_at": 0, **extra}
        with self.conn:
            self.conn.execute(f"INSERT INTO events ({','.join(row)}) VALUES ({','.join('?' * len(row))})",
                              list(row.values()))

    def bare(self, event_id: str, age_h: float = 1, **extra) -> None:
        """Store a plugin event without any address."""
        self.add(event_id, age_h, **{"source_tool": "cobrachicken", "src_ip": "", "src_mac": "", "dst_ip": "", **extra})

    def chain(self, event_id: str, age_h: float, ids: object, **extra) -> None:
        """Store a GooseChain incident that lists the given event ids."""
        self.add(event_id, age_h, **{"source_tool": "goosechain", "kind": "chain", "event_code": "GOOSECHAIN_X",
                                     "dst_ip": "", "raw_json": json.dumps({"source_event_ids": ids}), **extra})

    def call(self, handler_name: str, *args, **query) -> dict:
        """Call one GET handler and return its JSON reply."""
        handler = gw.HoneypotWebHandler.__new__(gw.HoneypotWebHandler)
        replies: list[dict] = []
        handler.send_json = lambda payload, status=200: replies.append(json.loads(json.dumps(payload)))
        getattr(handler, handler_name)(*(args or ({k: [str(v)] for k, v in query.items()},)))
        return replies[-1]

    def ctx(self, event_id: str) -> dict:
        return self.call("handle_event_context", id=event_id)

    def why(self, event_id: str) -> dict[str, list[str]]:
        """Related events as {id: reasons}."""
        return {e["event_id"]: e["why"] for e in self.ctx(event_id)["related"]["events"]}


class Related(Database):
    def test_source_and_target_across_tools_in_order(self) -> None:
        self.add("it", 5)
        self.add("both", 6)
        self.add("no-mac", 4, src_mac="", dst_ip="", source_tool="gooseeye")
        self.add("target", 3, src_ip="192.0.2.8", src_mac=GATEWAY_MAC)
        self.add("other", 5, src_ip="192.0.2.9", src_mac="", dst_ip="192.0.2.10")
        reply = self.ctx("it")["related"]
        self.assertEqual([e["event_id"] for e in reply["events"]], ["both", "no-mac", "target"])
        self.assertEqual(self.why("it"), {"both": ["source", "target"], "no-mac": ["source"], "target": ["target"]})
        self.assertEqual((reply["more_before"], reply["more_after"]), (0, 0))

    def test_a_new_device_on_an_old_address_is_not_the_same_source(self) -> None:
        self.add("it", 1, dst_ip="")
        self.add("other-mac", 2, src_mac="02:00:00:00:00:78", dst_ip="")
        self.assertEqual(self.why("it"), {})

    def test_inbound_internet_sources_go_by_ip_not_gateway_mac(self) -> None:
        wan = {"src_mac": GATEWAY_MAC, "wan_inbound": 1, "dst_ip": ""}
        self.add("it", 1, src_ip=WAN_IP, **wan)
        self.add("same", 2, src_ip=WAN_IP, **wan)
        self.add("stranger", 3, src_ip="203.0.113.5", **wan)
        self.add("gateway", 4, src_ip="192.0.2.1", src_mac=GATEWAY_MAC, dst_ip="")
        self.assertEqual(set(self.why("it")), {"same"})
        self.assertEqual(set(self.why("gateway")), set())

    def test_containers_match_across_tools_without_an_address(self) -> None:
        self.bare("it", 1, src_device="container:web")
        self.bare("again", 2, src_device="container:web")
        self.bare("supply", 3, source_tool="goosesupply", event_code="supply_image_drift", src_name="web")
        self.bare("host", 3, source_tool="gooseeye", src_name="web")
        self.bare("db", 3, src_device="container:db")
        self.assertEqual(self.why("it"), {"supply": ["container"], "again": ["container"]})
        self.assertEqual(set(self.why("supply")), {"it", "again"})

    def vpn_status(self, event_id: str, age_h: float, containers: list, **extra) -> None:
        """Store a GooseDown status row the way /api/ingest does; the first container is the VPN's."""
        self.bare(event_id, age_h, **{"source_tool": "goosedown", "kind": "vpn_leak", "src_name": containers[0],
                                      "event_code": "goosedown_group_status", "src_device": containers[0],
                                      "raw_json": json.dumps({"containers": containers}), **extra})

    def vpn_recovered(self, group: str, age_h: float) -> str:
        """Store a GooseDown recovery, which has the group's name where a container's would be."""
        event_id = f"goosedown:group:{group}:recovered:{int(age_h * 100)}"
        self.bare(event_id, age_h, source_tool="goosedown", kind="vpn_leak", event_code="goosedown_recovered",
                  src_name=group, src_device=group)
        return event_id

    def test_a_vpn_group_links_to_its_containers_and_recoveries(self) -> None:
        status = "goosedown:group:media"
        self.vpn_status(status, 1, ["vpn-gateway", "app", "proxy-app"])
        self.vpn_status("goosedown:group:media2", 1, ["vpn-other", "app2"])
        self.bare("vpn", 2, src_device="container:vpn-gateway")
        self.bare("app", 2, src_device="container:app")
        self.bare("proxy", 2, source_tool="goosesupply", event_code="supply_image_drift", src_name="proxy-app")
        self.bare("stranger", 2, src_device="container:media")
        recovered, other = self.vpn_recovered("media", 3), self.vpn_recovered("media2", 3)
        self.assertEqual(self.why(status), {"vpn": ["container"], "app": ["vpn_group"], "proxy": ["vpn_group"],
                                            recovered: ["vpn_group"]})
        self.assertEqual(self.why(recovered), {status: ["vpn_group"]})
        self.assertEqual(self.why(other), {"goosedown:group:media2": ["vpn_group"]})
        self.assertEqual(self.why("app"), {status: ["vpn_group"]})
        self.assertEqual(self.why("vpn"), {status: ["container", "vpn_group"]})
        self.assertEqual(self.why("stranger"), {})  # a container that is named like a group
        self.assertEqual(self.ctx(status)["known"]["source"]["label"], "container vpn-gateway")
        self.assertIsNone(self.ctx(recovered)["known"]["source"])

    def test_a_vpn_group_with_unreadable_details_still_links_its_vpn_container(self) -> None:
        self.bare("vpn", 2, src_device="container:vpn-gateway")
        self.bare("app", 2, src_device="container:app")
        for raw in ("{oops", "[]", "null", "", '{"containers": 5}', '{"containers": [null, 7, {"a": 1}]}'):
            with self.subTest(raw):
                with self.conn:
                    self.conn.execute("DELETE FROM events WHERE source_tool = 'goosedown'")
                self.vpn_status("status", 1, ["vpn-gateway"], raw_json=raw)
                self.assertEqual(self.why("status"), {"vpn": ["container"]})
                self.assertEqual(self.why("vpn"), {"status": ["container"]})
                self.assertEqual(self.why("app"), {})

    def test_goosedown_status_has_no_trend_but_recoveries_do(self) -> None:
        self.vpn_status("status", 1, ["vpn-gateway", "app"])
        last = [self.vpn_recovered("media", age) for age in (30, 3, 2, 1)][-1]
        s = self.ctx("status")["repeats"]["summary"]
        self.assertEqual((s["in_place"], s["trend"]), (True, ""))
        s = self.ctx(last)["repeats"]["summary"]
        self.assertEqual((s["in_place"], s["hits_24h"], s["hits_previous_24h"], s["trend"]), (False, 3, 1, "steady"))
        rows = {e["event_id"]: e["trend"]["in_place"] for e in self.call("handle_events", trend=1)["events"]}
        self.assertEqual((rows["status"], rows[last]), (True, False))

    def test_shares_match_by_device(self) -> None:
        self.bare("it", 1, src_device="share:media")
        self.bare("again", 2, src_device="share:media")
        self.assertEqual(self.why("it"), {"again": ["device"]})

    def test_events_without_an_address_are_not_related(self) -> None:
        self.bare("it", 1)
        self.bare("also-bare", 1.1)
        c = self.ctx("it")
        self.assertEqual(c["related"]["events"], [])
        self.assertEqual((c["repeats"], c["burst"]), ({"summary": None}, None))
        self.assertEqual((c["known"]["source"], c["known"]["target"]), (None, None))

    def test_broadcast_is_not_a_shared_target(self) -> None:
        self.add("it", 1, dst_ip="255.255.255.255")
        self.add("other", 2, dst_ip="255.255.255.255", src_ip="192.0.2.8", src_mac="")
        self.assertEqual(self.why("it"), {})

    def test_time_boundaries(self) -> None:
        for name, age in (("it", 50), ("edge-before", 74), ("edge-after", 26)):
            self.add(name, age)
        self.add("too-old", 74.001)
        self.add("too-new", 25.999)
        self.assertEqual(set(self.why("it")), {"edge-before", "edge-after"})

    def test_same_millisecond_is_listed_once_on_one_side(self) -> None:
        for name in ("a", "it", "z"):
            self.add(name, 1)
        self.assertEqual([e["event_id"] for e in self.ctx("it")["related"]["events"]], ["a", "z"])

    def test_limit_counts_the_rest_and_lends_room(self) -> None:
        self.add("it", 5)
        for i in range(30):
            self.add(f"b{i:02}", 6 + i / 100)
        for i in range(3):
            self.add(f"a{i}", 4 - i / 100)
        r = self.ctx("it")["related"]
        ids = [e["event_id"] for e in r["events"]]
        self.assertEqual(ids, [f"b{i:02}" for i in range(16, -1, -1)] + ["a0", "a1", "a2"])
        self.assertEqual((r["more_before"], r["more_after"]), (13, 0))
        for i in range(3, 25):
            self.add(f"a{i:02}", 4 - i / 100)
        r = self.ctx("it")["related"]
        self.assertEqual((len(r["events"]), r["more_before"], r["more_after"]), (20, 20, 15))


class Repeats(Database):
    def test_summary_counts_one_type_from_one_tool_and_source(self) -> None:
        for name, age in (("now", 1), ("day", 23.9), ("previous", 24.1), ("old", 24 * 30)):
            self.add(name, age)
        self.add("type", 1, event_code="OTHER")
        self.add("tool", 1, source_tool="gooseeye")
        self.add("source", 1, src_mac=GATEWAY_MAC)
        s = self.ctx("now")["repeats"]["summary"]
        self.assertEqual((s["hits_24h"], s["hits_previous_24h"], s["hits_total"], s["is_first"], s["trend"]),
                         (2, 1, 4, False, "steady"))
        self.assertEqual((s["first_ms"], s["last_ms"]), (self.now - 720 * HOUR, self.now - HOUR))
        self.assertTrue(self.ctx("old")["repeats"]["summary"]["is_first"])

    def test_new_rising_and_falling(self) -> None:
        def trend_of(name: str, recent: int, previous: int, older: int = 0) -> str:
            for age, count in ((1, recent), (30, previous), (24 * 9, older)):
                for i in range(count):
                    self.add(f"{name}-{age}-{i}", age, src_mac="", src_ip=name)
            first = f"{name}-{1 if recent else 30}-0"
            return self.ctx(first)["repeats"]["summary"]["trend"]
        self.assertEqual(trend_of("192.0.2.1", 5, 0), "new")
        self.assertEqual(trend_of("192.0.2.2", 5, 0, 1), "rising")
        self.assertEqual(trend_of("192.0.2.3", 0, 5), "falling")

    def test_day_boundary(self) -> None:
        self.add("it", 0)
        for offset in (0, 1):  # exactly 24 hours old belongs to the day before
            self.add(f"edge{offset}", ts_ms=self.now - 24 * HOUR + offset)
        rows = [dict(r) for r in self.conn.execute("SELECT * FROM events WHERE event_id = 'it'")]
        rules = gw.context_rules()
        got = context.activity(self.conn, [context.event_item(rows[0], rules)], rules, self.now)[0]
        self.assertEqual(got["days"], [0, 0, 0, 0, 0, 1, 2])

    def test_a_page_reads_less_but_says_the_same(self) -> None:
        week = 7 * 24
        ages = {"new": [1], "old": [1, week + 1], "edge": [1, week], "inside": [1, week - 0.001],
                "gone": [week + 5], "steady": [1, 30, 60]}
        for code, hours in ages.items():
            for i, age in enumerate(hours):
                self.add(f"{code}{i}", event_code=code, ts_ms=int(self.now - age * HOUR))
        rules = gw.context_rules()
        rows = [dict(r) for r in self.conn.execute("SELECT * FROM events ORDER BY event_id")]
        items = [context.event_item(r, rules) for r in rows] + [(None, rules.group_key(rows[0]))]
        page, full = (context.activity(self.conn, items, rules, self.now, recent_only=flag) for flag in (True, False))
        self.assertEqual([(t["days"], t["trend"]) for t in page], [(t["days"], t["trend"]) for t in full])
        trends = {r["event_code"]: t["trend"] for r, t in zip(rows, page)}
        self.assertEqual([trends[c] for c in ("new", "old", "edge", "gone")], ["new", "steady", "steady", "quiet"])

    def test_a_tool_that_rewrites_its_row_has_no_trend(self) -> None:
        self.chain("c", 1, [])
        s = self.ctx("c")["repeats"]["summary"]
        self.assertEqual((s["in_place"], s["trend"]), (True, ""))

    def test_a_page_needs_at_most_two_queries_and_one_scorer_call(self) -> None:
        for i in range(40):
            self.add(f"e{i}", 1 + i, src_ip=f"192.0.2.{i % 20}", src_mac="")
        self.bare("bare", 1)
        for handler, key in (("handle_events", "events"), ("handle_incidents", "incidents")):
            with self.subTest(handler):
                plain, queries = [], []
                for seen, trend in ((plain, 0), (queries, 1)):
                    real = gw.get_db

                    def traced(seen=seen, real=real):
                        conn = real()
                        conn.set_trace_callback(seen.append)
                        return conn
                    with mock.patch.object(gw, "get_db", traced), \
                            mock.patch.object(explain, "trend_counts", wraps=explain.trend_counts) as scorer:
                        reply = self.call(handler, trend=trend)
                    self.assertEqual(scorer.call_count, trend)
                # SQLite also reports statements inside virtual tables, as comments.
                count = [len([q for q in seen if not q.startswith("--")]) for seen in (plain, queries)]
                self.assertIn(count[1] - count[0], (1, 2))  # the second looks for older events of new types
                rows = reply[key]
                self.assertEqual(sum(r["trend"] is None for r in rows), 1)
                self.assertTrue(all(len(r["trend"]["days"]) == 7 for r in rows if r["trend"]))

    def test_replies_are_unchanged_without_trend(self) -> None:
        self.add("a")
        self.assertNotIn("trend", self.call("handle_events")["events"][0])
        self.assertNotIn("trend", self.call("handle_incidents")["incidents"][0])


class Chains(Database):
    def test_links_go_both_ways(self) -> None:
        self.add("a", 3)
        self.add("b", 2)
        self.chain("c", 1, ["a", "b", "deleted"])
        c = self.ctx("c")["chain"]
        self.assertEqual((c["role"], [e["event_id"] for e in c["events"]], c["missing"], c["maybe_incomplete"]),
                         ("incident", ["a", "b"], 1, False))
        a = self.ctx("a")["chain"]
        self.assertEqual((a["role"], [e["event_id"] for e in a["events"]]), ("event", ["c"]))

    def test_full_or_short_lists_may_be_incomplete(self) -> None:
        self.chain("full", 1, [f"e{i}" for i in range(10)])
        self.chain("short", 1, [], raw_json=json.dumps({"source_event_ids": ["a"], "event_count_24h": 7}))
        self.assertTrue(self.ctx("full")["chain"]["maybe_incomplete"])
        self.assertEqual(self.ctx("short")["chain"]["event_count"], 7)
        self.assertTrue(self.ctx("short")["chain"]["maybe_incomplete"])

    def test_malformed_details_do_not_stop_the_drawer(self) -> None:
        self.add("a")
        for i, raw in enumerate(("not json", "[]", "null", '{"source_event_ids": 5}',
                                 '{"source_event_ids": [null, {}, "a"], "event_count_24h": "x"}')):
            self.chain(f"c{i}", 1, [], raw_json=raw)
            self.assertEqual(self.ctx(f"c{i}")["chain"]["role"], "incident")
        self.assertEqual([e["event_id"] for e in self.ctx("a")["chain"]["events"]], ["c4"])

    def test_burst_is_the_incident_of_the_incidents_view(self) -> None:
        for i, age in enumerate((1, 1.4, 1.8, 3)):
            self.add(f"e{i}", age)
        self.add("noise", 1.9, known_noise=1)
        b = self.ctx("e1")["burst"]
        match = [i for i in self.call("handle_incidents")["incidents"] if i["group"] == b["group"]][0]
        self.assertEqual((b["first_ms"], b["last_ms"], b["hits"]), (match["first_ms"], match["last_ms"], match["hits"]))
        listed = self.call("handle_events", group=b["group"], since=b["first_ms"], until=b["last_ms"])
        self.assertEqual({e["event_id"] for e in listed["events"]}, {"e0", "e1", "e2"})
        self.assertEqual(self.ctx("noise")["burst"]["hits"], 4)

    def test_archived_brief_rows(self) -> None:
        ts = self.now - HOUR
        self.chain("same", 1, [], title="A", src_name="demo", ts_ms=ts)
        self.chain("moved", 0, [], title="B", src_name="demo")
        rows = [{"title": t, "entity": e, "ts_ms": ts} for t, e in
                (("A", "demo"), ("B", "demo"), ("A", "other"), ("C", "demo"))] + ["odd"]
        with self.conn:
            self.conn.execute("INSERT INTO pelican_briefs (brief_date, generated_ms, report_json) VALUES (?, 1, ?)",
                              ("2026-01-02", json.dumps({"kill_chain_incidents": rows})))
        got = self.call("handle_brief_detail_get", "2026-01-02")["report"]["kill_chain_incidents"]
        self.assertEqual([(g["link"]["state"], g["link"]["event_id"]) for g in got[:4]],
                         [("exact", "same"), ("updated", "moved"), ("gone", ""), ("gone", "")])
        for report in (None, [], {}, {"kill_chain_incidents": 3}):
            context.link_brief_chains(self.conn, report)

    def test_attention_names_an_event_for_each_alert(self) -> None:
        for name, age in (("old", 5), ("new", 1)):
            self.add(name, age, risk_code=4, actionable=1)
        self.assertEqual(gw.build_attention(self.conn, 0)["devices"][0]["signals"][0]["event_id"], "new")


class Known(Database):
    def facts(self, event_id: str, side: str = "source") -> dict:
        return {k: v["value"] for k, v in self.ctx(event_id)["known"][side]["facts"].items()}

    def test_nothing_stored_is_unknown(self) -> None:
        self.add("a")
        self.assertEqual(set(self.facts("a").values()) | set(self.facts("a", "target").values()), {None})

    def test_cached_device_flaws_and_reputation(self) -> None:
        with self.conn:
            self.conn.execute("INSERT INTO clients (mac, ip, name, vlan_id, last_seen, updated_at) "
                              "VALUES (?, ?, 'demo-laptop', 20, 1000, 1)", (MAC, LAN_IP))
            self.conn.execute("INSERT INTO intel_dossiers (ip, first_seen_ms, last_enriched_ms, org, risk_score) "
                              "VALUES (?, 1, 5000, 'Example Hosting', 72)", (WAN_IP,))
        snapshot = self.dir / "scan.json"
        snapshot.write_text(json.dumps({"scan_date": "2026-01-01", "hosts": {
            "192.0.2.101": {"critical": 1, "high": 0}}}), encoding="utf-8")
        self.add("lan")
        self.add("wan", src_ip=WAN_IP, src_mac=MAC, wan_inbound=1)
        with mock.patch.object(gw, "GREENBONE_SNAPSHOT_PATH", snapshot):
            lan = self.ctx("lan")["known"]
            wan = self.ctx("wan")["known"]["source"]["facts"]
        self.assertEqual(lan["source"]["facts"]["identity"],
                         {"value": "demo-laptop, VLAN 20", "recorded": 1000 * 1000, "tone": ""})
        self.assertEqual(lan["target"]["facts"]["vulnerabilities"],
                         {"value": "1 critical, 0 high", "recorded": "2026-01-01", "tone": "warn"})
        self.assertIsNone(wan["identity"]["value"], "the gateway's MAC must not name an internet source")
        self.assertEqual((wan["intelligence"]["value"], wan["intelligence"]["recorded"]),
                         ("Example Hosting, risk 72/100", 5000))

    def test_missing_helper_module(self) -> None:
        self.add("a")
        self.add("b", 2)
        with mock.patch.object(context, "EntityLookup", None):
            c = self.ctx("a")
        self.assertFalse(c["known"]["lookup_installed"])
        self.assertEqual(len(c["related"]["events"]), 1)

    def test_a_failing_part_leaves_the_others(self) -> None:
        self.add("a")
        self.add("b", 2)
        with mock.patch.object(context, "known_facts", side_effect=OSError("disk")), mock.patch("sys.stderr"):
            c = self.ctx("a")
        self.assertIsNone(c["known"])
        self.assertEqual(len(c["related"]["events"]), 1)

    def test_dashboard_without_the_context_file(self) -> None:
        self.add("a")
        with mock.patch.object(gw, "goosewatch_context", None):
            self.assertIn("not installed", self.ctx("a")["error"])
            self.assertEqual(self.call("handle_event_detail", id="a")["event"]["event_id"], "a")
            self.assertIsNone(self.call("handle_events", trend=1)["events"][0]["trend"])
            self.assertIsNone(self.call("handle_incidents", trend=1)["incidents"][0]["trend"])

    def test_unknown_event(self) -> None:
        self.assertEqual(self.ctx("missing"), {"error": "no such event"})


def js_part(start: str, end: str) -> str:
    """Cut one block out of the dashboard's inline JavaScript."""
    match = re.search(re.escape(start) + r".*?" + end, gw.INDEX_HTML, re.S)
    if not match:
        raise AssertionError(f"dashboard is missing {start}")
    return match.group(0)


def run_js(names: list[str], consts: list[str], script: str) -> object:
    """Run dashboard functions in Node and return what `script` evaluates to."""
    parts = [js_part(f"const {name} =", r";\n(?=\n|const|/\*\*|//|let|function)") for name in consts]
    parts += [js_part(f"function {name}(", r"\n\}") for name in names]
    code = "\n".join(parts) + f"\nprocess.stdout.write(JSON.stringify({script}));"
    done = subprocess.run(["node", "-e", code], capture_output=True, text=True, check=False)
    if done.returncode:
        raise AssertionError(done.stderr)
    return json.loads(done.stdout)


class Page(Database):
    HTML = ["esc", "attAgo", "durationText", "gwIconTag", "toolBadgeHtml", "renderSparklineSvg", "trendBadgeHtml", "trendCellHtml",
            "eventLinkHtml", "eventContextHtml", "approxButtonHtml", "pbNum", "briefChainHtml", "entityLinkHtml"]
    CONSTS = ["GW_TOOL_ICON_MAP", "TREND_TEXT", "WHY_RELATED", "KNOWN_ROWS", "NOT_READ"]

    def drawer(self, reply: dict, event: dict) -> str:
        return run_js(self.HTML, self.CONSTS, f"eventContextHtml({json.dumps(reply)}, {json.dumps(event)})")

    def test_hostile_text_is_escaped(self) -> None:
        self.add("it", 1, title=HOSTILE)
        self.add(f"id{HOSTILE}", 2, title=HOSTILE)
        self.chain("c", 1, ["it"], title=HOSTILE)
        event = dict(self.conn.execute("SELECT * FROM events WHERE event_id = 'it'").fetchone())
        html = self.drawer(self.ctx("it"), event)
        self.assertNotIn("<img src=x", html)
        self.assertEqual(html.count("&lt;img src=x"), 4)  # a title twice, a title and its id once
        self.assertNotIn("<img", run_js(self.HTML, self.CONSTS, "briefChainHtml(" + json.dumps(
            {"title": HOSTILE, "entity": HOSTILE, "link": {"state": "gone", "event_id": ""}}) + ", 5)"))
        self.assertNotIn("<img", run_js(self.HTML, self.CONSTS, f"entityLinkHtml({json.dumps(HOSTILE)})"))

    def test_unknown_is_written_as_unknown_and_parts_can_be_missing(self) -> None:
        self.add("it")
        event = dict(self.conn.execute("SELECT * FROM events").fetchone())
        html = self.drawer(self.ctx("it"), event)
        self.assertEqual(html.count(">unknown<"), 8)
        self.assertIn("live database", html)
        nothing = dict.fromkeys(("related", "repeats", "known", "chain", "burst"))
        self.assertEqual(self.drawer(nothing, event).count("could not be read"), 4)

    def test_brief_rows_say_what_they_open(self) -> None:
        def cell(link: dict) -> str:
            return run_js(self.HTML, self.CONSTS, "briefChainHtml(" + json.dumps(
                {"title": "T", "entity": "192.0.2.7", "ts_ms": 9, "link": link}) + ", 5)")
        self.assertIn('data-gw-action="open-event"', cell({"state": "exact", "event_id": "e"}))
        self.assertIn("updated this incident", cell({"state": "updated", "event_id": "e"}))
        gone = cell({"state": "gone", "event_id": ""})
        self.assertIn("no longer stored", gone)
        self.assertIn("(approximate)", gone)
        self.assertNotIn("no longer stored", cell({}))  # not checked, so not claimed

    def test_deep_links(self) -> None:
        event_id = "goosesupply:drift:a&b#c/%"
        link = run_js(["eventDeepLink"], [], "eventDeepLink('http://192.0.2.33:8095/?kind=flow&event=old#pelicanbrief/2026-01-02', "
                      + json.dumps(event_id) + ")")
        self.assertTrue(link.startswith("http://192.0.2.33:8095/?kind=flow&event="))
        self.assertTrue(link.endswith("#pelicanbrief/2026-01-02"))
        search = link.partition("?")[2].partition("#")[0]
        self.assertEqual(run_js(["eventFromSearch"], [], f"eventFromSearch({json.dumps('?' + search)})"), event_id)
        self.assertEqual(run_js(["eventFromSearch"], [], "[eventFromSearch(''), eventFromSearch('?event='), "
                                "eventFromSearch('?event=' + 'x'.repeat(400))]"), ["", "", ""])

    def test_trend_cell(self) -> None:
        cell = run_js(self.HTML, self.CONSTS, 'trendCellHtml({days: [0,0,0,0,0,1,4], hits_7d: 5, direction: "rising", in_place: false})')
        self.assertIn("<svg", cell)
        self.assertIn("×5", cell)
        self.assertIn("rising", cell)
        self.assertIn(">-<", run_js(self.HTML, self.CONSTS, "trendCellHtml(null)"))


if __name__ == "__main__":
    unittest.main()
