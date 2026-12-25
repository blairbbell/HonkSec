#!/usr/bin/env python3
"""
Offline tests for GooseWatch's Needs Attention data (GET /api/attention).

Runs build_attention() against an in-memory database made from flightschool/schema.sql.
All fixtures are synthetic and use RFC 5737 documentation addresses.

    python3 goosewatch/tests/test_goosewatch_attention.py
"""
from __future__ import annotations

import importlib.util
import json
import sqlite3
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SCHEMA = REPO / "flightschool" / "schema.sql"
spec = importlib.util.spec_from_file_location("goosewatch_web", REPO / "goosewatch" / "web" / "goosewatch-web.py")
gw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gw)

FAILED: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" - {detail}" if detail and not ok else ""))
    if not ok:
        FAILED.append(name)


def main() -> int:
    conn = sqlite3.connect(":memory:")
    conn.executescript(SCHEMA.read_text(encoding="utf-8"))
    gw.ensure_commander_schema(conn)
    conn.row_factory = sqlite3.Row
    now = int(time.time() * 1000)
    hour = 3600 * 1000

    def event(eid: str, ip: str, age_h: float, code: str, tool: str = "gooseeye", risk: int = 3, **kw) -> None:
        row = {"event_id": eid, "ts_ms": now - int(age_h * hour), "kind": "recon", "source_api": "t",
               "source_tool": tool, "event_code": code, "title": code, "src_ip": ip, "risk_code": risk,
               "risk_label": "X", "flags_mask": 0, "flags_csv": "", "actionable": 1, "known_noise": 0,
               "raw_json": "{}", "ingested_at": 0, **kw}
        conn.execute(f"INSERT INTO events ({','.join(row)}) VALUES ({','.join('?' * len(row))})", list(row.values()))

    def profile(ip: str, days: int, frozen: int, cls: str, checked_h: float = 0.1) -> None:
        conn.execute("INSERT INTO birdbrain_profiles (host_ip, days_observed, baseline_frozen, live_classification,"
                     " live_deviation_score, last_evaluated_ms) VALUES (?,?,?,?,?,?)",
                     (ip, days, frozen, cls, 70, now - int(checked_h * hour)))

    event("old", "192.0.2.99", 20 * 24, "BACKGROUND", risk=1, actionable=0)  # gives the archive 20 days
    event("new", "192.0.2.1", 1, "NEW_SIGNAL")
    for i in range(6):
        event(f"rep{i}", "192.0.2.2", i * 24 + 2, "REPEAT_SIGNAL")
    event("a1", "192.0.2.3", 1, "SIG_A", tool="gooseeye")
    event("c1", "192.0.2.3", 1, "GOOSECHAIN_X", tool="goosechain", risk=4, raw_json=json.dumps(
        {"tools": ["goosetrap", "gooseeye"], "verdict": {"phase_count": 3}}))
    event("wan", "192.0.2.4", 1, "WAN_SIGNAL", wan_inbound=1, crowdsec_blocked=1)
    event("noise", "192.0.2.5", 1, "NOISE", known_noise=1)
    event("medium", "192.0.2.6", 1, "MEDIUM", risk=2)
    event("passive", "192.0.2.7", 1, "NOT_ACTIONABLE", actionable=0)
    event("ctr", "", 1, "CONTAINER", src_device="container:demo")
    event("badjson", "192.0.2.8", 1, "GOOSECHAIN_Y", tool="goosechain", raw_json="not json")
    profile("192.0.2.1", 3, 0, "LEARNING")
    profile("192.0.2.2", 9, 1, "NOMINAL")
    profile("192.0.2.3", 9, 1, "SEVERE_DEVIATION")
    profile("192.0.2.8", 9, 1, "SEVERE_DEVIATION", checked_h=30)

    att = gw.build_attention(conn, 0)
    devs = {d["name"]: d for d in att["devices"]}
    why = {n: " | ".join(w["text"] for w in d["why"]) for n, d in devs.items()}
    check("attention lists only open HIGH/CRITICAL sources",
          set(devs) == {"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.8", "container:demo"}, str(sorted(devs)))
    check("attention totals match the listed events",
          (att["critical"], att["high"], att["other_events"]) == (1, 11, 4),
          f"critical={att['critical']} high={att['high']} other={att['other_events']}")
    check("attention explains learning, stale, external and new-signal cases",
          "day 3 of 7" in why["192.0.2.1"] and "New for this device" in why["192.0.2.1"]
          and "not checked this device recently" in why["192.0.2.8"]
          and "Outside address" in why["192.0.2.4"] and "CrowdSec already blocks" in why["192.0.2.4"]
          and "New for this device" not in why["192.0.2.4"], str(why))
    check("attention reports recurring alerts as recurring",
          devs["192.0.2.2"]["signals"][0]["history"] == "seen on 6 of the last 7 days"
          and "New for this device" not in why["192.0.2.2"], devs["192.0.2.2"]["signals"][0]["history"])
    check("attention shows which tools agree, and drift from the baseline",
          "2 tools linked by GooseChain across 3 attack stages: gooseeye, goosetrap" in why["192.0.2.3"]
          and "Behaving differently" in why["192.0.2.3"], why["192.0.2.3"])
    check("attention puts CRITICAL first, then notable sources before recurring ones",
          att["devices"][0]["name"] == "192.0.2.3"
          and list(devs).index("192.0.2.1") < list(devs).index("192.0.2.2"), str(list(devs)))
    order = [d["risk_code"] for d in att["devices"]]
    check("attention lists each device once, highest risk first",
          order == sorted(order, reverse=True) and len(devs) == len(att["devices"]), str(order))
    # Hundreds of blocked outside addresses must not push a LAN device off the list.
    for i in range(1, 60):
        event(f"flood{i}", f"198.51.100.{i}", 0.1, "WAN_SIGNAL", wan_inbound=1, crowdsec_blocked=1)
    flood = gw.build_attention(conn, 0)
    names = {d["name"] for d in flood["devices"]}
    check("attention keeps LAN devices listed during a flood of outside addresses",
          {"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.8", "container:demo"} <= names
          and flood["device_count"] == len(devs) + 59, f"{flood['device_count']} {sorted(names)[:8]}")
    plan = " ".join(str(r[3]) for r in conn.execute(
        "EXPLAIN QUERY PLAN SELECT 1 FROM events WHERE risk_code >= 3 AND +ts_ms > 0"))
    check("attention's HIGH/CRITICAL lookup uses the risk index", "idx_events_risk" in plan, plan)
    # A young archive must not claim that everything is new.
    conn.execute("DELETE FROM events WHERE event_id = 'old'")
    conn.execute("DELETE FROM events WHERE ts_ms < ?", (now - 48 * hour,))
    young = " ".join(w["text"] for d in gw.build_attention(conn, 0)["devices"] for w in d["why"])
    check("attention does not call alerts new on a young archive", "New for this device" not in young, young[:200])
    conn.close()
    print("FAILED" if FAILED else "all checks passed")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
