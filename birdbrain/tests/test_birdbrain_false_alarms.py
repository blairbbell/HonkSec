#!/usr/bin/env python3
"""
===============================================================================
File: test_birdbrain_false_alarms.py
Project: HonkSec / BirdBrain - tests for the false-alarm fixes
Purpose:
  Verifies, offline with temporary databases and zero network/SSH calls, that:
    1. Documentation-range destinations (RFC 5737: 192.0.2.0/24,
       198.51.100.0/24, 203.0.113.0/24) are NOT counted as sensitive
       admin-port probes, so a blocked flow that a gateway reports with a
       documentation destination no longer raises repeated false alerts.
    2. Real problems still count: admin-port probes to real LAN hosts and
       outbound admin-port connections from a LAN host to a real public
       address are still recorded as sensitive.
    3. Alert wording says "still learning" while a profile is not frozen and
       "frozen behavioral baseline" once it is.
    4. Repeat grouping: an unchanged alert for the same host is posted once,
       then grouped; it is posted again when its reasons or admin ports
       change, when severity rises, or after the reminder interval (24 h).
  End-to-end runs use the real birdbrain-audit binary (BB_RATTLE_BIN) through
  a stubbed SSH call; the verified scoring core decides every verdict.

  Address plan: LAN devices use 172.31.86.0/24 and 172.22.88.0/24 (generic
  RFC 1918 examples). Documentation addresses appear ONLY in the cases that
  check they are ignored, so no "must count" case can pass by accident.

Usage:
  BB_RATTLE_BIN=/path/to/birdbrain-audit python3 birdbrain/tests/test_birdbrain_false_alarms.py
  Schema: BB_SCHEMA (default <repo>/flightschool/schema.sql).
===============================================================================
"""
from __future__ import annotations

import datetime
import importlib.util
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from zoneinfo import ZoneInfo

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
SENSOR = HERE.parent / "sensor" if (HERE.parent / "sensor" / "birdbrain.py").is_file() else HERE
SCHEMA = Path(os.environ.get("BB_SCHEMA", str(ROOT / "flightschool" / "schema.sql")))
RATTLE = Path(os.environ.get("BB_RATTLE_BIN", "/usr/local/bin/birdbrain-audit"))
# Keep the Phase 2 verdict snapshot inside the temporary directory.
os.environ.setdefault("BIRDBRAIN_VERDICTS_PATH", str(Path(tempfile.mkdtemp(prefix="bb-verdicts-")) / "verdicts.json"))
sys.path.insert(0, str(SENSOR))

RESULTS: list[tuple[str, bool]] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    """Record and print one assertion result."""
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (f"  [{detail}]" if detail else ""), flush=True)


def load(modname: str, path: Path):
    """Import a module from a file path."""
    spec = importlib.util.spec_from_file_location(modname, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[modname] = mod
    spec.loader.exec_module(mod)
    return mod


bb = load("birdbrain", SENSOR / "birdbrain.py")

# --- stub every SSH call: run the local birdbrain-audit binary instead -------
SSH_CALLS: list[str] = []
REAL_RUN = subprocess.run


class Proc:
    """Minimal stand-in for subprocess.CompletedProcess."""

    def __init__(self, rc: int, out: str = "", err: str = "") -> None:
        self.returncode, self.stdout, self.stderr = rc, out, err


def fake_run(argv, *a, **kw):
    """Replace 'ssh ... <binary> <flags>' with the local binary; refuse others."""
    if argv and argv[0] == "ssh":
        remote = argv[-1]
        SSH_CALLS.append(remote)
        if "birdbrain-audit" in remote:
            flags = remote.split("birdbrain-audit", 1)[1].split()
            p = REAL_RUN([str(RATTLE), *flags], input=kw.get("input"), capture_output=True, text=True, timeout=60)
            return Proc(p.returncode, p.stdout, p.stderr)
        return Proc(1, "", "stubbed: remote read skipped")
    return REAL_RUN(argv, *a, **kw)


bb.subprocess.run = fake_run

# --- synthetic clock: a Wednesday midday, outside any scan window -------------
TZ = ZoneInfo("UTC")
T0 = datetime.datetime(2026, 6, 10, 12, 0, tzinfo=TZ).timestamp()
CLOCK = [T0]
bb.time.time = lambda: CLOCK[0]
bb.datetime.datetime = type("DT", (datetime.datetime,), {
    "now": classmethod(lambda cls, tz=None: datetime.datetime.fromtimestamp(CLOCK[0], tz)),
})
POSTED: list[dict] = []
bb.http_post_json = lambda url, body, timeout=15: POSTED.append(body) or {"ok": True}

# Synthetic devices (locally administered MACs, invented names).
LAN_A = "172.31.40."
LAN_B = "172.22.55."
DEVS = {
    LAN_A + "33": ("02:00:00:00:30:33", "fs-workstation", "Default"),
    LAN_A + "34": ("02:00:00:00:30:34", "fs-fileserver", "Default"),
    LAN_A + "30": ("02:00:00:00:30:30", "fs-monitor-host", "Default"),
    LAN_B + "129": ("02:00:00:00:20:1d", "fs-iot-sensor", "IoT"),
    LAN_A + "134": ("02:00:00:00:30:22", "fs-laptop", "Default"),
    LAN_A + "142": ("02:00:00:00:30:2a", "fs-tablet", "Default"),
    LAN_A + "144": ("02:00:00:00:30:2c", "fs-desktop", "Default"),
}


class Env:
    """Fresh synthetic GooseWatch database in a temporary directory."""

    def __init__(self) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix="bb-false-alarms-"))
        self.db = self.dir / "events.db"
        c = sqlite3.connect(self.db)
        c.executescript(SCHEMA.read_text())
        now = int(CLOCK[0] * 1000)
        for ip, (mac, name, net) in DEVS.items():
            c.execute("INSERT OR REPLACE INTO clients (mac, ip, name, hostname, vendor, network_name, vlan_id,"
                      " is_wired, last_seen, updated_at) VALUES (?,?,?,?,?,?,?,0,?,?)",
                      (mac, ip, name, name, "Synthetic", net, 0, now, now))
        c.commit()
        c.close()
        bb.GOOSEWATCH_DB_PATH = str(self.db)
        bb.LANFLOW_DB_PATH = str(self.dir / "no-lanflow.db")
        bb.LOCAL_PIHOLE_DB = str(self.dir / "none.db")
        bb.SERVER_PIHOLE_DB = str(self.dir / "none.db")
        bb.SERVER_HOST = ""  # skip the optional remote Pi-hole read
        bb.LOCK_PATH = str(self.dir / "bb.lock")
        bb.GOOSEEGGS_STATE_PATH = self.dir / "no-eggs.json"
        bb.GREENBONE_SNAPSHOT_PATH = self.dir / "no-greenbone.json"
        self.n = 0

    def event(self, src: str, dst: str, port: int, ts: float | None = None) -> None:
        """Insert one synthetic flow event."""
        self.n += 1
        ms = int((CLOCK[0] if ts is None else ts) * 1000)
        c = sqlite3.connect(self.db)
        c.execute("INSERT INTO events (event_id, ts_ms, kind, source_api, event_code, src_ip, dst_ip, dst_port,"
                  " protocol, risk_code, risk_label, flags_mask, flags_csv, actionable, raw_json, ingested_at)"
                  " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                  (f"syn-{self.n}-{src}-{dst}-{port}-{ms}", ms, "flow", "synthetic", "", src, dst, port, "TCP",
                   1, "LOW", 0, "", 0, "{}", ms))
        c.commit()
        c.close()

    def sensitive(self) -> dict[str, set]:
        """Run the event collector and return sensitive admin ports per source IP."""
        obs: dict = {}
        bb.collect_goosewatch_events(obs, {}, int(CLOCK[0] * 1000) - 3600000)
        return {ip: set(o.sensitive_ports_seen) for ip, o in obs.items()}

    def run(self, ts: float):
        """Run one BirdBrain pass at time ts; return (rc, posted alert events)."""
        CLOCK[0] = ts
        POSTED.clear()
        rc = bb.run_once()
        return rc, [e for p in POSTED for e in (p.get("events") or [])]


def alerts_for(events, ip):
    return [e for e in events if e.get("src_ip") == ip and e.get("source_api") == "birdbrain"
            and e.get("event_code") != "BIRDBRAIN_FAMILIAR_ADMIN_PROBE"]


# ---------------------------------------------------------------------------
# 1 + 2. Documentation destinations ignored; real LAN and public admin ports count
# ---------------------------------------------------------------------------
def test_documentation_ranges() -> None:
    check("documentation helper: 192.0.2.1 is documentation", bb.is_documentation_ipv4("192.0.2.1"))
    check("documentation helper: 198.51.100.106 is documentation", bb.is_documentation_ipv4("198.51.100.106"))
    check("documentation helper: 203.0.113.108 is documentation", bb.is_documentation_ipv4("203.0.113.108"))
    check("documentation helper: 172.31.86.34 is not documentation", not bb.is_documentation_ipv4(LAN_A + "34"))
    check("documentation helper: 8.8.4.4 is not documentation", not bb.is_documentation_ipv4("8.8.4.4"))
    check("RFC1918 helper: 172.22.88.129 is LAN", bb.is_rfc1918_lan_ipv4(LAN_B + "129"))
    check("RFC1918 helper: 192.0.2.1 is not LAN", not bb.is_rfc1918_lan_ipv4("192.0.2.1"))
    check("RFC1918 helper: shared address space 100.64.0.9 is not LAN", not bb.is_rfc1918_lan_ipv4("100.64.0.9"))

    env = Env()
    env.event(LAN_A + "30", "192.0.2.1", 22)          # blocked flow reported with a documentation destination
    env.event(LAN_A + "142", "198.51.100.34", 22)
    env.event(LAN_A + "144", "203.0.113.34", 445)
    env.event(LAN_B + "129", LAN_A + "34", 22)         # MUST: IoT device -> LAN file server SSH
    env.event(LAN_A + "134", LAN_A + "30", 445)        # MUST: LAN laptop -> LAN monitor host SMB
    env.event(LAN_A + "33", "8.8.4.4", 22)            # MUST: LAN host -> public address SSH
    env.event(LAN_B + "129", "9.9.9.9", 3389)          # MUST: IoT device -> public address RDP
    env.event(LAN_A + "34", "8.8.4.4", 443)           # ordinary public HTTPS is not an admin port
    s = env.sensitive()
    g = lambda ip: s.get(ip, set())
    check("quiet: documentation destination 192.0.2.1:22 not counted", 22 not in g(LAN_A + "30"), str(g(LAN_A + "30")))
    check("quiet: documentation destination 198.51.100.34:22 not counted", 22 not in g(LAN_A + "142"), str(g(LAN_A + "142")))
    check("quiet: documentation destination 203.0.113.34:445 not counted", 445 not in g(LAN_A + "144"), str(g(LAN_A + "144")))
    check("MUST ALERT: IoT device -> LAN server:22 still sensitive", 22 in g(LAN_B + "129"), str(g(LAN_B + "129")))
    check("MUST ALERT: LAN laptop -> LAN host:445 still sensitive", 445 in g(LAN_A + "134"), str(g(LAN_A + "134")))
    check("MUST ALERT: LAN host -> public 8.8.4.4:22 still sensitive", 22 in g(LAN_A + "33"), str(g(LAN_A + "33")))
    check("MUST ALERT: IoT -> public 9.9.9.9:3389 still sensitive", 3389 in g(LAN_B + "129"), str(g(LAN_B + "129")))
    check("ordinary public HTTPS 443 not counted as admin port", 443 not in g(LAN_A + "34"), str(g(LAN_A + "34")))


# ---------------------------------------------------------------------------
# 3. Wording, end to end: repeated documentation-destination flow stays quiet;
#    a real probe alerts, with "still learning" or "frozen" wording.
# ---------------------------------------------------------------------------
def test_wording_end_to_end() -> None:
    if not RATTLE.is_file():
        check("birdbrain-audit binary available for end-to-end runs", False, str(RATTLE))
        return
    env = Env()
    # False alarm: the same blocked flow to a documentation address, every run.
    for k in range(3):
        env.event(LAN_A + "30", "192.0.2.1", 22, T0 + k * 1800)
        rc, ev = env.run(T0 + k * 1800 + 60)
        check(f"quiet: blocked flow to 192.0.2.1:22 raises no BirdBrain alert (run {k + 1})",
              rc == 0 and not alerts_for(ev, LAN_A + "30"), json.dumps([e.get("title") for e in ev]))

    # Real problem while learning: LAN laptop probes SMB on the file server.
    env.event(LAN_A + "134", LAN_A + "34", 445, T0 + 3 * 1800)
    rc, ev = env.run(T0 + 3 * 1800 + 60)
    a = alerts_for(ev, LAN_A + "134")
    check("MUST ALERT: LAN admin-port probe while learning alerts", len(a) == 1, json.dumps([e.get("title") for e in ev]))
    if a:
        check("wording: learning profile says 'still learning'", "still learning" in a[0]["message"], a[0]["message"])
        check("wording: learning profile does not claim a frozen baseline",
              "frozen behavioral baseline" not in a[0]["message"], a[0]["message"])

    # Freeze the laptop profile, probe again: wording says frozen.
    c = sqlite3.connect(env.db)
    c.execute("UPDATE birdbrain_profiles SET baseline_frozen=1, days_observed=8 WHERE host_ip=?", (LAN_A + "134",))
    c.commit()
    c.close()
    env.event(LAN_A + "134", LAN_A + "34", 3389, T0 + 4 * 1800)
    rc, ev = env.run(T0 + 4 * 1800 + 60)
    a = alerts_for(ev, LAN_A + "134")
    check("MUST ALERT: LAN admin-port probe on frozen profile alerts", len(a) == 1, json.dumps([e.get("title") for e in ev]))
    if a:
        check("wording: frozen profile says 'frozen behavioral baseline'", "frozen behavioral baseline" in a[0]["message"], a[0]["message"])


# ---------------------------------------------------------------------------
# 4. Repeat grouping
# ---------------------------------------------------------------------------
def test_repeat_grouping() -> None:
    rc_db = sqlite3.connect(":memory:")
    bb.ensure_repeat_table(rc_db)
    t0 = int(T0 * 1000)
    half_hour = 1800000
    h1, h2 = LAN_A + "30", LAN_A + "134"
    sig22 = bb.alert_signature("BEHAVIORAL_ANOMALY", ["SENSITIVE_ADMIN_PORT_PROBE"], {22})
    sig22445 = bb.alert_signature("BEHAVIORAL_ANOMALY", ["SENSITIVE_ADMIN_PORT_PROBE"], {22, 445})
    seq = [bb.should_emit_alert(rc_db, h1, sig22, 3, t0 + i * half_hour)[0] for i in range(6)]
    check("repeat: first alert posted, next 5 unchanged repeats grouped", seq == [True, False, False, False, False, False], str(seq))
    check("MUST ALERT: new admin port 445 added -> posted", bb.should_emit_alert(rc_db, h1, sig22445, 3, t0 + 7 * half_hour)[0])
    check("MUST ALERT: severity rises to CRITICAL -> posted", bb.should_emit_alert(rc_db, h1, sig22445, 4, t0 + 8 * half_hour)[0])
    check("repeat after severity rise grouped", not bb.should_emit_alert(rc_db, h1, sig22445, 4, t0 + 9 * half_hour)[0])
    check("MUST ALERT: other host first alert posted", bb.should_emit_alert(rc_db, h2, sig22, 3, t0 + 9 * half_hour)[0])
    check("reminder posted after 24 h", bb.should_emit_alert(rc_db, h1, sig22445, 4, t0 + 8 * half_hour + 86400000)[0])
    check("reminder interval default is 24 h", bb.REPEAT_REMINDER_SEC == 86400, str(bb.REPEAT_REMINDER_SEC))
    rc_db.close()


def test_repeat_grouping_end_to_end() -> None:
    """A frozen host that keeps probing: the alert is posted once, not every run."""
    if not RATTLE.is_file():
        return
    env = Env()
    # Build a profile for the laptop and freeze it before the probe starts.
    env.event(LAN_A + "134", "8.8.4.4", 443, T0)
    env.run(T0)
    c = sqlite3.connect(env.db)
    c.execute("UPDATE birdbrain_profiles SET baseline_frozen=1, days_observed=8 WHERE host_ip=?", (LAN_A + "134",))
    frozen = c.execute("SELECT COUNT(*) FROM birdbrain_profiles WHERE host_ip=? AND baseline_frozen=1", (LAN_A + "134",)).fetchone()[0]
    c.commit()
    c.close()
    check("repeat e2e setup: laptop profile frozen", frozen == 1, str(frozen))
    posted = []
    frozen_seen = []
    # Runs every 10 minutes, all inside the same hour, so the alert's reasons
    # stay unchanged and only repeat grouping decides whether it is posted.
    step = 600
    for k in range(5):
        env.event(LAN_A + "134", LAN_A + "34", 445, T0 + 60 + k * step)
        rc, ev = env.run(T0 + 120 + k * step)
        posted.append(len(alerts_for(ev, LAN_A + "134")))
        c = sqlite3.connect(env.db)
        frozen_seen.append(c.execute("SELECT baseline_frozen FROM birdbrain_profiles WHERE host_ip=?", (LAN_A + "134",)).fetchone()[0])
        c.close()
    check("repeat e2e: profile stayed frozen during the runs", frozen_seen == [1] * 5, str(frozen_seen))
    check("repeat e2e: unchanged frozen-host admin probe posted once across 5 runs",
          posted == [1, 0, 0, 0, 0], str(posted))
    # A new admin port changes the alert -> posted again.
    env.event(LAN_A + "134", LAN_A + "34", 3389, T0 + 120 + 5 * step)
    rc, ev = env.run(T0 + 180 + 5 * step)
    check("MUST ALERT: repeat e2e posts again when a new admin port appears",
          len(alerts_for(ev, LAN_A + "134")) == 1, json.dumps([e.get("message") for e in ev]))


def main() -> int:
    for fn in (test_documentation_ranges, test_wording_end_to_end, test_repeat_grouping, test_repeat_grouping_end_to_end):
        try:
            fn()
        except Exception as exc:  # a crash is a failure, never a silent skip
            import traceback
            traceback.print_exc()
            check(fn.__name__ + " crashed", False, repr(exc))
    bad = [n for n, ok in RESULTS if not ok]
    print(f"SUMMARY {len(RESULTS) - len(bad)}/{len(RESULTS)} passed; failed={bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
