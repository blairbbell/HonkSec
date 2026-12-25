#!/usr/bin/env python3
"""
===============================================================================
File: test_birdbrain_admin_probe.py
Project: HonkSec / BirdBrain - tests for the familiar-device admin-port probe alert
Purpose:
  Verifies, offline with temporary databases and zero network/SSH calls, the
  alert raised when a familiar device whose BirdBrain profile is FROZEN tries
  admin ports it never used while learning:
    - fires (HIGH, alert-only) when such a device reaches 3 or more distinct
      never-used admin ports within the window, across LAN targets;
    - stays quiet for admin ports the device used while learning, for ordinary
      service ports, for one or two new admin ports, for new ports spread
      hours apart, for devices still learning, and for restricted (IoT/guest)
      or unknown devices, which stay with GooseLane and GooseEye;
    - stays quiet when GooseLane already alerted on the same ports, during the
      vulnerability-scan window, and when the learned history is incomplete;
    - groups unchanged repeats and posts again when another new admin port
      appears;
    - fails quiet when the installed birdbrain-audit lacks --admin-probe.
  The decision comes from the real birdbrain-audit binary (BB_RATTLE_BIN),
  reached through a stubbed SSH call. All fixtures are synthetic.

  Address plan: LAN devices use 172.31.86.0/24 and 172.22.88.0/24 (generic
  RFC 1918 examples); documentation ranges are not used as LAN addresses.

Usage:
  BB_RATTLE_BIN=/path/to/birdbrain-audit python3 birdbrain/tests/test_birdbrain_admin_probe.py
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
from pathlib import Path
from zoneinfo import ZoneInfo

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
SENSOR = HERE.parent / "sensor" if (HERE.parent / "sensor" / "birdbrain.py").is_file() else HERE
SCHEMA = Path(os.environ.get("BB_SCHEMA", str(ROOT / "flightschool" / "schema.sql")))
RATTLE = Path(os.environ.get("BB_RATTLE_BIN", "/usr/local/bin/birdbrain-audit"))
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
gl_dir = ROOT / "gooselane" / "sensor"
gl = load("gooselane", (gl_dir / "gooselane.py") if (gl_dir / "gooselane.py").is_file() else SENSOR / "gooselane.py")

# --- stub every SSH call: run the local birdbrain-audit binary instead -------
SSH_CALLS: list[str] = []
REAL_RUN = subprocess.run


class Proc:
    """Minimal stand-in for subprocess.CompletedProcess."""

    def __init__(self, rc: int, out: str = "", err: str = "") -> None:
        self.returncode, self.stdout, self.stderr = rc, out, err


def fake_run(argv, *a, **kw):
    """Replace 'ssh ... birdbrain-audit <flags>' with the local binary; refuse others."""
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

# --- synthetic clock (UTC so the scan window is predictable) -----------------
TZ = ZoneInfo("UTC")
bb.LOCAL_TZ = TZ


def at(day: int, hour: int, minute: int = 0) -> float:
    """Epoch seconds for June <day> 2026 at hour:minute UTC."""
    return datetime.datetime(2026, 6, day, hour, minute, tzinfo=TZ).timestamp()


T_LEARN = at(10, 12)     # Wednesday: learning passes
T_FROZEN = at(14, 12)    # Sunday: frozen passes
CLOCK = [T_LEARN]
bb.time.time = lambda: CLOCK[0]
bb.datetime.datetime = type("DT", (datetime.datetime,), {
    "now": classmethod(lambda cls, tz=None: datetime.datetime.fromtimestamp(CLOCK[0], tz)),
})
POSTED: list[dict] = []
bb.http_post_json = lambda url, body, timeout=15: POSTED.append(body) or {"ok": True}

# Synthetic devices (locally administered MACs, invented names).
A = "172.31.40."
B = "172.22.55."
LAPTOP = A + "33"
WORKSTATION = A + "115"
MACBOOK = A + "131"
MONITOR = A + "30"
SERVER = A + "34"
AP = A + "124"
CONTROLLER = A + "59"
NAS = A + "133"
IOT = B + "129"
LEARNER = A + "144"
DEVS = {
    LAPTOP: ("02:00:00:00:30:33", "fs-laptop", "Default"),
    WORKSTATION: ("02:00:00:00:30:0f", "fs-workstation", "Default"),
    MACBOOK: ("02:00:00:00:30:1f", "fs-macbook", "Default"),
    MONITOR: ("02:00:00:00:30:30", "fs-monitor-host", "Default"),
    SERVER: ("02:00:00:00:30:34", "fs-server", "Default"),
    AP: ("02:00:00:00:30:18", "fs-access-point", "Default"),
    CONTROLLER: ("02:00:00:00:30:59", "fs-controller", "Default"),
    NAS: ("02:00:00:00:30:21", "fs-nas", "Default"),
    IOT: ("02:00:00:00:20:1d", "fs-iot-plug", "IoT"),
    LEARNER: ("02:00:00:00:30:2c", "fs-learner", "Default"),
}
UNKNOWN_IP = A + "153"


class Env:
    """Fresh synthetic GooseWatch DB and GooseLane DB in a temporary directory."""

    def __init__(self) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix="bb-admin-probe-"))
        self.ev = self.dir / "events.db"
        self.lane_dir = self.dir / "lane"
        self.lane_dir.mkdir()
        self.lane = self.lane_dir / "lanflow.db"
        c = sqlite3.connect(self.ev)
        c.executescript(SCHEMA.read_text())
        now = int(CLOCK[0] * 1000)
        for ip, (mac, name, net) in DEVS.items():
            c.execute("INSERT OR REPLACE INTO clients (mac, ip, name, hostname, vendor, network_name, vlan_id,"
                      " is_wired, last_seen, updated_at) VALUES (?,?,?,?,?,?,?,0,?,?)",
                      (mac, ip, name, name, "Synthetic", net, 0, now, now))
        c.commit()
        c.close()
        gl.DATA_DIR = self.lane_dir
        gl.LANE_DB = str(self.lane)
        gl.open_lane_db().close()
        bb.GOOSEWATCH_DB_PATH = str(self.ev)
        bb.LANFLOW_DB_PATH = str(self.lane)
        bb.LOCAL_PIHOLE_DB = str(self.dir / "none.db")
        bb.SERVER_PIHOLE_DB = str(self.dir / "none.db")
        bb.SERVER_HOST = ""
        bb.LOCK_PATH = str(self.dir / "bb.lock")
        bb.GOOSEEGGS_STATE_PATH = self.dir / "no-eggs.json"
        bb.GREENBONE_SNAPSHOT_PATH = self.dir / "no-greenbone.json"

    def pair(self, src: str, dst: str, port: int, ts: float, proto: str = "tcp", src_key: str | None = None) -> None:
        """Insert or refresh one synthetic GooseLane LAN pair (initiator src -> dst:port)."""
        mac = DEVS.get(src, ("",))[0]
        ms = int(ts * 1000)
        c = sqlite3.connect(self.lane)
        c.execute(
            "INSERT INTO lan_pairs (src_key, dst_key, proto, dst_port, src_ip, dst_ip, src_mac, dst_mac,"
            " first_seen_ms, last_seen_ms, samples, unreplied_samples, established_samples, last_state)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,1,0,0,'MIRROR')"
            " ON CONFLICT(src_key, dst_key, proto, dst_port) DO UPDATE SET last_seen_ms=excluded.last_seen_ms,"
            " samples=lan_pairs.samples+1",
            (src_key or mac or src, dst, proto, port, src, dst, mac, "", ms, ms))
        c.commit()
        c.close()

    def coverage_marker(self, ts: float) -> None:
        """A harmless non-admin pair that sets how far back lan_pairs reach."""
        self.pair(SERVER, NAS, 5000, ts)

    def gw_event(self, tool: str, code: str, src: str, port: int, ts: float) -> None:
        """Insert a stored alert from another tool (GooseLane/GooseEye)."""
        ms = int(ts * 1000)
        c = sqlite3.connect(self.ev)
        c.execute("INSERT INTO events (event_id, ts_ms, kind, source_api, event_code, src_ip, dst_ip, dst_port,"
                  " protocol, risk_code, risk_label, flags_mask, flags_csv, actionable, raw_json, source_tool, ingested_at)"
                  " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                  (f"{tool}:{code}:{src}:{port}:{ms}", ms, "lan_pair", tool, code, src, SERVER, port,
                   "TCP", 3, "HIGH", 0, "", 0, "{}", tool, ms))
        c.commit()
        c.close()

    def set_frozen(self, ip: str, frozen_at: float) -> None:
        """Mark a device profile frozen at frozen_at."""
        c = sqlite3.connect(self.ev)
        c.execute("UPDATE birdbrain_profiles SET baseline_frozen=1, frozen_at_ms=?, days_observed=8 WHERE profile_key=?",
                  (int(frozen_at * 1000), DEVS[ip][0]))
        c.commit()
        c.close()

    def admin_state(self) -> dict[str, int]:
        """history_ready per profile_key."""
        c = sqlite3.connect(self.ev)
        try:
            rows = c.execute("SELECT profile_key, history_ready FROM birdbrain_admin_state").fetchall()
        except sqlite3.OperationalError:
            rows = []
        c.close()
        return dict(rows)

    def run(self, ts: float):
        """Run one BirdBrain pass at ts; return (rc, posted events)."""
        CLOCK[0] = ts
        POSTED.clear()
        rc = bb.run_once()
        return rc, [e for p in POSTED for e in (p.get("events") or [])]


def probe_alerts(events, ip=None):
    """Familiar-device admin-probe alerts, optionally for one source IP."""
    return [e for e in events if e.get("event_code") == "BIRDBRAIN_FAMILIAR_ADMIN_PROBE"
            and (ip is None or e.get("src_ip") == ip)]


def titles(events) -> str:
    return json.dumps([e.get("title") for e in events])


# Normal admin-port use while learning.
NORMAL = [
    (LAPTOP, SERVER, 22),
    (WORKSTATION, SERVER, 22),
    (WORKSTATION, NAS, 445),
    (MACBOOK, NAS, 445),
    (MONITOR, SERVER, 22),
    (SERVER, NAS, 445),
    (AP, CONTROLLER, 8080),
]


def learn_phase(env: Env, normal) -> None:
    """Two BirdBrain passes while learning, with the given normal admin-port use."""
    env.coverage_marker(T_LEARN - 86400)
    for src, dst, port in normal:
        env.pair(src, dst, port, T_LEARN - 3600)
    env.run(T_LEARN)
    env.run(T_LEARN + 1800)


def freeze_all(env: Env, except_ips=()) -> None:
    """Freeze every device profile except except_ips, then run the first frozen pass."""
    for ip in DEVS:
        if ip not in except_ips:
            env.set_frozen(ip, T_LEARN + 3600)
    env.run(T_FROZEN - 1800)


def scenario_never_used_ports_alert() -> None:
    """A familiar frozen laptop tries admin ports it never used: alert once."""
    env = Env()
    learn_phase(env, NORMAL)
    freeze_all(env)
    check("setup: laptop history locked after freezing", env.admin_state().get(DEVS[LAPTOP][0]) == 1, str(env.admin_state()))
    # Laptop probes the server on 22 (learned), 445, 8080, 3389 (never used) plus ordinary ports.
    for p in (22, 445, 8080, 80, 443, 8123, 32400, 3389):
        env.pair(LAPTOP, SERVER, p, T_FROZEN)
    rc, ev = env.run(T_FROZEN + 60)
    pa = probe_alerts(ev, LAPTOP)
    check("MUST ALERT: familiar frozen device tries 3 never-used admin ports -> alerts once", len(pa) == 1, titles(ev))
    if pa:
        raw = json.loads(pa[0]["raw_json"])
        check("alert lists the never-used admin ports 445, 3389, 8080 (learned 22 and ordinary ports excluded)",
              raw["new_admin_ports"] == [445, 3389, 8080], str(raw))
        check("alert is HIGH and alert-only", pa[0]["severity"] == "HIGH" and "Alert-only" in pa[0]["message"])
    check("decision used the verified --admin-probe mode", any("--admin-probe" in c for c in SSH_CALLS))
    counts = []
    for k in (600, 1200, 1800):
        rc, ev = env.run(T_FROZEN + 60 + k)
        counts.append(len(probe_alerts(ev, LAPTOP)))
    check("repeat runs: unchanged probe grouped (0 re-posts)", counts == [0, 0, 0], str(counts))
    env.pair(LAPTOP, SERVER, 5900, T_FROZEN + 60 + 1800 + 60)
    rc, ev = env.run(T_FROZEN + 60 + 1800 + 120)
    check("repeat grouping: an additional never-used admin port posts again", len(probe_alerts(ev, LAPTOP)) == 1, titles(ev))


def scenario_used_ports_quiet() -> None:
    """Admin ports the device used while learning never trigger the alert."""
    env = Env()
    learn_phase(env, NORMAL)
    freeze_all(env)
    t = T_FROZEN
    for src, dst, port in NORMAL:
        env.pair(src, dst, port, t)
    for p in (80, 443, 8123, 32400):
        env.pair(MACBOOK, SERVER, p, t)
    # A remote-access source outside RFC 1918 (shared address space) is never a LAN pair source.
    for p in (22, 445, 8080):
        env.pair("100.64.0.9", SERVER, p, t)
    rc, ev = env.run(t + 60)
    check("quiet: familiar devices reuse only admin ports they learned (+ ordinary ports, non-LAN source)",
          len(probe_alerts(ev)) == 0, titles(ev))

    # Used port on a different target is still a used port.
    env.pair(WORKSTATION, MONITOR, 445, t + 300)
    env.pair(WORKSTATION, NAS, 22, t + 300)
    rc, ev = env.run(t + 360)
    check("quiet: workstation uses learned 445 on another host plus one new port 22", len(probe_alerts(ev, WORKSTATION)) == 0, titles(ev))

    # Monitor host checks the NAS: only 2 admin ports (22, 445).
    for p in (5000, 5001, 2049, 111, 139, 548, 873, 80, 443, 22, 445):
        env.pair(MONITOR, NAS, p, t + 600)
    rc, ev = env.run(t + 900)
    check("quiet: routine NAS check touches 2 admin ports (22, 445) -> no alert", len(probe_alerts(ev, MONITOR)) == 0, titles(ev))

    env.pair(MACBOOK, SERVER, 22, t + 1200)
    rc, ev = env.run(t + 1500)
    check("quiet: one never-used admin port only", len(probe_alerts(ev)) == 0, titles(ev))
    env.pair(MACBOOK, SERVER, 8080, t + 1600)
    rc, ev = env.run(t + 1800)
    check("quiet: two never-used admin ports stay below the threshold of 3", len(probe_alerts(ev)) == 0, titles(ev))
    env.pair(MACBOOK, MONITOR, 3389, t + 1900)
    rc, ev = env.run(t + 2100)
    check("MUST ALERT: familiar device tries 3 never-used admin ports across LAN targets",
          len(probe_alerts(ev, MACBOOK)) == 1, titles(ev))

    env2 = Env()
    learn_phase(env2, NORMAL)
    freeze_all(env2)
    spread = []
    for i, p in enumerate((8080, 3389, 5900)):  # none of these was learned by the workstation
        env2.pair(WORKSTATION, SERVER, p, t + i * 3 * 3600)
        rc, ev = env2.run(t + i * 3 * 3600 + 60)
        spread += probe_alerts(ev)
    rc, ev = env2.run(t + 6 * 3600 + 120)
    spread += probe_alerts(ev)
    check("quiet: 3 never-used admin ports hours apart (not sudden), no alert on any run", len(spread) == 0, titles(spread))


def scenario_learning_and_others() -> None:
    """Learning, restricted and unknown devices are not judged by this rule."""
    env = Env()
    # The IoT and unknown devices get a profile and learned history of their own,
    # and both profiles are frozen, so only the familiar-device check can keep
    # them quiet.
    learn_phase(env, NORMAL + [(LEARNER, SERVER, 22), (IOT, SERVER, 22), (UNKNOWN_IP, SERVER, 22)])
    freeze_all(env, except_ips=(LEARNER,))
    env.set_frozen(IOT, T_LEARN + 3600)
    t = T_FROZEN
    c = sqlite3.connect(env.ev)
    c.execute("UPDATE birdbrain_profiles SET baseline_frozen=1, frozen_at_ms=?, days_observed=8 WHERE host_ip=?",
              (int((T_LEARN + 3600) * 1000), UNKNOWN_IP))
    c.commit()
    n_unknown = c.execute("SELECT COUNT(*) FROM birdbrain_profiles WHERE host_ip=? AND baseline_frozen=1",
                          (UNKNOWN_IP,)).fetchone()[0]
    c.close()
    env.run(T_FROZEN - 1200)
    st = env.admin_state()
    check("setup: IoT and unknown device profiles exist, frozen, history locked",
          n_unknown == 1 and st.get(DEVS[IOT][0]) == 1, f"unknown_frozen={n_unknown} state={st}")
    for p in (445, 8080, 3389, 5900):
        env.pair(LEARNER, SERVER, p, t)
        env.pair(IOT, SERVER, p, t)
        env.pair(UNKNOWN_IP, SERVER, p, t)
    rc, ev = env.run(t + 60)
    check("quiet: device still learning tries 4 never-used admin ports", len(probe_alerts(ev, LEARNER)) == 0, titles(ev))
    check("quiet: restricted IoT device stays with GooseLane", len(probe_alerts(ev, IOT)) == 0, titles(ev))
    check("quiet: unknown device stays with GooseEye", len(probe_alerts(ev, UNKNOWN_IP)) == 0, titles(ev))

    env2 = Env()
    learn_phase(env2, NORMAL)
    freeze_all(env2)
    for p in (445, 8080, 3389):
        env2.pair(LAPTOP, SERVER, p, t)
    env2.gw_event("gooselane", "GOOSELANE_SENSITIVE_ADMIN_ATTEMPT", LAPTOP, 445, t + 10)
    rc, ev = env2.run(t + 60)
    check("quiet: already alerted by GooseLane -> no duplicate", len(probe_alerts(ev, LAPTOP)) == 0, titles(ev))

    # Invented scan window for this test only: Sunday 11:00-13:00 UTC.
    # June 14 2026 is a Sunday.
    def probe_at(window, when):
        if window is None:
            os.environ.pop("HONKSEC_SCAN_WINDOW", None)
        else:
            os.environ["HONKSEC_SCAN_WINDOW"] = window
        env3 = Env()
        learn_phase(env3, NORMAL)
        freeze_all(env3)
        for port in (445, 8080, 3389):
            env3.pair(LAPTOP, SERVER, port, when - 60)
        return env3.run(when)

    os.environ["HONKSEC_TZ"] = "UTC"
    rc, ev = probe_at("Sun 11:00-Sun 13:00", t + 60)
    check("quiet: inside the configured scan window pauses BirdBrain", len(probe_alerts(ev)) == 0, titles(ev))
    rc, ev = probe_at("Sun 11:00-Sun 13:00", t + 3600 + 300)
    check("MUST ALERT: outside the configured scan window still alerts", len(probe_alerts(ev)) >= 1, titles(ev))
    rc, ev = probe_at("", t + 60)
    check("MUST ALERT: empty scan window never pauses", len(probe_alerts(ev)) >= 1, titles(ev))
    rc, ev = probe_at("not-a-window", t + 60)
    check("MUST ALERT: invalid scan window never pauses", len(probe_alerts(ev)) >= 1, titles(ev))
    os.environ.pop("HONKSEC_SCAN_WINDOW", None)


def scenario_incomplete_history() -> None:
    """Profiles frozen before recording began are judged only with enough stored history."""
    env = Env()
    learn_phase(env, NORMAL)
    for ip in DEVS:
        env.set_frozen(ip, T_LEARN - 3 * 86400)
    c = sqlite3.connect(env.ev)
    for tbl in ("birdbrain_admin_state", "birdbrain_admin_ports", "birdbrain_admin_meta"):
        c.execute(f"DELETE FROM {tbl}")
    c.commit()
    c.close()
    t = T_FROZEN
    for p in (445, 8080, 3389):
        env.pair(LAPTOP, SERVER, p, t)
    rc, ev = env.run(t + 60)
    check("quiet: frozen before recording and stored history too short -> silent",
          len(probe_alerts(ev)) == 0 and env.admin_state().get(DEVS[LAPTOP][0]) == 0, str(env.admin_state()))

    env = Env()
    learn_phase(env, NORMAL)
    for ip in DEVS:
        env.set_frozen(ip, T_LEARN - 1800)
    c = sqlite3.connect(env.ev)
    for tbl in ("birdbrain_admin_state", "birdbrain_admin_ports", "birdbrain_admin_meta"):
        c.execute(f"DELETE FROM {tbl}")
    c.commit()
    c.close()
    for p in (445, 8080, 3389):
        env.pair(LAPTOP, SERVER, p, t)
    rc, ev = env.run(t + 60)
    check("seeded from stored LAN pairs: never-used admin ports alert once", len(probe_alerts(ev, LAPTOP)) == 1, titles(ev))
    env.pair(WORKSTATION, SERVER, 22, t + 100)
    rc, ev = env.run(t + 300)
    check("seeded: workstation reuses its learned SSH (22) -> quiet", len(probe_alerts(ev, WORKSTATION)) == 0, titles(ev))


def scenario_engine_missing() -> None:
    """Old birdbrain-audit without --admin-probe: no alert, run still succeeds."""
    env = Env()
    learn_phase(env, NORMAL)
    freeze_all(env)
    for p in (445, 8080, 3389):
        env.pair(LAPTOP, SERVER, p, T_FROZEN)
    orig = bb.subprocess.run

    def old_binary(argv, *a, **kw):
        if argv and argv[0] == "ssh" and "--admin-probe" in argv[-1]:
            return Proc(2, "", "unknown argument")
        return orig(argv, *a, **kw)

    bb.subprocess.run = old_binary
    rc, ev = env.run(T_FROZEN + 60)
    bb.subprocess.run = orig
    check("fail quiet: birdbrain-audit without --admin-probe -> no alert, run ok", rc == 0 and len(probe_alerts(ev)) == 0)

    # GooseLane classifier missing -> nothing is familiar -> quiet.
    env = Env()
    learn_phase(env, NORMAL)
    freeze_all(env)
    for p in (445, 8080, 3389):
        env.pair(LAPTOP, SERVER, p, T_FROZEN)
    orig_loader = bb._load_gooselane_restricted

    def missing():
        raise ImportError("gooselane.py not found")

    bb._load_gooselane_restricted = missing
    sys.modules.pop("gooselane", None)
    rc, ev = env.run(T_FROZEN + 60)
    bb._load_gooselane_restricted = orig_loader
    check("fail quiet: GooseLane classifier unavailable -> no admin-probe alert", len(probe_alerts(ev)) == 0, titles(ev))


def main() -> int:
    if not RATTLE.is_file():
        check("birdbrain-audit binary available", False, str(RATTLE))
    for fn in (scenario_never_used_ports_alert, scenario_used_ports_quiet, scenario_learning_and_others,
               scenario_incomplete_history, scenario_engine_missing):
        try:
            fn()
        except Exception as exc:
            import traceback
            traceback.print_exc()
            check(fn.__name__ + " crashed", False, repr(exc))
    bad = [n for n, ok in RESULTS if not ok]
    print(f"SUMMARY {len(RESULTS) - len(bad)}/{len(RESULTS)} passed; failed={bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
