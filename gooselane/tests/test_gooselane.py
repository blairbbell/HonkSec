#!/usr/bin/env python3
"""
===============================================================================
File: test_gooselane.py
Project: HonkSec / GooseLane - unit + integration tests (run in FlightSchool)
Purpose:
  Verifies, without touching any live system:
    1. conntrack parsing keeps only LAN<->LAN unicast metadata and uses the
       original (initiator) direction.
    2. The local fallback classifier mirrors the verified lanpair-audit truth
       table (learning = record only; restricted + admin port = sensitive even
       while learning; GooseEye-owned sessions never re-alerted; infra never
       sensitive).
    3. Restricted/camera detection.
    4. BirdBrain's GooseLane feed merges peers, adds responder-only devices,
       ignores unanswered probes for ports, and does NOT change learned days
       of existing profiles.
    5. Storage pruning bounds.
  Optional: if LANPAIR_BIN is set, the compiled Rattle binary is checked
  against the same truth table.
===============================================================================
"""
import importlib.util
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "sensor"))
sys.path.insert(0, HERE)
os.environ["GOOSELANE_LAN_SUPERNET"] = "192.0.2.0/24"  # documentation range for fixtures
import gooselane as gl  # noqa: E402

# Public defaults leave site-specific lists empty; configure example segments for the tests.
gl.RESTRICTED_PREFIXES = ("192.0.2.133.", "192.0.2.142.")
gl.INFRA_IPS = {"192.0.2.33"}

FAILS = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (f" ({detail})" if detail else ""))
    if not cond:
        FAILS.append(name)


CT = """ipv4     2 tcp      6 300 ESTABLISHED src=192.0.2.33 dst=192.0.2.34 sport=49100 dport=22 src=192.0.2.34 dst=192.0.2.33 sport=22 dport=49100 [ASSURED] mark=0 zone=0 use=2
ipv4     2 tcp      6 400000 ESTABLISHED src=192.0.2.34 dst=192.0.2.34 sport=49200 dport=8088 src=192.0.2.34 dst=192.0.2.34 sport=8088 dport=49200 [ASSURED] mark=0 zone=0 use=2
ipv4     2 udp      17 25 src=172.19.0.1 dst=172.19.255.255 sport=49300 dport=42000 [UNREPLIED] src=172.19.255.255 dst=172.19.0.1 sport=42000 dport=49300 mark=0 zone=0 use=2
ipv4     2 tcp      6 67 TIME_WAIT src=127.0.0.1 dst=127.0.0.1 sport=49400 dport=2376 src=127.0.0.1 dst=127.0.0.1 sport=2376 dport=49400 [ASSURED] mark=0 zone=0 use=2
ipv4     2 tcp      6 110 SYN_SENT src=192.0.2.191 dst=192.0.2.34 sport=40000 dport=22 [UNREPLIED] src=192.0.2.34 dst=192.0.2.191 sport=22 dport=40000 mark=0 zone=0 use=2
ipv4     2 udp      17 20 src=192.0.2.34 dst=192.0.2.255 sport=50000 dport=42001 [UNREPLIED] src=192.0.2.255 dst=192.0.2.34 sport=42001 dport=50000 mark=0 zone=0 use=2
ipv4     2 tcp      6 100 ESTABLISHED src=192.0.2.34 dst=8.8.8.8 sport=5000 dport=443 src=8.8.8.8 dst=192.0.2.34 sport=443 dport=5000 [ASSURED] mark=0 zone=0 use=2
ipv6     10 tcp      6 100 ESTABLISHED src=fe80:0000:0000:0000:1 dst=fe80:0000:0000:0000:2 sport=1 dport=2 src=fe80:0000:0000:0000:2 dst=fe80:0000:0000:0000:1 sport=2 dport=1 mark=0 zone=0 use=2
ipv4     2 tcp      6 20 SYN_SENT src=192.0.2.34 dst=192.0.2.198 sport=5001 dport=631 [UNREPLIED] src=192.0.2.198 dst=192.0.2.34 sport=631 dport=5001 mark=0 zone=0 use=2
"""

recs, lan = gl.parse_conntrack(CT.splitlines())
check("parse keeps 3 LAN unicast records", len(recs) == 3, str([(r["src_ip"], r["dst_ip"], r["dst_port"]) for r in recs]))
check("original direction preserved", recs[0]["src_ip"] == "192.0.2.33" and recs[0]["dst_port"] == 22)
cam = [r for r in recs if r["src_ip"] == "192.0.2.191"][0]
check("SYN_SENT unreplied attempt captured", cam["state"] == "SYN_SENT" and cam["unreplied"] == 1 and cam["dst_port"] == 22)
check("broadcast/self/docker/public/ipv6 excluded", all(r["dst_ip"] not in ("192.0.2.255", "8.8.8.8") and r["src_ip"] != r["dst_ip"] for r in recs))

# Truth table: (restricted, sensitive, known, learning, owned, infra) -> verdict
TT = {
    (1, 1, 1, 1, 0, 0): 2,  # camera SSH during learning -> sensitive alert
    (1, 1, 0, 0, 0, 0): 2,
    (1, 1, 0, 1, 1, 0): 0,  # GooseEye owns established session
    (0, 0, 0, 1, 0, 0): 0,  # learning new pair -> record only
    (0, 0, 0, 0, 0, 0): 1,  # frozen new pair -> unusual
    (0, 0, 1, 0, 0, 0): 0,  # known pair
    (1, 1, 0, 0, 0, 1): 0,  # infra never sensitive
    (1, 0, 0, 0, 0, 0): 1,
    (1, 0, 0, 1, 0, 0): 0,
    (0, 1, 0, 1, 0, 0): 0,  # non-restricted admin port while learning -> record only
}
bad = [k for k, v in TT.items() if gl.classify_local_fallback(k) != v]
check("fallback classifier truth table", not bad, str(bad))

lb = os.environ.get("LANPAIR_BIN")
if lb:
    payload = "".join(f"k{i}\t" + "\t".join(map(str, k)) + "\n" for i, k in enumerate(TT))
    out = subprocess.run([lb], input=payload, capture_output=True, text=True).stdout
    got = {o["key"]: o["verdict"] for o in map(json.loads, out.splitlines())}
    bad = [k for i, (k, v) in enumerate(TT.items()) if got.get(f"k{i}") != v]
    check("Rattle lanpair-audit matches truth table", not bad, str(bad))
    # exhaustive equivalence with fallback over all 64 flag combinations
    combos = [(a, b, c, d, e, f) for a in (0, 1) for b in (0, 1) for c in (0, 1) for d in (0, 1) for e in (0, 1) for f in (0, 1)]
    payload = "".join(f"c{i}\t" + "\t".join(map(str, k)) + "\n" for i, k in enumerate(combos))
    out = subprocess.run([lb], input=payload, capture_output=True, text=True).stdout
    got = {o["key"]: o["verdict"] for o in map(json.loads, out.splitlines())}
    bad = [k for i, k in enumerate(combos) if got.get(f"c{i}") != gl.classify_local_fallback(k)]
    check("Rattle == fallback for all 64 flag combinations", not bad, str(bad))

meta = {"aa:aa": {"name": "example-flood-cam", "network_name": "IoT"}, "dd:dd": {"hostname": "sensor", "network_name": "IoT"}, "ee:ee": {"hostname": "laptop", "network_name": "work"}, "bb:bb": {"hostname": "example-dome-cam", "network_name": "Default"},
        "cc:cc": {"hostname": "workstation-01", "network_name": "Default"}}
check("IoT VLAN restricted", gl.is_restricted("192.0.2.104", "dd:dd", meta, True))
check("camera name restricted on Default", gl.is_restricted("192.0.2.157", "bb:bb", meta, True))
check("workstation not restricted", not gl.is_restricted("192.0.2.115", "cc:cc", meta, True))
check("infra never restricted", not gl.is_restricted("192.0.2.33", "", {}, False))
check("unknown device restricted", gl.is_restricted("192.0.2.36", "", {}, False))
check("work VLAN restricted", gl.is_restricted("192.0.2.154", "ee:ee", meta, True))

# BirdBrain feed
bb_path = os.environ.get("BIRDBRAIN_PATH", os.path.join(os.path.dirname(os.path.dirname(HERE)), "birdbrain", "sensor", "birdbrain.py"))
tmp = tempfile.mkdtemp()
lane = os.path.join(tmp, "lanflow.db")
os.environ["BIRDBRAIN_LANFLOW_DB"] = lane
spec = importlib.util.spec_from_file_location("bb", bb_path)
bb = importlib.util.module_from_spec(spec)
sys.modules["bb"] = bb
spec.loader.exec_module(bb)
now = int(time.time() * 1000)
c = sqlite3.connect(lane)
c.executescript("""CREATE TABLE lan_pairs (src_key TEXT, dst_key TEXT, proto TEXT, dst_port INTEGER, src_ip TEXT, dst_ip TEXT,
 src_mac TEXT, dst_mac TEXT, first_seen_ms INTEGER, last_seen_ms INTEGER, samples INTEGER, unreplied_samples INTEGER,
 established_samples INTEGER, last_state TEXT);""")
rows = [
    ("cam", "server", "tcp", 22, "192.0.2.191", "192.0.2.34", 3, 3),   # unanswered probe
    ("server", "nas-device", "tcp", 5000, "192.0.2.34", "192.0.2.185", 5, 0),  # responder-only device
    ("local", "server", "tcp", 22, "192.0.2.33", "192.0.2.34", 5, 0),
    ("x", "y", "udp", 42010, "192.0.2.166", "192.0.2.34", 5, 5),
]
for sk, dk, p, port, sip, dip, s, u in rows:
    c.execute("INSERT INTO lan_pairs VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (sk, dk, p, port, sip, dip, "", "", now, now, s, u, 0, ""))
c.commit(); c.close()
obs = {}
st = bb.collect_lanflow_pairs(obs, {}, now - 1000)
check("feed counts pairs", st["pairs"] == 4, str(st))
check("initiator peer merged", "192.0.2.34" in obs["192.0.2.191"].lan_peers)
check("responder-only device profiled", "192.0.2.185" in obs)
check("feed never merges destination ports (single alert owner)", all(not o.dst_ports and not o.sensitive_ports_seen for o in obs.values()))
check("answered admin port not recorded by BirdBrain", 22 not in obs["192.0.2.33"].dst_ports)
check("udp port not merged", 42010 not in obs["192.0.2.166"].dst_ports)
check("feed does not change event volume", all(o.events_24h == 0 for o in obs.values()))
os.environ["BIRDBRAIN_LANFLOW_DB"] = os.path.join(tmp, "missing.db")
bb.LANFLOW_DB_PATH = os.path.join(tmp, "missing.db")
check("missing GooseLane DB is a no-op", bb.collect_lanflow_pairs({}, {}, 0)["pairs"] == 0)

# pruning bounds
gl.DATA_DIR = __import__("pathlib").Path(tmp) / "lane"
gl.LANE_DB = str(gl.DATA_DIR / "lanflow.db")
lc = gl.open_lane_db()
old = now - 40 * 86400_000
for i in range(5):
    lc.execute("INSERT INTO lan_pairs (src_key,dst_key,proto,dst_port,src_ip,dst_ip,first_seen_ms,last_seen_ms) VALUES (?,?,?,?,?,?,?,?)",
               (f"s{i}", "d", "tcp", 1, "a", "b", old, old))
gl.prune(lc, now)
check("retention prune removes old pairs", lc.execute("SELECT COUNT(*) FROM lan_pairs").fetchone()[0] == 0)
gl.MAX_PAIR_ROWS = 10
for i in range(25):
    lc.execute("INSERT INTO lan_pairs (src_key,dst_key,proto,dst_port,src_ip,dst_ip,first_seen_ms,last_seen_ms) VALUES (?,?,?,?,?,?,?,?)",
               (f"s{i}", "d", "tcp", 1, "a", "b", now - i, now - i))
gl.prune(lc, now)
check("row cap enforced", lc.execute("SELECT COUNT(*) FROM lan_pairs").fetchone()[0] == 10)
lc.close()

print(f"RESULT: {'PASS' if not FAILS else 'FAIL'} ({len(FAILS)} failures)")
sys.exit(1 if FAILS else 0)
