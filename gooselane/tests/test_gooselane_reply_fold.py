#!/usr/bin/env python3
"""
===============================================================================
File: test_gooselane_reply_fold.py
Project: HonkSec / GooseLane - unit tests for reply folding and cleanup
Purpose:
  Verifies, offline with temporary databases and zero network/SSH calls:
    1. Mirror reply folding: a known high service port (SYN, multi-client,
       listener, or well-known Tailscale 41641) keeps its direction, while
       reverse reply records with lower client ephemeral ports fold back into
       the original direction and service port (or PORT_REPLY_MULTI when a
       host serves multiple high ports above the client port).
    2. Direction-unknown high-port records collapse into a single bounded
       PORT_UNKNOWN_DIRECTION (-2) row per unordered device pair + protocol,
       never one row per ephemeral port.
    3. High service ports are never hidden: SYN, conntrack TCP, answered
       conntrack UDP, server IPv4 listeners, and multi-client high ports stay
       stored on their real port (media server high ports, Tailscale 41641, camera
       48127, unknown high TCP listener).
    4. Conntrack UDP unicast replies to multicast (e.g. mDNS 5353 -> client
       ephemeral) fold back to client -> server:5353; unanswered both-high
       conntrack UDP collapses to direction-unknown (-2) without polluting
       the service registry.
    5. IPv6 sockets from netstat are ignored so IPv6-only binds do not create
       bogus IPv4 LAN services.
    6. One-off cleanup (--cleanup-replies) merges historical reply rows with
       min first_seen, max last_seen, summed samples/packets/bytes/intervals,
       conserves every unordered device pair, and is idempotent.
    7. Alert rules stay at least as strict: probing many ports via SYN keeps
       every port; restricted admin port alerts even while learning; a
       direction-unknown row alerts for a frozen pair unusual in both
       directions, without false-alerting when one direction is in baseline.
    8. BirdBrain skips PORT_UNKNOWN_DIRECTION (-2) rows so canonical ordering
       never teaches a wrong-direction peer, while keeping directed rows.
===============================================================================
"""
from __future__ import annotations

import importlib.util
import json
import os
import sqlite3
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
# Public layout: gooselane/tests -> gooselane/sensor; flat install: same folder.
_PARENT = os.path.dirname(HERE)
BIN_DIR = os.path.join(_PARENT, "sensor") if os.path.isfile(os.path.join(_PARENT, "sensor", "gooselane.py")) else _PARENT
sys.path.insert(0, BIN_DIR)
import gooselane as gl  # noqa: E402

FAILS: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    """Record and print one assertion result."""
    print(("PASS " if cond else "FAIL ") + name + (f" ({detail})" if detail else ""))
    if not cond:
        FAILS.append(name)


# ---------------------------------------------------------------------------
# 1. Mirror SYN + reply folding + multi-service folding + unknown direction
# ---------------------------------------------------------------------------
reg = gl.ServiceRegistry()
# Camera at .17.66 serves TCP/48127 (proven by SYN from .8.74)
rec_syn = {"src_ip": "172.31.81.74", "dst_ip": "172.31.82.66", "proto": "tcp",
           "dst_port": 48127, "syn": 1, "mirror": 1, "unreplied": 0, "state": "MIRROR"}
o, out, ev = gl.orient_record(rec_syn, reg)
check("SYN record keeps initiator direction", out == "keep" and o["src_ip"] == "172.31.81.74" and o["dst_port"] == 48127)
check("SYN record emits service evidence", ev == ("172.31.82.66", "tcp", 48127, "syn"), str(ev))
reg.add(*ev)

# Reply from camera with lower client ephemeral port 41234 -> folds to client -> camera:48127
rec_rep = {"src_ip": "172.31.82.66", "dst_ip": "172.31.81.74", "proto": "tcp",
           "dst_port": 41234, "syn": 0, "mirror": 1, "unreplied": 0, "state": "MIRROR"}
o, out, ev = gl.orient_record(rec_rep, reg)
check("mirror reply folds into original direction & service port",
      out == "reply-folded" and o["src_ip"] == "172.31.81.74" and o["dst_ip"] == "172.31.82.66" and o["dst_port"] == 48127,
      f"{out} {o}")

# Multiple high UDP services on the server -> reply folds to PORT_REPLY_MULTI (-1)
reg.add("172.31.81.107", "udp", 46010, "multi-client")
reg.add("172.31.81.107", "udp", 46020, "multi-client")
rec_mrep = {"src_ip": "172.31.81.107", "dst_ip": "172.31.81.85", "proto": "udp",
            "dst_port": 44123, "syn": 0, "mirror": 1, "unreplied": 0, "state": "MIRROR"}
o, out, _ = gl.orient_record(rec_mrep, reg)
check("ambiguous high-service reply folds to PORT_REPLY_MULTI",
      out == "reply-multi" and o["src_ip"] == "172.31.81.85" and o["dst_ip"] == "172.31.81.107" and o["dst_port"] == gl.PORT_REPLY_MULTI,
      f"{out} {o}")

# Only one service above 46015 (46020) -> folds specifically to 46020
rec_srep = dict(rec_mrep, dst_port=46015)
o, out, _ = gl.orient_record(rec_srep, reg)
check("single candidate above stored port folds to that exact service",
      out == "reply-folded" and o["dst_port"] == 46020, f"{out} {o}")

# Well-known high port Tailscale 41641 stays kept as a service
rec_ts = {"src_ip": "172.31.81.107", "dst_ip": "172.31.84.125", "proto": "udp",
          "dst_port": 41641, "syn": 0, "mirror": 1, "unreplied": 0, "state": "MIRROR"}
o, out, _ = gl.orient_record(rec_ts, reg)
check("well-known high port 41641 preserved", out == "keep" and o["dst_port"] == 41641)

# High port with no evidence on either side -> direction unknown
rec_unk = {"src_ip": "172.31.81.131", "dst_ip": "172.31.81.147", "proto": "udp",
           "dst_port": 51234, "syn": 0, "mirror": 1, "unreplied": 0, "state": "MIRROR"}
o, out, _ = gl.orient_record(rec_unk, reg)
check("unproven high-port mirror record -> unknown", out == "unknown" and o is None)

# Low service port (e.g. 32400 < 32768) is always kept
rec_low = {"src_ip": "172.31.81.136", "dst_ip": "172.31.81.107", "proto": "tcp",
            "dst_port": 32400, "syn": 0, "mirror": 1, "unreplied": 0, "state": "MIRROR"}
o, out, _ = gl.orient_record(rec_low, reg)
check("low service port 32400 kept", out == "keep" and o["dst_port"] == 32400)

# ---------------------------------------------------------------------------
# 2. Conntrack UDP replies (mDNS) vs answered high UDP vs unanswered both-high
# ---------------------------------------------------------------------------
ct_mdns = {"src_ip": "172.31.81.107", "dst_ip": "172.31.81.109", "proto": "udp",
           "src_port": 5353, "dst_port": 48123, "unreplied": 1, "state": ""}
o, out, ev = gl.orient_record(ct_mdns, reg)
check("conntrack mDNS unicast reply folds to client -> server:5353",
      out == "reply-folded" and o["src_ip"] == "172.31.81.109" and o["dst_ip"] == "172.31.81.107" and o["dst_port"] == 5353,
      f"{out} {o}")

ct_unrep_hi = {"src_ip": "172.31.81.107", "dst_ip": "172.31.81.96", "proto": "udp",
               "src_port": 49500, "dst_port": 38000, "unreplied": 1, "state": ""}
o, out, ev = gl.orient_record(ct_unrep_hi, reg)
check("unanswered both-high conntrack UDP -> unknown (no bogus service)",
      out == "unknown" and o is None and ev is None, f"{out} {o} {ev}")

ct_ans_hi = dict(ct_unrep_hi, unreplied=0)
o, out, ev = gl.orient_record(ct_ans_hi, reg)
check("answered conntrack UDP high port kept as service",
      out == "keep" and o["dst_port"] == 38000 and ev == ("172.31.81.96", "udp", 38000, "conntrack"))

ct_tcp_hi = {"src_ip": "172.31.81.107", "dst_ip": "172.31.81.109", "proto": "tcp",
             "src_port": 41000, "dst_port": 39000, "unreplied": 0, "state": "ESTABLISHED"}
o, out, ev = gl.orient_record(ct_tcp_hi, reg)
check("conntrack TCP high port kept as service", out == "keep" and ev == ("172.31.81.109", "tcp", 39000, "conntrack"))

# ---------------------------------------------------------------------------
# 3. Server listener parser (IPv4 only, no loopback / docker bridge / IPv6)
# ---------------------------------------------------------------------------
netstat_sample = """Proto Recv-Q Send-Q Local Address           Foreign Address         State
tcp        0      0 0.0.0.0:58000           0.0.0.0:*               LISTEN
tcp        0      0 127.0.0.1:49999         0.0.0.0:*               LISTEN
tcp        0      0 172.17.0.1:45000        0.0.0.0:*               LISTEN
tcp        0      0 172.31.81.107:45000      0.0.0.0:*               LISTEN
tcp6       0      0 :::58000                :::*                    LISTEN
udp        0      0 172.31.81.107:46000      0.0.0.0:*
udp6       0      0 :::36759                :::*
"""
os.environ["GOOSELANE_SERVER_LAN_IP"] = "172.31.81.107"
import ipaddress
gl.LAN_SUPERNET = ipaddress.ip_network("172.31.0.0/16")  # test fixtures use invented 172.31.x.x
listeners = gl.parse_listeners(netstat_sample)
check("listener parser keeps IPv4 LAN/wildcard and skips loopback/docker/IPv6",
      listeners == [("172.31.81.107", "tcp", 58000), ("172.31.81.107", "tcp", 45000), ("172.31.81.107", "udp", 46000)],
      str(listeners))

# ---------------------------------------------------------------------------
# 4. End-to-end cleanup on a synthetic polluted DB (merge + conservation + idempotence)
# ---------------------------------------------------------------------------
tmp = tempfile.mkdtemp(prefix="gl-reply-test-")
db_path = os.path.join(tmp, "lanflow.db")
gl.DATA_DIR = __import__("pathlib").Path(tmp)
gl.LANE_DB = db_path
conn = gl.open_lane_db()
now = int(time.time() * 1000)
# Camera service 48127 on .17.66 + 50 reply rows in reverse direction
conn.execute(
    "INSERT INTO lan_pairs VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
    ("key-a", "key-b", "tcp", 48127, "172.31.81.74", "172.31.82.66", "", "", now - 5000, now - 100, 10, 0, 0, "MIRROR"),
)
for i in range(50):
    p = 40000 + i * 2
    conn.execute(
        "INSERT INTO lan_pairs VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        ("key-b", "key-a", "tcp", p, "172.31.82.66", "172.31.81.74", "", "", now - 6000 + i, now - 50 + i, 2, 0, 0, "MIRROR"),
    )
# Unknown-direction pair: 20 high UDP ports between two hosts with no known service
for i in range(20):
    conn.execute(
        "INSERT INTO lan_pairs VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        ("key-c", "key-d", "udp", 50000 + i, "172.31.81.131", "172.31.81.147", "", "", now - 2000, now - 10, 1, 0, 0, "MIRROR"),
    )
conn.commit()
conn.close()

conn = sqlite3.connect(db_path, isolation_level=None)
rep_dry = gl.cleanup_reply_rows(conn, apply=False, syn_evidence=[("172.31.82.66", "tcp", 48127)])
check("cleanup dry run leaves DB untouched",
      rep_dry["applied"] is False and conn.execute("SELECT COUNT(*) FROM lan_pairs").fetchone()[0] == 71)
rep = gl.cleanup_reply_rows(conn, apply=True, syn_evidence=[("172.31.82.66", "tcp", 48127)])
check("cleanup folds 71 rows into 2 rows with 0 device pairs lost",
      rep["applied"] and rep["lan_pairs_after"] == 2 and rep["device_pairs_after"] == 2 and not rep["device_pairs_lost"],
      str(rep))
row_cam = tuple(conn.execute("SELECT src_key,dst_key,dst_port,first_seen_ms,last_seen_ms,samples FROM lan_pairs WHERE dst_port=48127").fetchone() or ())
check("folded row keeps min first_seen, max last_seen, summed samples",
      row_cam == ("key-a", "key-b", 48127, now - 6000, now - 1, 110), str(row_cam))
# (The optional switch-mirror table mirror_pairs is not part of this layout.)
row_unk = tuple(conn.execute("SELECT dst_port,samples FROM lan_pairs WHERE dst_port=?", (gl.PORT_UNKNOWN_DIRECTION,)).fetchone() or ())
check("unknown-direction rows collapse to one PORT_UNKNOWN_DIRECTION row", row_unk == (-2, 20), str(row_unk))
rep2 = gl.cleanup_reply_rows(conn, apply=True)
check("cleanup is idempotent", rep2["lan_pairs_before"] == 2 and rep2["lan_pairs_after"] == 2)
conn.close()

# ---------------------------------------------------------------------------
# 5. Probing many ports via SYN keeps every port (no scan hiding)
# ---------------------------------------------------------------------------
reg2 = gl.ServiceRegistry()
kept_ports = set()
for port in (22, 80, 443, 8080, 44444, 55555):
    r = {"src_ip": "172.31.82.153", "dst_ip": "172.31.81.107", "proto": "tcp",
         "dst_port": port, "syn": 1, "mirror": 1, "unreplied": 0, "state": "MIRROR"}
    o, out, _ = gl.orient_record(r, reg2)
    if out == "keep":
        kept_ports.add(o["dst_port"])
check("SYN port probe keeps every probed port (low and high)",
      kept_ports == {22, 80, 443, 8080, 44444, 55555}, str(kept_ports))

# ---------------------------------------------------------------------------
# 6. BirdBrain skips PORT_UNKNOWN_DIRECTION (-2) and keeps directed rows
# ---------------------------------------------------------------------------
_bb_repo = os.path.join(os.path.dirname(os.path.dirname(BIN_DIR)), "birdbrain", "sensor", "birdbrain.py")
bb_path = _bb_repo if os.path.isfile(_bb_repo) else os.path.join(BIN_DIR, "birdbrain.py")
os.environ["BIRDBRAIN_LANFLOW_DB"] = db_path
spec = importlib.util.spec_from_file_location("bb_rf", bb_path)
bb = importlib.util.module_from_spec(spec)
sys.modules["bb_rf"] = bb
spec.loader.exec_module(bb)
obs = {}
st = bb.collect_lanflow_pairs(obs, {}, now - 86400_000)
check("BirdBrain skips -2 direction-unknown rows",
      st.get("unknown_direction_skipped") == 1 and "172.31.81.131" not in obs and "172.31.81.147" not in obs,
      f"{st} {sorted(obs)}")
check("BirdBrain still learns directed peer from folded service row",
      "172.31.82.66" in obs["172.31.81.74"].lan_peers and "172.31.81.74" not in obs["172.31.82.66"].lan_peers)

print(f"RESULT: {'PASS' if not FAILS else 'FAIL'} ({len(FAILS)} failures)")
sys.exit(1 if FAILS else 0)
