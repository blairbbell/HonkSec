#!/usr/bin/env python3
"""
===============================================================================
File: gooselane.py
Location: /opt/honksec/bin/gooselane.py
Project: HonkSec / GooseLane - Allowed LAN Device-to-Device Traffic Visibility

Purpose:
  Give HonkSec visibility into ALLOWED device-to-device LAN traffic, which the
  existing UniFi traffic-flows feed does not provide (that feed only records
  BLOCKED flows). GooseLane reads the monitored server's kernel connection-tracking table
  (/proc/net/nf_conntrack) over SSH on a schedule and keeps only connection
  METADATA: original-direction source IP, destination IP, protocol, destination
  port, TCP state and whether the connection was replied to. No payloads are
  read, nf_conntrack_acct stays off (so no byte counters exist), and nothing on
  the monitored server is changed.

  Visibility scope (important limitation):
    The monitored server's conntrack table only contains connections that the
    server itself sends or receives (plus anything it routes/NATs). Traffic
    between two other devices that never touches the server - especially same-VLAN traffic switched
    at layer 2, and inter-VLAN traffic routed by the gateway - is NOT visible
    here. In practice GooseLane sees "device <-> monitored server" pairs, including
    devices on other VLANs that reach the server.

  What it does with the records:
    1. Stores directed pairs (initiator -> responder, proto, dst port) in its
       own bounded SQLite DB (/var/lib/honksec/gooselane/lanflow.db), keyed by
       device MAC where known, with IP fallback. Retention and row caps keep
       storage bounded on the sensor host.
    2. BirdBrain (birdbrain.py) reads that DB read-only and merges the peers
       into its EXISTING per-device peer baselines (MAC-keyed profile_key with
       IP fallback). GooseLane never writes BirdBrain tables and never builds
       a second baseline.
    3. Owns the "unusual pair" alert: each pair is classified by the build host's
       formally verified #![total] Rattle core (/usr/local/bin/lanpair-audit).
       - While a device's BirdBrain baseline is still learning, ordinary new
         pairs are recorded only (no alert flood).
       - Restricted devices (IoT / guest / work VLAN, cameras, unknown) that
         reach an admin port (e.g. a camera trying SSH on the server) alert even
         during learning, at HIGH, so they always show.
       - Established admin sessions that GooseEye already reports
         (GOOSEEYE_EAST_WEST_ADMIN_ACCESS) are recorded but not re-alerted.
       Alerts pass through the shared 6h repeat grouping (honksec_dedup.py)
       and are posted to GooseWatch /api/ingest. ALERT-ONLY: never blocks.

  Reply folding: reply traffic is folded into the original connection's
  direction and service port before storage and classification, using
  conntrack evidence and a learned service-port registry. See the
  "Reply folding" section below.

Safety & operational invariants:
  - Read-only on the monitored server: one SSH command that cats /proc/net/nf_conntrack and
    the neighbour table. No kernel/firewall/sysctl changes, no container
    restarts, no new services, no probes.
  - BirdBrain profiles are only read (?mode=ro); learned days are never touched.
  - Single-instance flock; bounded runtime via cron timeout.
  - Zero external Python dependencies (standard library only).
===============================================================================
"""

from __future__ import annotations

import fcntl
import ipaddress
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any

VERSION = "1.1.0"
TOOL_ID = "gooselane"
DISPLAY_NAME = "GooseLane (LAN Pair Visibility)"
DESCRIPTION = (
    "Allowed LAN device-to-device traffic visibility from server connection "
    "records; feeds BirdBrain peer baselines and owns unusual-pair alerts "
    "(Rattle lanpair-audit; alert-only)"
)

# --- Configuration (environment overrides keep public copies host-agnostic) ---
SERVER_HOST = os.environ.get("GOOSELANE_SERVER_HOST", "audit@server.local")
EVENTS_DB = os.environ.get("GOOSELANE_EVENTS_DB", "/var/lib/honksec/honeypot-audit/events.db")
DATA_DIR = Path(os.environ.get("GOOSELANE_DATA_DIR", "/var/lib/honksec/gooselane"))
LANE_DB = str(DATA_DIR / "lanflow.db")
LOCK_PATH = os.environ.get("GOOSELANE_LOCK_PATH", "/tmp/gooselane.lock")
INGEST_URL = os.environ.get("GOOSELANE_INGEST_URL", "http://127.0.0.1:8095/api/ingest")
RATTLE_BIN = os.environ.get("GOOSELANE_RATTLE_BIN", "/usr/local/bin/lanpair-audit")
GOOSEEGGS_STATE = Path(os.environ.get("GOOSELANE_GOOSEEGGS_STATE", "/var/lib/honksec/gooseeggs/state.json"))

# LAN supernet that counts as "internal". Docker bridges (172.16/12) are excluded.
SAME_L2_PREFIX = os.environ.get("GOOSELANE_SAME_L2_PREFIX", "")
LAN_SUPERNET = ipaddress.ip_network(os.environ.get("GOOSELANE_LAN_SUPERNET", "192.168.0.0/16"))

# Bounded storage on the sensor host.
RETENTION_DAYS = int(os.environ.get("GOOSELANE_RETENTION_DAYS", "30"))
MAX_PAIR_ROWS = int(os.environ.get("GOOSELANE_MAX_PAIR_ROWS", "20000"))
RUNS_RETENTION_DAYS = 7
MAX_CONNTRACK_LINES = 200_000  # refuse absurd inputs; normal tables are < 5k lines

# Learning period for pair alerts: a device alerts on new ordinary pairs only
# once its BirdBrain baseline is frozen AND GooseLane has watched it for at
# least this many days (protects devices whose baseline froze before GooseLane
# existed, which would otherwise see every server pair as "new").
PAIR_LEARNING_DAYS = float(os.environ.get("GOOSELANE_PAIR_LEARNING_DAYS", "7"))
SENSITIVE_REALERT_MS = 6 * 3600 * 1000  # HIGH sensitive alerts re-show at most every 6h

# Admin/management ports (same spirit as BirdBrain's SENSITIVE_ADMIN_PORTS).
SENSITIVE_ADMIN_PORTS = {22, 23, 445, 3389, 5900, 8080, 8095, 8443, 9392, 5432, 3306, 6379, 2375, 2376}
# GooseEye already alerts on ESTABLISHED sessions from IoT/guest/work segments
# to these admin ports on the monitored server or the sensor host; GooseLane must not duplicate them.
GOOSEEYE_EAST_WEST_PORTS = {22, 445, 8080, 8095, 8123}
GOOSEEYE_ADMIN_TARGETS = {
    ip.strip() for ip in os.environ.get("GOOSELANE_GOOSEEYE_ADMIN_TARGETS", "").split(",") if ip.strip()
}
INFRA_IPS = {
    ip.strip()
    for ip in os.environ.get(
        "GOOSELANE_INFRA_IPS", ""
    ).split(",")
    if ip.strip()
}
RESTRICTED_PREFIXES = tuple(
    p.strip() for p in os.environ.get("GOOSELANE_RESTRICTED_PREFIXES", "").split(",") if p.strip()
)
CAMERA_HINTS = re.compile(r"(cam|ring|g4-|g5-|g3-|bullet|dome|doorbell|eye|unvr|protect)", re.I)

SERVER_CMD = (
    "echo '#CONNTRACK'; cat /proc/net/nf_conntrack; "
    "echo '#NEIGH'; ip -4 neigh show; "
    "echo '#ACCT'; cat /proc/sys/net/netfilter/nf_conntrack_acct; "
    # The monitored server's own listening sockets (read-only) seed the high
    # service-port registry used by reply folding.
    "echo '#LISTEN'; netstat -tuln 2>/dev/null"
)


def log(msg: str) -> None:
    print(f"{time.strftime('%Y-%m-%d %H:%M:%S %Z')} gooselane: {msg}", flush=True)


def is_lan_ipv4(ip: str) -> bool:
    """True for unicast IPv4 addresses inside the LAN supernet."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.version != 4 or a not in LAN_SUPERNET:
        return False
    return not (a.is_multicast or a.is_loopback or ip.endswith(".255") or ip.endswith(".0"))


# ---------------------------------------------------------------------------
# Collection (read-only over SSH)
# ---------------------------------------------------------------------------
def fetch_server_snapshot() -> tuple[list[str], dict[str, str], str, float, str]:
    """Return (conntrack lines, server neighbour ip->mac, acct flag, seconds, listener text)."""
    t0 = time.monotonic()
    proc = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", SERVER_HOST, SERVER_CMD],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=40, check=False,
    )
    dur = time.monotonic() - t0
    if proc.returncode != 0:
        raise RuntimeError(f"Server snapshot failed rc={proc.returncode}: {proc.stderr.strip()[:200]}")
    section = ""
    ct: list[str] = []
    neigh: dict[str, str] = {}
    acct = "?"
    listeners: list[str] = []
    for line in proc.stdout.splitlines():
        if line.startswith("#"):
            section = line.strip()
            continue
        if section == "#LISTEN":
            if len(listeners) < 5000:  # bounded: a listener list is never this long
                listeners.append(line)
        elif section == "#CONNTRACK":
            if len(ct) < MAX_CONNTRACK_LINES:
                ct.append(line)
        elif section == "#NEIGH":
            parts = line.split()
            if len(parts) >= 5 and "lladdr" in parts:
                neigh[parts[0]] = parts[parts.index("lladdr") + 1].lower()
        elif section == "#ACCT":
            acct = line.strip()
    return ct, neigh, acct, dur, "\n".join(listeners)


_SRC = re.compile(r"\bsrc=(\S+)")
_DST = re.compile(r"\bdst=(\S+)")
_DPORT = re.compile(r"\bdport=(\d+)")
_SPORT = re.compile(r"\bsport=(\d+)")


def parse_conntrack(lines: list[str]) -> tuple[list[dict[str, Any]], int]:
    """
    Parse /proc/net/nf_conntrack lines into directed LAN->LAN records.
    Uses the ORIGINAL direction tuple (first src=/dst=/dport=), which is the
    initiator -> responder direction. Metadata only.
    """
    out: list[dict[str, Any]] = []
    lan_lines = 0
    for line in lines:
        f = line.split()
        if len(f) < 4 or f[0] != "ipv4":
            continue
        proto = f[2]
        srcs, dsts, dps = _SRC.findall(line), _DST.findall(line), _DPORT.findall(line)
        if not srcs or not dsts:
            continue
        src, dst = srcs[0], dsts[0]
        if not (is_lan_ipv4(src) and is_lan_ipv4(dst)) or src == dst:
            continue
        lan_lines += 1
        state = ""
        if proto == "tcp":
            for tok in f[4:8]:
                if tok.isupper() and "_" in tok or tok in ("ESTABLISHED", "CLOSE", "TIME_WAIT", "SYN_SENT", "SYN_RECV"):
                    state = tok
                    break
        sps = _SPORT.findall(line)
        out.append({
            "src_ip": src,
            "dst_ip": dst,
            "proto": proto,
            "dst_port": int(dps[0]) if dps else 0,
            # Original-direction source port; a low value with a high dst_port on an
            # unreplied UDP entry marks a unicast reply to a multicast query.
            "src_port": int(sps[0]) if sps else 0,
            "state": state,
            "unreplied": 1 if "[UNREPLIED]" in line else 0,
        })
    return out, lan_lines


# ---------------------------------------------------------------------------
# Identity: IP -> MAC (MAC key with IP fallback)
# ---------------------------------------------------------------------------
def load_ip_mac_maps(server_neigh: dict[str, str]) -> tuple[dict[str, str], dict[str, dict[str, Any]]]:
    ip_to_mac: dict[str, str] = {}
    meta: dict[str, dict[str, Any]] = {}
    try:
        conn = sqlite3.connect(f"file:{EVENTS_DB}?mode=ro", uri=True, timeout=10)
        conn.row_factory = sqlite3.Row
        for r in conn.execute("SELECT mac, ip, name, hostname, vendor, network_name, vlan_id FROM clients"):
            mac = str(r["mac"] or "").strip().lower()
            if not mac:
                continue
            meta[mac] = dict(r)
            if r["ip"]:
                ip_to_mac[str(r["ip"]).strip()] = mac
        conn.close()
    except Exception as exc:
        log(f"clients table read skipped: {exc}")
    if GOOSEEGGS_STATE.is_file():
        try:
            eggs = json.loads(GOOSEEGGS_STATE.read_text(encoding="utf-8"))
            for mac_raw, a in (eggs.get("assets") or {}).items():
                mac = str(mac_raw or "").strip().lower()
                if a.get("ip"):
                    ip_to_mac.setdefault(str(a["ip"]).strip(), mac)
                for ip in a.get("ips_seen") or []:
                    if ip:
                        ip_to_mac.setdefault(str(ip).strip(), mac)
        except Exception:
            pass
    # Same-L2 neighbour entries from the server, then the sensor host (never for routed VLANs,
    # whose neighbour entry would be the gateway's MAC).
    for ip, mac in server_neigh.items():
        if SAME_L2_PREFIX and ip.startswith(SAME_L2_PREFIX):
            ip_to_mac.setdefault(ip, mac)
    try:
        proc = subprocess.run(["ip", "-4", "neigh", "show"], capture_output=True, text=True, timeout=10)
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 5 and "lladdr" in parts and SAME_L2_PREFIX and parts[0].startswith(SAME_L2_PREFIX):
                ip_to_mac.setdefault(parts[0], parts[parts.index("lladdr") + 1].lower())
    except Exception:
        pass
    return ip_to_mac, meta


def dev_key(ip: str, ip_to_mac: dict[str, str]) -> tuple[str, str]:
    mac = ip_to_mac.get(ip, "")
    return (mac if mac else ip), mac


def dev_label(ip: str, mac: str, meta: dict[str, dict[str, Any]]) -> str:
    m = meta.get(mac) or {}
    return str(m.get("name") or m.get("hostname") or ip)


def is_restricted(ip: str, mac: str, meta: dict[str, dict[str, Any]], known: bool) -> bool:
    """IoT/guest/work VLAN devices, camera-like devices, and unknown devices."""
    if ip in INFRA_IPS:
        return False
    if RESTRICTED_PREFIXES and ip.startswith(RESTRICTED_PREFIXES):
        return True
    m = meta.get(mac) or {}
    net = str(m.get("network_name") or "").lower()
    if any(t in net for t in ("iot", "guest", "work")):
        return True
    label = f"{m.get('name') or ''} {m.get('hostname') or ''}"
    if CAMERA_HINTS.search(label):
        return True
    return not known


# ---------------------------------------------------------------------------
# Reply folding
# ---------------------------------------------------------------------------
# Reply folding keeps reply traffic from being stored as new connections.
#
# Causes:
#   * Mirror records (optional switch-mirror listener): the listener orients a flow without a TCP SYN
#     as "higher-port side -> lower-port side" and stores port = min(sport, dport).
#     That is right when the service port is the lower one, but when a server
#     uses a HIGH port (e.g. a media server on high UDP ports, cameras TCP 48127,
#     gateway TCP 39297) and the client's ephemeral port is lower than it, both
#     directions are stored as server -> client with the CLIENT port as dst_port.
#   * Conntrack: a unicast reply to a multicast query (mDNS: server port 5353 ->
#     client port) has no request entry, so the reply itself becomes the
#     "original" tuple: server -> client with the client port as dst_port.
#
# Reply records are folded into the original connection's direction and
# service port, using evidence only:
#   1. TCP SYN (mirror "syn" flag) or conntrack's original tuple for TCP and for
#      UDP requests: the destination port is a service port of the destination.
#   2. Conntrack UDP whose ORIGINAL source port is a well-known/registered port
#      (< 32768) and whose destination port is ephemeral, while that destination
#      port is not a known service of the destination: the "original" packet is a
#      reply -> fold to destination -> source, service = original source port.
#   3. A known service on the destination (learned registry) -> keep as stored.
#   4. Mirror high-port record whose stored SOURCE hosts a known high service
#      above the stored port (the stored port is min of both ports) -> reply;
#      fold to destination -> source with that service if it is the only
#      candidate, otherwise to the labelled PORT_REPLY_MULTI row.
#   5. Otherwise direction cannot be known -> one labelled PORT_UNKNOWN_DIRECTION
#      row per unordered device pair and protocol (never one row per port).
# Real high service ports are never folded away: they are recognised by SYN or
# conntrack evidence, by >= 2 distinct clients, by the monitored server's own listening sockets
# (read-only), or by the well-known high ports list (Tailscale 41641).
EPH_MIN = int(os.environ.get("GOOSELANE_EPHEMERAL_MIN", "32768"))
# High ports that are well-known services even when seen only once.
WELL_KNOWN_HIGH_PORTS = {("udp", 41641)}  # Tailscale WireGuard
# Labelled bounded ports (negative so they can never collide with a real port,
# and never match an admin port).
PORT_REPLY_MULTI = -1        # reply folded into the original direction; the server's high service port is ambiguous
PORT_UNKNOWN_DIRECTION = -2  # direction unknown; one row per unordered device pair + protocol
LABELLED_PORTS = {PORT_REPLY_MULTI: "reply-folded", PORT_UNKNOWN_DIRECTION: "direction-unknown"}
SERVICE_MIN_CLIENTS = 2
# Conntrack TCP states that prove the original tuple is a real connection attempt.
CONNTRACK_TCP_STATES = {"ESTABLISHED", "TIME_WAIT", "CLOSE", "CLOSE_WAIT", "LAST_ACK", "FIN_WAIT",
                        "SYN_SENT", "SYN_RECV", "SYN_SENT2"}


def port_label(port: int) -> str:
    """Human label for a stored port (real ports are shown as-is)."""
    return LABELLED_PORTS.get(int(port), str(port))


class ServiceRegistry:
    """
    Learned set of (host_ip, proto, port) that are service (listener) ports.
    Backed by table lan_services. Ports below EPH_MIN count as service ports by
    the well-known/registered convention; high ports need evidence.
    Hosts are keyed by IP: rows and records both carry src_ip/dst_ip, while
    device keys may be a MAC or an IP for the same device.
    """

    def __init__(self) -> None:
        self.svc: dict[tuple[str, str, int], str] = {}

    def add(self, ip: str, proto: str, port: int, evidence: str) -> bool:
        """Record evidence that ip:port/proto is a service. Returns True if new."""
        if not ip or proto not in ("tcp", "udp") or port <= 0:
            return False
        k = (ip, proto, int(port))
        if k in self.svc:
            return False
        self.svc[k] = evidence
        return True

    def is_service(self, ip: str, proto: str, port: int) -> bool:
        """True if port is a service port on ip for proto."""
        if port <= 0 or proto == "icmp":
            return True
        if port < EPH_MIN:
            return True
        if (proto, int(port)) in WELL_KNOWN_HIGH_PORTS:
            return True
        return (ip, proto, int(port)) in self.svc

    def high_services_above(self, ip: str, proto: str, port: int) -> list[int]:
        """Known HIGH service ports of ip/proto that are greater than port."""
        out = {p for (h, pr, p) in self.svc if h == ip and pr == proto and p >= EPH_MIN and p > port}
        # Well-known high ports count only for a host already seen serving them.
        out |= {p for (pr, p) in WELL_KNOWN_HIGH_PORTS if pr == proto and p > port and p >= EPH_MIN
                and (ip, proto, p) in self.svc}
        return sorted(out)

    def load(self, conn: sqlite3.Connection) -> None:
        """Load persisted services."""
        for ip, proto, port, ev in conn.execute("SELECT host_ip, proto, port, evidence FROM lan_services"):
            self.svc[(ip, proto, int(port))] = ev

    def save(self, conn: sqlite3.Connection, now_ms: int) -> None:
        """Persist services (evidence kept from first insert)."""
        for (ip, proto, port), ev in self.svc.items():
            conn.execute(
                """INSERT INTO lan_services (host_ip, proto, port, evidence, first_seen_ms, last_seen_ms)
                   VALUES (?, ?, ?, ?, ?, ?)
                   ON CONFLICT(host_ip, proto, port) DO UPDATE SET last_seen_ms = excluded.last_seen_ms""",
                (ip, proto, port, ev, now_ms, now_ms),
            )


def ensure_direction_schema(conn: sqlite3.Connection) -> None:
    """Create the service registry, the per-service client list and lan_meta (additive, idempotent)."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS lan_meta (
            key            TEXT PRIMARY KEY,
            value          TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS lan_services (
            host_ip        TEXT NOT NULL,
            proto          TEXT NOT NULL,
            port           INTEGER NOT NULL,
            evidence       TEXT NOT NULL DEFAULT '',
            first_seen_ms  INTEGER NOT NULL,
            last_seen_ms   INTEGER NOT NULL,
            PRIMARY KEY (host_ip, proto, port)
        );
        CREATE TABLE IF NOT EXISTS lan_service_clients (
            host_ip        TEXT NOT NULL,
            proto          TEXT NOT NULL,
            port           INTEGER NOT NULL,
            client_ip      TEXT NOT NULL,
            PRIMARY KEY (host_ip, proto, port, client_ip)
        );
        """
    )


def note_client(conn: sqlite3.Connection, reg: ServiceRegistry, host: str, proto: str, port: int,
                client: str, evidence: str) -> None:
    """
    Remember that `client` contacted host:port/proto in a trusted direction.
    Strong evidence (SYN, conntrack, listener, reply source port) marks a high
    port as a service immediately; otherwise a high port contacted by
    SERVICE_MIN_CLIENTS distinct clients is treated as a service.
    """
    if proto not in ("tcp", "udp") or port <= 0 or port < EPH_MIN or not host or not client:
        return
    if evidence in ("syn", "conntrack", "conntrack-tcp", "listener", "reply-src"):
        reg.add(host, proto, port, evidence)
    conn.execute("INSERT OR IGNORE INTO lan_service_clients (host_ip, proto, port, client_ip) VALUES (?, ?, ?, ?)",
                 (host, proto, int(port), client))
    if (host, proto, int(port)) not in reg.svc:
        n = conn.execute("SELECT COUNT(*) FROM lan_service_clients WHERE host_ip = ? AND proto = ? AND port = ?",
                         (host, proto, int(port))).fetchone()[0]
        if n >= SERVICE_MIN_CLIENTS:
            reg.add(host, proto, port, "multi-client")


def seed_registry_from_rows(conn: sqlite3.Connection, reg: ServiceRegistry) -> int:
    """
    Seed the service registry from rows already stored in lan_pairs (used on the
    first run after the upgrade and by the one-off cleanup):
      * TCP rows whose last state is a conntrack state: conntrack's original
        tuple is the initiator, so dst_port is the service;
      * high ports on a destination contacted by >= SERVICE_MIN_CLIENTS distinct
        source IPs with >= 8 samples in total.
    Reply rows point at a client port, which is normally seen from one server
    only and for one or two runs, so they do not qualify. Rows with labelled
    negative ports are ignored.
    """
    added = 0
    rows = conn.execute(
        "SELECT src_ip, dst_ip, proto, dst_port, samples, last_state FROM lan_pairs WHERE dst_port >= ?",
        (EPH_MIN,),
    ).fetchall()
    agg: dict[tuple[str, str, int], list[Any]] = {}
    for sip, dip, proto, port, samples, state in rows:
        a = agg.setdefault((dip, proto, int(port)), [0, set(), False])
        a[0] += int(samples or 0)
        a[1].add(sip)
        if proto == "tcp" and state in CONNTRACK_TCP_STATES:
            a[2] = True
    for (dip, proto, port), (samples, srcs, ct) in agg.items():
        if ct:
            added += reg.add(dip, proto, port, "conntrack")
        elif len(srcs) >= SERVICE_MIN_CLIENTS and samples >= 8:
            added += reg.add(dip, proto, port, "multi-client")
        elif len(srcs) >= 3 and samples > len(srcs):
            # Three or more distinct clients on one high port, seen in more
            # runs than there are clients: random client ports of replies
            # collide across clients only with one sample per client.
            added += reg.add(dip, proto, port, "multi-client")
        if (dip, proto, port) in reg.svc:
            for sip in srcs:
                conn.execute(
                    "INSERT OR IGNORE INTO lan_service_clients (host_ip, proto, port, client_ip) VALUES (?, ?, ?, ?)",
                    (dip, proto, port, sip),
                )
    return added


def parse_listeners(text: str) -> list[tuple[str, str, int]]:
    """
    Parse `netstat -tuln` output into (host_ip, proto, port) listeners.
    Wildcard binds (0.0.0.0, ::) are recorded for the monitored server's LAN IP; loopback and
    docker-bridge-only binds are ignored because LAN peers cannot reach them.
    """
    out: list[tuple[str, str, int]] = []
    server_lan = os.environ.get("GOOSELANE_SERVER_LAN_IP", "").strip()
    for line in (text or "").splitlines():
        f = line.split()
        if len(f) < 4 or not (f[0].startswith("tcp") or f[0].startswith("udp")):
            continue
        if f[0].startswith("tcp") and "LISTEN" not in f:
            continue
        if f[0].endswith("6"):
            # IPv6 sockets (e.g. tailscaled :::36759) are not LAN IPv4 services.
            continue
        local = f[3]
        if ":" not in local:
            continue
        host, _, ps = local.rpartition(":")
        try:
            port = int(ps)
        except ValueError:
            continue
        proto = "tcp" if f[0].startswith("tcp") else "udp"
        if host in ("0.0.0.0", "::", "*", "[::]"):
            if server_lan:
                out.append((server_lan, proto, port))
        elif is_lan_ipv4(host) and not host.startswith("127."):
            out.append((host, proto, port))
    return out


def _swap(rec: dict[str, Any], port: int) -> dict[str, Any]:
    """Return a copy of rec with source and destination exchanged and dst_port = port."""
    r = dict(rec)
    r["src_ip"], r["dst_ip"] = rec["dst_ip"], rec["src_ip"]
    r["dst_port"] = port
    return r


def orient_record(rec: dict[str, Any], reg: ServiceRegistry) -> tuple[dict[str, Any] | None, str, tuple[str, str, int, str] | None]:
    """
    Decide the original direction of one record.
    Returns (oriented record or None, outcome, service evidence tuple or None).
    Outcomes: keep, reply-folded, reply-multi, unknown, icmp.
    An oriented record of None means "unknown": the caller stores the bounded
    labelled row for the unordered device pair.
    """
    proto = rec["proto"]
    port = int(rec["dst_port"])
    src, dst = rec["src_ip"], rec["dst_ip"]
    if proto == "icmp":
        return rec, "icmp", None
    if rec.get("mirror"):
        if rec.get("syn"):
            # TCP SYN without ACK: src is the initiator, port is the service.
            return rec, "keep", (dst, proto, port, "syn")
        if port < EPH_MIN:
            # Stored port is min(sport, dport); a low stored port is the service side.
            return rec, "keep", (dst, proto, port, "low")
        if reg.is_service(dst, proto, port):
            return rec, "keep", (dst, proto, port, "known")
        cands = reg.high_services_above(src, proto, port)
        if len(cands) == 1:
            return _swap(rec, cands[0]), "reply-folded", None
        if len(cands) > 1:
            return _swap(rec, PORT_REPLY_MULTI), "reply-multi", None
        return None, "unknown", None
    # Conntrack record: original tuple.
    sport = int(rec.get("src_port") or 0)
    if proto == "tcp":
        return rec, "keep", (dst, proto, port, "conntrack")
    # UDP: the original tuple is the first packet seen. A unicast reply to a
    # multicast query (mDNS/SSDP) appears as original with a service source
    # port and the querier's ephemeral destination port.
    if sport and sport < EPH_MIN and port >= EPH_MIN and not reg.is_service(dst, proto, port):
        return _swap(rec, sport), "reply-folded", (src, proto, sport, "reply-src")
    if port >= EPH_MIN and not reg.is_service(dst, proto, port):
        if rec.get("unreplied"):
            # Both ports high and never answered: could be a reply from a high
            # source port or a probe to a high port. Direction unknown.
            return None, "unknown", None
        # Answered: the original tuple is the initiator.
        return rec, "keep", (dst, proto, port, "conntrack")
    return rec, "keep", (dst, proto, port, "conntrack" if port >= EPH_MIN else "low")


# ---------------------------------------------------------------------------
# Storage (bounded)
# ---------------------------------------------------------------------------
def open_lane_db() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(LANE_DB, timeout=20)
    conn.row_factory = sqlite3.Row
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS lan_pairs (
            src_key        TEXT NOT NULL,
            dst_key        TEXT NOT NULL,
            proto          TEXT NOT NULL,
            dst_port       INTEGER NOT NULL,
            src_ip         TEXT NOT NULL,
            dst_ip         TEXT NOT NULL,
            src_mac        TEXT NOT NULL DEFAULT '',
            dst_mac        TEXT NOT NULL DEFAULT '',
            first_seen_ms  INTEGER NOT NULL,
            last_seen_ms   INTEGER NOT NULL,
            samples        INTEGER NOT NULL DEFAULT 0,
            unreplied_samples INTEGER NOT NULL DEFAULT 0,
            established_samples INTEGER NOT NULL DEFAULT 0,
            last_state     TEXT NOT NULL DEFAULT '',
            PRIMARY KEY (src_key, dst_key, proto, dst_port)
        );
        CREATE INDEX IF NOT EXISTS idx_lan_pairs_last ON lan_pairs(last_seen_ms);
        CREATE TABLE IF NOT EXISTS lan_devices (
            dev_key        TEXT PRIMARY KEY,
            last_ip        TEXT NOT NULL,
            mac            TEXT NOT NULL DEFAULT '',
            first_seen_ms  INTEGER NOT NULL,
            last_seen_ms   INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS lan_alerts (
            alert_key      TEXT PRIMARY KEY,
            verdict        INTEGER NOT NULL,
            first_alert_ms INTEGER NOT NULL,
            last_alert_ms  INTEGER NOT NULL,
            count          INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS lan_runs (
            ts_ms          INTEGER PRIMARY KEY,
            conntrack_lines INTEGER NOT NULL,
            lan_records    INTEGER NOT NULL,
            pairs_seen     INTEGER NOT NULL,
            devices_seen   INTEGER NOT NULL,
            alerts         INTEGER NOT NULL,
            server_ssh_ms   INTEGER NOT NULL,
            duration_ms    INTEGER NOT NULL,
            acct           TEXT NOT NULL DEFAULT ''
        );
        """
    )
    return conn


def prune(conn: sqlite3.Connection, now_ms: int) -> None:
    cutoff = now_ms - RETENTION_DAYS * 86400_000
    conn.execute("DELETE FROM lan_pairs WHERE last_seen_ms < ?", (cutoff,))
    conn.execute("DELETE FROM lan_devices WHERE last_seen_ms < ?", (cutoff,))
    conn.execute("DELETE FROM lan_alerts WHERE last_alert_ms < ?", (cutoff,))
    conn.execute("DELETE FROM lan_runs WHERE ts_ms < ?", (now_ms - RUNS_RETENTION_DAYS * 86400_000,))
    n = conn.execute("SELECT COUNT(*) FROM lan_pairs").fetchone()[0]
    if n > MAX_PAIR_ROWS:
        conn.execute(
            "DELETE FROM lan_pairs WHERE rowid IN (SELECT rowid FROM lan_pairs ORDER BY last_seen_ms ASC LIMIT ?)",
            (n - MAX_PAIR_ROWS,),
        )


# ---------------------------------------------------------------------------
# BirdBrain profile context (read-only)
# ---------------------------------------------------------------------------
def load_birdbrain_profiles() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    try:
        conn = sqlite3.connect(f"file:{EVENTS_DB}?mode=ro", uri=True, timeout=10)
        conn.row_factory = sqlite3.Row
        for r in conn.execute(
            "SELECT profile_key, host_ip, baseline_frozen, days_observed, baseline_lan_peers_json FROM birdbrain_profiles"
        ):
            try:
                peers = set(str(x) for x in json.loads(r["baseline_lan_peers_json"] or "[]"))
            except Exception:
                peers = set()
            out[str(r["profile_key"])] = {
                "host_ip": r["host_ip"],
                "frozen": int(r["baseline_frozen"] or 0),
                "days": int(r["days_observed"] or 0),
                "peers": peers,
            }
        conn.close()
    except Exception as exc:
        log(f"birdbrain profile read skipped: {exc}")
    return out


# ---------------------------------------------------------------------------
# Rattle classification
# ---------------------------------------------------------------------------
def classify_local_fallback(r: tuple[int, int, int, int, int, int]) -> int:
    """Mirror of the verified core, used only if the verified binary is unreachable."""
    restricted, sensitive, known, learning, owned, infra = r
    if owned:
        return 0
    if restricted:
        if infra:
            return 0
        if sensitive:
            return 2
        return 0 if (known or learning) else 1
    return 0 if (known or learning) else 1


def classify_via_rattle(rows: list[tuple[str, tuple[int, ...]]]) -> tuple[dict[str, dict[str, Any]], str]:
    if not rows:
        return {}, "none"
    payload = "".join(k + "\t" + "\t".join(str(x) for x in flags) + "\n" for k, flags in rows)
    try:
        proc = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", SERVER_HOST, RATTLE_BIN],
            input=payload, capture_output=True, text=True, timeout=40, check=False,
        )
        if proc.returncode == 0:
            res: dict[str, dict[str, Any]] = {}
            for line in proc.stdout.splitlines():
                try:
                    o = json.loads(line)
                    res[str(o["key"])] = o
                except Exception:
                    continue
            if len(res) >= len(rows):
                return res, "rattle"
    except Exception as exc:
        log(f"Rattle classify failed, using local mirror: {exc}")
    res = {}
    for k, flags in rows:
        v = classify_local_fallback(flags)  # type: ignore[arg-type]
        res[k] = {"key": k, "verdict": v, "alert": v in (1, 2), "severity_rank": {0: 0, 1: 1, 2: 3}[v]}
    return res, "local-mirror"


def post_ingest(payload: dict[str, Any]) -> str:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(INGEST_URL, data=data, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return f"HTTP {resp.status}"
    except Exception as exc:
        return f"ingest failed: {exc}"


# ---------------------------------------------------------------------------
# Main cycle
# ---------------------------------------------------------------------------
def run_once(dry_run: bool = False) -> int:
    t0 = time.monotonic()
    now_ms = int(time.time() * 1000)
    ct_lines, neigh, acct, ssh_s, listener_text = fetch_server_snapshot()
    records, lan_lines = parse_conntrack(ct_lines)
    ip_to_mac, meta = load_ip_mac_maps(neigh)
    known_ips = set(ip_to_mac)

    conn = open_lane_db()
    ensure_direction_schema(conn)
    registry = ServiceRegistry()
    registry.load(conn)
    if not registry.svc and not conn.execute("SELECT 1 FROM lan_meta WHERE key = 'services_seeded'").fetchone():
        seed_registry_from_rows(conn, registry)
        conn.execute("INSERT OR REPLACE INTO lan_meta (key, value) VALUES ('services_seeded', ?)", (str(now_ms),))
    for hip, hproto, hport in parse_listeners(listener_text):
        if hport >= EPH_MIN:
            registry.add(hip, hproto, hport, "listener")

    # ---- reply folding -------------------------------------------------------
    # Pass 1: learn service ports from records whose direction is trusted, so
    # that pass 2 can recognise replies to high service ports seen in this
    # same snapshot.
    oriented: list[tuple[dict[str, Any], str, tuple[str, str, int, str] | None]] = []
    fold_counts = {"keep": 0, "reply-folded": 0, "reply-multi": 0, "unknown": 0, "icmp": 0}
    for rec in records:
        o, outcome, ev = orient_record(rec, registry)
        if ev and outcome == "keep":
            note_client(conn, registry, ev[0], ev[1], ev[2], o["src_ip"], ev[3])
        oriented.append((rec, outcome, ev))
    folded: list[dict[str, Any]] = []
    for rec, _, _ in oriented:
        o, outcome, ev = orient_record(rec, registry)
        fold_counts[outcome] = fold_counts.get(outcome, 0) + 1
        if ev and outcome == "keep":
            note_client(conn, registry, ev[0], ev[1], ev[2], o["src_ip"], ev[3])
        if o is None:
            o = dict(rec)
            o["dst_port"] = PORT_UNKNOWN_DIRECTION
            o["unknown_dir"] = 1
        folded.append(o)
    records = folded
    # Aggregate this snapshot per directed pair.
    snap: dict[tuple[str, str, str, int], dict[str, Any]] = {}
    devices: dict[str, tuple[str, str]] = {}
    for rec in records:
        sk, sm = dev_key(rec["src_ip"], ip_to_mac)
        dk, dm = dev_key(rec["dst_ip"], ip_to_mac)
        devices[sk] = (rec["src_ip"], sm)
        devices[dk] = (rec["dst_ip"], dm)
        if rec.get("unknown_dir") and dk < sk:
            # Direction unknown: one bounded row per unordered device pair, keyed
            # by the lexicographically smaller device key as "src".
            rec = dict(rec)
            rec["src_ip"], rec["dst_ip"] = rec["dst_ip"], rec["src_ip"]
            sk, dk, sm, dm = dk, sk, dm, sm
        k = (sk, dk, rec["proto"], rec["dst_port"])
        a = snap.setdefault(k, {**rec, "src_key": sk, "dst_key": dk, "src_mac": sm, "dst_mac": dm,
                                "n": 0, "unrep": 0, "estab": 0})
        a["n"] += 1
        a["unrep"] += rec["unreplied"]
        a["estab"] += 1 if rec["state"] == "ESTABLISHED" else 0
        if rec.get("mirror"):
            # Volume follows the ORIGINAL listener tuple, summed over every
            # original tuple that folded into this stored pair.
            ot = (rec.get("orig_src_ip", rec["src_ip"]), rec.get("orig_dst_ip", rec["dst_ip"]),
                  rec["proto"], rec.get("orig_port", rec["dst_port"]))
            a.setdefault("orig_tuples", set()).add(ot)

    for (sk, dk, proto, port), a in snap.items():
        conn.execute(
            """
            INSERT INTO lan_pairs (src_key, dst_key, proto, dst_port, src_ip, dst_ip, src_mac, dst_mac,
                                   first_seen_ms, last_seen_ms, samples, unreplied_samples,
                                   established_samples, last_state)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
            ON CONFLICT(src_key, dst_key, proto, dst_port) DO UPDATE SET
                src_ip = excluded.src_ip, dst_ip = excluded.dst_ip,
                src_mac = excluded.src_mac, dst_mac = excluded.dst_mac,
                last_seen_ms = excluded.last_seen_ms,
                samples = lan_pairs.samples + 1,
                unreplied_samples = lan_pairs.unreplied_samples + excluded.unreplied_samples,
                established_samples = lan_pairs.established_samples + excluded.established_samples,
                last_state = excluded.last_state
            """,
            (sk, dk, proto, port, a["src_ip"], a["dst_ip"], a["src_mac"], a["dst_mac"], now_ms, now_ms,
             1 if a["unrep"] else 0, 1 if a["estab"] else 0, a["state"]),
        )
    for k, (ip, mac) in devices.items():
        conn.execute(
            """
            INSERT INTO lan_devices (dev_key, last_ip, mac, first_seen_ms, last_seen_ms) VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(dev_key) DO UPDATE SET last_ip = excluded.last_ip, last_seen_ms = excluded.last_seen_ms
            """,
            (k, ip, mac, now_ms, now_ms),
        )

    # ---- classify pairs seen in this snapshot -------------------------------
    profiles = load_birdbrain_profiles()
    first_seen_dev = {r["dev_key"]: int(r["first_seen_ms"]) for r in conn.execute("SELECT dev_key, first_seen_ms FROM lan_devices")}
    rows: list[tuple[str, tuple[int, ...]]] = []
    ctx: dict[str, dict[str, Any]] = {}
    # Direction-unknown rows (dst_port -2) are judged in BOTH directions and the
    # LESS severe verdict wins: the pair alerts only if it is unusual whichever
    # side started it. Taking the stricter verdict would alert on replies of a
    # known relationship (e.g. A -> B is known, B -> A is not).
    entries: list[tuple[str, str, str, int, dict[str, Any], str | None]] = []
    for idx, ((sk, dk, proto, port), a) in enumerate(sorted(snap.items())):
        entries.append((sk, dk, proto, port, a, None))
        if port == PORT_UNKNOWN_DIRECTION:
            rev = dict(a)
            rev["src_key"], rev["dst_key"] = dk, sk
            for x, y in (("src_ip", "dst_ip"), ("src_mac", "dst_mac")):
                rev[x], rev[y] = a.get(y), a.get(x)
            entries.append((dk, sk, proto, port, rev, f"p{idx}"))
    reverse_of: dict[str, str] = {}
    for idx, (sk, dk, proto, port, a, rev_parent) in enumerate(entries):
        prof = profiles.get(sk)
        # pair_known: responder IP (BirdBrain stores peers as IPs) in baseline.
        known = 1 if prof and a["dst_ip"] in prof["peers"] else 0
        watched_days = (now_ms - first_seen_dev.get(sk, now_ms)) / 86400_000
        frozen = bool(prof and prof["frozen"])
        learning = 0 if (frozen and watched_days >= PAIR_LEARNING_DAYS) else 1
        restricted = 1 if is_restricted(a["src_ip"], a["src_mac"], meta, a["src_ip"] in known_ips) else 0
        sensitive = 1 if (port in SENSITIVE_ADMIN_PORTS and proto == "tcp") else 0
        infra = 1 if a["src_ip"] in INFRA_IPS else 0
        non_admin_seg = a["src_ip"].startswith(RESTRICTED_PREFIXES) or any(
            t in str((meta.get(a["src_mac"]) or {}).get("network_name") or "").lower() for t in ("iot", "guest", "work")
        )
        owned = 1 if (
            sensitive and a["estab"] and non_admin_seg and port in GOOSEEYE_EAST_WEST_PORTS
            and a["dst_ip"] in GOOSEEYE_ADMIN_TARGETS
        ) else 0
        key = f"p{idx}"
        if rev_parent is not None:
            reverse_of[key] = rev_parent
        rows.append((key, (restricted, sensitive, known, learning, owned, infra)))
        ctx[key] = {**a, "restricted": restricted, "sensitive": sensitive, "known": known,
                    "learning": learning, "owned": owned, "proto": proto, "port": port}

    verdicts, engine = classify_via_rattle(rows)
    events: list[dict[str, Any]] = []
    counts = {0: 0, 1: 0, 2: 0}
    suppressed_realert = 0
    # Merge reverse-direction judgements of direction-unknown rows into the
    # stored row: the less severe verdict wins; if the stored direction is the
    # less severe one it stays, otherwise the reverse direction is shown.
    merged_verdicts: dict[str, int] = {}
    for key in ctx:
        if key in reverse_of:
            continue
        merged_verdicts[key] = int(verdicts.get(key, {}).get("verdict", 0))
    for rkey, parent in reverse_of.items():
        rv = int(verdicts.get(rkey, {}).get("verdict", 0))
        if rv < merged_verdicts.get(parent, 0):
            merged_verdicts[parent] = rv
            pc, rc_ = ctx[parent], ctx[rkey]
            for x in ("src_ip", "dst_ip", "src_mac", "dst_mac"):
                pc[x] = rc_.get(x)
            pc["src_key"], pc["dst_key"] = rc_["src_key"], rc_["dst_key"]
    for key, c in ctx.items():
        if key in reverse_of:
            continue
        v = merged_verdicts[key]
        counts[v] = counts.get(v, 0) + 1
        if v not in (1, 2):
            continue
        ak = f"{v}|{c['src_key']}|{c['dst_key']}|{c['port']}"
        prev = conn.execute("SELECT last_alert_ms FROM lan_alerts WHERE alert_key = ?", (ak,)).fetchone()
        # Unusual pairs alert once per pair; sensitive admin attempts re-show every 6h.
        if prev is not None and (v == 1 or now_ms - int(prev["last_alert_ms"]) < SENSITIVE_REALERT_MS):
            suppressed_realert += 1
            continue
        conn.execute(
            """INSERT INTO lan_alerts (alert_key, verdict, first_alert_ms, last_alert_ms, count) VALUES (?, ?, ?, ?, 1)
               ON CONFLICT(alert_key) DO UPDATE SET last_alert_ms = excluded.last_alert_ms, count = lan_alerts.count + 1""",
            (ak, v, now_ms, now_ms),
        )
        slabel = dev_label(c["src_ip"], c["src_mac"], meta)
        dlabel = dev_label(c["dst_ip"], c["dst_mac"], meta)
        m = meta.get(c["src_mac"]) or {}
        if v == 2:
            code, sev, rc = "GOOSELANE_SENSITIVE_ADMIN_ATTEMPT", "HIGH", 3
            title = f"Restricted device {slabel} reached admin port {c['port']} on {dlabel}"
            msg = (f"{slabel} ({c['src_ip']}) initiated {c['proto'].upper()}/{c['port']} to {dlabel} "
                   f"({c['dst_ip']}), seen in server connection records"
                   f"{' (no reply)' if c['unrep'] and not c['estab'] else ''}. Alert-only.")
        else:
            code, sev, rc = "GOOSELANE_UNUSUAL_PAIR", "LOW", 1
            title = f"Unusual LAN pair: {slabel} -> {dlabel} ({c['proto'].upper()}/{c['port']})"
            msg = (f"{slabel} ({c['src_ip']}) contacted {dlabel} ({c['dst_ip']}) on {c['proto'].upper()}/{c['port']}, "
                   f"a peer not in its established BirdBrain baseline. Alert-only.")
        events.append({
            "id": f"gooselane:{code.lower()}:{c['src_key']}:{c['dst_key']}:{c['port']}:{now_ms // SENSITIVE_REALERT_MS}",
            "ts_ms": now_ms,
            "kind": "lan_pair",
            "event_key": code,
            "title": title,
            "message": msg,
            "src_ip": c["src_ip"],
            "src_mac": c["src_mac"],
            "src_name": slabel,
            "src_vlan": int(m.get("vlan_id") or 0),
            "src_network": m.get("network_name") or "",
            "dst_ip": c["dst_ip"],
            "dst_port": c["port"],
            "proto": c["proto"].upper(),
            "risk_code": rc,
            "risk_label": sev,
            "flags_mask": 0,
            "flags_csv": code.lower(),
            "actionable": 1,
            "known_noise": 0,
            "raw_json": json.dumps({"engine": engine, "restricted": c["restricted"], "learning": c["learning"],
                                    "pair_known": c["known"], "gooseeye_owned": c["owned"]}),
        })

    registry.save(conn, now_ms)
    prune(conn, now_ms)
    dur_ms = int((time.monotonic() - t0) * 1000)
    conn.execute(
        "INSERT OR REPLACE INTO lan_runs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (now_ms, len(ct_lines), lan_lines, len(snap), len(devices), len(events), int(ssh_s * 1000), dur_ms, acct),
    )
    conn.commit()
    total_pairs = conn.execute("SELECT COUNT(*) FROM lan_pairs").fetchone()[0]
    total_devices = conn.execute("SELECT COUNT(*) FROM lan_devices").fetchone()[0]
    db_bytes = os.path.getsize(LANE_DB)
    conn.close()

    if events and not dry_run:
        try:
            sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
            sys.path.insert(0, "/opt/honksec/bin")
            import honksec_dedup  # shared 6h repeat grouping
            events, _stats = honksec_dedup.group_events(TOOL_ID, events)
        except Exception as exc:
            log(f"honksec_dedup skipped: {exc}")

    metadata = {
        "rattle_core": "lanpair-audit",
        "engine": engine,
        "source": "server nf_conntrack (metadata only)",
        "conntrack_lines": len(ct_lines),
        "lan_records": lan_lines,
        "pairs_this_snapshot": len(snap),
        "devices_this_snapshot": len(devices),
        "pairs_stored": total_pairs,
        "devices_stored": total_devices,
        "record_only": counts.get(0, 0),
        "unusual_pair_candidates": counts.get(1, 0),
        "sensitive_admin_candidates": counts.get(2, 0),
        "suppressed_realert": suppressed_realert,
        "nf_conntrack_acct": acct,
        "reply_folding": fold_counts,
        "known_services": len(registry.svc),
        "server_ssh_ms": int(ssh_s * 1000),
        "duration_ms": dur_ms,
        "db_bytes": db_bytes,
    }
    resp = "dry-run"
    if not dry_run:
        resp = post_ingest({
            "tool_id": TOOL_ID, "source_tool": TOOL_ID, "display_name": DISPLAY_NAME,
            "version": VERSION, "description": DESCRIPTION, "status": "ONLINE",
            "metadata": metadata, "events": events,
        })
    else:
        print(json.dumps({"metadata": metadata, "events": events}, indent=2))
    log(f"ct_lines={len(ct_lines)} lan_records={lan_lines} pairs={len(snap)} devices={len(devices)} "
        f"stored_pairs={total_pairs} stored_devices={total_devices} verdicts={counts} alerts={len(events)} "
        f"engine={engine} acct={acct} ssh={int(ssh_s * 1000)}ms dur={dur_ms}ms db={db_bytes}B {resp}")
    return 0



def orient_stored_row(row: dict[str, Any], reg: ServiceRegistry) -> tuple[dict[str, Any] | None, str]:
    """
    Orient one row already stored in lan_pairs (cleanup of historical data).
    Stored rows no longer carry the SYN flag or the conntrack source port, so
    the decision uses the learned registry and conntrack TCP states only:
      * icmp, low ports, labelled ports: keep;
      * TCP rows last seen in a conntrack state: conntrack original = initiator, keep;
      * destination is a known service on that port: keep;
      * source hosts known high service(s) above the port: reply -> swap;
        unique candidate gives that service port, several give PORT_REPLY_MULTI;
      * otherwise unknown direction (including conntrack UDP rows whose stored
        source port is gone, e.g. mDNS replies server -> client).
    Returns (oriented row or None for unknown, outcome).
    """
    proto, port = row["proto"], int(row["dst_port"])
    if proto == "icmp" or port < 0 or port < EPH_MIN:
        return row, "keep"
    if proto == "tcp" and row.get("last_state") in CONNTRACK_TCP_STATES:
        return row, "keep"
    if reg.is_service(row["dst_ip"], proto, port):
        return row, "keep"
    cands = reg.high_services_above(row["src_ip"], proto, port)
    if cands:
        r = dict(row)
        for a, b in (("src_key", "dst_key"), ("src_ip", "dst_ip"), ("src_mac", "dst_mac")):
            r[a], r[b] = row[b], row[a]
        r["dst_port"] = cands[0] if len(cands) == 1 else PORT_REPLY_MULTI
        return r, "reply-folded" if len(cands) == 1 else "reply-multi"
    if proto == "udp" and not row.get("last_state"):
        # Conntrack UDP row stored as original tuple with a high destination
        # port that is not a known service. Without the source port and the
        # reply flag we cannot tell a request to a high service from a reply
        # to a client port: unknown direction.
        return None, "unknown"
    return None, "unknown"


def seed_registry_from_syn_evidence(evidence: list[tuple[str, str, int]], reg: ServiceRegistry) -> int:
    """
    Add TCP high service ports proven by a mirror SYN (without ACK) record.
    evidence items are (dst_ip, proto, port). Used by the cleanup for ports
    whose SYN was seen before the registry existed (e.g. a camera contacted by
    a single client on TCP 48127). Returns the number of new services.
    """
    added = 0
    for dip, proto, port in evidence:
        if proto == "tcp" and int(port) >= EPH_MIN:
            added += reg.add(dip, proto, int(port), "syn")
    return added


def _merge_row(dst: dict[tuple, dict[str, Any]], key: tuple, row: dict[str, Any]) -> None:
    """Merge row into dst[key]: min first_seen, max last_seen, summed counters."""
    cur = dst.get(key)
    if cur is None:
        dst[key] = dict(row)
        return
    cur["first_seen_ms"] = min(cur["first_seen_ms"], row["first_seen_ms"])
    if row["last_seen_ms"] >= cur["last_seen_ms"]:
        cur["last_seen_ms"] = row["last_seen_ms"]
        for f in ("src_ip", "dst_ip", "src_mac", "dst_mac", "last_state"):
            if f in row and f in cur:
                cur[f] = row[f]
    for f in ("samples", "unreplied_samples", "established_samples", "packets", "bytes", "intervals"):
        if f in row:
            cur[f] = int(cur.get(f) or 0) + int(row.get(f) or 0)


def cleanup_reply_rows(conn: sqlite3.Connection, apply: bool = False,
                       syn_evidence: list[tuple[str, str, int]] | None = None) -> dict[str, Any]:
    """
    One-off cleanup of reply rows already stored in lan_pairs and mirror_pairs.
    Dry run by default; with apply=True the merged tables replace the old ones
    inside one transaction. Returns a report dict (counts before/after, device
    pairs before/after, outcome counts).
    """
    ensure_direction_schema(conn)
    reg = ServiceRegistry()
    reg.load(conn)
    if not reg.svc:
        seed_registry_from_rows(conn, reg)
    if syn_evidence:
        seed_registry_from_syn_evidence(syn_evidence, reg)
    conn.row_factory = sqlite3.Row
    report: dict[str, Any] = {}
    pairs_before = {tuple(sorted((r[0], r[1]))) for r in conn.execute("SELECT src_key, dst_key FROM lan_pairs")}
    directed_before = {tuple(sorted((r[0], r[1]))) for r in conn.execute("SELECT src_key, dst_key FROM lan_pairs")}
    report["lan_pairs_before"] = conn.execute("SELECT COUNT(*) FROM lan_pairs").fetchone()[0]
    # The public layout has no switch-mirror table; only touch mirror_pairs if it exists.
    has_mirror = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'mirror_pairs'"
    ).fetchone() is not None
    if has_mirror:
        report["mirror_pairs_before"] = conn.execute("SELECT COUNT(*) FROM mirror_pairs").fetchone()[0]
    report["device_pairs_before"] = len(pairs_before)

    outcomes: dict[str, int] = {}
    merged: dict[tuple, dict[str, Any]] = {}
    lan_rows = [dict(r) for r in conn.execute("SELECT * FROM lan_pairs")]
    key_of_ip: dict[str, str] = {}
    ip_of_key: dict[str, str] = {}
    for r in lan_rows:
        key_of_ip.setdefault(r["src_ip"], r["src_key"])
        key_of_ip.setdefault(r["dst_ip"], r["dst_key"])
        ip_of_key.setdefault(r["src_key"], r["src_ip"])
        ip_of_key.setdefault(r["dst_key"], r["dst_ip"])
    orientation: dict[tuple, tuple[dict[str, Any] | None, str]] = {}
    for r in lan_rows:
        o, outcome = orient_stored_row(r, reg)
        outcomes[outcome] = outcomes.get(outcome, 0) + 1
        orientation[(r["src_key"], r["dst_key"], r["proto"], r["dst_port"])] = (o, outcome)
        if o is None:
            o = dict(r)
            o["dst_port"] = PORT_UNKNOWN_DIRECTION
            if o["dst_key"] < o["src_key"]:
                for a, b in (("src_key", "dst_key"), ("src_ip", "dst_ip"), ("src_mac", "dst_mac")):
                    o[a], o[b] = o[b], o[a]
        _merge_row(merged, (o["src_key"], o["dst_key"], o["proto"], o["dst_port"]), o)

    # mirror_pairs: same keys as lan_pairs rows seen through the mirror.
    m_merged: dict[tuple, dict[str, Any]] = {}
    m_cols = [d[1] for d in conn.execute("PRAGMA table_info(mirror_pairs)")] if has_mirror else []
    for mr in ((dict(r) for r in conn.execute("SELECT * FROM mirror_pairs")) if has_mirror else ()) :
        k = (mr["src_key"], mr["dst_key"], mr["proto"], mr["dst_port"])
        o, outcome = orientation.get(k, (None, "unknown"))
        if k not in orientation:
            # Mirror row without a lan_pairs row: orient it from its keys'
            # last known IPs, exactly like a stored lan_pairs row.
            fake = dict(mr)
            fake["src_ip"] = ip_of_key.get(mr["src_key"], "")
            fake["dst_ip"] = ip_of_key.get(mr["dst_key"], "")
            fake.setdefault("last_state", "MIRROR")
            o, outcome = orient_stored_row(fake, reg)
            if o is not None and outcome in ("reply-folded", "reply-multi"):
                o = dict(o)
                o["src_key"], o["dst_key"] = mr["dst_key"], mr["src_key"]
            outcomes["mirror-only-" + outcome] = outcomes.get("mirror-only-" + outcome, 0) + 1
        if o is None:
            m = dict(mr)
            m["dst_port"] = PORT_UNKNOWN_DIRECTION
            if m["dst_key"] < m["src_key"]:
                m["src_key"], m["dst_key"] = m["dst_key"], m["src_key"]
        elif outcome in ("reply-folded", "reply-multi"):
            m = dict(mr)
            m["src_key"], m["dst_key"] = o["src_key"], o["dst_key"]
            m["dst_port"] = o["dst_port"]
        else:
            m = dict(mr)
        _merge_row(m_merged, (m["src_key"], m["dst_key"], m["proto"], m["dst_port"]), m)

    pairs_after = {tuple(sorted((k[0], k[1]))) for k in merged}
    report["outcomes"] = outcomes
    report["lan_pairs_after"] = len(merged)
    if has_mirror:
        report["mirror_pairs_after"] = len(m_merged)
    report["device_pairs_after"] = len(pairs_after)
    report["device_pairs_lost"] = sorted(pairs_before - pairs_after)
    report["labelled_after"] = {
        str(p): sum(1 for k in merged if k[3] == p) for p in (PORT_REPLY_MULTI, PORT_UNKNOWN_DIRECTION)
    }
    report["services"] = len(reg.svc)
    if apply and not report["device_pairs_lost"]:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM lan_pairs")
        cols = [d[1] for d in conn.execute("PRAGMA table_info(lan_pairs)")]
        for r in merged.values():
            conn.execute(
                f"INSERT INTO lan_pairs ({','.join(cols)}) VALUES ({','.join('?' for _ in cols)})",
                [r.get(c) for c in cols],
            )
        if has_mirror:
            conn.execute("DELETE FROM mirror_pairs")
        for r in (m_merged.values() if has_mirror else ()):
            conn.execute(
                f"INSERT INTO mirror_pairs ({','.join(m_cols)}) VALUES ({','.join('?' for _ in m_cols)})",
                [r.get(c) for c in m_cols],
            )
        reg.save(conn, int(time.time() * 1000))
        conn.execute("INSERT OR REPLACE INTO lan_meta (key, value) VALUES ('services_seeded', ?)", (str(int(time.time() * 1000)),))
        conn.commit()
        report["applied"] = True
    else:
        report["applied"] = False
    return report


def load_syn_evidence(paths: list[str]) -> list[tuple[str, str, int]]:
    """Read mirror interval JSON files and return (dst, proto, port) of SYN records."""
    out: list[tuple[str, str, int]] = []
    for p in paths:
        try:
            with open(p, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError) as exc:
            log(f"cleanup: cannot read SYN evidence {p}: {exc}")
            continue
        intervals = data if isinstance(data, list) else [data]
        for iv in intervals:
            for r in (iv or {}).get("records", []) or []:
                if r.get("syn") and r.get("proto") == "tcp":
                    out.append((str(r.get("dst")), "tcp", int(r.get("port") or 0)))
    return out


def cleanup_main(args: list[str]) -> int:
    """
    CLI for the one-off reply-row cleanup:
      gooselane.py --cleanup-replies [--apply] [--db PATH] [--syn-evidence FILE ...]
    Dry run unless --apply. Takes the same lock as a normal run so it never
    overlaps a GooseLane run; the caller should also hold the cron lock.
    """
    apply = "--apply" in args
    db = LANE_DB
    if "--db" in args:
        db = args[args.index("--db") + 1]
    ev_paths = args[args.index("--syn-evidence") + 1:] if "--syn-evidence" in args else []
    ev_paths = [p for p in ev_paths if not p.startswith("--")]
    lock_fh = open(LOCK_PATH, "w")
    try:
        fcntl.flock(lock_fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        log("cleanup: another GooseLane run holds the lock; not cleaning")
        return 3
    # Autocommit mode so the cleanup can open its own explicit transaction.
    conn = sqlite3.connect(db, timeout=30, isolation_level=None)
    try:
        rep = cleanup_reply_rows(conn, apply=apply, syn_evidence=load_syn_evidence(ev_paths))
    finally:
        conn.close()
    print(json.dumps(rep, indent=2, default=str))
    return 0 if not rep["device_pairs_lost"] else 2


def main() -> int:
    if "--cleanup-replies" in sys.argv:
        return cleanup_main(sys.argv[1:])
    dry = "--dry-run" in sys.argv
    lock_fh = open(LOCK_PATH, "w")
    try:
        fcntl.flock(lock_fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        log("another run holds the lock; exiting")
        return 0
    try:
        return run_once(dry)
    except Exception as exc:
        log(f"run failed: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
