#!/usr/bin/env python3
"""
===============================================================================
File: gooseeye.py
Location: /opt/honksec/bin/gooseeye.py
          (symlinked to /opt/honksec/bin/gooseeye.py)
Project: HonkSec / GooseEye — Passive LAN Reconnaissance Sensor (Plugin #1)

Purpose:
  100% passive, read-only network reconnaissance sensor that detects LAN
  devices collecting information on other devices in an unusual or malicious
  manner, classifies every behavioral window via Server's formally verified
  Rattle engine (/usr/local/bin/gooseeye-audit --classify), and pushes live
  heartbeats + findings into GooseWatch Commander (POST /api/ingest).

Passive Signals Analyzed (Rolling 15-Minute Window):
  1. Pi-hole DNS recon (read-only SQLite):
     - Reverse-DNS sweeps (*.in-addr.arpa / *.ip6.arpa -> >= 5 distinct targets)
     - NXDOMAIN / internal hostname enumeration bursts (reply_type=3)
  2. Passive LAN ARP / neighbor table churn:
     - Inspects ip -s neigh show on local host and Server (read-only) for
       recent FAILED/INCOMPLETE ARP sweep bursts.
  3. Peer fan-out, cross-VLAN recon & discovery floods:
     - Correlates recent internal flows/blocks from GooseWatch's SQLite archive
       to detect devices contacting unusual numbers of LAN peers, crossing VLAN
       boundaries, or flooding discovery ports (mDNS/SSDP/NetBIOS/SNMP).

Safety & Security Invariants:
  - 100% passive and read-only: NEVER sends active probes, scans, or packets.
  - Least privilege: reads SQLite databases strictly with ?mode=ro.
  - Respects the optional weekly scan window in HONKSEC_SCAN_WINDOW (default empty) so
    scheduled vulnerability scans are tagged rather than false-alarmed.
  - Zero external Python dependencies (standard library only).

v1.1.0 noise handling and bad-actor differentiators:
  - Known local DNS infrastructure (Server, Local) doing routine rDNS AND NXDOMAIN
    lookups is tagged known_noise even when both DNS vectors fire together.
  - New high-signal detectors (strictly passive):
      * GOOSEEYE_UNKNOWN_DEVICE_HONEYPOT: a LAN source not in the known client
        inventory touching UniFi honeypot 192.0.2.101 / 198.51.100.101.
      * GOOSEEYE_UNKNOWN_DEVICE_ADMIN_PROBE: an unknown LAN source probing
        internal admin ports (22, 80, 443, 445, 8080, 8123, 32400) on Server,
        Local, or the UniFi gateway (from blocked-flow records).
      * GOOSEEYE_EAST_WEST_ADMIN_ACCESS: a non-admin device (IoT / Guest /
        work VLAN) holding an ESTABLISHED TCP session to an admin port
        (22, 445, 8080, 8095, 8123) on Server or Local, observed from read-only
        ss snapshots.
===============================================================================
"""

from __future__ import annotations

import argparse
import datetime
import fcntl
import ipaddress
import json
import os
import re
import sqlite3
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from zoneinfo import ZoneInfo

# ---------------------------------------------------------------------------
# Configuration (overridable via environment variables)
# ---------------------------------------------------------------------------
VERSION = "1.1.0"
TOOL_ID = "gooseeye"

try:
    import honksec_registry as _ge_registry
except Exception:
    _ge_registry = None  # type: ignore[assignment]
DISPLAY_NAME = "GooseEye Recon"
DESCRIPTION = "Passive LAN recon sensor (DNS rDNS/NXDOMAIN, ARP churn, peer fan-out, cross-VLAN; Rattle gooseeye-audit)"

# How GooseWatch explains this plugin's events. Plain data, sent in the heartbeat's metadata.
# Fields: "Plugin descriptor" in honksec_common/README.md. Keep the flag names in step with
# rattle/src/main.rt and _high_signal_event().
PLUGIN_CONTRACT = {
    "contract_version": 1,
    "tool_id": TOOL_ID,
    "category": "recon",
    "heartbeat_interval_sec": 300,
    "entity_types": ["ip", "mac", "device"],
    "event_keys": {
        "GOOSEEYE_RECON_*": "One device looked around the network more than usual.",
        "GOOSEEYE_UNKNOWN_DEVICE_HONEYPOT": "A device that is not in the client list contacted a honeypot.",
        "GOOSEEYE_UNKNOWN_DEVICE_ADMIN_PROBE": "A device that is not in the client list tried an administration port.",
        "GOOSEEYE_EAST_WEST_ADMIN_ACCESS": "A device on an IoT, guest or work network has an open connection to an administration port.",
    },
    "flags": {
        "rdns_sweep": {
            "label": "Address name sweep",
            "meaning": "It asked DNS for the names of many addresses, which is a quiet way to map a network.",
            "check": ["Is a network scanner or monitoring app running on this device?"],
        },
        "nxdomain_burst": {
            "label": "Many unknown names",
            "meaning": "It looked up many names that do not exist. Guessing hostnames and some malware look like this, and so do misconfigured apps.",
            "check": ["Look at this device's failed lookups in the DNS server's query log."],
        },
        "arp_sweep": {
            "label": "Address sweep",
            "meaning": "Many neighbor lookups on the local network got no answer, as when addresses are tried one by one.",
            "check": ["Is a network scanner or monitoring app running on this device?"],
        },
        "discovery_flood": {
            "label": "Discovery flood",
            "meaning": "It sent an unusual amount of device discovery traffic (mDNS, SSDP, NetBIOS or SNMP).",
            "check": ["Phones, TVs and speakers do some of this. Check whether this device is new or was changed recently."],
        },
        "peer_fanout": {
            "label": "Many local peers",
            "meaning": "It contacted an unusual number of other devices on the network.",
            "check": ["Open this device's recent events and see which devices and ports it tried."],
        },
        "cross_vlan_recon": {
            "label": "Crossed VLANs",
            "meaning": "It tried to reach devices on other VLANs.",
            "check": ["Should this device reach the other VLAN at all? If not, check the firewall rule between them."],
        },
        "new_or_unknown_dev": {
            "label": "Unknown device",
            "meaning": "The device is not in the client list.",
            "check": ["Find out what the device is and who it belongs to. Name it if it is yours."],
        },
        "known_noise": {
            "label": "Known noise",
            "meaning": "It matches expected activity, such as the planned vulnerability scan or a DNS server's own lookups.",
            "check": [],
        },
        "high_signal": {
            "label": "Strong signal",
            "meaning": "This pattern is rarely harmless, so one sighting is enough to raise it.",
            "check": [],
        },
        "gooseeye_unknown_device_honeypot": {
            "label": "Unknown device, honeypot",
            "meaning": "A device that is not in the client list contacted a honeypot, a decoy that nothing should normally use.",
            "check": ["Find the device now. If nobody recognizes it, take it off the network."],
        },
        "gooseeye_unknown_device_admin_probe": {
            "label": "Unknown device, admin port",
            "meaning": "A device that is not in the client list tried a port used to manage the server, controller or gateway.",
            "check": ["Find the device. If nobody recognizes it, take it off the network.",
                      "Check the target's login log for the same time."],
        },
        "gooseeye_east_west_admin_access": {
            "label": "Admin access from inside",
            "meaning": "A device on an IoT, guest or work network has a working connection to an administration port.",
            "check": ["Should this device manage that machine? If not, close the port to its network.",
                      "Check the target's login log for the same time."],
        },
    },
}

LOCAL_TZ = ZoneInfo(os.environ["GOOSEEYE_TZ"]) if os.environ.get("GOOSEEYE_TZ") else datetime.datetime.now().astimezone().tzinfo
GOOSEWATCH_INGEST_URL = os.environ.get("GOOSEWATCH_INGEST_URL", "http://192.0.2.33:8095/api/ingest")
GOOSEWATCH_DB_PATH = os.environ.get("GOOSEWATCH_DB_PATH", "/var/lib/honksec/honeypot-audit/events.db")
SERVER_HOST = os.environ.get("GOOSEEYE_SERVER_HOST", "audit@192.0.2.34")
SERVER_IP = os.environ.get("GOOSEEYE_SERVER_IP", "192.0.2.34")
LOCAL_IP = os.environ.get("GOOSEEYE_LOCAL_IP", "192.0.2.33")
RATTLE_BIN = os.environ.get("GOOSEEYE_RATTLE_BIN", "/usr/local/bin/gooseeye-audit")
LOCAL_PIHOLE_DB = os.environ.get("GOOSEEYE_LOCAL_PIHOLE_DB", "/etc/pihole/pihole-FTL.db")
SERVER_PIHOLE_DB = os.environ.get("GOOSEEYE_SERVER_PIHOLE_DB", "/var/lib/docker-appdata/pihole/etc-pihole/pihole-FTL.db")
LOCK_PATH = os.environ.get("GOOSEEYE_LOCK_PATH", "/tmp/gooseeye.lock")

# Rolling window and detection thresholds
WINDOW_MINUTES = int(os.environ.get("GOOSEEYE_WINDOW_MIN", "15"))
RDNS_TARGET_THRESHOLD = int(os.environ.get("GOOSEEYE_RDNS_TARGETS", "5"))
NXDOMAIN_TARGET_THRESHOLD = int(os.environ.get("GOOSEEYE_NXDOMAIN_TARGETS", "15"))
INTERNAL_NX_THRESHOLD = int(os.environ.get("GOOSEEYE_INTERNAL_NX_TARGETS", "8"))
PEER_FANOUT_THRESHOLD = int(os.environ.get("GOOSEEYE_PEER_FANOUT", "6"))
DISCOVERY_EVENT_THRESHOLD = int(os.environ.get("GOOSEEYE_DISCOVERY_EVENTS", "10"))
ARP_FAILED_THRESHOLD = int(os.environ.get("GOOSEEYE_ARP_FAILED", "10"))

DISCOVERY_PORTS = {137, 138, 139, 161, 1900, 5353}
INFRA_DNS_IPS = {"127.0.0.1", "::1", LOCAL_IP, SERVER_IP}
INFRA_KNOWN_IPS = {"127.0.0.1", "::1", LOCAL_IP, SERVER_IP, "192.0.2.1"}

# The only settings that GooseWatch may show. Values of the sensitive ones never leave this
# machine; they are listed so that the dashboard can say "configured", and so that they are
# taken out of error texts.
REPORTED_SETTINGS = (
    {"name": "GOOSEEYE_WINDOW_MIN", "label": "Minutes of traffic checked per run",
     "value": WINDOW_MINUTES, "default": 15, "minimum": 1, "maximum": 1440},
    {"name": "GOOSEEYE_RDNS_TARGETS", "label": "Reverse-DNS names that count as a sweep",
     "value": RDNS_TARGET_THRESHOLD, "default": 5, "minimum": 1, "maximum": 10000},
    {"name": "GOOSEEYE_NXDOMAIN_TARGETS", "label": "Missing domain names that count as a burst",
     "value": NXDOMAIN_TARGET_THRESHOLD, "default": 15, "minimum": 1, "maximum": 10000},
    {"name": "GOOSEEYE_INTERNAL_NX_TARGETS", "label": "Missing internal names that count as a burst",
     "value": INTERNAL_NX_THRESHOLD, "default": 8, "minimum": 1, "maximum": 10000},
    {"name": "GOOSEEYE_PEER_FANOUT", "label": "LAN devices contacted that count as fan-out",
     "value": PEER_FANOUT_THRESHOLD, "default": 6, "minimum": 1, "maximum": 10000},
    {"name": "GOOSEEYE_DISCOVERY_EVENTS", "label": "Discovery packets that count as a flood",
     "value": DISCOVERY_EVENT_THRESHOLD, "default": 10, "minimum": 1, "maximum": 100000},
    {"name": "GOOSEEYE_ARP_FAILED", "label": "Unanswered ARP requests that count as a sweep",
     "value": ARP_FAILED_THRESHOLD, "default": 10, "minimum": 1, "maximum": 100000},
    {"name": "GOOSEEYE_SERVER_HOST", "label": "SSH target of the server", "value": SERVER_HOST, "sensitive": True},
    {"name": "GOOSEWATCH_INGEST_URL", "label": "GooseWatch address", "value": GOOSEWATCH_INGEST_URL, "sensitive": True},
)


def _load_run_report():
    """
    Return honksec_common's RunReport, which tells GooseWatch how a run went. Without that
    package, return a stand-in whose methods do nothing, so the sensor works the same.
    """
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    if os.path.isdir(os.path.join(root, "honksec_common")) and root not in sys.path:
        sys.path.append(root)  # repository layout; a copy next to this file is found anyway
    try:
        from honksec_common.run_report import RunReport
        return RunReport
    except Exception:
        class NoReport:
            """Stands in for RunReport: every method accepts anything and returns an empty dict."""

            def __init__(self, *_args, **_kwargs) -> None:
                self.rows = 0

            def __getattr__(self, _name):
                return lambda *_args, **_kwargs: {}

        return NoReport


RunReport = _load_run_report()
RUN = RunReport(TOOL_ID, engine="rattle", settings=REPORTED_SETTINGS)  # replaced at the start of each run


@dataclass
class DeviceReconSignals:
    """Aggregated passive reconnaissance signals for one source IP in a window."""
    src_ip: str
    rdns_targets: set[str] = field(default_factory=set)
    rdns_count: int = 0
    nxdomain_targets: set[str] = field(default_factory=set)
    internal_nx_targets: set[str] = field(default_factory=set)
    nxdomain_count: int = 0
    arp_failed_count: int = 0
    discovery_targets: set[str] = field(default_factory=set)
    discovery_count: int = 0
    lan_peers: set[str] = field(default_factory=set)
    lan_peer_events: int = 0
    cross_vlan_targets: set[str] = field(default_factory=set)
    cross_vlan_events: int = 0
    sample_dst_ip: str = ""
    sample_dst_port: int = 0
    sample_dst_vlan: int = 0
    sample_proto: str = ""


class _SignalMap(dict):
    """Auto-creating dict mapping source IP -> DeviceReconSignals."""
    def __missing__(self, key: str) -> DeviceReconSignals:
        val = DeviceReconSignals(src_ip=key)
        self[key] = val
        return val


def log(msg: str) -> None:
    """Write a timestamped log line in local time."""
    ts = datetime.datetime.now(LOCAL_TZ).strftime("%Y-%m-%d %H:%M:%S %Z")
    print(f"[{ts}] [gooseeye] {msg}", flush=True)


def is_private_ip(ip_str: str) -> bool:
    """Return True iff ip_str is a valid private LAN address (excluding loopback)."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
        return addr.is_private and not addr.is_loopback
    except ValueError:
        return False



# Optional weekly vulnerability-scan window, shared setting HONKSEC_SCAN_WINDOW.
# Format: "Ddd HH:MM-Ddd HH:MM", for example "Sun 01:00-Sun 05:00". Default empty:
# no window, so nothing is paused by schedule. Detecting a scan that is actually
# running still pauses. An invalid value means no window and prints a warning.
# Times are evaluated in HONKSEC_TZ when set, otherwise in this tool's local zone.
_SCAN_DAY_NAMES = {"mon": 0, "tue": 1, "wed": 2, "thu": 3, "fri": 4, "sat": 5, "sun": 6}
_SCAN_WINDOW_RE = re.compile(
    r"^\s*([A-Za-z]{3})[a-z]*\s+(\d{1,2}):(\d{2})\s*-\s*([A-Za-z]{3})[a-z]*\s+(\d{1,2}):(\d{2})\s*$"
)


def parse_scan_window(spec: str) -> tuple[int, int] | None:
    """Return (start, end) minutes of week, or None for empty/invalid specs."""
    spec = (spec or "").strip()
    if not spec:
        return None
    m = _SCAN_WINDOW_RE.match(spec)
    ok = m is not None
    if ok:
        d1, h1, m1, d2, h2, m2 = m.groups()
        ok = (
            d1.lower() in _SCAN_DAY_NAMES and d2.lower() in _SCAN_DAY_NAMES
            and int(h1) <= 23 and int(h2) <= 23 and int(m1) <= 59 and int(m2) <= 59
        )
    if not ok:
        print(
            f"WARNING: invalid HONKSEC_SCAN_WINDOW {spec!r}; no scan window is used "
            "(expected e.g. 'Sun 01:00-Sun 05:00')",
            file=sys.stderr,
        )
        return None
    start = _SCAN_DAY_NAMES[d1.lower()] * 1440 + int(h1) * 60 + int(m1)
    end = _SCAN_DAY_NAMES[d2.lower()] * 1440 + int(h2) * 60 + int(m2)
    return (start, end)


def in_configured_scan_window(now_dt: datetime.datetime) -> bool:
    """True only when HONKSEC_SCAN_WINDOW is valid and now_dt is inside it."""
    window = parse_scan_window(os.environ.get("HONKSEC_SCAN_WINDOW", ""))
    if window is None:
        return False
    tzname = os.environ.get("HONKSEC_TZ", "").strip()
    if tzname:
        try:
            now_dt = now_dt.astimezone(ZoneInfo(tzname))
        except Exception:
            print(f"WARNING: invalid HONKSEC_TZ {tzname!r}; using local time for the scan window", file=sys.stderr)
    minute = now_dt.weekday() * 1440 + now_dt.hour * 60 + now_dt.minute
    start, end = window
    if start <= end:
        return start <= minute < end
    return minute >= start or minute < end

def is_greenbone_window(now_dt: datetime.datetime, greenbone_running: bool) -> bool:
    """
    Return True if Greenbone is actively scanning or inside the weekly scan
    window configured with HONKSEC_SCAN_WINDOW (default empty: no window).
    When True, this sensor pauses its scan-sensitive checks.
    """
    if greenbone_running:
        return True
    return in_configured_scan_window(now_dt)


def load_goosewatch_context() -> tuple[dict[str, dict], dict[str, dict], bool]:
    """
    Read known clients and Greenbone running flag from GooseWatch's SQLite DB
    in strictly read-only mode.
    """
    by_ip: dict[str, dict] = {}
    by_mac: dict[str, dict] = {}
    gb_running = False
    if not os.path.exists(GOOSEWATCH_DB_PATH):
        return by_ip, by_mac, gb_running
    conn = sqlite3.connect(f"file:{GOOSEWATCH_DB_PATH}?mode=ro", uri=True, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        for row in conn.execute("SELECT * FROM clients").fetchall():
            d = dict(row)
            if d.get("ip"):
                by_ip[d["ip"]] = d
            if d.get("mac"):
                by_mac[d["mac"].lower()] = d
        st = conn.execute("SELECT value FROM sync_state WHERE key = 'greenbone_running'").fetchone()
        if st and st["value"] == "1":
            gb_running = True
    finally:
        conn.close()
    return by_ip, by_mac, gb_running


def collect_pihole_dns_recon(signals: dict[str, DeviceReconSignals], since_epoch: int) -> dict[str, int]:
    """
    Passively inspect Pi-hole FTL query logs (read-only) on both the local host
    and Server for reverse-DNS sweeps and NXDOMAIN bursts.
    """
    stats = {"local_rows": 0, "server_rows": 0}
    sql = (
        f"SELECT client, domain, reply_type, COUNT(*) AS cnt "
        f"FROM queries "
        f"WHERE timestamp >= {int(since_epoch)} "
        f"AND (domain LIKE '%.in-addr.arpa' OR domain LIKE '%.ip6.arpa' OR reply_type = 3) "
        f"GROUP BY client, domain, reply_type;"
    )

    def ingest_rows(stdout: str, stat_key: str) -> None:
        for line in stdout.splitlines():
            parts = line.split("\t")
            if len(parts) < 4:
                continue
            client_ip = parts[0].strip()
            domain = parts[1].strip().lower()
            reply_type_s = parts[2].strip()
            cnt_s = parts[3].strip()
            if not client_ip or not is_private_ip(client_ip):
                continue
            try:
                reply_type = int(reply_type_s)
                cnt = int(cnt_s)
            except ValueError:
                continue
            stats[stat_key] += 1
            sig = signals[client_ip]
            if domain.endswith(".in-addr.arpa") or domain.endswith(".ip6.arpa"):
                sig.rdns_targets.add(domain)
                sig.rdns_count += cnt
                if not sig.sample_proto:
                    sig.sample_proto = "DNS"
                    sig.sample_dst_port = 53
            if reply_type == 3:
                sig.nxdomain_targets.add(domain)
                sig.nxdomain_count += cnt
                if domain.endswith((".lan", ".local", ".home", ".internal", ".arpa")):
                    sig.internal_nx_targets.add(domain)
                if not sig.sample_proto:
                    sig.sample_proto = "DNS"
                    sig.sample_dst_port = 53

    # 1. Local host secondary Pi-hole (read-only via sudo -n sqlite3)
    if os.path.exists(LOCAL_PIHOLE_DB):
        try:
            proc = subprocess.run(
                ["sudo", "-n", "sqlite3", "-separator", "\t", f"file:{LOCAL_PIHOLE_DB}?mode=ro", sql],
                capture_output=True, text=True, timeout=20, check=False,
            )
            if proc.returncode == 0:
                ingest_rows(proc.stdout, "local_rows")
            else:
                RUN.problem("the local Pi-hole log could not be read")
        except Exception as exc:
            log(f"Local Pi-hole read skipped: {exc}")
            RUN.problem("the local Pi-hole log could not be read")

    # 2. Server primary Pi-hole (read-only via SSH + sqlite3 ?mode=ro)
    if SERVER_HOST and SERVER_PIHOLE_DB:
        try:
            remote_cmd = f'sqlite3 -separator "\t" "file:{SERVER_PIHOLE_DB}?mode=ro" "{sql}"'
            proc = subprocess.run(
                ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", SERVER_HOST, remote_cmd],
                capture_output=True, text=True, timeout=25, check=False,
            )
            if proc.returncode == 0:
                ingest_rows(proc.stdout, "server_rows")
            else:
                RUN.problem("the server's Pi-hole log could not be read")
        except Exception as exc:
            log(f"Server Pi-hole read skipped: {exc}")
            RUN.problem("the server's Pi-hole log could not be read")

    return stats


def collect_arp_neighbor_churn(signals: dict[str, DeviceReconSignals]) -> dict[str, int]:
    """
    Passively inspect kernel neighbor tables (ip -s neigh show) on local host
    and Server for recent FAILED/INCOMPLETE ARP bursts (within WINDOW_MINUTES).
    """
    max_age_sec = WINDOW_MINUTES * 60
    used_re = re.compile(r"used\s+(\d+)/(\d+)/(\d+)")
    stats = {"local_recent_failed": 0, "server_recent_failed": 0}

    def count_recent_failed(output: str) -> int:
        failed = 0
        for line in output.splitlines():
            if "FAILED" not in line and "INCOMPLETE" not in line:
                continue
            m = used_re.search(line)
            if m:
                last_used = int(m.group(1))
                if last_used <= max_age_sec:
                    failed += 1
            else:
                failed += 1
        return failed

    try:
        proc = subprocess.run(["ip", "-s", "neigh", "show"], capture_output=True, text=True, timeout=10, check=False)
        if proc.returncode == 0:
            n = count_recent_failed(proc.stdout)
            stats["local_recent_failed"] = n
            if n >= ARP_FAILED_THRESHOLD:
                sig = signals[LOCAL_IP]
                sig.arp_failed_count += n
                if not sig.sample_proto:
                    sig.sample_proto = "ARP"
    except Exception as exc:
        log(f"Local ARP neigh check skipped: {exc}")
        RUN.problem("the local ARP table could not be read")

    if SERVER_HOST:
        try:
            proc = subprocess.run(
                ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", SERVER_HOST, "ip -s neigh show"],
                capture_output=True, text=True, timeout=15, check=False,
            )
            if proc.returncode == 0:
                n = count_recent_failed(proc.stdout)
                stats["server_recent_failed"] = n
                if n >= ARP_FAILED_THRESHOLD:
                    sig = signals[SERVER_IP]
                    sig.arp_failed_count += n
                    if not sig.sample_proto:
                        sig.sample_proto = "ARP"
            else:
                RUN.problem("the server's ARP table could not be read")
        except Exception as exc:
            log(f"Server ARP neigh check skipped: {exc}")
            RUN.problem("the server's ARP table could not be read")

    return stats


def collect_goosewatch_flow_recon(signals: dict[str, DeviceReconSignals], since_ms: int) -> int:
    """
    Correlate recent internal events in GooseWatch's SQLite archive (source_tool='unifi')
    to spot peer fan-out, cross-VLAN probing, and discovery floods.
    """
    if not os.path.exists(GOOSEWATCH_DB_PATH):
        return 0
    rows_scanned = 0
    conn = sqlite3.connect(f"file:{GOOSEWATCH_DB_PATH}?mode=ro", uri=True, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            """
            SELECT src_ip, dst_ip, dst_port, src_vlan, dst_vlan, protocol
            FROM events
            WHERE source_tool = 'unifi'
              AND ts_ms >= ?
              AND wan_inbound = 0
              AND src_ip != ''
            """,
            (since_ms,),
        ).fetchall()
        for r in rows:
            rows_scanned += 1
            src_ip = (r["src_ip"] or "").strip()
            dst_ip = (r["dst_ip"] or "").strip()
            dst_port = int(r["dst_port"] or 0)
            src_vlan = int(r["src_vlan"] or 0)
            dst_vlan = int(r["dst_vlan"] or 0)
            proto = (r["protocol"] or "").strip()
            if not is_private_ip(src_ip):
                continue
            sig = signals[src_ip]
            if dst_ip and is_private_ip(dst_ip) and dst_ip != src_ip:
                sig.lan_peers.add(dst_ip)
                sig.lan_peer_events += 1
                if not sig.sample_dst_ip:
                    sig.sample_dst_ip = dst_ip
                    sig.sample_dst_port = dst_port
                    sig.sample_dst_vlan = dst_vlan
                    sig.sample_proto = proto or "TCP/UDP"
            if src_vlan > 0 and dst_vlan > 0 and src_vlan != dst_vlan:
                sig.cross_vlan_targets.add(dst_ip or f"vlan:{dst_vlan}")
                sig.cross_vlan_events += 1
                sig.sample_dst_ip = dst_ip or sig.sample_dst_ip
                sig.sample_dst_port = dst_port or sig.sample_dst_port
                sig.sample_dst_vlan = dst_vlan
                sig.sample_proto = proto or sig.sample_proto
            if dst_port in DISCOVERY_PORTS:
                sig.discovery_targets.add(f"{dst_ip}:{dst_port}")
                sig.discovery_count += 1
                if not sig.sample_dst_port:
                    sig.sample_dst_port = dst_port
                    sig.sample_proto = proto or "UDP"
    finally:
        conn.close()
    return rows_scanned


def classify_with_rattle(rows: list[dict]) -> dict[str, tuple[int, str, int, str, int, int]]:
    """
    Invoke Server's formally verified Rattle binary (/usr/local/bin/gooseeye-audit --classify)
    over SSH to score all candidate recon events deterministically.
    Returns map: event_id -> (risk_code, risk_label, flags_mask, flags_csv, vectors, actionable).
    """
    if not rows:
        return {}
    lines = []
    for r in rows:
        lines.append("\t".join([
            r["id"],
            "1" if r["rdns_sweep"] else "0",
            "1" if r["nxdomain_burst"] else "0",
            "1" if r["arp_sweep"] else "0",
            "1" if r["discovery_flood"] else "0",
            "1" if r["peer_fanout"] else "0",
            "1" if r["cross_vlan_recon"] else "0",
            "1" if r["new_or_unknown_dev"] else "0",
            "1" if r["known_noise"] else "0",
            str(min(65535, int(r["distinct_targets"]))),
            str(min(65535, int(r["event_count"]))),
        ]))
    tsv_payload = "\n".join(lines) + "\n"

    cmd = (
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", SERVER_HOST, f"{RATTLE_BIN} --classify --summary"]
        if SERVER_HOST
        else [RATTLE_BIN, "--classify", "--summary"]
    )
    proc = subprocess.run(cmd, input=tsv_payload, capture_output=True, text=True, timeout=30, check=True)
    if proc.stderr.strip():
        for line in proc.stderr.strip().splitlines():
            log(f"rattle: {line}")

    verdicts: dict[str, tuple[int, str, int, str, int, int]] = {}
    for line in proc.stdout.splitlines():
        cols = line.split("\t")
        if len(cols) >= 7:
            verdicts[cols[0]] = (
                int(cols[1]),
                cols[2],
                int(cols[3]),
                cols[4],
                int(cols[5]),
                int(cols[6]),
            )
    return verdicts


def push_to_goosewatch(events: list[dict], metadata: dict) -> dict:
    """POST heartbeat + classified recon events to GooseWatch Commander (/api/ingest)."""
    payload = {
        "tool_id": TOOL_ID,
        "display_name": DISPLAY_NAME,
        "version": VERSION,
        "description": DESCRIPTION,
        "metadata": {**metadata, "plugin_contract": PLUGIN_CONTRACT},
        "events": events,
    }
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        GOOSEWATCH_INGEST_URL,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))



# ---------------------------------------------------------------------------
# v1.1.0 High-Signal Differentiators (unknown-device probes, east-west admin)
# ---------------------------------------------------------------------------
HONEYPOT_IPS = {"192.0.2.101", "198.51.100.101"}
ADMIN_PROBE_PORTS = {22, 80, 443, 445, 8080, 8123, 32400}
EAST_WEST_ADMIN_PORTS = {22, 445, 8080, 8095, 8123}
ADMIN_TARGET_IPS = {LOCAL_IP, SERVER_IP, "192.0.2.1", "192.0.2.35"}
# Devices allowed to hold admin sessions (controller, server, gateway).
ADMIN_SOURCE_IPS = {"127.0.0.1", "::1", LOCAL_IP, SERVER_IP, "192.0.2.1", "192.0.2.35"}
EYE_STATE_PATH = os.environ.get("GOOSEEYE_STATE_PATH", "/var/lib/honksec/gooseeye/state.json")


def _load_eye_state() -> dict:
    """Load GooseEye dedupe state (high-signal event ids already emitted)."""
    try:
        with open(EYE_STATE_PATH, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return {}


def _save_eye_state(state: dict) -> None:
    """Persist GooseEye dedupe state atomically."""
    os.makedirs(os.path.dirname(EYE_STATE_PATH), exist_ok=True)
    tmp = EYE_STATE_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=2, sort_keys=True)
    os.replace(tmp, EYE_STATE_PATH)


# Optional extra non-admin subnet prefix (for example a separate work-device VLAN).
# Empty by default; set GOOSEEYE_EXTRA_NONADMIN_PREFIX to a dotted prefix such as
# "203.0.113." to treat that subnet as non-admin in addition to the IoT prefix.
EXTRA_NONADMIN_PREFIX = os.environ.get("GOOSEEYE_EXTRA_NONADMIN_PREFIX", "").strip()
# IoT subnet prefix (for example "203.0.113."). Empty by default: the IoT prefix
# check is off until GOOSEEYE_IOT_PREFIX is set.
IOT_PREFIX = os.environ.get("GOOSEEYE_IOT_PREFIX", "").strip()


def _is_non_admin_segment(ip: str, client: dict | None) -> bool:
    """True for IoT / Guest / work VLAN devices (not trusted admin workstations)."""
    # Only match the IoT prefix when the operator configured one.
    if IOT_PREFIX and ip.startswith(IOT_PREFIX):
        return True
    # Only match the optional prefix when the operator configured one; an empty
    # prefix would otherwise match every address via str.startswith("").
    if EXTRA_NONADMIN_PREFIX and ip.startswith(EXTRA_NONADMIN_PREFIX):
        return True
    net = str((client or {}).get("network_name") or "").lower()
    return any(tag in net for tag in ("iot", "guest", "work"))


def _high_signal_event(
    ev_id: str, now_ms: int, code: str, title: str, message: str,
    src_ip: str, dst_ip: str, dst_port: int, client: dict | None, risk_code: int,
) -> dict:
    """Build a GooseWatch event for a high-signal bad-actor differentiator."""
    label = "CRITICAL" if risk_code >= 4 else "HIGH"
    c = client or {}
    return {
        "id": ev_id,
        "ts_ms": now_ms,
        "kind": "recon",
        "event_key": code,
        "title": title,
        "message": message,
        "src_ip": src_ip,
        "src_mac": (c.get("mac") or "").lower(),
        "src_name": c.get("name") or c.get("hostname") or "",
        "src_hostname": c.get("hostname") or "",
        "src_vendor": c.get("vendor") or "",
        "src_vlan": int(c.get("vlan_id") or 0),
        "src_network": c.get("network_name") or "",
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "proto": "TCP",
        "risk_code": risk_code,
        "risk_label": label,
        "flags_mask": 0,
        "flags_csv": "high_signal," + code.lower(),
        "actionable": 1,
        "known_noise": 0,
        "noise_reason": "",
        "raw_json": json.dumps({"high_signal": True, "detector": code, "adapter": "gooseeye-1.1.0"}),
    }


def detect_unknown_device_probes(
    clients_by_ip: dict[str, dict], since_ms: int, now_ms: int
) -> list[dict]:
    """
    Find LAN sources absent from the known UniFi client inventory that touched
    a UniFi honeypot or probed admin ports on Server/Local/UniFi in the window.
    Reads GooseWatch SQLite strictly read-only.
    """
    findings: list[dict] = []
    if not os.path.exists(GOOSEWATCH_DB_PATH):
        return findings
    conn = sqlite3.connect(f"file:{GOOSEWATCH_DB_PATH}?mode=ro", uri=True, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            """
            SELECT src_ip, dst_ip, dst_port, kind, event_code, COUNT(*) AS n,
                   MAX(ts_ms) AS last_ms
            FROM events
            WHERE source_tool = 'unifi' AND ts_ms >= ? AND src_ip != ''
            GROUP BY src_ip, dst_ip, dst_port, kind, event_code
            """,
            (since_ms,),
        ).fetchall()
    finally:
        conn.close()
    agg: dict[tuple[str, str], dict] = {}
    for r in rows:
        src_ip = str(r["src_ip"] or "").strip()
        dst_ip = str(r["dst_ip"] or "").strip()
        dst_port = int(r["dst_port"] or 0)
        if not is_private_ip(src_ip) or src_ip in INFRA_KNOWN_IPS:
            continue
        if src_ip in clients_by_ip:
            continue  # known device: handled by existing recon heuristics
        if dst_ip in HONEYPOT_IPS or str(r["kind"] or "") == "honeypot":
            a = agg.setdefault((src_ip, "honeypot"), {"n": 0, "ports": set(), "dst": dst_ip, "last_ms": 0})
        elif dst_ip in ADMIN_TARGET_IPS and dst_port in ADMIN_PROBE_PORTS:
            a = agg.setdefault((src_ip, "admin"), {"n": 0, "ports": set(), "dst": dst_ip, "last_ms": 0})
        else:
            continue
        a["n"] += int(r["n"] or 0)
        a["last_ms"] = max(a["last_ms"], int(r["last_ms"] or 0))
        if dst_port:
            a["ports"].add(dst_port)
    for (src_ip, kind), a in sorted(agg.items()):
        ports = ",".join(str(x) for x in sorted(a["ports"])) or "n/a"
        # Hour of the newest probe, not of this scan: one probe stays in the
        # one-hour lookback across a clock hour and must not alert twice.
        hour_bucket = a["last_ms"] // 3600000
        if kind == "honeypot":
            findings.append(_high_signal_event(
                f"gooseeye:hs:unknown-honeypot:{src_ip}:{hour_bucket}", now_ms,
                "GOOSEEYE_UNKNOWN_DEVICE_HONEYPOT",
                f"Unknown LAN device {src_ip} touched UniFi honeypot",
                f"Unknown/new LAN device {src_ip} (not in known client inventory) hit honeypot "
                f"{a['dst'] or 'honeypot'} {a['n']} time(s); ports={ports}.",
                src_ip, a["dst"], 0, None, 4,
            ))
        else:
            findings.append(_high_signal_event(
                f"gooseeye:hs:unknown-admin:{src_ip}:{hour_bucket}", now_ms,
                "GOOSEEYE_UNKNOWN_DEVICE_ADMIN_PROBE",
                f"Unknown LAN device {src_ip} probed internal admin ports",
                f"Unknown/new LAN device {src_ip} probed admin port(s) {ports} on {a['dst']} "
                f"({a['n']} recorded flow(s)).",
                src_ip, a["dst"], sorted(a["ports"])[0] if a["ports"] else 0, None, 3,
            ))
    return findings


def _established_sessions_local() -> list[tuple[str, int, str]]:
    """Return (local_ip, local_port, peer_ip) for established TCP sessions on the Local."""
    try:
        proc = subprocess.run(["ss", "-Htn", "state", "established"], capture_output=True, text=True, timeout=10)
        return _parse_ss_established(proc.stdout)
    except Exception:
        return []


def _established_sessions_server() -> list[tuple[str, int, str]]:
    """Return established TCP sessions on Server via strictly read-only SSH."""
    try:
        proc = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", SERVER_HOST, "ss -Htn state established"],
            capture_output=True, text=True, timeout=20,
        )
        if proc.returncode == 0:
            return _parse_ss_established(proc.stdout)
    except Exception:
        pass
    RUN.problem("the server's open connections could not be read")
    return []


def _parse_ss_established(text: str) -> list[tuple[str, int, str]]:
    """Parse ss established-session output into (local_ip, local_port, peer_ip)."""
    res: list[tuple[str, int, str]] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        local, peer = parts[-2], parts[-1]
        try:
            lip, lport = local.rsplit(":", 1)
            pip, _ = peer.rsplit(":", 1)
        except ValueError:
            continue
        lip = lip.strip("[]").replace("::ffff:", "")
        pip = pip.strip("[]").replace("::ffff:", "")
        if lport.isdigit():
            res.append((lip, int(lport), pip))
    return res


def detect_east_west_admin_access(clients_by_ip: dict[str, dict], now_ms: int) -> list[dict]:
    """
    Flag non-admin (IoT/Guest/work VLAN) devices holding ESTABLISHED sessions to
    admin ports on Server or Local. UniFi traffic-flows only records blocked flows,
    so successful sessions are observed from passive ss snapshots instead.
    """
    findings: list[dict] = []
    hour_bucket = now_ms // 3600000
    sessions = [(LOCAL_IP, s_) for s_ in _established_sessions_local()]
    sessions += [(SERVER_IP, s_) for s_ in _established_sessions_server()]
    seen: set[tuple[str, str, int]] = set()
    for host_ip, (_lip, lport, peer) in sessions:
        if lport not in EAST_WEST_ADMIN_PORTS:
            continue
        # Tailscale CGNAT admin sessions (100.64.0.0/10) are trusted management.
        if not is_private_ip(peer) or peer in ADMIN_SOURCE_IPS or peer.startswith("100."):
            continue
        client = clients_by_ip.get(peer)
        if not _is_non_admin_segment(peer, client):
            continue
        key = (peer, host_ip, lport)
        if key in seen:
            continue
        seen.add(key)
        label = ((client or {}).get("name") or (client or {}).get("hostname") or peer)
        findings.append(_high_signal_event(
            f"gooseeye:hs:eastwest:{peer}:{host_ip}:{lport}:{hour_bucket}", now_ms,
            "GOOSEEYE_EAST_WEST_ADMIN_ACCESS",
            f"East-west admin access: {label} -> {host_ip}:{lport}",
            f"Non-admin device {label} ({peer}) has an established TCP session to admin port "
            f"{lport} on {host_ip}.",
            peer, host_ip, lport, client, 3,
        ))
    return findings


def run_scan(dry_run: bool = False) -> int:
    """Execute one passive GooseEye recon scan cycle and push results to GooseWatch."""
    now_dt = datetime.datetime.now(LOCAL_TZ)
    now_sec = int(now_dt.timestamp())
    now_ms = now_sec * 1000
    since_sec = now_sec - (WINDOW_MINUTES * 60)
    since_ms = since_sec * 1000
    bucket = now_sec // (WINDOW_MINUTES * 60)

    clients_by_ip, _, gb_running = load_goosewatch_context()
    gb_window = is_greenbone_window(now_dt, gb_running)

    signals: dict[str, DeviceReconSignals] = _SignalMap()
    pihole_stats = collect_pihole_dns_recon(signals, since_sec)
    arp_stats = collect_arp_neighbor_churn(signals)
    flow_rows = collect_goosewatch_flow_recon(signals, since_ms)
    if not os.path.exists(GOOSEWATCH_DB_PATH):
        RUN.problem("the GooseWatch archive was not found, so its flows and known devices were not checked")

    candidates: list[dict] = []
    for src_ip, sig in sorted(signals.items()):
        rdns_sweep = len(sig.rdns_targets) >= RDNS_TARGET_THRESHOLD
        nxdomain_burst = (
            len(sig.nxdomain_targets) >= NXDOMAIN_TARGET_THRESHOLD
            or len(sig.internal_nx_targets) >= INTERNAL_NX_THRESHOLD
        )
        arp_sweep = sig.arp_failed_count >= ARP_FAILED_THRESHOLD
        discovery_flood = sig.discovery_count >= DISCOVERY_EVENT_THRESHOLD or len(sig.discovery_targets) >= 4
        peer_fanout = len(sig.lan_peers) >= PEER_FANOUT_THRESHOLD
        cross_vlan_recon = len(sig.cross_vlan_targets) >= 2 or sig.cross_vlan_events >= 3

        if not any([rdns_sweep, nxdomain_burst, arp_sweep, discovery_flood, peer_fanout, cross_vlan_recon]):
            continue

        client = clients_by_ip.get(src_ip)
        new_or_unknown_dev = (client is None) and (src_ip not in INFRA_KNOWN_IPS)

        known_noise = False
        noise_reason = ""
        active_vecs = sum([rdns_sweep, nxdomain_burst, arp_sweep, discovery_flood, peer_fanout, cross_vlan_recon])
        if src_ip == SERVER_IP and gb_window:
            known_noise = True
            noise_reason = "greenbone-scan"
        elif (
            src_ip in INFRA_DNS_IPS
            and (rdns_sweep or nxdomain_burst)
            # Only DNS vectors (rDNS and/or NXDOMAIN) are routine for the local
            # DNS servers; any ARP/discovery/peer/cross-VLAN vector still alerts.
            and not any([arp_sweep, discovery_flood, peer_fanout, cross_vlan_recon])
        ):
            known_noise = True
            noise_reason = "dns-server-routine"

        distinct_targets = (
            len(sig.rdns_targets)
            + len(sig.nxdomain_targets)
            + len(sig.lan_peers)
            + len(sig.cross_vlan_targets)
            + len(sig.discovery_targets)
            + (sig.arp_failed_count if arp_sweep else 0)
        )
        event_count = (
            sig.rdns_count
            + sig.nxdomain_count
            + sig.lan_peer_events
            + sig.cross_vlan_events
            + sig.discovery_count
            + sig.arp_failed_count
        )

        triggered_labels = []
        detail_parts = []
        if rdns_sweep:
            triggered_labels.append("rDNS Sweep")
            detail_parts.append(f"rDNS={len(sig.rdns_targets)} targets ({sig.rdns_count} queries)")
        if nxdomain_burst:
            triggered_labels.append("NXDOMAIN Burst")
            detail_parts.append(f"NXDOMAIN={len(sig.nxdomain_targets)} domains ({sig.nxdomain_count} queries)")
        if arp_sweep:
            triggered_labels.append("ARP Churn")
            detail_parts.append(f"ARP failed/incomplete={sig.arp_failed_count}")
        if discovery_flood:
            triggered_labels.append("Discovery Flood")
            detail_parts.append(f"discovery={sig.discovery_count} events across {len(sig.discovery_targets)} endpoints")
        if peer_fanout:
            triggered_labels.append("Peer Fan-Out")
            detail_parts.append(f"peers={len(sig.lan_peers)} LAN IPs ({sig.lan_peer_events} events)")
        if cross_vlan_recon:
            triggered_labels.append("Cross-VLAN Recon")
            detail_parts.append(f"cross-VLAN={len(sig.cross_vlan_targets)} targets ({sig.cross_vlan_events} events)")

        dev_label = (client.get("name") or client.get("hostname") or src_ip) if client else src_ip
        ev_id = f"gooseeye:{bucket}:{src_ip}"
        candidates.append({
            "id": ev_id,
            "ts_ms": now_ms,
            "kind": "recon",
            "event_key": "GOOSEEYE_RECON_" + "_".join(l.upper().replace(" ", "_").replace("-", "_") for l in triggered_labels[:2]),
            "title": f"Recon Detected: {', '.join(triggered_labels)}",
            "message": f"{dev_label} ({src_ip}) in {WINDOW_MINUTES}m window: " + "; ".join(detail_parts),
            "src_ip": src_ip,
            "src_mac": (client.get("mac") or "").lower() if client else "",
            "src_name": (client.get("name") or client.get("hostname") or "") if client else "",
            "src_hostname": (client.get("hostname") or "") if client else "",
            "src_vendor": (client.get("vendor") or "") if client else "",
            "src_vlan": int(client.get("vlan_id") or 0) if client else 0,
            "src_network": (client.get("network_name") or "") if client else "",
            "dst_ip": sig.sample_dst_ip,
            "dst_port": sig.sample_dst_port,
            "dst_vlan": sig.sample_dst_vlan,
            "proto": sig.sample_proto or "MIXED",
            "rdns_sweep": rdns_sweep,
            "nxdomain_burst": nxdomain_burst,
            "arp_sweep": arp_sweep,
            "discovery_flood": discovery_flood,
            "peer_fanout": peer_fanout,
            "cross_vlan_recon": cross_vlan_recon,
            "new_or_unknown_dev": new_or_unknown_dev,
            "known_noise": known_noise,
            "noise_reason": noise_reason,
            "distinct_targets": distinct_targets,
            "event_count": event_count,
        })

    verdicts = classify_with_rattle(candidates)
    RUN.rows = len(candidates)
    unjudged = sum(c["id"] not in verdicts for c in candidates)
    if unjudged:
        RUN.problem(f"the scorer gave no verdict for {unjudged} finding(s), so they were not sent")
    ingest_events: list[dict] = []
    for c in candidates:
        v = verdicts.get(c["id"])
        if not v:
            continue
        risk_code, risk_label, flags_mask, flags_csv, vectors, actionable = v
        # v1.1.0 noise handling: routine DNS heuristics (NXDOMAIN bursts) and
        # blocked cross-VLAN attempts from KNOWN LAN client devices are normal
        # phone/IoT behaviour. Record them as LOW known noise instead of HIGH,
        # while unknown/new devices keep their Rattle severity.
        routine_known_lan = (
            not c["new_or_unknown_dev"]
            and c["src_ip"] in clients_by_ip
            and is_private_ip(c["src_ip"])
            and (c["nxdomain_burst"] or c["cross_vlan_recon"])
            and not any([c["arp_sweep"], c["discovery_flood"], c["peer_fanout"]])
            and not c["rdns_sweep"]
        )
        if routine_known_lan and risk_code > 1:
            risk_code, risk_label, actionable = 1, "LOW", 0
            c["known_noise"] = True
            c["noise_reason"] = "known-lan-routine-dns-or-blocked-cross-vlan"
        ingest_events.append({
            "id": c["id"],
            "ts_ms": c["ts_ms"],
            "kind": c["kind"],
            "event_key": c["event_key"],
            "title": c["title"],
            "message": c["message"],
            "src_ip": c["src_ip"],
            "src_mac": c["src_mac"],
            "src_name": c["src_name"],
            "src_hostname": c["src_hostname"],
            "src_vendor": c["src_vendor"],
            "src_vlan": c["src_vlan"],
            "src_network": c["src_network"],
            "dst_ip": c["dst_ip"],
            "dst_port": c["dst_port"],
            "dst_vlan": c["dst_vlan"],
            "proto": c["proto"],
            "risk_code": risk_code,
            "risk_label": risk_label,
            "flags_mask": flags_mask,
            "flags_csv": flags_csv,
            "actionable": actionable,
            "known_noise": 1 if c["known_noise"] else 0,
            "noise_reason": c["noise_reason"],
            "raw_json": json.dumps({
                "window_minutes": WINDOW_MINUTES,
                "vectors": vectors,
                "distinct_targets": c["distinct_targets"],
                "event_count": c["event_count"],
                "flags_csv": flags_csv,
                "rattle_core": "gooseeye-audit",
                "asset_context": (_ge_registry.load_registry().context_summary(ip=c["src_ip"], mac=c.get("src_mac", "")) if _ge_registry is not None else {}),
            }),
        })

    metadata = {
        "window_minutes": WINDOW_MINUTES,
        "rattle_core": "gooseeye-audit",
        "pihole_local_rows": pihole_stats["local_rows"],
        "pihole_server_rows": pihole_stats["server_rows"],
        "arp_local_recent_failed": arp_stats["local_recent_failed"],
        "arp_server_recent_failed": arp_stats["server_recent_failed"],
        "flows_correlated": flow_rows,
        "devices_evaluated": len(signals),
        "findings_in_window": len(ingest_events),
        "greenbone_window": gb_window,
    }

    log(
        f"Scan window={WINDOW_MINUTES}m devices={len(signals)} findings={len(ingest_events)} "
        f"pihole(local={pihole_stats['local_rows']},server={pihole_stats['server_rows']}) "
        f"arp_failed(local={arp_stats['local_recent_failed']},server={arp_stats['server_recent_failed']}) "
        f"flows={flow_rows}"
    )

    # v1.1.0 high-signal differentiators, deduplicated by deterministic id
    # (source + target + hour) so repeated 5-minute runs never duplicate.
    eye_state = _load_eye_state()
    emitted_ids: dict = eye_state.get("high_signal_emitted") or {}
    high_signal = detect_unknown_device_probes(clients_by_ip, now_ms - 3600000, now_ms)
    high_signal += detect_east_west_admin_access(clients_by_ip, now_ms)
    new_high_signal = [e for e in high_signal if e["id"] not in emitted_ids]
    for e in new_high_signal:
        emitted_ids[e["id"]] = now_ms
    # Keep dedupe memory bounded to the last 48h.
    emitted_ids = {k: v for k, v in emitted_ids.items() if now_ms - int(v) < 48 * 3600000}
    ingest_events.extend(new_high_signal)
    metadata["high_signal_events"] = len(new_high_signal)

    if dry_run:
        print(json.dumps({"metadata": metadata, "events": ingest_events}, indent=2))
        return 0

    # Public repo layout: the shared honksec-dedup adapter lives in its own module folder.
    # Add it to sys.path (a flat install directory already contains it) so repeat grouping
    # is active instead of being silently skipped by the fail-open handler below.
    _dedup_dir = os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
        "honksec-dedup", "sensor",
    )
    if os.path.isdir(_dedup_dir) and _dedup_dir not in sys.path:
        sys.path.insert(0, _dedup_dir)
    try:
        import honksec_dedup
        ingest_events, _dedup_stats = honksec_dedup.group_events(TOOL_ID, ingest_events)
        metadata["dedup_kept"] = _dedup_stats["kept"]
        metadata["dedup_grouped"] = _dedup_stats["grouped"]
    except Exception as _dedup_exc:
        log(f"honksec_dedup skipped: {_dedup_exc}")
    resp = push_to_goosewatch(ingest_events, {**metadata, **RUN.metadata()})
    eye_state["high_signal_emitted"] = emitted_ids
    _save_eye_state(eye_state)
    RUN.record()
    log(f"Pushed to GooseWatch Commander: {resp}")
    return 0


def main() -> int:
    """Run one scan, unless another one is still running. A dry run reports no health."""
    global RUN
    parser = argparse.ArgumentParser(description="HonkSec GooseEye passive LAN recon sensor")
    parser.add_argument("--dry-run", action="store_true", help="Print findings JSON instead of posting to GooseWatch")
    args = parser.parse_args()

    lock_fh = open(LOCK_PATH, "w", encoding="utf-8")
    try:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log("Another gooseeye instance is already running; exiting cleanly.")
        return 0

    RUN = RunReport(TOOL_ID, engine="rattle", settings=REPORTED_SETTINGS)
    try:
        return run_scan(dry_run=args.dry_run)
    except Exception as exc:
        if not args.dry_run:
            RUN.failed(exc, lambda metadata: push_to_goosewatch([], metadata))
        raise
    finally:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
        lock_fh.close()


if __name__ == "__main__":
    sys.exit(main())
