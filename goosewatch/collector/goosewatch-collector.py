#!/usr/bin/env python3
"""
===============================================================================
File: goosewatch-collector.py
Project: GooseWatch (HonkSec homelab security toolkit)

Purpose:
  Polls a UniFi Network controller read-only for honeypot hits, IPS
  detections/blocks, firewall blocks, blocked traffic flows, and client/network
  metadata. Enriches events with MAC-indexed device identity, VLAN mapping,
  port-sweep burst detection, scheduled vulnerability-scanner (e.g. Greenbone /
  OpenVAS) window awareness, and CrowdSec active-decision lookups, then
  classifies every event through the formally verified Rattle binary
  (honeypot-audit --classify) and archives all records into SQLite + FTS5.

  Everything site-specific is configured through environment variables or CLI
  flags (see "Configuration" below); the script contains no baked-in addresses,
  hostnames, credentials, or paths.

Configuration (CLI flag overrides environment variable overrides default):
  UNIFI_URL            --unifi-url             UniFi Network API base URL, e.g.
                                               https://unifi.example.lan/proxy/network
                                               (UniFi OS console) or
                                               https://controller.example.lan:8443
                                               (self-hosted controller). Required.
  UNIFI_API_KEY_FILE   --unifi-api-key-file    File holding a read-only UniFi API
                                               key. Required.
  UNIFI_SITE           --unifi-site            UniFi site name (default: default).
  UNIFI_VERIFY_TLS     --unifi-verify-tls      Verify the controller TLS cert
                                               (default: false, since LAN
                                               controllers usually use self-signed
                                               certificates).
  HONEYPOT_IPS         --honeypot-ips          Comma-separated honeypot IPs used
                                               when the controller does not report
                                               its honeypot configuration
                                               (default: none; controller value wins).
  SCANNER_IPS          --scanner-ips           Comma-separated IPs of known
                                               vulnerability scanners (default: none).
  SCANNER_MACS         --scanner-macs          Comma-separated MACs of known
                                               vulnerability scanners (default: none).
  SCANNER_WINDOW       --scanner-window        Weekly scheduled scan window in the
                                               configured time zone, e.g.
                                               "Sun 01:00-Sun 05:00" (default: none).
  SCANNER_RUNNING_CMD  --scanner-running-cmd   Optional command (argument list, no shell); a successful
                                               exit with non-empty stdout means a
                                               scan is running right now, e.g.
                                               "docker ps --format '{{.Names}}' | grep -E '^greenbone-'".
  CROWDSEC_CMD         --crowdsec-cmd          Optional shell command printing
                                               CrowdSec decisions as JSON, e.g.
                                               "cscli decisions list -o json" or
                                               "docker exec crowdsec cscli decisions list -o json".
  CLASSIFIER_CMD       --classifier-cmd        Command running the verified Rattle
                                               classifier (default:
                                               "honeypot-audit --classify --summary").
                                               May be remote, e.g.
                                               "ssh user@classifier-host honeypot-audit --classify --summary".
  DB_PATH              --db-path               SQLite archive path
                                               (default: ./goosewatch.db).
  LOCK_PATH            --lock-path             flock file preventing overlapping
                                               runs (default: <DB_PATH>.lock).
  GOOSEWATCH_TZ        --timezone              IANA time zone for scan windows and
                                               log timestamps (default: system local).
  IOT_VLANS            --iot-vlans             Comma-separated VLAN IDs whose routine
                                               isolation firewall blocks count as
                                               expected noise (default: none).
  IOT_ISOLATION_POLICIES --iot-isolation-policies
                                               Comma-separated firewall policy name
                                               fragments identifying isolation blocks
                                               (default: "block iot to default lan,
                                               block iot to lan, block iot to gateway,
                                               block invalid traffic").

Outputs:
  - SQLite WAL database with FTS5 full-text index at DB_PATH.
  - Compact operational log lines to stdout/stderr.

Security & Safety Invariants:
  - Strictly read-only on UniFi, scanner, and CrowdSec data sources.
  - No external/cloud network calls; only the configured controller is queried.
  - Never prints, logs, or stores API keys or credentials.
  - Uses flock (LOCK_PATH) to prevent overlapping scheduled runs.
  - Scanner noise suppression applies ONLY to IPS events sourced from the
    configured SCANNER_IPS / SCANNER_MACS, and ONLY during SCANNER_WINDOW or
    while SCANNER_RUNNING_CMD reports a scan in progress; scanner-host
    anomalies outside that window remain un-suppressed and actionable.
===============================================================================
"""

from __future__ import annotations

import argparse
import collections
import datetime
import fcntl
import ipaddress
import json
import os
import re
import shlex
import sqlite3
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from zoneinfo import ZoneInfo
import hashlib
import hmac
import http.client

# ---------------------------------------------------------------------------
# UniFi controller TLS certificate pinning
# ---------------------------------------------------------------------------
# The local UniFi controller uses a self-signed certificate, so plain CA
# verification is normally disabled for these read-only LAN API calls. Without
# any check, a LAN man-in-the-middle could impersonate the controller and
# capture the UniFi API key.
#
# When a SHA-256 fingerprint of the controller's leaf certificate is
# configured, unifi_urlopen() connects with an SSL context that does not rely
# on the CA chain, then compares the SHA-256 of the DER-encoded peer
# certificate against the pinned value with hmac.compare_digest() (constant
# time). A mismatch aborts the request BEFORE any HTTP headers (including the
# API key) are sent, and the caller degrades exactly as it would for an
# unreachable controller.
#
# Pin sources, in order:
#   UNIFI_CERT_SHA256       64 hex characters (colons/spaces optional)
#   UNIFI_CERT_SHA256_FILE  file containing the fingerprint
#                           (default: ~/.config/honksec/unifi-cert-sha256)
# Obtain the fingerprint from the sensor host with:
#   openssl s_client -connect <controller>:443 </dev/null 2>/dev/null \
#     | openssl x509 -noout -fingerprint -sha256
# When no pin is configured the previous behaviour is kept (the caller's own
# SSL context) and a one-time warning is printed so operators know pinning is
# available.
# ---------------------------------------------------------------------------
_UNIFI_PIN_WARNED = False


def _unifi_normalize_fingerprint(value: str) -> str:
    """Return a lowercase 64-hex-character SHA-256 fingerprint, or '' if invalid."""
    v = (value or "").strip()
    if "=" in v:  # accept "sha256 Fingerprint=AA:BB:..." as printed by openssl
        v = v.split("=", 1)[1]
    v = v.replace(":", "").replace(" ", "").lower()
    return v if re.fullmatch(r"[0-9a-f]{64}", v) else ""


def unifi_pinned_fingerprint() -> str:
    """Load the configured UniFi certificate pin ('' when none is configured)."""
    pin = _unifi_normalize_fingerprint(os.environ.get("UNIFI_CERT_SHA256", ""))
    if pin:
        return pin
    path = os.path.expanduser(
        os.environ.get("UNIFI_CERT_SHA256_FILE", "~/.config/honksec/unifi-cert-sha256")
    )
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return _unifi_normalize_fingerprint(fh.read())
    except OSError:
        return ""


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection that verifies the peer certificate's SHA-256 fingerprint."""

    unifi_pin = ""

    def connect(self) -> None:
        super().connect()
        der = self.sock.getpeercert(binary_form=True) if self.sock is not None else None
        actual = hashlib.sha256(der or b"").hexdigest()
        if not der or not hmac.compare_digest(actual, self.unifi_pin):
            self.close()
            # Do not include certificate data; the request (and API key) is never sent.
            raise ssl.SSLError("UniFi TLS certificate fingerprint does not match UNIFI_CERT_SHA256 pin")


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    """urllib handler that routes HTTPS requests through _PinnedHTTPSConnection."""

    def __init__(self, pin: str) -> None:
        ctx = ssl.create_default_context()
        # Self-signed controller certificate: trust comes from the fingerprint pin,
        # which _PinnedHTTPSConnection checks right after the TLS handshake.
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        super().__init__(context=ctx)
        self._pin = pin

    def https_open(self, req):  # type: ignore[no-untyped-def]
        conn_cls = type("_PinnedConn", (_PinnedHTTPSConnection,), {"unifi_pin": self._pin})
        return self.do_open(conn_cls, req, context=self._context)


def unifi_urlopen(req, timeout: float, context: "ssl.SSLContext | None" = None):
    """
    Open a UniFi controller request, enforcing certificate pinning when configured.

    Falls back to urllib.request.urlopen() with the caller's SSL context when no
    pin is configured (legacy behaviour, with a one-time warning).
    """
    global _UNIFI_PIN_WARNED
    pin = unifi_pinned_fingerprint()
    if pin:
        return urllib.request.build_opener(_PinnedHTTPSHandler(pin)).open(req, timeout=timeout)
    if not _UNIFI_PIN_WARNED:
        _UNIFI_PIN_WARNED = True
        print(
            "[honksec] warning: UniFi TLS certificate pinning is not configured "
            "(set UNIFI_CERT_SHA256 or UNIFI_CERT_SHA256_FILE); using the legacy TLS mode",
            file=sys.stderr,
        )
    if context is None:
        return urllib.request.urlopen(req, timeout=timeout)
    return urllib.request.urlopen(req, context=context, timeout=timeout)


# ---------------------------------------------------------------------------
# Configuration (populated by configure() from CLI flags / environment)
# ---------------------------------------------------------------------------
UNIFI_BASE = ""
UNIFI_KEY_PATH = ""
UNIFI_SITE = "default"
DB_PATH = "goosewatch.db"
DB_DIR = "."
LOCK_PATH = ""

SCANNER_IPS: set[str] = set()
SCANNER_MACS: set[str] = set()
SCANNER_WINDOW = ""
SCANNER_RUNNING_CMD = ""
CROWDSEC_CMD = ""
CLASSIFIER_CMD = "honeypot-audit --classify --summary"
HONEYPOT_IPS_FALLBACK: set[str] = set()
IOT_VLANS: set[int] = set()

LOCAL_TZ: datetime.tzinfo | None = None  # None => system local time zone

# Port-sweep heuristic: >= 5 distinct destination ports from one source in 10 min.
SWEEP_WINDOW_MS = 10 * 60 * 1000
SWEEP_PORT_THRESHOLD = 5

# Routine IoT isolation firewall policies that represent expected segmentation.
IOT_ISOLATION_POLICIES = {
    "block iot to default lan",
    "block iot to lan",
    "block iot to gateway",
    "block invalid traffic",
}

# TLS context for the UniFi controller; configured by configure().
# Verification is disabled by default because LAN controllers normally present
# self-signed certificates; set UNIFI_VERIFY_TLS=1 to enable verification.
SSL_CTX = ssl.create_default_context()


def _csv_set(value: str) -> set[str]:
    """Split a comma-separated setting into a set of trimmed, non-empty items."""
    return {item.strip() for item in (value or "").split(",") if item.strip()}


def _truthy(value: str) -> bool:
    """Interpret common boolean spellings (1/true/yes/on) case-insensitively."""
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


def configure(argv: list[str] | None = None) -> argparse.Namespace:
    """
    Resolve configuration from CLI flags, then environment variables, then
    defaults, and store it in the module-level configuration globals.

    Returns the parsed argparse namespace (including --backfill).
    """
    global UNIFI_BASE, UNIFI_KEY_PATH, UNIFI_SITE, DB_PATH, DB_DIR, LOCK_PATH
    global SCANNER_IPS, SCANNER_MACS, SCANNER_WINDOW, SCANNER_RUNNING_CMD
    global CROWDSEC_CMD, CLASSIFIER_CMD, HONEYPOT_IPS_FALLBACK, IOT_VLANS
    global IOT_ISOLATION_POLICIES, LOCAL_TZ, SSL_CTX

    env = os.environ.get
    parser = argparse.ArgumentParser(
        description="GooseWatch: Rattle-powered UniFi honeypot & security analyzer collector",
        epilog="Every option falls back to the environment variable of the same name (see module docstring).",
    )
    parser.add_argument("--backfill", action="store_true", help="Force full historical backfill (35d syslog, 5d flows)")
    parser.add_argument("--unifi-url", default=env("UNIFI_URL", ""), help="UniFi Network API base URL (UNIFI_URL)")
    parser.add_argument("--unifi-api-key-file", default=env("UNIFI_API_KEY_FILE", ""), help="File with read-only UniFi API key (UNIFI_API_KEY_FILE)")
    parser.add_argument("--unifi-site", default=env("UNIFI_SITE", "default"), help="UniFi site name (UNIFI_SITE, default: default)")
    parser.add_argument("--unifi-verify-tls", action="store_true", default=_truthy(env("UNIFI_VERIFY_TLS", "")), help="Verify controller TLS certificate (UNIFI_VERIFY_TLS)")
    parser.add_argument("--honeypot-ips", default=env("HONEYPOT_IPS", ""), help="Fallback comma-separated honeypot IPs (HONEYPOT_IPS)")
    parser.add_argument("--scanner-ips", default=env("SCANNER_IPS", ""), help="Comma-separated known scanner IPs (SCANNER_IPS)")
    parser.add_argument("--scanner-macs", default=env("SCANNER_MACS", ""), help="Comma-separated known scanner MACs (SCANNER_MACS)")
    parser.add_argument("--scanner-window", default=env("HONKSEC_SCAN_WINDOW", env("SCANNER_WINDOW", "")), help='Weekly scan window, e.g. "Sun 01:00-Sun 05:00" (SCANNER_WINDOW)')
    parser.add_argument("--scanner-running-cmd", default=env("SCANNER_RUNNING_CMD", ""), help="Command whose non-empty successful output means a scan is running (SCANNER_RUNNING_CMD)")
    parser.add_argument("--crowdsec-cmd", default=env("CROWDSEC_CMD", ""), help="Command printing CrowdSec decisions JSON (CROWDSEC_CMD)")
    parser.add_argument("--classifier-cmd", default=env("CLASSIFIER_CMD", CLASSIFIER_CMD), help="Verified Rattle classifier command (CLASSIFIER_CMD)")
    parser.add_argument("--db-path", default=env("DB_PATH", DB_PATH), help="SQLite archive path (DB_PATH)")
    parser.add_argument("--lock-path", default=env("LOCK_PATH", ""), help="Lock file path (LOCK_PATH, default: <DB_PATH>.lock)")
    parser.add_argument("--timezone", default=env("GOOSEWATCH_TZ", env("HONKSEC_TZ", "")), help="IANA time zone (GOOSEWATCH_TZ, else HONKSEC_TZ, default: system local)")
    parser.add_argument("--iot-vlans", default=env("IOT_VLANS", ""), help="Comma-separated IoT VLAN IDs for isolation-noise tagging (IOT_VLANS)")
    parser.add_argument("--iot-isolation-policies", default=env("IOT_ISOLATION_POLICIES", ""), help="Comma-separated isolation policy name fragments (IOT_ISOLATION_POLICIES)")
    args = parser.parse_args(argv)

    if not args.unifi_url:
        parser.error("UniFi URL is required (--unifi-url or UNIFI_URL)")
    if not args.unifi_api_key_file:
        parser.error("UniFi API key file is required (--unifi-api-key-file or UNIFI_API_KEY_FILE)")

    UNIFI_BASE = args.unifi_url.rstrip("/")
    UNIFI_KEY_PATH = os.path.expanduser(args.unifi_api_key_file)
    UNIFI_SITE = args.unifi_site or "default"
    DB_PATH = os.path.abspath(os.path.expanduser(args.db_path))
    DB_DIR = os.path.dirname(DB_PATH) or "."
    LOCK_PATH = os.path.expanduser(args.lock_path) if args.lock_path else DB_PATH + ".lock"

    HONEYPOT_IPS_FALLBACK = _csv_set(args.honeypot_ips)
    SCANNER_IPS = _csv_set(args.scanner_ips)
    SCANNER_MACS = {m.lower() for m in _csv_set(args.scanner_macs)}
    SCANNER_WINDOW = args.scanner_window.strip()
    SCANNER_RUNNING_CMD = args.scanner_running_cmd.strip()
    CROWDSEC_CMD = args.crowdsec_cmd.strip()
    CLASSIFIER_CMD = args.classifier_cmd.strip() or CLASSIFIER_CMD
    try:
        IOT_VLANS = {int(v) for v in _csv_set(args.iot_vlans)}
    except ValueError:
        parser.error("--iot-vlans / IOT_VLANS must be comma-separated integers")
    if args.iot_isolation_policies.strip():
        IOT_ISOLATION_POLICIES = {p.lower() for p in _csv_set(args.iot_isolation_policies)}

    if args.timezone:
        LOCAL_TZ = ZoneInfo(args.timezone)
    else:
        LOCAL_TZ = None

    if SCANNER_WINDOW:
        parse_scanner_window(SCANNER_WINDOW)  # invalid values warn and mean no window

    SSL_CTX = ssl.create_default_context()
    if not args.unifi_verify_tls:
        SSL_CTX.check_hostname = False
        SSL_CTX.verify_mode = ssl.CERT_NONE
    return args


def log(msg: str) -> None:
    """Emit a timestamped log line in the configured local time zone."""
    ts = datetime.datetime.now(LOCAL_TZ).strftime("%Y-%m-%d %H:%M:%S %Z")
    print(f"[{ts}] {msg}", flush=True)


def load_unifi_key() -> str:
    """Read the local UniFi API key without ever logging or echoing it."""
    with open(UNIFI_KEY_PATH, "r", encoding="utf-8") as fh:
        return fh.read().strip()


def unifi_api(method: str, path: str, key: str, body: dict | None = None, timeout: int = 30) -> dict:
    """Execute a read-only JSON request against the local UniFi Network API."""
    url = UNIFI_BASE + path.replace("/s/default/", f"/s/{UNIFI_SITE}/").replace("/site/default/", f"/site/{UNIFI_SITE}/")
    payload = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        url,
        method=method,
        data=payload,
        headers={
            "X-API-KEY": key,
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    with unifi_urlopen(req, context=SSL_CTX, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


# ---------------------------------------------------------------------------
# SQLite schema initialization
# ---------------------------------------------------------------------------
SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 15000;

CREATE TABLE IF NOT EXISTS clients (
    mac          TEXT PRIMARY KEY,
    ip           TEXT DEFAULT '',
    name         TEXT DEFAULT '',
    hostname     TEXT DEFAULT '',
    vendor       TEXT DEFAULT '',
    network_name TEXT DEFAULT '',
    vlan_id      INTEGER DEFAULT 0,
    is_wired     INTEGER DEFAULT 0,
    last_seen    INTEGER DEFAULT 0,
    updated_at   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    event_id         TEXT PRIMARY KEY,
    ts_ms            INTEGER NOT NULL,
    kind             TEXT NOT NULL,
    source_api       TEXT NOT NULL,
    event_code       TEXT DEFAULT '',
    severity         TEXT DEFAULT '',
    title            TEXT DEFAULT '',
    message          TEXT DEFAULT '',
    signature        TEXT DEFAULT '',
    policy_name      TEXT DEFAULT '',
    src_ip           TEXT DEFAULT '',
    src_mac          TEXT DEFAULT '',
    src_name         TEXT DEFAULT '',
    src_hostname     TEXT DEFAULT '',
    src_vendor       TEXT DEFAULT '',
    src_vlan         INTEGER DEFAULT 0,
    src_network      TEXT DEFAULT '',
    src_port         INTEGER DEFAULT 0,
    dst_ip           TEXT DEFAULT '',
    dst_mac          TEXT DEFAULT '',
    dst_name         TEXT DEFAULT '',
    dst_vlan         INTEGER DEFAULT 0,
    dst_network      TEXT DEFAULT '',
    dst_port         INTEGER DEFAULT 0,
    protocol         TEXT DEFAULT '',
    direction        TEXT DEFAULT '',
    wan_inbound      INTEGER DEFAULT 0,
    unknown_device   INTEGER DEFAULT 0,
    port_sweep       INTEGER DEFAULT 0,
    ips_high_sev     INTEGER DEFAULT 0,
    known_noise      INTEGER DEFAULT 0,
    noise_reason     TEXT DEFAULT '',
    crowdsec_blocked INTEGER DEFAULT 0,
    crowdsec_reason  TEXT DEFAULT '',
    risk_code        INTEGER NOT NULL,
    risk_label       TEXT NOT NULL,
    flags_mask       INTEGER NOT NULL,
    flags_csv        TEXT NOT NULL,
    actionable       INTEGER NOT NULL,
    raw_json         TEXT NOT NULL,
    ingested_at      INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_ts       ON events(ts_ms DESC);
CREATE INDEX IF NOT EXISTS idx_events_kind     ON events(kind);
CREATE INDEX IF NOT EXISTS idx_events_risk     ON events(risk_code DESC, ts_ms DESC);
CREATE INDEX IF NOT EXISTS idx_events_src_mac  ON events(src_mac);
CREATE INDEX IF NOT EXISTS idx_events_src_ip   ON events(src_ip);
CREATE INDEX IF NOT EXISTS idx_events_dst_port ON events(dst_port);
CREATE INDEX IF NOT EXISTS idx_events_src_vlan ON events(src_vlan);
CREATE INDEX IF NOT EXISTS idx_events_action   ON events(actionable, ts_ms DESC);
CREATE INDEX IF NOT EXISTS idx_events_cs       ON events(crowdsec_blocked);

CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
    event_id UNINDEXED,
    src_name,
    src_hostname,
    src_vendor,
    src_ip,
    src_mac,
    dst_ip,
    signature,
    policy_name,
    title,
    message,
    noise_reason,
    flags_csv
);

CREATE TABLE IF NOT EXISTS suppression_rules (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at  INTEGER NOT NULL,
    src_mac     TEXT DEFAULT '',
    src_ip      TEXT DEFAULT '',
    kind        TEXT DEFAULT '',
    dst_port    INTEGER,
    policy_name TEXT DEFAULT '',
    note        TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS sync_state (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def init_db() -> sqlite3.Connection:
    """Open and initialize the SQLite WAL + FTS5 archive database."""
    os.makedirs(DB_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA_SQL)
    # Commander plugin bus migration (idempotent)
    cols = {row[1] for row in conn.execute("PRAGMA table_info(events)").fetchall()}
    if "source_tool" not in cols:
        conn.execute("ALTER TABLE events ADD COLUMN source_tool TEXT NOT NULL DEFAULT 'unifi'")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_events_source_tool ON events(source_tool, ts_ms DESC)")
    conn.execute(
        '''
        CREATE TABLE IF NOT EXISTS tool_feeds (
            tool_id           TEXT PRIMARY KEY,
            display_name      TEXT NOT NULL DEFAULT '',
            version           TEXT NOT NULL DEFAULT '',
            description       TEXT NOT NULL DEFAULT '',
            last_heartbeat_ms INTEGER NOT NULL DEFAULT 0,
            last_event_ms     INTEGER NOT NULL DEFAULT 0,
            status            TEXT NOT NULL DEFAULT 'ONLINE',
            event_count       INTEGER NOT NULL DEFAULT 0,
            actionable_count  INTEGER NOT NULL DEFAULT 0,
            metadata_json     TEXT NOT NULL DEFAULT '{}'
        )
        '''
    )
    conn.commit()
    return conn


# ---------------------------------------------------------------------------
# Network, VLAN, and Client Directory Enrichment
# ---------------------------------------------------------------------------
def is_private_ip(ip_str: str) -> bool:
    """Return True if ip_str is a valid RFC1918 / link-local / loopback / ULA IP."""
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast
    except ValueError:
        return False


def fetch_networks_and_honeypots(key: str) -> tuple[dict[str, tuple[str, int]], list[tuple[ipaddress.IPv4Network, str, int]], set[str]]:
    """
    Fetch UniFi network definitions and configured honeypot IP addresses.

    Returns:
      - net_by_id:   {network_id: (network_name, vlan_id)}
      - net_cidrs:   [(IPv4Network, network_name, vlan_id), ...]
      - honeypot_ips: set of configured honeypot IP strings (e.g. 192.0.2.101, 203.0.113.101)
    """
    net_by_id: dict[str, tuple[str, int]] = {}
    net_cidrs: list[tuple[ipaddress.IPv4Network, str, int]] = []
    honeypot_ips: set[str] = set()

    try:
        nets = unifi_api("GET", "/api/s/default/rest/networkconf", key)
        for n in nets.get("data", []):
            nid = str(n.get("_id") or "")
            name = str(n.get("name") or "")
            purpose = str(n.get("purpose") or "")
            raw_vlan = n.get("vlan")
            if purpose == "wan":
                vlan_id = 0
            elif raw_vlan is not None and str(raw_vlan).isdigit():
                vlan_id = int(raw_vlan)
            elif name.lower() == "default" or purpose == "corporate":
                vlan_id = 1
            else:
                vlan_id = 0
            if nid:
                net_by_id[nid] = (name, vlan_id)
            subnet = n.get("ip_subnet")
            if subnet:
                try:
                    net_obj = ipaddress.ip_network(subnet, strict=False)
                    if isinstance(net_obj, ipaddress.IPv4Network):
                        net_cidrs.append((net_obj, name, vlan_id))
                except ValueError:
                    pass
    except Exception as exc:
        log(f"WARN: failed to fetch networkconf: {exc}")

    try:
        settings = unifi_api("GET", "/api/s/default/rest/setting", key)
        for s in settings.get("data", []):
            if s.get("key") == "ips" and s.get("honeypot_enabled"):
                for hp in s.get("honeypot", []):
                    ip = str(hp.get("ip_address") or "").strip()
                    if ip:
                        honeypot_ips.add(ip)
    except Exception as exc:
        log(f"WARN: failed to fetch honeypot settings: {exc}")

    # Fall back to the operator-supplied HONEYPOT_IPS only if the controller
    # did not report any honeypot addresses.
    if not honeypot_ips:
        honeypot_ips = set(HONEYPOT_IPS_FALLBACK)

    return net_by_id, net_cidrs, honeypot_ips


def resolve_vlan_for_ip(
    ip_str: str,
    net_cidrs: list[tuple[ipaddress.IPv4Network, str, int]],
) -> tuple[str, int]:
    """Map an IPv4 address to its (network_name, vlan_id) using UniFi subnets."""
    if not ip_str:
        return ("", 0)
    try:
        addr = ipaddress.ip_address(ip_str)
        if isinstance(addr, ipaddress.IPv4Address):
            for net_obj, name, vlan_id in net_cidrs:
                if addr in net_obj:
                    return (name, vlan_id)
    except ValueError:
        return ("", 0)
    return ("WAN" if not is_private_ip(ip_str) else "", 0)


def sync_clients(
    conn: sqlite3.Connection,
    key: str,
    net_by_id: dict[str, tuple[str, int]],
    net_cidrs: list[tuple[ipaddress.IPv4Network, str, int]],
) -> tuple[dict[str, dict], dict[str, dict]]:
    """
    Pull active and historical UniFi clients and upsert into SQLite clients table.
    Returns (clients_by_mac, clients_by_ip) for fast event enrichment.
    """
    now_s = int(time.time())
    merged: dict[str, dict] = {}

    try:
        users = unifi_api("GET", "/api/s/default/rest/user", key)
        for u in users.get("data", []):
            mac = str(u.get("mac") or "").lower().strip()
            if not mac:
                continue
            ip = str(u.get("fixed_ip") or u.get("last_ip") or "").strip()
            net_name, vlan_id = resolve_vlan_for_ip(ip, net_cidrs)
            merged[mac] = {
                "mac": mac,
                "ip": ip,
                "name": str(u.get("name") or "").strip(),
                "hostname": str(u.get("hostname") or "").strip(),
                "vendor": str(u.get("oui") or "").strip(),
                "network_name": net_name,
                "vlan_id": vlan_id,
                "is_wired": 1 if u.get("is_wired") else 0,
                "last_seen": int(u.get("last_seen") or 0),
            }
    except Exception as exc:
        log(f"WARN: /rest/user fetch failed: {exc}")

    try:
        sta = unifi_api("GET", "/api/s/default/stat/sta", key)
        for c in sta.get("data", []):
            mac = str(c.get("mac") or "").lower().strip()
            if not mac:
                continue
            ip = str(c.get("ip") or "").strip()
            nid = str(c.get("network_id") or "")
            net_name, vlan_id = net_by_id.get(nid, ("", 0))
            if not vlan_id and c.get("vlan"):
                try:
                    vlan_id = int(c["vlan"])
                except ValueError:
                    vlan_id = 0
            if not vlan_id and ip:
                net_name, vlan_id = resolve_vlan_for_ip(ip, net_cidrs)
            prev = merged.get(mac, {})
            merged[mac] = {
                "mac": mac,
                "ip": ip or prev.get("ip", ""),
                "name": str(c.get("name") or prev.get("name") or "").strip(),
                "hostname": str(c.get("hostname") or prev.get("hostname") or "").strip(),
                "vendor": str(c.get("oui") or prev.get("vendor") or "").strip(),
                "network_name": net_name or str(c.get("network") or prev.get("network_name") or ""),
                "vlan_id": vlan_id or int(prev.get("vlan_id") or 0),
                "is_wired": 1 if c.get("is_wired") else prev.get("is_wired", 0),
                "last_seen": int(c.get("last_seen") or prev.get("last_seen") or now_s),
            }
    except Exception as exc:
        log(f"WARN: /stat/sta fetch failed: {exc}")

    with conn:
        for rec in merged.values():
            conn.execute(
                """
                INSERT INTO clients (mac, ip, name, hostname, vendor, network_name, vlan_id, is_wired, last_seen, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(mac) DO UPDATE SET
                    ip           = CASE WHEN excluded.ip != '' THEN excluded.ip ELSE clients.ip END,
                    name         = CASE WHEN excluded.name != '' THEN excluded.name ELSE clients.name END,
                    hostname     = CASE WHEN excluded.hostname != '' THEN excluded.hostname ELSE clients.hostname END,
                    vendor       = CASE WHEN excluded.vendor != '' THEN excluded.vendor ELSE clients.vendor END,
                    network_name = CASE WHEN excluded.network_name != '' THEN excluded.network_name ELSE clients.network_name END,
                    vlan_id      = CASE WHEN excluded.vlan_id != 0 THEN excluded.vlan_id ELSE clients.vlan_id END,
                    is_wired     = excluded.is_wired,
                    last_seen    = MAX(clients.last_seen, excluded.last_seen),
                    updated_at   = excluded.updated_at
                """,
                (
                    rec["mac"], rec["ip"], rec["name"], rec["hostname"], rec["vendor"],
                    rec["network_name"], rec["vlan_id"], rec["is_wired"], rec["last_seen"], now_s,
                ),
            )

    by_mac: dict[str, dict] = {}
    by_ip: dict[str, dict] = {}
    for row in conn.execute("SELECT * FROM clients ORDER BY last_seen ASC"):
        d = dict(row)
        by_mac[d["mac"]] = d
        if d["ip"]:
            by_ip[d["ip"]] = d
    return by_mac, by_ip


# ---------------------------------------------------------------------------
# Read-Only Security Context: Scanner Status + CrowdSec Active Decisions
# ---------------------------------------------------------------------------
def _run_shell(cmd: str, timeout: int) -> subprocess.CompletedProcess[str]:
    """
    Run a configured helper command WITHOUT a shell and capture output.

    the command string is split with shlex.split() and
    executed with shell=False, so shell metacharacters (;, |, $(), backticks)
    in configuration are never interpreted. Helper commands must therefore be
    plain argument lists (use a wrapper script if pipes/redirects are needed).
    """
    argv = shlex.split(cmd)
    if not argv:
        raise ValueError("empty helper command")
    return subprocess.run(
        argv,
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def fetch_security_context() -> tuple[bool, list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]]]:
    """
    Gather optional read-only context from configured helper commands:
      1. SCANNER_RUNNING_CMD: exit 0 with non-empty stdout => a scan is running.
      2. CROWDSEC_CMD: prints CrowdSec decisions as JSON (e.g.
         "cscli decisions list -o json"), used to mark WAN sources that
         CrowdSec already blocks.

    Either command may be empty, in which case that context is simply skipped.

    Returns:
      (scanner_running: bool, crowdsec_nets: [(ip_network, reason_str), ...])
    """
    scanner_running = False
    crowdsec_nets: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]] = []

    if SCANNER_RUNNING_CMD:
        try:
            proc = _run_shell(SCANNER_RUNNING_CMD, timeout=25)
            scanner_running = proc.returncode == 0 and bool(proc.stdout.strip())
        except Exception as exc:
            log(f"WARN: SCANNER_RUNNING_CMD failed: {exc}")

    if CROWDSEC_CMD:
        try:
            proc = _run_shell(CROWDSEC_CMD, timeout=25)
            if proc.returncode != 0:
                log(f"WARN: CROWDSEC_CMD returned rc={proc.returncode}")
                return scanner_running, []
            cs_part = proc.stdout.strip()
            if cs_part and cs_part != "null":
                data = json.loads(cs_part)
                decisions: list[dict] = []
                if isinstance(data, list):
                    for item in data:
                        # cscli groups decisions under alerts; accept both shapes.
                        if isinstance(item, dict) and "decisions" in item and isinstance(item["decisions"], list):
                            decisions.extend(item["decisions"])
                        elif isinstance(item, dict):
                            decisions.append(item)
                for dec in decisions:
                    val = str(dec.get("value") or "").strip()
                    if not val:
                        continue
                    scenario = str(dec.get("scenario") or "crowdsec").strip()
                    dtype = str(dec.get("type") or "ban").strip()
                    reason = f"{scenario} ({dtype})"
                    try:
                        net = ipaddress.ip_network(val, strict=False)
                        crowdsec_nets.append((net, reason))
                    except ValueError:
                        continue
        except Exception as exc:
            log(f"WARN: CROWDSEC_CMD failed: {exc}")

    return scanner_running, crowdsec_nets


def match_crowdsec(
    ip_str: str,
    crowdsec_nets: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]],
) -> tuple[int, str]:
    """Check if an IP address is covered by an active CrowdSec decision."""
    if not ip_str or not crowdsec_nets:
        return (0, "")
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return (0, "")
    for net, reason in crowdsec_nets:
        if addr.version == net.version and addr in net:
            return (1, reason)
    return (0, "")


_DAY_NAMES = {"mon": 0, "tue": 1, "wed": 2, "thu": 3, "fri": 4, "sat": 5, "sun": 6}
_WINDOW_RE = re.compile(
    r"^\s*([A-Za-z]{3})[a-z]*\s+(\d{1,2}):(\d{2})\s*-\s*([A-Za-z]{3})[a-z]*\s+(\d{1,2}):(\d{2})\s*$"
)


def parse_scanner_window(spec: str) -> tuple[int, int] | None:
    """
    Parse a weekly scan window such as "Sun 01:00-Sun 05:00" into
    (start_minute_of_week, end_minute_of_week). Returns None for an empty spec
    and for an invalid spec, after printing a warning. No window means scanner
    events are only treated as scan noise while a scan is actually running.
    """
    spec = (spec or "").strip()
    if not spec:
        return None
    m = _WINDOW_RE.match(spec)
    valid = m is not None
    if valid:
        d1, h1, m1, d2, h2, m2 = m.groups()
        valid = (
            d1.lower() in _DAY_NAMES and d2.lower() in _DAY_NAMES
            and int(h1) <= 23 and int(h2) <= 23 and int(m1) <= 59 and int(m2) <= 59
        )
    if not valid:
        print(
            f"WARNING: invalid scan window {spec!r}; no scan window is used "
            "(expected e.g. 'Sun 01:00-Sun 05:00')",
            file=sys.stderr,
        )
        return None
    start = _DAY_NAMES[d1.lower()] * 1440 + int(h1) * 60 + int(m1)
    end = _DAY_NAMES[d2.lower()] * 1440 + int(h2) * 60 + int(m2)
    return (start, end)


def is_scanner_window(ts_ms: int, scanner_running: bool, now_ms: int) -> bool:
    """
    Return True if ts_ms falls within the configured weekly SCANNER_WINDOW
    (evaluated in the configured time zone, wrapping across the week boundary
    when needed) OR if a scan is currently running and the event is within
    30 minutes of now.
    """
    window = parse_scanner_window(SCANNER_WINDOW)
    if window is not None:
        dt = datetime.datetime.fromtimestamp(ts_ms / 1000.0, tz=LOCAL_TZ)
        minute = dt.weekday() * 1440 + dt.hour * 60 + dt.minute
        start, end = window
        if start <= end:
            if start <= minute < end:
                return True
        elif minute >= start or minute < end:  # window wraps past Sunday midnight
            return True
    if scanner_running and abs(now_ms - ts_ms) <= 30 * 60 * 1000:
        return True
    return False


# ---------------------------------------------------------------------------
# Event Extraction from UniFi v2 system-log/all & traffic-flows
# ---------------------------------------------------------------------------
def render_message(raw_msg: str, params: dict) -> str:
    """Interpolate UniFi {PARAM} placeholders into a readable message string."""
    if not raw_msg:
        return ""
    def repl(match: re.Match[str]) -> str:
        pname = match.group(1)
        pobj = params.get(pname)
        if isinstance(pobj, dict):
            return str(pobj.get("name") or pobj.get("id") or match.group(0))
        if pobj is not None:
            return str(pobj)
        return match.group(0)
    return re.sub(r"\{([A-Z0-9_]+)\}", repl, raw_msg)


def parse_system_log_event(
    item: dict,
    kind: str,
    clients_by_mac: dict[str, dict],
    clients_by_ip: dict[str, dict],
    net_cidrs: list[tuple[ipaddress.IPv4Network, str, int]],
) -> dict:
    """Normalize a UniFi v2 system-log/all entry into our unified event dict."""
    params = item.get("parameters") or {}
    src_obj = params.get("SRC_CLIENT") or params.get("CLIENT") or {}
    dst_ip_obj = params.get("DST_IP") or params.get("IP") or {}
    trigger_obj = params.get("TRIGGER") or {}
    port_obj = params.get("PORT") or params.get("DST_PORT") or {}
    sig_obj = params.get("SIGNATURE") or params.get("THREAT") or {}

    src_mac = str(src_obj.get("id") or "").lower().strip()
    if src_mac and ":" not in src_mac:
        src_mac = ""
    src_ip = str(src_obj.get("ip") or (params.get("SRC_IP") or {}).get("id") or "").strip()
    dst_ip = str(dst_ip_obj.get("id") or dst_ip_obj.get("name") or "").strip()

    # Resolve client info preferring MAC (DHCP-stable), falling back to IP.
    client = clients_by_mac.get(src_mac) or clients_by_ip.get(src_ip) or {}
    if not src_ip and client.get("ip"):
        src_ip = str(client["ip"])
    if not src_mac and client.get("mac"):
        src_mac = str(client["mac"])

    src_name = str(src_obj.get("name") or client.get("name") or client.get("hostname") or "").strip()
    src_hostname = str(src_obj.get("hostname") or client.get("hostname") or "").strip()
    src_vendor = str(client.get("vendor") or "").strip()

    src_net, src_vlan = resolve_vlan_for_ip(src_ip, net_cidrs)
    if not src_vlan and client.get("vlan_id"):
        src_vlan = int(client["vlan_id"])
        src_net = str(client.get("network_name") or src_net)
    dst_net, dst_vlan = resolve_vlan_for_ip(dst_ip, net_cidrs)

    dst_port = 0
    raw_port = str(port_obj.get("id") or port_obj.get("name") or "").strip()
    if raw_port.isdigit():
        dst_port = min(65535, int(raw_port))

    wan_inbound = 1 if (src_ip and not is_private_ip(src_ip)) else 0
    unknown_device = 1 if (not client and not src_name) else 0
    sev = str(item.get("severity") or "").upper()
    ips_high_sev = 1 if (kind == "ips" and sev in {"HIGH", "VERY_HIGH", "CRITICAL"}) else 0

    return {
        "event_id": f"syslog:{item.get('id')}",
        "ts_ms": int(item.get("timestamp") or 0),
        "kind": kind,
        "source_api": "system-log",
        "event_code": str(item.get("event") or ""),
        "severity": sev,
        "title": str(item.get("title_raw") or item.get("event") or ""),
        "message": render_message(str(item.get("message_raw") or ""), params),
        "signature": str(sig_obj.get("name") or item.get("key") or ""),
        "policy_name": str(trigger_obj.get("name") or ""),
        "src_ip": src_ip,
        "src_mac": src_mac,
        "src_name": src_name,
        "src_hostname": src_hostname,
        "src_vendor": src_vendor,
        "src_vlan": src_vlan,
        "src_network": src_net,
        "src_port": 0,
        "dst_ip": dst_ip,
        "dst_mac": "",
        "dst_name": "",
        "dst_vlan": dst_vlan,
        "dst_network": dst_net,
        "dst_port": dst_port,
        "protocol": "",
        "direction": "incoming" if wan_inbound else "internal",
        "wan_inbound": wan_inbound,
        "unknown_device": unknown_device,
        "ips_high_sev": ips_high_sev,
        "raw_json": json.dumps(item, separators=(",", ":")),
    }


def parse_traffic_flow_event(
    item: dict,
    honeypot_ips: set[str],
    clients_by_mac: dict[str, dict],
    clients_by_ip: dict[str, dict],
    net_by_id: dict[str, tuple[str, int]],
    net_cidrs: list[tuple[ipaddress.IPv4Network, str, int]],
) -> dict:
    """Normalize a UniFi v2 traffic-flows blocked entry into our unified event dict."""
    src = item.get("source") or {}
    dst = item.get("destination") or {}
    policies = item.get("policies") or []
    policy_names = [str(p.get("name") or "") for p in policies if isinstance(p, dict) and p.get("name")]
    policy_types = {str(p.get("type") or "").upper() for p in policies if isinstance(p, dict)}

    src_ip = str(src.get("ip") or "").strip()
    src_mac = str(src.get("mac") or "").lower().strip()
    dst_ip = str(dst.get("ip") or "").strip()
    dst_mac = str(dst.get("mac") or "").lower().strip()

    client = clients_by_mac.get(src_mac) or clients_by_ip.get(src_ip) or {}
    src_name = str(src.get("client_name") or src.get("device_name") or client.get("name") or client.get("hostname") or "").strip()
    src_hostname = str(src.get("host_name") or client.get("hostname") or "").strip()
    src_vendor = str(src.get("client_oui") or client.get("vendor") or "").strip()
    dst_name = str(dst.get("client_name") or dst.get("device_name") or "").strip()

    in_net_id = str((item.get("in") or {}).get("network_id") or src.get("network_id") or "")
    out_net_id = str((item.get("out") or {}).get("network_id") or dst.get("network_id") or "")
    src_net, src_vlan = net_by_id.get(in_net_id, ("", 0))
    if not src_vlan and src_ip:
        src_net, src_vlan = resolve_vlan_for_ip(src_ip, net_cidrs)
    dst_net, dst_vlan = net_by_id.get(out_net_id, ("", 0))
    if not dst_vlan and dst_ip:
        dst_net, dst_vlan = resolve_vlan_for_ip(dst_ip, net_cidrs)

    src_port = int(src.get("port") or 0)
    dst_port = int(dst.get("port") or 0)
    direction = str(item.get("direction") or "").lower()
    wan_inbound = 1 if (direction == "incoming" or (src_ip and not is_private_ip(src_ip))) else 0

    if dst_ip in honeypot_ips:
        kind = "honeypot"
        event_code = "HONEYPOT_FLOW_HIT"
    elif "IPS" in policy_types or "IDS" in policy_types or "THREAT" in policy_types:
        kind = "ips"
        event_code = "IPS_FLOW_BLOCKED"
    else:
        kind = "flow"
        event_code = "FLOW_BLOCKED"

    risk_str = str(item.get("risk") or "").upper()
    ips_high_sev = 1 if (kind == "ips" and risk_str in {"HIGH", "VERY_HIGH", "CRITICAL"}) else 0
    unknown_device = 1 if (not client and not src_name) else 0

    proto = str(item.get("protocol") or "").upper()
    service = str(item.get("service") or "")
    policy_str = ", ".join(policy_names)
    title = f"Blocked {proto} Flow" + (f" ({service})" if service and service != "OTHER" else "")
    message = f"{src_name or src_ip}:{src_port} -> {dst_name or dst_ip}:{dst_port} ({proto}) blocked by {policy_str or 'firewall'}"

    return {
        "event_id": f"flow:{item.get('id')}",
        "ts_ms": int(item.get("time") or 0),
        "kind": kind,
        "source_api": "traffic-flows",
        "event_code": event_code,
        "severity": risk_str,
        "title": title,
        "message": message,
        "signature": service,
        "policy_name": policy_str,
        "src_ip": src_ip,
        "src_mac": src_mac,
        "src_name": src_name,
        "src_hostname": src_hostname,
        "src_vendor": src_vendor,
        "src_vlan": src_vlan,
        "src_network": src_net,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_mac": dst_mac,
        "dst_name": dst_name,
        "dst_vlan": dst_vlan,
        "dst_network": dst_net,
        "dst_port": dst_port,
        "protocol": proto,
        "direction": direction,
        "wan_inbound": wan_inbound,
        "unknown_device": unknown_device,
        "ips_high_sev": ips_high_sev,
        "raw_json": json.dumps(item, separators=(",", ":")),
    }


def fetch_paginated_syslog(
    key: str,
    ts_from: int,
    ts_to: int,
    extra_body: dict,
    max_pages: int = 50,
    page_size: int = 100,
) -> list[dict]:
    """Paginate POST /v2/api/site/default/system-log/all safely."""
    rows: list[dict] = []
    for page in range(max_pages):
        body = {
            "timestampFrom": ts_from,
            "timestampTo": ts_to,
            "pageNumber": page,
            "pageSize": page_size,
            **extra_body,
        }
        resp = unifi_api("POST", "/v2/api/site/default/system-log/all", key, body)
        batch = resp.get("data") or []
        rows.extend(batch)
        total_pages = int(resp.get("total_page_count") or 0)
        if not batch or page + 1 >= total_pages:
            break
    return rows


def fetch_paginated_flows(
    key: str,
    ts_from: int,
    ts_to: int,
    max_pages: int = 50,
    page_size: int = 100,
) -> list[dict]:
    """Paginate POST /v2/api/site/default/traffic-flows for blocked flows."""
    rows: list[dict] = []
    for page in range(max_pages):
        body = {
            "timestampFrom": ts_from,
            "timestampTo": ts_to,
            "pageNumber": page,
            "pageSize": page_size,
            "actions": ["BLOCKED"],
        }
        resp = unifi_api("POST", "/v2/api/site/default/traffic-flows", key, body)
        batch = resp.get("data") or []
        rows.extend(batch)
        total_pages = int(resp.get("total_page_count") or 0)
        if not batch or page + 1 >= total_pages:
            break
    return rows


# ---------------------------------------------------------------------------
# Suppression, Port-Sweep Detection, and Rattle Classification
# ---------------------------------------------------------------------------
def load_suppression_rules(conn: sqlite3.Connection) -> list[dict]:
    """Load user-defined noise suppression rules from SQLite."""
    return [dict(r) for r in conn.execute("SELECT * FROM suppression_rules")]


def matches_suppression(ev: dict, rules: list[dict]) -> str:
    """
    Return matching suppression note if ev matches any user rule, else ''.

    policy_name is matched as a case-insensitive substring, unlike the exact,
    case-sensitive match that POST /api/ingest uses for plugin events. This is
    kept for the collector's own events: a traffic-flows event stores all of its
    firewall policy names joined with ", ", so a rule naming one policy still
    matches a flow that several policies blocked. The git history and docs do
    not say why substring matching was chosen, but the dashboard keeps the same
    substring rule for collector events, so it is left unchanged here rather
    than changing what gets suppressed without a decision.
    """
    for rule in rules:
        if rule.get("src_mac") and rule["src_mac"].lower() != (ev.get("src_mac") or "").lower():
            continue
        if rule.get("src_ip") and rule["src_ip"] != (ev.get("src_ip") or ""):
            continue
        if rule.get("kind") and rule["kind"].lower() != (ev.get("kind") or "").lower():
            continue
        if rule.get("dst_port") is not None and int(rule["dst_port"]) != int(ev.get("dst_port") or 0):
            continue
        if rule.get("policy_name") and rule["policy_name"].lower() not in (ev.get("policy_name") or "").lower():
            continue
        return f"rule:{rule['id']}" + (f" ({rule['note']})" if rule.get("note") else "")
    return ""


def detect_port_sweeps(events: list[dict]) -> set[str]:
    """
    Identify events belonging to a port-sweep burst: any source (MAC or IP)
    hitting >= SWEEP_PORT_THRESHOLD distinct non-zero destination ports within
    the same 10-minute bucket.
    """
    buckets: dict[tuple[str, int], set[int]] = collections.defaultdict(set)
    for ev in events:
        port = int(ev.get("dst_port") or 0)
        if port <= 0:
            continue
        src_key = ev.get("src_mac") or ev.get("src_ip") or ""
        if not src_key:
            continue
        bucket = int(ev["ts_ms"]) // SWEEP_WINDOW_MS
        buckets[(src_key, bucket)].add(port)

    sweeping_keys = {k for k, ports in buckets.items() if len(ports) >= SWEEP_PORT_THRESHOLD}
    sweeping_ids: set[str] = set()
    for ev in events:
        src_key = ev.get("src_mac") or ev.get("src_ip") or ""
        bucket = int(ev["ts_ms"]) // SWEEP_WINDOW_MS
        if (src_key, bucket) in sweeping_keys:
            sweeping_ids.add(ev["event_id"])
    return sweeping_ids


def classify_with_rattle(events: list[dict]) -> dict[str, tuple[int, str, int, str, int]]:
    """
    Pipe all events in ONE batch to the formally verified Rattle classifier
    given by CLASSIFIER_CMD (default: honeypot-audit --classify --summary).

    Returns:
      {event_id: (risk_code, risk_label, flags_mask, flags_csv, actionable)}
    """
    if not events:
        return {}

    lines: list[str] = []
    for ev in events:
        eid = str(ev["event_id"]).replace("\t", "_").replace("\n", "_")
        lines.append(
            "\t".join([
                eid,
                str(ev["kind"]),
                str(int(ev.get("src_vlan") or 0)),
                str(int(ev.get("dst_vlan") or 0)),
                str(int(ev.get("dst_port") or 0)),
                "1" if ev.get("wan_inbound") else "0",
                "1" if ev.get("unknown_device") else "0",
                "1" if ev.get("port_sweep") else "0",
                "1" if ev.get("ips_high_sev") else "0",
                "1" if ev.get("known_noise") else "0",
            ])
        )
    tsv_input = "\n".join(lines) + "\n"

    # No shell: split the configured classifier command into an argument list.
    proc = subprocess.run(
        shlex.split(CLASSIFIER_CMD),
        shell=False,
        input=tsv_input,
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Rattle honeypot-audit failed (rc={proc.returncode}): {proc.stderr.strip()}")

    if proc.stderr.strip():
        for sline in proc.stderr.strip().splitlines():
            log(f"rattle: {sline}")

    verdicts: dict[str, tuple[int, str, int, str, int]] = {}
    for row in proc.stdout.splitlines():
        cols = row.split("\t")
        if len(cols) < 6:
            continue
        verdicts[cols[0]] = (
            int(cols[1]),
            cols[2],
            int(cols[3]),
            cols[4],
            int(cols[5]),
        )
    return verdicts


def evaluate_noise(
    ev: dict,
    rules: list[dict],
    greenbone_running: bool,
    now_ms: int,
) -> tuple[int, str]:
    """
    Determine whether an event is known benign noise and why.

    Order of precedence:
      1. Explicit user suppression rule in SQLite suppression_rules.
      2. Scanner awareness: IPS events sourced from a configured scanner
         (SCANNER_IPS / SCANNER_MACS) ONLY inside SCANNER_WINDOW or while
         SCANNER_RUNNING_CMD reports a scan in progress.
      3. Routine IoT isolation firewall blocks (configured IOT_VLANS -> other
         LANs / gateway blocked by an expected segmentation policy on
         non-lateral ports).
      4. Inbound port sweeps from the Internet that the gateway blocked (traffic-flows
         only returns blocked flows). Honeypot and IPS events never match.
    """
    rule_hit = matches_suppression(ev, rules)
    if rule_hit:
        return (1, rule_hit)

    is_scanner = (bool(ev.get("src_ip")) and ev.get("src_ip") in SCANNER_IPS) or (
        bool(ev.get("src_mac")) and (ev.get("src_mac") or "").lower() in SCANNER_MACS
    )
    if is_scanner and ev.get("kind") == "ips":
        if is_scanner_window(int(ev["ts_ms"]), greenbone_running, now_ms):
            return (1, "greenbone-scan")

    pol_lower = (ev.get("policy_name") or "").lower()
    if ev.get("kind") in {"firewall", "flow"} and int(ev.get("src_vlan") or 0) in IOT_VLANS:
        if any(p in pol_lower for p in IOT_ISOLATION_POLICIES):
            if int(ev.get("dst_port") or 0) not in {21, 22, 23, 135, 139, 445, 1433, 2375, 3306, 3389, 5432, 5900, 6379, 8080, 8443}:
                return (1, "iot-isolation-block")

    if (
        ev.get("event_code") == "FLOW_BLOCKED"
        and ev.get("port_sweep")
        and ev.get("wan_inbound")
        and ev.get("src_ip")
        and not is_private_ip(ev["src_ip"])
    ):
        return (1, "blocked-wan-sweep")

    return (0, "")


def upsert_events(conn: sqlite3.Connection, events: list[dict], verdicts: dict[str, tuple[int, str, int, str, int]]) -> int:
    """Persist classified events and synchronize the FTS5 full-text index."""
    now_s = int(time.time())
    written = 0
    existing_ids = {r[0] for r in conn.execute("SELECT event_id FROM events").fetchall()}
    # event_id is UNINDEXED in the events_fts FTS5 table, so "DELETE FROM events_fts
    # WHERE event_id = ?" has to scan the whole index (cost grows with row count).
    # Re-upserting several hundred overlapping events in one transaction could hold
    # the SQLite write lock for a minute or more, and GooseWatch /api/ingest
    # (bounded busy timeout) then failed with "database is locked" -> HTTP 400 for
    # sensor pushes. Fix: resolve each event_id to its FTS rowid once, then delete
    # by rowid (O(log n)), keeping the same FTS contents but a short write transaction.
    fts_rowids: dict[str, int] = {
        r[0]: r[1] for r in conn.execute("SELECT event_id, rowid FROM events_fts").fetchall()
    }
    with conn:
        for ev in events:
            verdict = verdicts.get(ev["event_id"])
            if not verdict:
                continue
            risk_code, risk_label, flags_mask, flags_csv, actionable = verdict
            conn.execute(
                """
                INSERT INTO events (
                    event_id, ts_ms, kind, source_api, event_code, severity, title, message,
                    signature, policy_name, src_ip, src_mac, src_name, src_hostname, src_vendor,
                    src_vlan, src_network, src_port, dst_ip, dst_mac, dst_name, dst_vlan,
                    dst_network, dst_port, protocol, direction, wan_inbound, unknown_device,
                    port_sweep, ips_high_sev, known_noise, noise_reason, crowdsec_blocked,
                    crowdsec_reason, risk_code, risk_label, flags_mask, flags_csv, actionable,
                    raw_json, ingested_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                ON CONFLICT(event_id) DO UPDATE SET
                    src_name         = excluded.src_name,
                    src_hostname     = excluded.src_hostname,
                    src_vendor       = excluded.src_vendor,
                    port_sweep       = excluded.port_sweep,
                    known_noise      = excluded.known_noise,
                    noise_reason     = excluded.noise_reason,
                    crowdsec_blocked = excluded.crowdsec_blocked,
                    crowdsec_reason  = excluded.crowdsec_reason,
                    risk_code        = excluded.risk_code,
                    risk_label       = excluded.risk_label,
                    flags_mask       = excluded.flags_mask,
                    flags_csv        = excluded.flags_csv,
                    actionable       = excluded.actionable
                """,
                (
                    ev["event_id"], ev["ts_ms"], ev["kind"], ev["source_api"], ev["event_code"],
                    ev["severity"], ev["title"], ev["message"], ev["signature"], ev["policy_name"],
                    ev["src_ip"], ev["src_mac"], ev["src_name"], ev["src_hostname"], ev["src_vendor"],
                    ev["src_vlan"], ev["src_network"], ev["src_port"], ev["dst_ip"], ev["dst_mac"],
                    ev["dst_name"], ev["dst_vlan"], ev["dst_network"], ev["dst_port"], ev["protocol"],
                    ev["direction"], ev["wan_inbound"], ev["unknown_device"], ev["port_sweep"],
                    ev["ips_high_sev"], ev["known_noise"], ev["noise_reason"], ev["crowdsec_blocked"],
                    ev["crowdsec_reason"], risk_code, risk_label, flags_mask, flags_csv, actionable,
                    ev["raw_json"], now_s,
                ),
            )
            if ev["event_id"] in existing_ids:
                fts_rowid = fts_rowids.pop(ev["event_id"], None)
                if fts_rowid is not None:
                    # Same effect as deleting by event_id, but uses the FTS rowid.
                    conn.execute("DELETE FROM events_fts WHERE rowid = ?", (fts_rowid,))
                else:
                    # No indexed row known for this event_id; fall back to the scan.
                    conn.execute("DELETE FROM events_fts WHERE event_id = ?", (ev["event_id"],))
            cur = conn.execute(
                """
                INSERT INTO events_fts (
                    event_id, src_name, src_hostname, src_vendor, src_ip, src_mac,
                    dst_ip, signature, policy_name, title, message, noise_reason, flags_csv
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ev["event_id"], ev["src_name"], ev["src_hostname"], ev["src_vendor"],
                    ev["src_ip"], ev["src_mac"], ev["dst_ip"], ev["signature"], ev["policy_name"],
                    ev["title"], ev["message"], ev["noise_reason"], flags_csv,
                ),
            )
            # Remember the fresh FTS rowid so a repeated event_id in this batch
            # replaces it by rowid instead of falling back to a full scan.
            if cur.lastrowid is not None:
                fts_rowids[ev["event_id"]] = cur.lastrowid
            written += 1
    return written


def run_collection(backfill: bool = False) -> None:
    """Main collection & classification workflow."""
    conn = init_db()
    key = load_unifi_key()
    now_ms = int(time.time() * 1000)

    row = conn.execute("SELECT MAX(ts_ms) AS max_ts, COUNT(*) AS cnt FROM events").fetchone()
    existing_count = int(row["cnt"] or 0)
    max_ts = int(row["max_ts"] or 0)

    if backfill or existing_count == 0:
        ts_from_syslog = now_ms - 35 * 86400 * 1000
        ts_from_flows = now_ms - 5 * 86400 * 1000
        max_pages = 80
        log("Running full initial/backfill collection (35d syslog, 5d traffic-flows)")
    else:
        ts_from_syslog = max(0, max_ts - 15 * 60 * 1000)
        ts_from_flows = max(0, max_ts - 15 * 60 * 1000)
        max_pages = 15

    net_by_id, net_cidrs, honeypot_ips = fetch_networks_and_honeypots(key)
    clients_by_mac, clients_by_ip = sync_clients(conn, key, net_by_id, net_cidrs)
    greenbone_running, crowdsec_nets = fetch_security_context()
    rules = load_suppression_rules(conn)

    log(
        f"Context: {len(clients_by_mac)} clients, honeypots={sorted(honeypot_ips)}, "
        f"greenbone_running={greenbone_running}, crowdsec_decisions={len(crowdsec_nets)}, "
        f"suppression_rules={len(rules)}"
    )

    raw_hp = fetch_paginated_syslog(key, ts_from_syslog, now_ms + 60000, {"events": ["HONEYPOT_HIT_DETECTED"]}, max_pages=max_pages)
    raw_ips = fetch_paginated_syslog(key, ts_from_syslog, now_ms + 60000, {"events": ["THREAT_DETECTED", "THREAT_BLOCKED"]}, max_pages=max_pages)
    raw_fw = fetch_paginated_syslog(key, ts_from_syslog, now_ms + 60000, {"subcategories": ["SECURITY_FIREWALL"]}, max_pages=max_pages)
    raw_flows = fetch_paginated_flows(key, ts_from_flows, now_ms + 60000, max_pages=max_pages)

    log(f"Fetched raw: honeypot={len(raw_hp)} ips={len(raw_ips)} firewall={len(raw_fw)} flows={len(raw_flows)}")

    by_id: dict[str, dict] = {}
    for item in raw_hp:
        ev = parse_system_log_event(item, "honeypot", clients_by_mac, clients_by_ip, net_cidrs)
        by_id[ev["event_id"]] = ev
    for item in raw_ips:
        ev = parse_system_log_event(item, "ips", clients_by_mac, clients_by_ip, net_cidrs)
        by_id[ev["event_id"]] = ev
    for item in raw_fw:
        ev = parse_system_log_event(item, "firewall", clients_by_mac, clients_by_ip, net_cidrs)
        by_id[ev["event_id"]] = ev
    for item in raw_flows:
        ev = parse_traffic_flow_event(item, honeypot_ips, clients_by_mac, clients_by_ip, net_by_id, net_cidrs)
        by_id[ev["event_id"]] = ev

    events = list(by_id.values())

    sweep_ids = detect_port_sweeps(events)
    for ev in events:
        ev["port_sweep"] = 1 if ev["event_id"] in sweep_ids else 0
        known_noise, noise_reason = evaluate_noise(ev, rules, greenbone_running, now_ms)
        ev["known_noise"] = known_noise
        ev["noise_reason"] = noise_reason
        if ev["wan_inbound"]:
            cs_blk, cs_reason = match_crowdsec(ev["src_ip"], crowdsec_nets)
        else:
            cs_blk, cs_reason = (0, "")
        ev["crowdsec_blocked"] = cs_blk
        ev["crowdsec_reason"] = cs_reason

    verdicts = classify_with_rattle(events)
    written = upsert_events(conn, events, verdicts)

    now_iso = datetime.datetime.now(LOCAL_TZ).strftime("%Y-%m-%d %H:%M:%S %Z")
    with conn:
        for k, v in [
            ("last_sync_epoch", str(int(time.time()))),
            ("last_sync_display", now_iso),
            ("greenbone_running", "1" if greenbone_running else "0"),
            ("crowdsec_active_count", str(len(crowdsec_nets))),
            ("honeypot_ips", ",".join(sorted(honeypot_ips))),
            ("last_batch_written", str(written)),
        ]:
            conn.execute(
                "INSERT INTO sync_state (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (k, v),
            )

    # Register/update UniFi sensor heartbeat in tool_feeds
    now_ms_hb = int(time.time() * 1000)
    st = conn.execute(
        "SELECT COUNT(*), SUM(CASE WHEN actionable = 1 AND known_noise = 0 THEN 1 ELSE 0 END), COALESCE(MAX(ts_ms), 0) FROM events WHERE source_tool = 'unifi'"
    ).fetchone()
    with conn:
        conn.execute(
            '''
            INSERT INTO tool_feeds (
                tool_id, display_name, version, description,
                last_heartbeat_ms, last_event_ms, status,
                event_count, actionable_count, metadata_json
            ) VALUES ('unifi', 'UniFi Sensor', '1.0.0', 'UniFi honeypot, IPS, firewall blocks, and traffic-flow archive', ?, ?, 'ONLINE', ?, ?, '{}')
            ON CONFLICT(tool_id) DO UPDATE SET
                last_heartbeat_ms = excluded.last_heartbeat_ms,
                last_event_ms = excluded.last_event_ms,
                status = 'ONLINE',
                event_count = excluded.event_count,
                actionable_count = excluded.actionable_count
            ''',
            (now_ms_hb, int(st[2] or 0), int(st[0] or 0), int(st[1] or 0)),
        )

    totals = dict(conn.execute("SELECT kind, COUNT(*) FROM events GROUP BY kind").fetchall())
    total_all = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    total_act = conn.execute("SELECT COUNT(*) FROM events WHERE actionable = 1").fetchone()[0]
    total_clients = conn.execute("SELECT COUNT(*) FROM clients").fetchone()[0]
    log(
        f"Sync complete: wrote={written} | archive_total={total_all} actionable={total_act} "
        f"clients={total_clients} by_kind={totals}"
    )
    conn.close()


def main() -> int:
    """Parse configuration, take the run lock, and execute one collection pass."""
    args = configure()

    lock_fh = open(LOCK_PATH, "w", encoding="utf-8")
    try:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log("Another goosewatch-collector instance is already running; exiting cleanly.")
        return 0

    try:
        run_collection(backfill=args.backfill)
    finally:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
        lock_fh.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
