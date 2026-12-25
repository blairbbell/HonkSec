#!/usr/bin/env python3
"""
===============================================================================
File: birdbrain.py
Location: /opt/honksec/bin/birdbrain.py
          (symlinked to /opt/honksec/bin/birdbrain.py)
Project: HonkSec / BirdBrain — Per-Host Behavioral Fingerprinter & Drift
         Detector (Plugin #11)

Purpose:
  100% passive, read-only per-host behavioral fingerprinting and drift
  detection sensor for HonkSec. Builds a lightweight behavioral profile for
  every active internal LAN host using existing passive telemetry:
    1. GooseWatch SQLite archive (?mode=ro) — LAN peers, destination ports,
       external ASNs (joined with intel_dossiers), 24h local activity bitmask,
       and event volume.
    2. Pi-hole FTL DNS query logs (?mode=ro on Local & Server) — per-client
       queried base domains and DNS active hours.
    3. UniFi read-only client inventory + GooseWatch clients table — friendly
       hostnames, VLANs, and network roles.

  Every host's live 24-hour window is compared against its stored baseline and
  scored through Server's formally verified #![total] Rattle engine:
    /usr/local/bin/birdbrain-audit

Anti-Poisoning Guardrail (Core Safety Invariant):
  - Days 1-7 (LEARNING, baseline_frozen = 0): BirdBrain accumulates observed
    peers, ports, ASNs, domains, and active hours into the host's learning
    baseline and tracks distinct local calendar days observed. Auto-suppression
    (suppress_eligible) is mathematically locked to FALSE by the Rattle core.
  - Day 7+ (or manual Freeze): baseline_frozen flips to 1 (ESTABLISHED).
    From that moment on, BirdBrain NEVER auto-merges new behavior into the
    baseline. Every novel peer, port, ASN, domain, off-hours window, volume
    spike, or sensitive port probe is recorded in birdbrain_drift_candidates
    (status = 'pending') for explicit operator review ("Approve as Nominal"
    or "Dismiss") in GooseWatch.

Security & Safety Invariants:
  - Strictly passive & read-only against all telemetry sources (?mode=ro).
  - Zero active probing, port-scanning, or packet injection.
  - Single-instance flock guard prevents overlapping cron runs.
  - Single batched SSH invocation to Server's verified birdbrain-audit binary.
===============================================================================
"""

from __future__ import annotations

import collections
import datetime
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import sqlite3
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any
from zoneinfo import ZoneInfo
import hashlib
import hmac
import http.client
import re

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
# Configuration
# ---------------------------------------------------------------------------
VERSION = "1.0.0"
TOOL_ID = "birdbrain"
DISPLAY_NAME = "BirdBrain"
DESCRIPTION = (
    "Per-host behavioral fingerprinter & drift detector with frozen-baseline "
    "anti-poisoning guardrails (Rattle birdbrain-audit)"
)

# VLAN IDs treated as IoT/untrusted when classifying host roles (comma-separated).
# Default: empty, which means VLAN-number classification is not configured.
# Network-name hints ("iot", "guest") still apply.
IOT_VLAN_IDS = {
    int(v.strip())
    for v in os.environ.get("BIRDBRAIN_IOT_VLANS", "").split(",")
    if v.strip().isdigit()
}

LOCAL_TZ = ZoneInfo(os.environ["BIRDBRAIN_TZ"]) if os.environ.get("BIRDBRAIN_TZ") else datetime.datetime.now().astimezone().tzinfo
GOOSEWATCH_DB_PATH = os.environ.get(
    "BIRDBRAIN_DB_PATH", "/var/lib/honksec/honeypot-audit/events.db"
)
GOOSEWATCH_INGEST_URL = os.environ.get(
    "BIRDBRAIN_INGEST_URL", "http://192.0.2.33:8095/api/ingest"
)
SERVER_HOST = os.environ.get("BIRDBRAIN_SERVER_HOST", "audit@192.0.2.34")
RATTLE_BIN = os.environ.get("BIRDBRAIN_RATTLE_BIN", "/usr/local/bin/birdbrain-audit")
LOCAL_PIHOLE_DB = os.environ.get("BIRDBRAIN_LOCAL_PIHOLE_DB", "/etc/pihole/pihole-FTL.db")
SERVER_PIHOLE_DB = os.environ.get(
    "BIRDBRAIN_SERVER_PIHOLE_DB", "/var/lib/docker-appdata/pihole/etc-pihole/pihole-FTL.db"
)
UNIFI_BASE = os.environ.get("BIRDBRAIN_UNIFI_BASE", "https://192.0.2.35/proxy/network")
UNIFI_KEY_PATH = os.path.expanduser(
    os.environ.get("BIRDBRAIN_UNIFI_KEY_PATH", "~/.config/honksec/unifi-key")
)
LOCK_PATH = os.environ.get("BIRDBRAIN_LOCK_PATH", "/tmp/birdbrain.lock")

WINDOW_HOURS = 24
MIN_MATURITY_DAYS = 7

# Self/meta sensors excluded when fingerprinting host network behavior
EXCLUDED_SOURCE_TOOLS = {"birdbrain", "pelicanbrief", "flockwatch"}

# Internal admin/management ports whose unseen hits are treated as high-signal
# lateral movement or unauthorized probing.
SENSITIVE_ADMIN_PORTS = {
    22, 23, 445, 3389, 5900, 8080, 8095, 8443, 9392, 5432, 3306, 6379, 2375, 2376
}

# Storage caps per host baseline so JSON columns remain compact & bounded
MAX_PEERS = 128
MAX_PORTS = 128
MAX_ASNS = 64
MAX_DOMAINS = 128
MAX_DRIFT_ITEMS_PER_TYPE = 25


def log(msg: str) -> None:
    """Emit a timestamped operational log line in local time."""
    ts = datetime.datetime.now(LOCAL_TZ).strftime("%Y-%m-%d %H:%M:%S %Z")
    print(f"[{ts}] [birdbrain] {msg}", flush=True)


def is_private_ipv4(ip_str: str) -> bool:
    """Return True iff ip_str is a valid RFC1918 private IPv4 address."""
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str.strip())
        return addr.version == 4 and addr.is_private and not addr.is_loopback and not addr.is_multicast
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Documentation-range destinations (false-alarm fix)
# ---------------------------------------------------------------------------
# RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
# are reserved for examples and are never real destinations. Some gateways
# report a blocked flow with a documentation address as its destination, and
# Python's ipaddress considers those ranges "private", so such a blocked flow
# can look like a LAN admin-port probe and raise repeated false HIGH alerts.
# Only these ranges are ignored as admin-port probe destinations. LAN probes
# AND outbound admin-port connections from a LAN host to a real public address
# both still count, because outbound SSH/RDP from a compromised device is a
# real threat.
_DOC_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


def is_documentation_ipv4(ip_str: str) -> bool:
    """Return True iff ip_str is in an RFC 5737 documentation range."""
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    return addr.version == 4 and any(addr in net for net in _DOC_NETS)


# RFC 1918 ranges only (the local LAN and its VLANs). Used by the
# familiar-device admin-port probe rule, which only judges LAN-to-LAN pairs.
_RFC1918_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def is_rfc1918_lan_ipv4(ip_str: str) -> bool:
    """Return True iff ip_str is an RFC 1918 LAN IPv4 address (not 192.0.2.0/24 etc.)."""
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    return addr.version == 4 and any(addr in net for net in _RFC1918_NETS)


def is_public_ipv4(ip_str: str) -> bool:
    """Return True iff ip_str is a valid globally routable IPv4 address."""
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str.strip())
        return addr.version == 4 and addr.is_global
    except ValueError:
        return False


def extract_base_domain(domain: str) -> str:
    """Reduce a DNS query name to its registrable base domain (SLD+TLD)."""
    d = domain.strip().lower().rstrip(".")
    if not d or "." not in d:
        return ""
    if d.endswith((".local", ".lan", ".arpa", ".home", ".internal", ".localhost")):
        return ""
    parts = [p for p in d.split(".") if p]
    if len(parts) < 2:
        return ""
    # Handle common two-part public suffixes
    if len(parts) >= 3 and parts[-2] in {"co", "com", "org", "net", "gov", "edu", "ac"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def hour_from_epoch_ms(ts_ms: int) -> int:
    """Convert an epoch-millisecond timestamp to local hour (0..23)."""
    dt = datetime.datetime.fromtimestamp(ts_ms / 1000.0, tz=LOCAL_TZ)
    return dt.hour


def popcount24(mask: int) -> int:
    """Return the number of active hours (set bits) in a 24-bit hour mask."""
    return (int(mask) & 0xFFFFFF).bit_count()


def format_hour_list(mask: int) -> str:
    """Format a 24-bit hour mask into a compact human-readable hour string."""
    hours = [f"{h:02d}:00" for h in range(24) if (mask & (1 << h))]
    if not hours:
        return "none"
    if len(hours) <= 6:
        return ", ".join(hours)
    return ", ".join(hours[:5]) + f" (+{len(hours) - 5} more)"



MAX_TRACKED_DOMAINS = 256
GOOSEEGGS_STATE_PATH = Path(
    os.environ.get("GOOSEEGGS_STATE_PATH", "/var/lib/honksec/gooseeggs/state.json")
)


def rank_and_cap_domains(
    prev_stats: dict[str, dict[str, int]],
    obs_counts: dict[str, int],
    now_ms: int,
    max_domains: int = MAX_DOMAINS,
    max_tracked: int = MAX_TRACKED_DOMAINS,
) -> tuple[list[str], dict[str, dict[str, int]]]:
    """Maintain bounded domain stats ranked by usage frequency + recency (never alphabetical)."""
    merged: dict[str, dict[str, int]] = {}
    for d, st in (prev_stats or {}).items():
        if isinstance(st, dict):
            merged[str(d)] = {
                "c": max(1, int(st.get("c") or 1)),
                "t": int(st.get("t") or 0),
            }
        else:
            merged[str(d)] = {"c": 1, "t": 0}
    for d, cnt in (obs_counts or {}).items():
        d_s = str(d).strip().lower()
        if not d_s:
            continue
        cur = merged.get(d_s)
        if cur is None:
            merged[d_s] = {"c": max(1, int(cnt)), "t": now_ms}
        else:
            cur["c"] = min(10_000_000, cur["c"] + max(1, int(cnt)))
            cur["t"] = max(cur["t"], now_ms)

    ranked = sorted(
        merged.items(),
        key=lambda kv: (-kv[1]["c"], -kv[1]["t"], kv[0]),
    )
    bounded_items = ranked[:max_tracked]
    bounded_stats = {k: v for k, v in bounded_items}
    top_domains = [k for k, _ in bounded_items[:max_domains]]
    return top_domains, bounded_stats


def build_ip_to_mac_map(conn: sqlite3.Connection) -> tuple[dict[str, str], dict[str, dict[str, Any]]]:
    """Build IP->MAC and MAC->client_meta maps from clients, GooseEggs state, and events."""
    ip_to_mac: dict[str, str] = {}
    mac_meta: dict[str, dict[str, Any]] = {}
    try:
        for r in conn.execute("SELECT mac, ip, name, hostname, vendor, network_name, vlan_id, last_seen FROM clients"):
            mac = str(r["mac"] or "").strip().lower()
            ip = str(r["ip"] or "").strip()
            if mac:
                mac_meta[mac] = dict(r)
                if ip:
                    ip_to_mac[ip] = mac
    except Exception:
        pass

    if GOOSEEGGS_STATE_PATH.is_file():
        try:
            eggs = json.loads(GOOSEEGGS_STATE_PATH.read_text(encoding="utf-8"))
            for mac_raw, a in (eggs.get("assets") or {}).items():
                mac = str(mac_raw or "").strip().lower()
                if not mac:
                    continue
                if a.get("ip"):
                    ip_to_mac.setdefault(str(a["ip"]).strip(), mac)
                for ip in (a.get("ips_seen") or []):
                    if ip:
                        ip_to_mac.setdefault(str(ip).strip(), mac)
        except Exception:
            pass

    try:
        for ip, mac in conn.execute(
            "SELECT src_ip, src_mac FROM events WHERE src_ip != '' AND src_mac != '' GROUP BY src_ip, src_mac"
        ):
            ip_s = str(ip).strip()
            mac_s = str(mac).strip().lower()
            if ip_s and mac_s:
                ip_to_mac.setdefault(ip_s, mac_s)
    except Exception:
        pass

    return ip_to_mac, mac_meta


def migrate_birdbrain_profiles_to_mac_key(conn: sqlite3.Connection) -> dict[str, Any]:
    """Idempotently migrate birdbrain_profiles from IP primary key to MAC-first profile_key."""
    cols = {r[1] for r in conn.execute("PRAGMA table_info(birdbrain_profiles)")}
    if "profile_key" in cols:
        return {"migrated": False}

    ip_to_mac, mac_meta = build_ip_to_mac_map(conn)
    old_rows = [dict(r) for r in conn.execute("SELECT * FROM birdbrain_profiles").fetchall()]

    grouped: dict[str, list[dict[str, Any]]] = {}
    for row in old_rows:
        ip = str(row.get("host_ip") or "").strip()
        mac = ip_to_mac.get(ip, "")
        pkey = mac if mac else ip
        grouped.setdefault(pkey, []).append(row)

    conn.execute("DROP TABLE IF EXISTS birdbrain_profiles_v2")
    conn.execute(
        """
        CREATE TABLE birdbrain_profiles_v2 (
            profile_key             TEXT PRIMARY KEY,
            host_mac                TEXT NOT NULL DEFAULT '',
            host_ip                 TEXT NOT NULL DEFAULT '',
            observed_ips_json       TEXT NOT NULL DEFAULT '[]',
            host_name               TEXT NOT NULL DEFAULT '',
            vlan_or_role            TEXT NOT NULL DEFAULT '',
            first_seen_ms           INTEGER NOT NULL DEFAULT 0,
            days_observed           INTEGER NOT NULL DEFAULT 1,
            observed_days_json      TEXT NOT NULL DEFAULT '[]',
            maturity                TEXT NOT NULL DEFAULT 'LEARNING',
            baseline_frozen         INTEGER NOT NULL DEFAULT 0,
            baseline_lan_peers_json TEXT NOT NULL DEFAULT '[]',
            baseline_dst_ports_json TEXT NOT NULL DEFAULT '[]',
            baseline_ext_asns_json  TEXT NOT NULL DEFAULT '[]',
            baseline_domains_json   TEXT NOT NULL DEFAULT '[]',
            domain_stats_json       TEXT NOT NULL DEFAULT '{}',
            relearn_reason          TEXT NOT NULL DEFAULT '',
            baseline_hour_mask      INTEGER NOT NULL DEFAULT 0,
            baseline_median_events  INTEGER NOT NULL DEFAULT 0,
            live_hour_mask          INTEGER NOT NULL DEFAULT 0,
            live_events_24h         INTEGER NOT NULL DEFAULT 0,
            live_deviation_score    INTEGER NOT NULL DEFAULT 0,
            live_classification     TEXT NOT NULL DEFAULT 'LEARNING',
            live_severity           TEXT NOT NULL DEFAULT 'INFO',
            suppress_eligible       INTEGER NOT NULL DEFAULT 0,
            reason_codes_json       TEXT NOT NULL DEFAULT '[]',
            last_evaluated_ms       INTEGER NOT NULL DEFAULT 0,
            frozen_at_ms            INTEGER NOT NULL DEFAULT 0,
            updated_ms              INTEGER NOT NULL DEFAULT 0
        )
        """
    )

    merged_keys = []
    relearn_keys = []
    kept_keys = []

    for pkey, rows in grouped.items():
        is_mac = ":" in pkey
        mac = pkey if is_mac else ""
        ips = sorted({str(r["host_ip"]).strip() for r in rows if r.get("host_ip")})
        primary_ip = ""
        if mac and mac in mac_meta and mac_meta[mac].get("ip"):
            primary_ip = str(mac_meta[mac]["ip"]).strip()
        if not primary_ip:
            rows_sorted = sorted(rows, key=lambda r: int(r.get("updated_ms") or 0), reverse=True)
            primary_ip = str(rows_sorted[0].get("host_ip") or "")

        host_name = ""
        if mac and mac in mac_meta:
            host_name = str(mac_meta[mac].get("name") or mac_meta[mac].get("hostname") or "").strip()
        if not host_name:
            for r in rows:
                if r.get("host_name") and r["host_name"] != r.get("host_ip"):
                    host_name = str(r["host_name"])
                    break
        if not host_name:
            host_name = str(rows[0].get("host_name") or primary_ip)

        vlan_or_role = str(rows[0].get("vlan_or_role") or "LAN")
        if mac and mac in mac_meta and mac_meta[mac].get("network_name"):
            vlan_or_role = str(mac_meta[mac]["network_name"])

        fs_vals = [int(r.get("first_seen_ms") or 0) for r in rows if int(r.get("first_seen_ms") or 0) > 0]
        first_seen_ms = min(fs_vals) if fs_vals else 0
        days_set: set[str] = set()
        peers_set: set[str] = set()
        ports_set: set[int] = set()
        asns_set: set[str] = set()
        doms_set: set[str] = set()
        hour_mask = 0
        live_hour_mask = 0
        live_events = 0
        base_median = 0
        hit_alpha_cap = False
        last_eval = 0
        updated_ms = 0

        for r in rows:
            days_set.update(str(d) for d in parse_json_list(r.get("observed_days_json")))
            peers_set.update(str(x) for x in parse_json_list(r.get("baseline_lan_peers_json")))
            ports_set.update(int(x) for x in parse_json_list(r.get("baseline_dst_ports_json")))
            asns_set.update(str(x) for x in parse_json_list(r.get("baseline_ext_asns_json")))
            dlist = [str(x) for x in parse_json_list(r.get("baseline_domains_json"))]
            if len(dlist) >= MAX_DOMAINS:
                hit_alpha_cap = True
            doms_set.update(dlist)
            hour_mask |= int(r.get("baseline_hour_mask") or 0) & 0xFFFFFF
            live_hour_mask |= int(r.get("live_hour_mask") or 0) & 0xFFFFFF
            live_events += int(r.get("live_events_24h") or 0)
            base_median = max(base_median, int(r.get("baseline_median_events") or 0))
            last_eval = max(last_eval, int(r.get("last_evaluated_ms") or 0))
            updated_ms = max(updated_ms, int(r.get("updated_ms") or 0))

        if len(rows) > 1:
            merged_keys.append((pkey, ips, sorted(days_set)))

        if hit_alpha_cap:
            observed_days: list[str] = []
            days_observed = 0
            relearn_reason = "domain_cap_128_alphabetical_reset"
            relearn_keys.append((pkey, primary_ip, host_name))
        else:
            observed_days = sorted(days_set)
            days_observed = len(observed_days)
            relearn_reason = ""
            kept_keys.append((pkey, primary_ip, days_observed))

        dom_stats = {d: {"c": 1, "t": last_eval} for d in sorted(doms_set)[:MAX_TRACKED_DOMAINS]}
        top_doms = sorted(doms_set)[:MAX_DOMAINS]

        conn.execute(
            """
            INSERT INTO birdbrain_profiles_v2 (
                profile_key, host_mac, host_ip, observed_ips_json, host_name, vlan_or_role,
                first_seen_ms, days_observed, observed_days_json, maturity, baseline_frozen,
                baseline_lan_peers_json, baseline_dst_ports_json, baseline_ext_asns_json,
                baseline_domains_json, domain_stats_json, relearn_reason,
                baseline_hour_mask, baseline_median_events, live_hour_mask, live_events_24h,
                live_deviation_score, live_classification, live_severity, suppress_eligible,
                reason_codes_json, last_evaluated_ms, frozen_at_ms, updated_ms
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                pkey, mac, primary_ip, json.dumps(ips), host_name, vlan_or_role,
                first_seen_ms, days_observed, json.dumps(observed_days), "LEARNING", 0,
                json.dumps(sorted(peers_set)[:MAX_PEERS]),
                json.dumps(sorted(ports_set)[:MAX_PORTS]),
                json.dumps(sorted(asns_set)[:MAX_ASNS]),
                json.dumps(top_doms),
                json.dumps(dom_stats),
                relearn_reason,
                hour_mask, base_median, live_hour_mask, live_events,
                0, "LEARNING", "INFO", 0, "[]", last_eval, 0, updated_ms,
            ),
        )

    conn.execute("DROP TABLE birdbrain_profiles")
    conn.execute("ALTER TABLE birdbrain_profiles_v2 RENAME TO birdbrain_profiles")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_bb_profiles_score ON birdbrain_profiles(live_deviation_score DESC, updated_ms DESC)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_bb_profiles_ip ON birdbrain_profiles(host_ip)"
    )
    conn.commit()
    return {
        "migrated": True,
        "old_count": len(old_rows),
        "new_count": len(grouped),
        "merged": merged_keys,
        "relearn": relearn_keys,
        "kept_count": len(kept_keys),
    }


def seed_passive_greenbone_clients(
    conn: sqlite3.Connection,
    obs_by_ip: dict[str, LiveHostObs],
    directory: dict[str, dict[str, Any]],
) -> list[str]:
    """Passively seed active LAN hosts present in both clients and Greenbone snapshot
    (e.g. a management controller) with zero scanning when they had 0 DNS/flow events.
    """
    seeded: list[str] = []
    if not GREENBONE_SNAPSHOT_PATH.is_file():
        return seeded
    try:
        gb = json.loads(GREENBONE_SNAPSHOT_PATH.read_text(encoding="utf-8"))
        gb_hosts = gb.get("hosts") or {}
    except Exception:
        return seeded

    now_sec = int(time.time())
    seven_days_sec = 7 * 86400
    try:
        rows = conn.execute(
            "SELECT mac, ip, name, hostname, network_name, vlan_id, last_seen FROM clients WHERE ip != ''"
        ).fetchall()
    except Exception:
        return seeded

    for r in rows:
        ip = str(r["ip"]).strip()
        if not is_private_ipv4(ip) or ip in obs_by_ip:
            continue
        gb_info = gb_hosts.get(ip)
        if not isinstance(gb_info, dict):
            continue
        high_c = int(gb_info.get("high_count") or 0)
        med_c = int(gb_info.get("medium_count") or 0)
        if high_c <= 0 and med_c <= 0:
            continue
        last_seen = int(r["last_seen"] or 0)
        if last_seen > 0 and (now_sec - last_seen) > seven_days_sec:
            continue
        meta = dict(directory.get(ip) or {})
        meta.setdefault("host_name", str(r["name"] or r["hostname"] or ip))
        meta["host_mac"] = str(r["mac"] or "").strip().lower()
        meta.setdefault("vlan_or_role", f"{r['network_name'] or 'LAN'}/greenbone-monitored")
        obs = LiveHostObs(ip, meta)
        obs_by_ip[ip] = obs
        seeded.append(ip)
    return seeded

def ensure_birdbrain_schema(conn: sqlite3.Connection) -> None:
    """
    Idempotently create BirdBrain's SQLite tables and indexes in GooseWatch's
    shared events.db without disturbing any existing tables.
    """
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS birdbrain_profiles (
            host_ip                 TEXT PRIMARY KEY,
            host_name               TEXT NOT NULL DEFAULT '',
            vlan_or_role            TEXT NOT NULL DEFAULT '',
            first_seen_ms           INTEGER NOT NULL DEFAULT 0,
            days_observed           INTEGER NOT NULL DEFAULT 1,
            observed_days_json      TEXT NOT NULL DEFAULT '[]',
            maturity                TEXT NOT NULL DEFAULT 'LEARNING',
            baseline_frozen         INTEGER NOT NULL DEFAULT 0,
            baseline_lan_peers_json TEXT NOT NULL DEFAULT '[]',
            baseline_dst_ports_json TEXT NOT NULL DEFAULT '[]',
            baseline_ext_asns_json  TEXT NOT NULL DEFAULT '[]',
            baseline_domains_json   TEXT NOT NULL DEFAULT '[]',
            baseline_hour_mask      INTEGER NOT NULL DEFAULT 0,
            baseline_median_events  INTEGER NOT NULL DEFAULT 0,
            live_hour_mask          INTEGER NOT NULL DEFAULT 0,
            live_events_24h         INTEGER NOT NULL DEFAULT 0,
            live_deviation_score    INTEGER NOT NULL DEFAULT 0,
            live_classification     TEXT NOT NULL DEFAULT 'LEARNING',
            live_severity           TEXT NOT NULL DEFAULT 'INFO',
            suppress_eligible       INTEGER NOT NULL DEFAULT 0,
            reason_codes_json       TEXT NOT NULL DEFAULT '[]',
            last_evaluated_ms       INTEGER NOT NULL DEFAULT 0,
            frozen_at_ms            INTEGER NOT NULL DEFAULT 0,
            updated_ms              INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_bb_profiles_score
        ON birdbrain_profiles(live_deviation_score DESC, updated_ms DESC)
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS birdbrain_drift_candidates (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            host_ip         TEXT NOT NULL,
            host_name       TEXT NOT NULL DEFAULT '',
            drift_type      TEXT NOT NULL,
            drift_value     TEXT NOT NULL,
            detail          TEXT NOT NULL DEFAULT '',
            first_seen_ms   INTEGER NOT NULL DEFAULT 0,
            last_seen_ms    INTEGER NOT NULL DEFAULT 0,
            hit_count       INTEGER NOT NULL DEFAULT 1,
            status          TEXT NOT NULL DEFAULT 'pending',
            resolved_ms     INTEGER NOT NULL DEFAULT 0,
            note            TEXT NOT NULL DEFAULT '',
            UNIQUE(host_ip, drift_type, drift_value)
        )
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_bb_drift_status
        ON birdbrain_drift_candidates(status, last_seen_ms DESC)
        """
    )
    mig = migrate_birdbrain_profiles_to_mac_key(conn)
    if mig.get("migrated"):
        log(
            f"Migrated birdbrain_profiles to MAC-first profile_key: "
            f"{mig['old_count']}->{mig['new_count']} profiles, "
            f"merged={len(mig['merged'])}, relearn_128cap={len(mig['relearn'])}"
        )
    conn.commit()


def load_client_directory(db_path: str) -> dict[str, dict[str, Any]]:
    """
    Build a friendly IP -> {name, vlan_or_role, is_iot_or_unknown} directory
    from GooseWatch's clients table plus a graceful read-only UniFi API query.
    """
    directory: dict[str, dict[str, Any]] = {}

    # 1. GooseWatch clients table (read-only)
    if os.path.exists(db_path):
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            for row in conn.execute("SELECT ip, name, hostname, vendor, network_name, vlan_id FROM clients").fetchall():
                ip = (row["ip"] or "").strip()
                if not is_private_ipv4(ip):
                    continue
                friendly = (row["name"] or row["hostname"] or "").strip()
                net = (row["network_name"] or "").strip()
                vlan = int(row["vlan_id"] or 0)
                role = net if net else (f"VLAN {vlan}" if vlan else "LAN")
                is_iot = int(
                    ("iot" in role.lower())
                    or ("guest" in role.lower())
                    or vlan in IOT_VLAN_IDS
                    or (not friendly)
                )
                directory[ip] = {
                    "host_name": friendly,
                    "vlan_or_role": role,
                    "is_iot_or_unknown": is_iot,
                }
        finally:
            conn.close()

    # 2. Optional read-only UniFi active client list (gracefully degrades)
    if os.path.exists(UNIFI_KEY_PATH):
        try:
            with open(UNIFI_KEY_PATH, "r", encoding="utf-8") as fh:
                api_key = fh.read().strip()
            if api_key:
                ctx = ssl._create_unverified_context()
                req = urllib.request.Request(
                    f"{UNIFI_BASE}/api/s/default/stat/sta",
                    headers={"X-API-KEY": api_key, "Accept": "application/json"},
                    method="GET",
                )
                with unifi_urlopen(req, context=ctx, timeout=8) as resp:
                    payload = json.loads(resp.read().decode("utf-8", errors="replace"))
                for item in payload.get("data", []):
                    ip = str(item.get("ip") or item.get("last_ip") or "").strip()
                    if not is_private_ipv4(ip):
                        continue
                    friendly = str(item.get("name") or item.get("hostname") or "").strip()
                    net = str(item.get("network") or item.get("essid") or "").strip()
                    vlan = int(item.get("vlan") or 0)
                    role = net if net else (f"VLAN {vlan}" if vlan else "LAN")
                    is_iot = int(
                        ("iot" in role.lower())
                        or ("guest" in role.lower())
                        or vlan in IOT_VLAN_IDS
                        or (not friendly)
                    )
                    existing = directory.get(ip)
                    if existing is None:
                        directory[ip] = {
                            "host_name": friendly,
                            "vlan_or_role": role,
                            "is_iot_or_unknown": is_iot,
                        }
                    else:
                        if friendly and not existing["host_name"]:
                            existing["host_name"] = friendly
                        if net and existing["vlan_or_role"] in ("", "LAN"):
                            existing["vlan_or_role"] = role
                        if friendly and existing["is_iot_or_unknown"] and ("iot" not in role.lower() and "guest" not in role.lower()):
                            existing["is_iot_or_unknown"] = 0
        except Exception as exc:
            log(f"UniFi read-only client enrichment skipped (using GooseWatch clients): {exc}")

    return directory


class LiveHostObs:
    """In-memory 24-hour passive observation accumulator for a single LAN host."""

    __slots__ = (
        "host_ip",
        "host_name",
        "vlan_or_role",
        "is_iot_or_unknown",
        "lan_peers",
        "dst_ports",
        "ext_asns",
        "domains",
        "domain_counts",
        "host_mac",
        "observed_ips",
        "hour_mask",
        "events_24h",
        "sensitive_ports_seen",
    )

    def __init__(self, host_ip: str, meta: dict[str, Any] | None = None) -> None:
        self.host_ip = host_ip
        self.host_mac = str((meta or {}).get("host_mac", "")).strip().lower()
        self.observed_ips: set[str] = {host_ip} if host_ip else set()
        self.host_name = (meta or {}).get("host_name", "")
        self.vlan_or_role = (meta or {}).get("vlan_or_role", "LAN")
        self.is_iot_or_unknown = int((meta or {}).get("is_iot_or_unknown", 1 if not self.host_name else 0))
        self.lan_peers: set[str] = set()
        self.dst_ports: set[int] = set()
        self.ext_asns: set[str] = set()
        self.domains: set[str] = set()
        self.domain_counts: dict[str, int] = {}
        self.hour_mask: int = 0
        self.events_24h: int = 0
        self.sensitive_ports_seen: set[int] = set()


def collect_goosewatch_events(
    obs_by_ip: dict[str, LiveHostObs],
    directory: dict[str, dict[str, Any]],
    since_ms: int,
) -> int:
    """
    Passively read the last 24 hours of events from GooseWatch's events.db
    (?mode=ro) and join external destination IPs with intel_dossiers for ASN
    attribution. Excludes meta-sensors (birdbrain, pelicanbrief, flockwatch).
    """
    if not os.path.exists(GOOSEWATCH_DB_PATH):
        return 0
    conn = sqlite3.connect(f"file:{GOOSEWATCH_DB_PATH}?mode=ro", uri=True, timeout=15)
    conn.row_factory = sqlite3.Row
    rows_read = 0
    try:
        # Preload known external IP -> ASN labels from intel_dossiers
        ip_to_asn: dict[str, str] = {}
        try:
            for r in conn.execute("SELECT ip, asn, org FROM intel_dossiers WHERE asn != ''"):
                asn = (r["asn"] or "").strip()
                org = (r["org"] or "").strip()
                if asn:
                    ip_to_asn[r["ip"]] = f"{asn} {org}".strip()[:48]
        except sqlite3.OperationalError:
            pass

        placeholders = ",".join("?" for _ in EXCLUDED_SOURCE_TOOLS)
        sql = f"""
            SELECT ts_ms, src_ip, src_name, src_hostname, src_network, src_vlan,
                   dst_ip, dst_port, source_tool
            FROM events
            WHERE ts_ms >= ?
              AND source_tool NOT IN ({placeholders})
              AND src_ip != ''
        """
        params = [since_ms, *sorted(EXCLUDED_SOURCE_TOOLS)]
        for row in conn.execute(sql, params):
            src_ip = (row["src_ip"] or "").strip()
            if not is_private_ipv4(src_ip):
                continue
            rows_read += 1
            obs = obs_by_ip.get(src_ip)
            if obs is None:
                obs = LiveHostObs(src_ip, directory.get(src_ip))
                obs_by_ip[src_ip] = obs

            # Backfill friendly name/network from event row if missing
            if not obs.host_name:
                ev_name = (row["src_name"] or row["src_hostname"] or "").strip()
                if ev_name:
                    obs.host_name = ev_name
            if obs.vlan_or_role in ("", "LAN"):
                ev_net = (row["src_network"] or "").strip()
                ev_vlan = int(row["src_vlan"] or 0)
                if ev_net:
                    obs.vlan_or_role = ev_net
                elif ev_vlan:
                    obs.vlan_or_role = f"VLAN {ev_vlan}"
                if "iot" in obs.vlan_or_role.lower() or "guest" in obs.vlan_or_role.lower():
                    obs.is_iot_or_unknown = 1

            obs.events_24h += 1
            obs.hour_mask |= 1 << hour_from_epoch_ms(int(row["ts_ms"]))

            dst_ip = (row["dst_ip"] or "").strip()
            dst_port = int(row["dst_port"] or 0)

            if dst_ip and dst_ip != src_ip:
                if is_private_ipv4(dst_ip):
                    obs.lan_peers.add(dst_ip)
                    # False-alarm fix: Python's is_private is also True for the
                    # RFC 5737 documentation ranges, and a gateway can report a
                    # blocked flow with a documentation destination (e.g.
                    # 192.0.2.1) as if it were a LAN flow. Only documentation
                    # destinations are ignored; probes to real LAN hosts count.
                    if dst_port in SENSITIVE_ADMIN_PORTS and not is_documentation_ipv4(dst_ip):
                        obs.sensitive_ports_seen.add(dst_port)
                elif is_public_ipv4(dst_ip):
                    # Follow-up: a LAN host reaching an admin port on a real
                    # public address (outbound SSH/RDP/... from a possibly
                    # compromised device) counts as a sensitive admin-port probe.
                    if dst_port in SENSITIVE_ADMIN_PORTS:
                        obs.sensitive_ports_seen.add(dst_port)
                    asn_label = ip_to_asn.get(dst_ip)
                    if asn_label:
                        obs.ext_asns.add(asn_label)
                    else:
                        # Group unattributed external IPs by /24 prefix so
                        # transient CDN IPs don't explode cardinality
                        octets = dst_ip.split(".")
                        if len(octets) == 4:
                            obs.ext_asns.add(f"NET {octets[0]}.{octets[1]}.{octets[2]}.0/24")

            if 1 <= dst_port <= 65535:
                obs.dst_ports.add(dst_port)
    finally:
        conn.close()
    return rows_read


# ---------------------------------------------------------------------------
# GooseLane LAN pair feed
# ---------------------------------------------------------------------------
# GooseLane stores directed, allowed LAN pairs observed from the monitored server's connection
# records in its own SQLite DB. BirdBrain reads it strictly read-only and merges
# the peers into its EXISTING per-device peer baselines (profile_key is MAC
# with IP fallback, resolved later from the initiator IP exactly as for other
# sources). Only peers are merged: event volume, hour
# masks and learned days are not affected by this feed, and GooseLane never
# writes BirdBrain tables. Missing DB (GooseLane not deployed) is a no-op.
LANFLOW_DB_PATH = os.environ.get(
    "BIRDBRAIN_LANFLOW_DB", "/var/lib/honksec/gooselane/lanflow.db"
)
# Ephemeral/high UDP ports (responses, discovery) are not stable behaviour.
LANFLOW_MAX_TRACKED_UDP_PORT = 32767
# GooseLane labelled port for pairs whose direction is unknown (see gooselane.py).
LANFLOW_PORT_UNKNOWN_DIRECTION = -2


def collect_lanflow_pairs(
    obs_by_ip: dict[str, LiveHostObs],
    directory: dict[str, dict[str, Any]],
    since_ms: int,
) -> dict[str, int]:
    """
    Merge GooseLane LAN pairs seen since `since_ms` into obs_by_ip.
    Initiator -> responder IP becomes a LAN peer of the initiator. Responders
    that are LAN devices are registered as observed hosts too, so devices that
    only ever receive connections from the monitored server (e.g. IoT devices polled by
    a home automation hub) still get a BirdBrain profile. Returns counters.
    """
    stats = {"pairs": 0, "initiators": 0, "responders_added": 0}
    if not os.path.exists(LANFLOW_DB_PATH):
        return stats
    try:
        conn = sqlite3.connect(f"file:{LANFLOW_DB_PATH}?mode=ro", uri=True, timeout=10)
    except Exception as exc:
        log(f"GooseLane DB open skipped: {exc}")
        return stats
    try:
        rows = conn.execute(
            "SELECT src_ip, dst_ip, proto, dst_port, unreplied_samples, samples "
            "FROM lan_pairs WHERE last_seen_ms >= ?",
            (since_ms,),
        ).fetchall()
    except sqlite3.OperationalError as exc:
        log(f"GooseLane DB read skipped: {exc}")
        conn.close()
        return stats
    conn.close()

    initiators: set[str] = set()
    for src_ip, dst_ip, proto, dst_port, unreplied, samples in rows:
        src_ip = str(src_ip or "").strip()
        dst_ip = str(dst_ip or "").strip()
        if not is_private_ipv4(src_ip) or not is_private_ipv4(dst_ip) or src_ip == dst_ip:
            continue
        if int(dst_port or 0) == LANFLOW_PORT_UNKNOWN_DIRECTION:
            # GooseLane reply handling: dst_port -2 marks a pair whose
            # direction could not be established; its src/dst order is only a
            # canonical ordering, so it must not teach either side a peer.
            stats["unknown_direction_skipped"] = stats.get("unknown_direction_skipped", 0) + 1
            continue
        stats["pairs"] += 1
        obs = obs_by_ip.get(src_ip)
        if obs is None:
            obs = LiveHostObs(src_ip, directory.get(src_ip))
            obs_by_ip[src_ip] = obs
        initiators.add(src_ip)
        obs.lan_peers.add(dst_ip)
        # Peers only: destination ports are deliberately NOT merged. BirdBrain's
        # Phase 1 rule records sensitive admin ports during learning as drift and
        # can raise its own anomaly; GooseLane is the single owner of LAN-pair
        # and sensitive admin-port alerts, so feeding ports here would duplicate.
        if dst_ip not in obs_by_ip:
            obs_by_ip[dst_ip] = LiveHostObs(dst_ip, directory.get(dst_ip))
            stats["responders_added"] += 1
    stats["initiators"] = len(initiators)
    return stats


def collect_pihole_domains(
    obs_by_ip: dict[str, LiveHostObs],
    directory: dict[str, dict[str, Any]],
    since_epoch: int,
) -> dict[str, int]:
    """
    Passively aggregate per-client queried domains and active hours from both
    local Pi-hole and Server primary Pi-hole FTL databases (?mode=ro).
    Aggregates inside SQLite to keep transfer tiny and handle busy DBs cleanly.
    """
    stats = {"local_groups": 0, "server_groups": 0}
    # Aggregate by (client, domain, hour_bucket) with COUNT(*) in SQLite
    sql = (
        f"PRAGMA busy_timeout=5000; "
        f"SELECT client, domain, CAST(timestamp / 3600 AS INTEGER) * 3600, COUNT(*) "
        f"FROM queries "
        f"WHERE timestamp >= {int(since_epoch)} "
        f"GROUP BY client, domain, CAST(timestamp / 3600 AS INTEGER);"
    )

    def ingest_stdout(stdout: str, key: str) -> None:
        for line in stdout.splitlines():
            parts = line.split("\t")
            if len(parts) < 4:
                continue
            client_ip = parts[0].strip()
            if not is_private_ipv4(client_ip):
                continue
            base = extract_base_domain(parts[1])
            try:
                hour_epoch = int(parts[2].strip())
                cnt = int(parts[3].strip())
            except ValueError:
                continue
            stats[key] += 1
            obs = obs_by_ip.get(client_ip)
            if obs is None:
                obs = LiveHostObs(client_ip, directory.get(client_ip))
                obs_by_ip[client_ip] = obs
            if base:
                obs.domains.add(base)
                obs.domain_counts[base] = obs.domain_counts.get(base, 0) + cnt
            obs.events_24h += cnt
            dt = datetime.datetime.fromtimestamp(hour_epoch, tz=LOCAL_TZ)
            obs.hour_mask |= 1 << dt.hour

    # 1. Local host secondary Pi-hole (read-only via sudo -n sqlite3)
    if os.path.exists(LOCAL_PIHOLE_DB):
        try:
            proc = subprocess.run(
                ["sudo", "-n", "sqlite3", "-separator", "\t", f"file:{LOCAL_PIHOLE_DB}?mode=ro", sql],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=25, check=False,
            )
            if proc.returncode == 0:
                ingest_stdout(proc.stdout, "local_groups")
            else:
                log(f"Local Pi-hole read returned rc={proc.returncode} (skipped cleanly)")
        except Exception as exc:
            log(f"Local Pi-hole read skipped: {exc}")

    # 2. Server primary Pi-hole (read-only via SSH + sqlite3 ?mode=ro)
    if SERVER_HOST and SERVER_PIHOLE_DB:
        try:
            remote_cmd = f'sqlite3 -separator "\t" "file:{SERVER_PIHOLE_DB}?mode=ro" "{sql}"'
            proc = subprocess.run(
                ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", SERVER_HOST, remote_cmd],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=35, check=False,
            )
            if proc.returncode == 0:
                ingest_stdout(proc.stdout, "server_groups")
            else:
                log(f"Server Pi-hole read returned rc={proc.returncode} (skipped cleanly)")
        except Exception as exc:
            log(f"Server Pi-hole read skipped: {exc}")

    return stats


def score_hosts_via_rattle(tsv_rows: list[str]) -> dict[str, dict[str, Any]]:
    """
    Batch-score all profiled hosts through Server's formally verified #![total]
    Rattle binary (/usr/local/bin/birdbrain-audit --summary) in a single SSH call.
    """
    if not tsv_rows:
        return {}
    payload = "\n".join(tsv_rows) + "\n"
    proc = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", SERVER_HOST, f"{RATTLE_BIN} --summary"],
        input=payload,
        capture_output=True,
        text=True,
        timeout=45,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"birdbrain-audit failed (rc={proc.returncode}): {proc.stderr.strip()}")
    results: dict[str, dict[str, Any]] = {}
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        obj = json.loads(line)
        results[obj["host_id"]] = obj
    if proc.stderr.strip():
        log(f"Rattle core: {proc.stderr.strip().splitlines()[-1]}")
    return results


def http_post_json(url: str, body: dict[str, Any], timeout: int = 15) -> dict[str, Any]:
    """POST a JSON payload to GooseWatch /api/ingest."""
    data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def upsert_drift_candidate(
    conn: sqlite3.Connection,
    host_ip: str,
    host_name: str,
    drift_type: str,
    drift_value: str,
    detail: str,
    now_ms: int,
) -> None:
    """
    Record a novel behavioral drift candidate for a frozen host.
    If the candidate already exists and is still pending, increment hit_count
    and refresh last_seen_ms. Dismissed or approved rows are never overwritten.
    """
    row = conn.execute(
        "SELECT id, status FROM birdbrain_drift_candidates WHERE host_ip=? AND drift_type=? AND drift_value=?",
        (host_ip, drift_type, drift_value),
    ).fetchone()
    if row is None:
        conn.execute(
            """
            INSERT INTO birdbrain_drift_candidates
              (host_ip, host_name, drift_type, drift_value, detail, first_seen_ms, last_seen_ms, hit_count, status, resolved_ms, note)
            VALUES (?, ?, ?, ?, ?, ?, ?, 1, 'pending', 0, '')
            """,
            (host_ip, host_name, drift_type, drift_value, detail, now_ms, now_ms),
        )
    elif row[1] == "pending":
        conn.execute(
            """
            UPDATE birdbrain_drift_candidates
            SET host_name=?, detail=?, last_seen_ms=?, hit_count=hit_count+1
            WHERE id=?
            """,
            (host_name, detail, now_ms, row[0]),
        )


def parse_json_list(raw: str | None) -> list[Any]:
    """Safely decode a JSON list column, defaulting to []."""
    if not raw:
        return []
    try:
        val = json.loads(raw)
        return val if isinstance(val, list) else []
    except Exception:
        return []



GREENBONE_SNAPSHOT_PATH = Path(
    os.environ.get("BIRDBRAIN_GREENBONE_SNAPSHOT", "/var/lib/honksec/greenbone/latest-vulns.json")
)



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


def load_greenbone_running_flag(db_path: Path) -> bool:
    """Read sync_state.greenbone_running from GooseWatch SQLite (strictly read-only)."""
    if not Path(db_path).exists():
        return False
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
        try:
            row = conn.execute(
                "SELECT value FROM sync_state WHERE key='greenbone_running'"
            ).fetchone()
            return bool(row and str(row[0]).strip().lower() in ("1", "true", "yes"))
        finally:
            conn.close()
    except Exception:
        return False


def load_greenbone_snapshot_summary() -> dict[str, Any]:
    """
    Read compact metadata from the cached read-only Greenbone snapshot on disk.
    Never connects to or starts Greenbone containers.
    """
    if not GREENBONE_SNAPSHOT_PATH.is_file():
        return {"available": False}
    try:
        data = json.loads(GREENBONE_SNAPSHOT_PATH.read_text(encoding="utf-8"))
        totals = data.get("totals") or {}
        hosts = data.get("hosts") or {}
        vuln_hosts = {
            ip: {
                "high": int(h.get("high_count") or 0),
                "medium": int(h.get("medium_count") or 0),
                "max_cvss": float(h.get("max_cvss") or 0.0),
                "open_ports": len(h.get("open_ports") or []),
            }
            for ip, h in hosts.items()
            if isinstance(h, dict) and (int(h.get("high_count") or 0) > 0 or int(h.get("medium_count") or 0) > 0)
        }
        return {
            "available": True,
            "scan_date": data.get("scan_date", ""),
            "hosts_scanned": int(data.get("hosts_scanned") or len(hosts)),
            "high": int(totals.get("high") or 0) + int(totals.get("critical") or 0),
            "medium": int(totals.get("medium") or 0),
            "vuln_hosts_count": len(vuln_hosts),
        }
    except Exception:
        return {"available": False}



OUTBOUND_INTEL_PATH = os.environ.get("GOOSEINTEL_OUTBOUND_PATH", "/var/lib/honksec/data/gooseintel/outbound_intel.json")


def load_passive_outbound_intel(path: str | None = None) -> dict[str, Any]:
    """Read passive outbound intel written by GooseIntel (zero external probes)."""
    target = path or OUTBOUND_INTEL_PATH
    try:
        with open(target, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict) and isinstance(data.get("by_client"), dict):
            return data["by_client"]
    except Exception:
        pass
    return {}


# Repeat grouping for BirdBrain alerts.
# An alert is posted when it is new for that host, when its severity rises, when its reasons or sensitive
# admin ports change (a NEW port or behaviour always alerts), or when the
# reminder interval has passed. Unchanged repeats are counted, not re-posted.
REPEAT_REMINDER_SEC = int(os.environ.get("BIRDBRAIN_REPEAT_REMINDER_SEC", str(24 * 3600)))


def ensure_repeat_table(conn: sqlite3.Connection) -> None:
    """Create the small per-host last-alert table if it does not exist."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS birdbrain_alert_repeats (
          host_ip TEXT PRIMARY KEY,
          signature TEXT NOT NULL,
          risk_code INTEGER NOT NULL,
          first_alert_ms INTEGER NOT NULL,
          last_alert_ms INTEGER NOT NULL,
          last_seen_ms INTEGER NOT NULL,
          suppressed_count INTEGER NOT NULL DEFAULT 0
        )
        """
    )


def alert_signature(cls: str, reasons: list, sensitive_ports) -> str:
    """Stable signature of what an alert is about (classification, reasons, admin ports)."""
    return json.dumps([cls, sorted(str(r) for r in reasons), sorted(int(x) for x in sensitive_ports)])


def should_emit_alert(
    conn: sqlite3.Connection, host_ip: str, signature: str, risk_code: int, now_ms: int
) -> tuple[bool, int]:
    """
    Decide whether to post this alert. Returns (emit, repeats_since_last_post).
    Emits on: first alert for the host, changed signature, higher severity, or
    REPEAT_REMINDER_SEC elapsed since the last post. Otherwise records a repeat.
    """
    row = conn.execute(
        "SELECT signature, risk_code, last_alert_ms, suppressed_count FROM birdbrain_alert_repeats WHERE host_ip=?",
        (host_ip,),
    ).fetchone()
    if row is None:
        conn.execute(
            "INSERT INTO birdbrain_alert_repeats (host_ip, signature, risk_code, first_alert_ms, last_alert_ms, last_seen_ms, suppressed_count) VALUES (?,?,?,?,?,?,0)",
            (host_ip, signature, risk_code, now_ms, now_ms, now_ms),
        )
        return True, 0
    prev_sig, prev_risk, last_alert_ms, suppressed = row[0], int(row[1]), int(row[2]), int(row[3])
    emit = (
        signature != prev_sig
        or risk_code > prev_risk
        or (now_ms - last_alert_ms) >= REPEAT_REMINDER_SEC * 1000
    )
    if emit:
        conn.execute(
            "UPDATE birdbrain_alert_repeats SET signature=?, risk_code=?, first_alert_ms=?, last_alert_ms=?, last_seen_ms=?, suppressed_count=0 WHERE host_ip=?",
            (signature, risk_code, now_ms, now_ms, now_ms, host_ip),
        )
        return True, suppressed
    conn.execute(
        "UPDATE birdbrain_alert_repeats SET last_seen_ms=?, suppressed_count=suppressed_count+1 WHERE host_ip=?",
        (now_ms, host_ip),
    )
    return False, suppressed + 1



# Optional local birdbrain-audit binary for offline tests or single-host
# installs. When set and present, the admin-probe decision runs it directly
# instead of over SSH. Empty (default) keeps the SSH call to the Rattle host.
LOCAL_RATTLE_BIN = os.environ.get("BIRDBRAIN_LOCAL_RATTLE_BIN", "").strip()


def _rattle_cmd(flag: str) -> list[str]:
    """Command that runs birdbrain-audit with one flag, locally or over SSH."""
    if LOCAL_RATTLE_BIN and os.path.exists(LOCAL_RATTLE_BIN):
        return [LOCAL_RATTLE_BIN, flag]
    return ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", SERVER_HOST, f"{RATTLE_BIN} {flag}"]


# ---------------------------------------------------------------------------
# Familiar-device admin-port probe alerts
# ---------------------------------------------------------------------------
# Gap: GooseLane raises GOOSELANE_SENSITIVE_ADMIN_ATTEMPT only for restricted
# devices, and GooseEye raises GOOSEEYE_UNKNOWN_DEVICE_ADMIN_PROBE only for
# unknown devices. A known, familiar device on the main LAN (for example an
# operator's own laptop after it was compromised) that suddenly tries several
# admin ports therefore alerts nobody.
#
# Rule: alert (HIGH, alert-only) when a device whose BirdBrain profile is FROZEN
# and that is familiar (known, not IoT/guest/work/camera/unknown) reaches or
# tries ADMIN_PROBE_MIN_PORTS (3) or more distinct admin ports that it never
# used while its profile was learning, across LAN (RFC 1918) targets, within
# ADMIN_PROBE_WINDOW_MS. One or two new admin ports never trigger this rule.
# The decision itself is made by the verified Rattle core
# (birdbrain-audit --admin-probe, is_admin_probe_alert); Python only prepares
# the inputs and records history.
#
# Learned admin ports: BirdBrain keeps its own table birdbrain_admin_ports,
# filled from GooseLane's stored lan_pairs (read-only). While a profile is
# learning, every admin port the device uses is recorded as learned. Once the
# profile is frozen the learned set is locked. Ports are never merged into
# baseline_dst_ports_json or sensitive_ports_seen, so existing BirdBrain
# scoring and GooseLane ownership of LAN-pair alerts are unchanged.
#
# History before go-live: lan_pairs keeps 30 days, and BirdBrain learning takes
# 7 observed days, so on the first run every admin port recorded in lan_pairs
# before a profile froze can be seeded. A profile that froze before BirdBrain
# started recording is only judged when lan_pairs still reaches back to its
# freeze; otherwise it stays silent and is re-learned (history_ready = 0).
#
# No new remote login, controller call or cron job: this runs inside BirdBrain's
# existing pass and reads local SQLite files only.

ADMIN_PROBE_MIN_PORTS = 3
ADMIN_PROBE_WINDOW_MS = int(os.environ.get("BIRDBRAIN_ADMIN_PROBE_WINDOW_SEC", "3600")) * 1000
# Ordinary service ports are never admin ports for this rule (listed for clarity;
# none of them is in SENSITIVE_ADMIN_PORTS).
ADMIN_PROBE_ORDINARY_PORTS = {80, 443, 8123, 32400}
ADMIN_PROBE_PORTS = frozenset(SENSITIVE_ADMIN_PORTS - ADMIN_PROBE_ORDINARY_PORTS)
# LAN pairs recorded before the reply-folding fix can be keyed by IP while the
# same device is otherwise keyed by MAC; such a device's history is ambiguous,
# so it is never judged (fail quiet).
ADMIN_PROBE_EVENT_CODE = "BIRDBRAIN_FAMILIAR_ADMIN_PROBE"


def ensure_admin_probe_schema(conn: sqlite3.Connection) -> None:
    """Create BirdBrain's admin-port history tables (idempotent)."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS birdbrain_admin_ports (
            profile_key   TEXT NOT NULL,
            port          INTEGER NOT NULL,
            learned       INTEGER NOT NULL DEFAULT 0,
            first_seen_ms INTEGER NOT NULL DEFAULT 0,
            last_seen_ms  INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (profile_key, port)
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS birdbrain_admin_state (
            profile_key       TEXT PRIMARY KEY,
            seen_learning     INTEGER NOT NULL DEFAULT 0,
            learning_since_ms INTEGER NOT NULL DEFAULT 0,
            history_ready     INTEGER NOT NULL DEFAULT 0,
            updated_ms        INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS birdbrain_admin_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
    )


def _admin_meta_get(conn: sqlite3.Connection, key: str) -> int:
    row = conn.execute("SELECT value FROM birdbrain_admin_meta WHERE key=?", (key,)).fetchone()
    try:
        return int(row[0]) if row else 0
    except (TypeError, ValueError):
        return 0


def _admin_meta_set(conn: sqlite3.Connection, key: str, value: int) -> None:
    conn.execute(
        "INSERT INTO birdbrain_admin_meta (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, str(int(value))),
    )


def read_lanflow_admin_pairs() -> tuple[list[tuple[str, str, str, str, int, int, int]], int]:
    """
    Read every TCP admin-port LAN pair GooseLane has stored (read-only).
    Returns (rows, coverage_start_ms). Each row is
    (src_key, src_ip, src_mac, dst_ip, dst_port, first_seen_ms, last_seen_ms).
    Direction-unknown rows (-2) and non-LAN destinations are skipped.
    coverage_start_ms is the oldest first_seen_ms still stored (0 if none).
    """
    if not os.path.exists(LANFLOW_DB_PATH):
        return [], 0
    try:
        conn = sqlite3.connect(f"file:{LANFLOW_DB_PATH}?mode=ro", uri=True, timeout=10)
    except Exception as exc:
        log(f"admin-probe: GooseLane DB open skipped: {exc}")
        return [], 0
    try:
        cover = conn.execute("SELECT MIN(first_seen_ms) FROM lan_pairs").fetchone()
        rows = conn.execute(
            "SELECT src_key, src_ip, src_mac, dst_ip, dst_port, first_seen_ms, last_seen_ms "
            "FROM lan_pairs WHERE proto='tcp'"
        ).fetchall()
    except sqlite3.OperationalError as exc:
        log(f"admin-probe: GooseLane DB read skipped: {exc}")
        return [], 0
    finally:
        conn.close()
    out = []
    for src_key, src_ip, src_mac, dst_ip, port, first_ms, last_ms in rows:
        src_ip = str(src_ip or "").strip()
        dst_ip = str(dst_ip or "").strip()
        port = int(port or 0)
        if port not in ADMIN_PROBE_PORTS:
            continue
        if not is_rfc1918_lan_ipv4(src_ip) or not is_rfc1918_lan_ipv4(dst_ip) or src_ip == dst_ip:
            continue
        out.append((str(src_key or ""), src_ip, str(src_mac or "").strip().lower(), dst_ip, port,
                    int(first_ms or 0), int(last_ms or 0)))
    return out, int((cover[0] if cover else 0) or 0)


def _admin_profile_key(src_key: str, src_ip: str, src_mac: str, ip_to_mac: dict[str, str]) -> str:
    """BirdBrain profile_key (canonical MAC, IP fallback) for a lan_pairs initiator."""
    mac = (src_mac or (src_key if ":" in src_key else "") or ip_to_mac.get(src_ip, "")).strip().lower()
    return mac if mac else src_ip


# Where to find gooselane.py for its is_restricted() classifier. Installs that
# keep every sensor in one directory (flat layout) find it next to birdbrain.py;
# the repository layout keeps each plugin in its own folder, so the sibling
# gooselane/sensor directory is tried as well. Override with
# BIRDBRAIN_GOOSELANE_DIR when GooseLane lives somewhere else.
GOOSELANE_DIR = os.environ.get("BIRDBRAIN_GOOSELANE_DIR", "").strip()


def _load_gooselane_restricted():
    """Return gooselane.is_restricted, importing gooselane.py from a known location.

    Raises ImportError/AttributeError when GooseLane cannot be loaded; the
    caller then treats no device as familiar (fail quiet).
    """
    import importlib.util

    try:
        import gooselane  # flat install: same directory or already on sys.path
        return gooselane.is_restricted
    except ImportError:
        pass
    here = Path(__file__).resolve().parent
    candidates = []
    if GOOSELANE_DIR:
        candidates.append(Path(GOOSELANE_DIR))
    candidates += [here, here.parent.parent / "gooselane" / "sensor"]
    for d in candidates:
        f = d / "gooselane.py"
        if f.is_file():
            spec = importlib.util.spec_from_file_location("gooselane", f)
            mod = importlib.util.module_from_spec(spec)
            sys.modules.setdefault("gooselane", mod)
            spec.loader.exec_module(mod)
            return mod.is_restricted
    raise ImportError("gooselane.py not found")


def _familiar_checker(conn: sqlite3.Connection, ip_to_mac: dict[str, str]):
    """
    Build a predicate familiar(ip) that mirrors GooseLane's restricted/unknown
    classification, so restricted and unknown devices stay with GooseLane and
    GooseEye. Fail quiet: if GooseLane's helper cannot be imported, nothing is
    familiar.
    """
    try:
        restricted = _load_gooselane_restricted()
    except Exception as exc:
        log(f"admin-probe: GooseLane classifier unavailable ({type(exc).__name__}); admin-probe rule stays quiet")
        return lambda ip: False
    meta: dict[str, dict[str, Any]] = {}
    known_ips: set[str] = set()
    try:
        for r in conn.execute("SELECT mac, ip, name, hostname, network_name FROM clients"):
            mac = str(r[0] or "").strip().lower()
            if mac:
                meta[mac] = {"name": r[2], "hostname": r[3], "network_name": r[4]}
            if r[1]:
                known_ips.add(str(r[1]).strip())
    except sqlite3.OperationalError:
        pass

    def familiar(ip: str) -> bool:
        mac = ip_to_mac.get(ip, "").strip().lower()
        try:
            return not restricted(ip, mac, meta, ip in known_ips)
        except Exception:
            return False

    return familiar


def _already_alerted_ports(conn: sqlite3.Connection, since_ms: int) -> dict[str, set[int]]:
    """
    Admin ports per source IP that GooseLane or GooseEye already alerted on
    since since_ms (their events are stored in the shared events table).
    """
    out: dict[str, set[int]] = collections.defaultdict(set)
    try:
        for src, port in conn.execute(
            "SELECT src_ip, dst_port FROM events WHERE ts_ms >= ? AND event_code IN "
            "('GOOSELANE_SENSITIVE_ADMIN_ATTEMPT', 'GOOSEEYE_UNKNOWN_DEVICE_ADMIN_PROBE', "
            "'GOOSEEYE_EAST_WEST_ADMIN_ACCESS')",
            (since_ms,),
        ):
            out[str(src or "").strip()].add(int(port or 0))
    except sqlite3.OperationalError:
        pass
    return out


def decide_admin_probe_via_rattle(rows: list[str]) -> dict[str, bool] | None:
    """
    Ask the verified birdbrain-audit (--admin-probe) for the gate decision.
    Returns None (no alerts, fail quiet) if the binary is unreachable or does
    not support the --admin-probe mode yet (older binary installed).
    """
    if not rows:
        return {}
    try:
        proc = subprocess.run(
            _rattle_cmd("--admin-probe"),
            input="\n".join(rows) + "\n",
            capture_output=True,
            text=True,
            timeout=45,
        )
    except Exception as exc:
        log(f"admin-probe decision skipped: {type(exc).__name__}")
        return None
    if proc.returncode != 0:
        log(f"admin-probe decision skipped: birdbrain-audit rc={proc.returncode}")
        return None
    out: dict[str, bool] = {}
    try:
        for line in proc.stdout.splitlines():
            if line.strip():
                obj = json.loads(line)
                out[str(obj["host_id"])] = bool(obj["admin_probe_alert"])
    except (ValueError, KeyError, TypeError):
        log("admin-probe decision skipped: malformed birdbrain-audit output")
        return None
    if any(r.split("\t", 1)[0] not in out for r in rows):
        log("admin-probe decision skipped: partial birdbrain-audit output")
        return None
    return out


def evaluate_admin_probes(
    conn: sqlite3.Connection,
    ip_to_mac: dict[str, str],
    now_ms: int,
    already_alerted_hosts: set[str],
) -> tuple[list[dict[str, Any]], int]:
    """
    Update learned admin-port history and return (alert events, repeats grouped).
    Must run inside BirdBrain's pass, after profiles were updated, and never
    during the Greenbone window (run_once returns earlier in that window).
    Writes only BirdBrain's own birdbrain_admin_* tables.
    """
    ensure_admin_probe_schema(conn)
    ensure_repeat_table(conn)
    pairs, cover_now = read_lanflow_admin_pairs()

    # Coverage: earliest lan_pairs record ever observed by this rule. Kept in
    # meta so later pruning of lan_pairs cannot make coverage look shorter.
    cover = _admin_meta_get(conn, "coverage_start_ms")
    if cover_now and (cover == 0 or cover_now < cover):
        cover = cover_now
        _admin_meta_set(conn, "coverage_start_ms", cover)
    tracking_start = _admin_meta_get(conn, "tracking_start_ms")
    if tracking_start == 0:
        tracking_start = now_ms
        _admin_meta_set(conn, "tracking_start_ms", now_ms)

    profiles = {
        r["profile_key"]: dict(r)
        for r in conn.execute(
            "SELECT profile_key, host_ip, host_name, vlan_or_role, baseline_frozen, frozen_at_ms "
            "FROM birdbrain_profiles"
        )
    }
    states = {r[0]: dict(zip(("profile_key", "seen_learning", "learning_since_ms", "history_ready"), r))
              for r in conn.execute(
                  "SELECT profile_key, seen_learning, learning_since_ms, history_ready FROM birdbrain_admin_state")}

    # Group stored admin pairs by BirdBrain profile, and detect devices that
    # also appear under an IP key (pre reply-fold data) -> ambiguous history.
    by_profile: dict[str, list[tuple[str, str, int, int, int]]] = collections.defaultdict(list)
    ip_keyed: set[str] = set()
    mac_keyed_ips: dict[str, str] = {}
    for src_key, src_ip, src_mac, dst_ip, port, first_ms, last_ms in pairs:
        if first_ms and first_ms > now_ms:
            continue  # not yet observed at this pass (only possible with a replayed clock)
        pkey = _admin_profile_key(src_key, src_ip, src_mac, ip_to_mac)
        by_profile[pkey].append((src_ip, dst_ip, port, first_ms, last_ms))
        if ":" in pkey:
            mac_keyed_ips[src_ip] = pkey
    for src_key, src_ip, src_mac, dst_ip, port, first_ms, last_ms in pairs:
        if first_ms and first_ms > now_ms:
            continue
        if ":" not in _admin_profile_key(src_key, src_ip, src_mac, ip_to_mac) and src_ip in mac_keyed_ips:
            ip_keyed.add(mac_keyed_ips[src_ip])

    familiar = _familiar_checker(conn, ip_to_mac)
    candidates: dict[str, dict[str, Any]] = {}
    tsv: list[str] = []
    window_start = now_ms - ADMIN_PROBE_WINDOW_MS

    for pkey, prof in profiles.items():
        frozen = int(prof["baseline_frozen"] or 0) == 1
        frozen_at = int(prof["frozen_at_ms"] or 0)
        st = states.get(pkey) or {"seen_learning": 0, "learning_since_ms": 0, "history_ready": 0}
        seen_learning = int(st["seen_learning"] or 0)
        learning_since = int(st["learning_since_ms"] or 0)
        ready = int(st["history_ready"] or 0)
        rows = by_profile.get(pkey, [])

        if not frozen:
            # Learning: everything observed so far (including lan_pairs stored
            # before go-live) is normal for this device.
            seen_learning = 1
            learning_since = learning_since or now_ms
            for _s, _d, port, first_ms, last_ms in rows:
                _record_admin_port(conn, pkey, port, 1, first_ms, last_ms)
            ready = 0
        else:
            if not seen_learning and ready == 0:
                # Profile froze before this rule ever saw it learning: seed from
                # lan_pairs only if they still reach back to the freeze moment.
                if frozen_at and cover and cover <= frozen_at:
                    for _s, _d, port, first_ms, last_ms in rows:
                        if first_ms and first_ms <= frozen_at:
                            _record_admin_port(conn, pkey, port, 1, first_ms, last_ms)
                    ready = 1
            elif seen_learning and ready == 0:
                # Froze since the previous run: lock what was learned, plus any
                # admin port whose lan_pairs record began before the freeze.
                for _s, _d, port, first_ms, last_ms in rows:
                    if frozen_at and first_ms and first_ms <= frozen_at:
                        _record_admin_port(conn, pkey, port, 1, first_ms, last_ms)
                ready = 1
            if ready and rows:
                for _s, _d, port, first_ms, last_ms in rows:
                    _record_admin_port(conn, pkey, port, 0, first_ms, last_ms)

        conn.execute(
            "INSERT INTO birdbrain_admin_state (profile_key, seen_learning, learning_since_ms, history_ready, updated_ms) "
            "VALUES (?, ?, ?, ?, ?) ON CONFLICT(profile_key) DO UPDATE SET seen_learning=excluded.seen_learning, "
            "learning_since_ms=excluded.learning_since_ms, history_ready=excluded.history_ready, updated_ms=excluded.updated_ms",
            (pkey, seen_learning, learning_since, ready, now_ms),
        )

        if not frozen or not ready or not rows or pkey in ip_keyed:
            continue
        learned = {int(r[0]) for r in conn.execute(
            "SELECT port FROM birdbrain_admin_ports WHERE profile_key=? AND learned=1", (pkey,))}
        recent: dict[int, set[str]] = collections.defaultdict(set)
        src_ips: set[str] = set()
        for src_ip, dst_ip, port, _f, last_ms in rows:
            src_ips.add(src_ip)
            if last_ms >= window_start and port not in learned:
                recent[port].add(dst_ip)
        if not recent:
            continue
        host_ip = str(prof["host_ip"] or "")
        is_familiar = all(familiar(ip) for ip in (src_ips | {host_ip}))
        candidates[pkey] = {
            "prof": prof, "host_ip": host_ip, "recent": recent, "learned": learned,
            "familiar": is_familiar, "src_ips": src_ips,
        }

    if not candidates:
        return [], 0

    prior = _already_alerted_ports(conn, window_start)
    for pkey, c in candidates.items():
        alerted_ports: set[int] = set()
        for ip in c["src_ips"] | {c["host_ip"]}:
            alerted_ports |= prior.get(ip, set())
        c["already"] = bool(set(c["recent"]) & alerted_ports) or c["host_ip"] in already_alerted_hosts
        tsv.append("\t".join([
            pkey, "1", "1" if c["familiar"] else "0", "1", "1" if c["already"] else "0", str(len(c["recent"])),
        ]))

    decisions = decide_admin_probe_via_rattle(tsv)
    if decisions is None:
        return [], 0

    events: list[dict[str, Any]] = []
    grouped = 0
    for pkey, c in candidates.items():
        if not decisions.get(pkey):
            continue
        host_ip = c["host_ip"]
        ports = sorted(c["recent"])
        targets = sorted({d for ds in c["recent"].values() for d in ds})
        label = c["prof"]["host_name"] or host_ip
        # Repeat grouping, under a separate key so this rule and the
        # host's behavioral-drift alert never overwrite each other's state.
        sig = alert_signature(ADMIN_PROBE_EVENT_CODE, [], ports)
        emit, repeats = should_emit_alert(conn, f"adminprobe:{host_ip}", sig, 3, now_ms)
        if not emit:
            grouped += 1
            continue
        port_txt = ", ".join(f"{p} ({', '.join(sorted(c['recent'][p]))})" for p in ports)
        events.append({
            "event_id": f"birdbrain:{host_ip}:{ADMIN_PROBE_EVENT_CODE}:{now_ms // 1800000}",
            "ts_ms": now_ms,
            "kind": "behavioral_drift",
            "source_api": "birdbrain",
            "event_code": ADMIN_PROBE_EVENT_CODE,
            "severity": "HIGH",
            "risk_label": "HIGH",
            "risk_code": 3,
            "actionable": 1,
            "src_ip": host_ip,
            "src_name": c["prof"]["host_name"] or "",
            "src_network": c["prof"]["vlan_or_role"] or "",
            "dst_ip": targets[0] if len(targets) == 1 else "",
            "dst_port": ports[0],
            "protocol": "TCP",
            "title": f"BirdBrain: familiar device {label} tried {len(ports)} admin ports it never used",
            "message": (
                f"Known device {label} ({host_ip}) reached or tried {len(ports)} admin ports it never used after its BirdBrain profile froze, within the last "
                f"{ADMIN_PROBE_WINDOW_MS // 60000} minutes: {port_txt}. Learned admin ports: "
                f"{', '.join(str(p) for p in sorted(c['learned'])) or 'none'}. This can mean the device is "
                f"compromised and probing the local network. Alert-only."
                + (f" ({repeats} earlier repeats grouped)" if repeats else "")
            ),
            "raw_json": json.dumps({
                "host_ip": host_ip, "new_admin_ports": ports, "targets": targets,
                "learned_admin_ports": sorted(c["learned"]), "window_minutes": ADMIN_PROBE_WINDOW_MS // 60000,
                "threshold": ADMIN_PROBE_MIN_PORTS, "engine": "birdbrain-audit --admin-probe",
            }, ensure_ascii=False),
        })
    return events, grouped


def _record_admin_port(
    conn: sqlite3.Connection, pkey: str, port: int, learned: int, first_ms: int, last_ms: int
) -> None:
    """Upsert one admin port for a profile; learned=1 is sticky, never downgraded."""
    conn.execute(
        """
        INSERT INTO birdbrain_admin_ports (profile_key, port, learned, first_seen_ms, last_seen_ms)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(profile_key, port) DO UPDATE SET
            learned = MAX(birdbrain_admin_ports.learned, excluded.learned),
            first_seen_ms = MIN(birdbrain_admin_ports.first_seen_ms, excluded.first_seen_ms),
            last_seen_ms = MAX(birdbrain_admin_ports.last_seen_ms, excluded.last_seen_ms)
        """,
        (pkey, int(port), int(learned), int(first_ms or 0), int(last_ms or 0)),
    )

def run_once() -> int:
    """Execute one full passive BirdBrain fingerprinting & drift-scoring pass."""
    t0 = time.monotonic()
    now_sec = int(time.time())
    now_ms = now_sec * 1000
    since_sec = now_sec - (WINDOW_HOURS * 3600)
    since_ms = since_sec * 1000
    now_dt = datetime.datetime.now(LOCAL_TZ)
    today_et = now_dt.strftime("%Y-%m-%d")

    # 0. Respect Greenbone's weekly LAN scan window so vulnerability scans never
    #    pollute host baselines or trigger false Drift Candidates.
    gb_running = load_greenbone_running_flag(GOOSEWATCH_DB_PATH)
    gb_snap = load_greenbone_snapshot_summary()
    if is_greenbone_window(now_dt, gb_running):
        dur_ms = int((time.monotonic() - t0) * 1000)
        conn_ro = sqlite3.connect(f"file:{GOOSEWATCH_DB_PATH}?mode=ro", uri=True, timeout=10)
        try:
            tot_p = conn_ro.execute("SELECT COUNT(*) FROM birdbrain_profiles").fetchone()[0]
            frz_p = conn_ro.execute("SELECT COUNT(*) FROM birdbrain_profiles WHERE baseline_frozen=1").fetchone()[0]
            lrn_p = conn_ro.execute("SELECT COUNT(*) FROM birdbrain_profiles WHERE baseline_frozen=0").fetchone()[0]
            pdr_p = conn_ro.execute("SELECT COUNT(*) FROM birdbrain_drift_candidates WHERE status='pending'").fetchone()[0]
        except Exception:
            tot_p = frz_p = lrn_p = pdr_p = 0
        finally:
            conn_ro.close()
        http_post_json(
            GOOSEWATCH_INGEST_URL,
            {
                "tool_id": "birdbrain",
                "display_name": "BirdBrain",
                "version": VERSION,
                "events": [],
                "meta": {
                    "hosts_profiled": tot_p,
                    "frozen_profiles": frz_p,
                    "learning_profiles": lrn_p,
                    "pending_drift": pdr_p,
                    "greenbone_window_paused": True,
                    "greenbone_snapshot": gb_snap,
                    "outbound_intel_hosts": len(load_passive_outbound_intel()),
                    "duration_ms": dur_ms,
                },
            },
        )
        log(f"BirdBrain paused during Greenbone scan window (gb_running={gb_running}); baselines protected.")
        return 0

    # 1. Load friendly client directory & collect passive 24h observations
    directory = load_client_directory(GOOSEWATCH_DB_PATH)
    obs_by_ip: dict[str, LiveHostObs] = {}

    gw_rows = collect_goosewatch_events(obs_by_ip, directory, since_ms)
    pihole_stats = collect_pihole_domains(obs_by_ip, directory, since_sec)
    lanflow_stats = collect_lanflow_pairs(obs_by_ip, directory, since_ms)

    # 2. Open GooseWatch DB for BirdBrain profile & drift persistence
    conn = sqlite3.connect(GOOSEWATCH_DB_PATH, timeout=20)
    conn.row_factory = sqlite3.Row
    try:
        ensure_birdbrain_schema(conn)

        seeded_passive = seed_passive_greenbone_clients(conn, obs_by_ip, directory)
        if seeded_passive:
            log(f"Seeded {len(seeded_passive)} passive Greenbone-monitored client(s): {', '.join(seeded_passive)}")

        ip_to_mac, mac_meta = build_ip_to_mac_map(conn)
        obs_by_key: dict[str, LiveHostObs] = {}
        for ip, obs in obs_by_ip.items():
            mac = obs.host_mac or ip_to_mac.get(ip, "")
            pkey = mac if mac else ip
            existing_obs = obs_by_key.get(pkey)
            if existing_obs is None:
                obs.host_mac = mac
                obs.observed_ips.add(ip)
                if mac and mac in mac_meta:
                    m = mac_meta[mac]
                    if m.get("ip"):
                        obs.host_ip = str(m["ip"]).strip()
                    if m.get("name") or m.get("hostname"):
                        obs.host_name = str(m.get("name") or m.get("hostname"))
                    if m.get("network_name"):
                        obs.vlan_or_role = str(m["network_name"])
                obs_by_key[pkey] = obs
            else:
                existing_obs.observed_ips.add(ip)
                existing_obs.lan_peers |= obs.lan_peers
                existing_obs.dst_ports |= obs.dst_ports
                existing_obs.ext_asns |= obs.ext_asns
                existing_obs.domains |= obs.domains
                for d, c in obs.domain_counts.items():
                    existing_obs.domain_counts[d] = existing_obs.domain_counts.get(d, 0) + c
                existing_obs.hour_mask |= obs.hour_mask
                existing_obs.events_24h += obs.events_24h
                existing_obs.sensitive_ports_seen |= obs.sensitive_ports_seen

        existing_rows = {
            r["profile_key"]: dict(r)
            for r in conn.execute("SELECT * FROM birdbrain_profiles").fetchall()
        }

        tsv_rows: list[str] = []
        pending_updates: dict[str, dict[str, Any]] = {}
        new_drift_records: list[tuple[str, str, str, str, str]] = []

        for profile_key in sorted(obs_by_key.keys()):
            obs = obs_by_key[profile_key]
            host_ip = obs.host_ip
            host_mac = obs.host_mac
            prev = existing_rows.get(profile_key)

            if prev is None:
                first_seen_ms = now_ms
                observed_days = [today_et]
                days_observed = 1
                baseline_frozen = 0
                frozen_at_ms = 0
                observed_ips = sorted(obs.observed_ips)
                base_peers = sorted(obs.lan_peers)[:MAX_PEERS]
                base_ports = sorted(obs.dst_ports)[:MAX_PORTS]
                base_asns = sorted(obs.ext_asns)[:MAX_ASNS]
                base_domains, dom_stats = rank_and_cap_domains(
                    {}, obs.domain_counts or {d: 1 for d in obs.domains}, now_ms
                )
                base_hour_mask = obs.hour_mask & 0xFFFFFF
                base_median = max(obs.events_24h, 0)
                relearn_reason = ""

                # Phase 1 fix (a): Sensitive admin-port probes ALWAYS count during learning
                unseen_peers = 0
                unseen_ports = 0
                unseen_asns = 0
                unseen_domains = 0
                off_hours = 0
                vol_ratio_x100 = 100
                diff_sens_learn = sorted(obs.sensitive_ports_seen)
                sensitive_probes = len(diff_sens_learn)
                for p in diff_sens_learn[:MAX_DRIFT_ITEMS_PER_TYPE]:
                    new_drift_records.append((
                        host_ip, obs.host_name or host_ip, "sensitive_port", str(p),
                        f"Sensitive admin port {p} probed during learning mode",
                    ))
            else:
                first_seen_ms = int(prev["first_seen_ms"] or now_ms)
                observed_days = sorted(set(parse_json_list(prev.get("observed_days_json"))) | {today_et})
                days_observed = len(observed_days)
                baseline_frozen = int(prev["baseline_frozen"] or 0)
                frozen_at_ms = int(prev["frozen_at_ms"] or 0)
                observed_ips = sorted(set(str(x) for x in parse_json_list(prev.get("observed_ips_json"))) | obs.observed_ips)
                relearn_reason = str(prev.get("relearn_reason") or "")

                base_peers_set = set(str(x) for x in parse_json_list(prev["baseline_lan_peers_json"]))
                base_ports_set = set(int(x) for x in parse_json_list(prev["baseline_dst_ports_json"]))
                base_asns_set = set(str(x) for x in parse_json_list(prev["baseline_ext_asns_json"]))
                base_domains_set = set(str(x) for x in parse_json_list(prev["baseline_domains_json"]))
                try:
                    prev_dom_stats = json.loads(prev.get("domain_stats_json") or "{}")
                    if not isinstance(prev_dom_stats, dict):
                        prev_dom_stats = {}
                except Exception:
                    prev_dom_stats = {}
                base_hour_mask = int(prev["baseline_hour_mask"] or 0) & 0xFFFFFF
                base_median = max(int(prev["baseline_median_events"] or 0), 0)

                if baseline_frozen == 0 and days_observed >= MIN_MATURITY_DAYS:
                    baseline_frozen = 1
                    frozen_at_ms = now_ms

                if baseline_frozen == 0:
                    diff_sens_learn = sorted(obs.sensitive_ports_seen - base_ports_set)
                    sensitive_probes = len(diff_sens_learn)
                    hname = obs.host_name or prev["host_name"] or host_ip
                    for p in diff_sens_learn[:MAX_DRIFT_ITEMS_PER_TYPE]:
                        new_drift_records.append((
                            host_ip, hname, "sensitive_port", str(p),
                            f"Sensitive admin port {p} probed during learning mode",
                        ))

                    base_peers = sorted(base_peers_set | obs.lan_peers)[:MAX_PEERS]
                    non_sens_ports = obs.dst_ports - set(diff_sens_learn)
                    base_ports = sorted(base_ports_set | non_sens_ports)[:MAX_PORTS]
                    base_asns = sorted(base_asns_set | obs.ext_asns)[:MAX_ASNS]
                    base_domains, dom_stats = rank_and_cap_domains(
                        prev_dom_stats,
                        obs.domain_counts or {d: 1 for d in obs.domains},
                        now_ms,
                    )
                    base_hour_mask = (base_hour_mask | obs.hour_mask) & 0xFFFFFF
                    base_median = max(0, int(round((base_median * 0.7) + (obs.events_24h * 0.3))))

                    unseen_peers = 0
                    unseen_ports = 0
                    unseen_asns = 0
                    unseen_domains = 0
                    off_hours = 0
                    vol_ratio_x100 = 100
                else:
                    base_peers = sorted(base_peers_set)[:MAX_PEERS]
                    base_ports = sorted(base_ports_set)[:MAX_PORTS]
                    base_asns = sorted(base_asns_set)[:MAX_ASNS]
                    base_domains = sorted(base_domains_set)[:MAX_DOMAINS]
                    dom_stats = prev_dom_stats

                    diff_peers = sorted(obs.lan_peers - base_peers_set)
                    diff_ports = sorted(obs.dst_ports - base_ports_set)
                    diff_asns = sorted(obs.ext_asns - base_asns_set)
                    diff_domains = sorted(obs.domains - base_domains_set)
                    diff_sens = sorted(obs.sensitive_ports_seen - base_ports_set)
                    off_hour_mask = (obs.hour_mask & (~base_hour_mask)) & 0xFFFFFF

                    unseen_peers = len(diff_peers)
                    unseen_ports = len(diff_ports)
                    unseen_asns = len(diff_asns)
                    unseen_domains = len(diff_domains)
                    off_hours = popcount24(off_hour_mask)
                    vol_ratio_x100 = min(100000, int((obs.events_24h * 100) // max(base_median, 1)))
                    sensitive_probes = len(diff_sens)

                    hname = obs.host_name or prev["host_name"] or host_ip
                    for p in diff_sens[:MAX_DRIFT_ITEMS_PER_TYPE]:
                        new_drift_records.append((
                            host_ip, hname, "sensitive_port", str(p),
                            f"Unseen internal admin/management port {p} probed by frozen host {hname}"
                        ))
                    for peer in diff_peers[:MAX_DRIFT_ITEMS_PER_TYPE]:
                        new_drift_records.append((
                            host_ip, hname, "lan_peer", peer,
                            f"New internal LAN peer {peer} contacted by {hname}"
                        ))
                    for port in diff_ports[:MAX_DRIFT_ITEMS_PER_TYPE]:
                        if port in diff_sens:
                            continue
                        new_drift_records.append((
                            host_ip, hname, "dst_port", str(port),
                            f"New destination port {port} observed for {hname}"
                        ))
                    for asn in diff_asns[:MAX_DRIFT_ITEMS_PER_TYPE]:
                        new_drift_records.append((
                            host_ip, hname, "ext_asn", asn,
                            f"New external ASN/network {asn} contacted by {hname}"
                        ))
                    for dom in diff_domains[:MAX_DRIFT_ITEMS_PER_TYPE]:
                        new_drift_records.append((
                            host_ip, hname, "domain", dom,
                            f"New DNS base domain {dom} queried by {hname}"
                        ))
                    if off_hours >= 1:
                        for h in range(24):
                            if off_hour_mask & (1 << h):
                                new_drift_records.append((
                                    host_ip, hname, "off_hours", f"{h:02d}:00",
                                    f"Activity at {h:02d}:00 local time outside {hname}'s frozen 24h schedule"
                                ))
                    if vol_ratio_x100 >= 250:
                        new_drift_records.append((
                            host_ip, hname, "volume", f"{vol_ratio_x100 / 100.0:.1f}x",
                            f"24h volume {obs.events_24h} vs baseline median {base_median} ({vol_ratio_x100 / 100.0:.1f}x)"
                        ))

            host_name = obs.host_name or (prev["host_name"] if prev else "")
            vlan_or_role = obs.vlan_or_role or (prev["vlan_or_role"] if prev else "LAN")
            maturity = "ESTABLISHED" if (baseline_frozen == 1 or days_observed >= MIN_MATURITY_DAYS) else "LEARNING"

            tsv_rows.append(
                "\t".join([
                    profile_key,
                    str(days_observed),
                    str(baseline_frozen),
                    str(obs.is_iot_or_unknown),
                    str(unseen_peers),
                    str(unseen_ports),
                    str(unseen_asns),
                    str(unseen_domains),
                    str(off_hours),
                    str(vol_ratio_x100),
                    str(sensitive_probes),
                ])
            )
            pending_updates[profile_key] = {
                "profile_key": profile_key,
                "host_mac": host_mac,
                "host_ip": host_ip,
                "observed_ips_json": json.dumps(observed_ips),
                "domain_stats_json": json.dumps(dom_stats),
                "relearn_reason": relearn_reason,
                "host_name": host_name,
                "vlan_or_role": vlan_or_role,
                "first_seen_ms": first_seen_ms,
                "days_observed": days_observed,
                "observed_days_json": json.dumps(observed_days),
                "maturity": maturity,
                "baseline_frozen": baseline_frozen,
                "baseline_lan_peers_json": json.dumps(base_peers),
                "baseline_dst_ports_json": json.dumps(base_ports),
                "baseline_ext_asns_json": json.dumps(base_asns),
                "baseline_domains_json": json.dumps(base_domains),
                "baseline_hour_mask": base_hour_mask,
                "baseline_median_events": base_median,
                "live_hour_mask": obs.hour_mask & 0xFFFFFF,
                "live_events_24h": obs.events_24h,
                "frozen_at_ms": frozen_at_ms,
            }

        # 3. Score every host through Server's formally verified Rattle binary
        rattle_results = score_hosts_via_rattle(tsv_rows)

        # 4. Persist profiles & drift candidates atomically
        ensure_repeat_table(conn)  # repeat grouping state
        alert_events: list[dict[str, Any]] = []
        repeats_grouped = 0
        counts = collections.Counter()

        for profile_key, rec in pending_updates.items():
            host_ip = rec["host_ip"]
            verdict = rattle_results.get(profile_key, {
                "deviation_score": 0,
                "classification": "LEARNING",
                "severity": "INFO",
                "suppress_eligible": False,
                "alertable": False,
                "reason_codes": ["LEARNING_WINDOW"],
            })
            cls = str(verdict["classification"])
            sev = str(verdict["severity"])
            score = int(verdict["deviation_score"])
            supp = 1 if verdict.get("suppress_eligible") else 0
            reasons = verdict.get("reason_codes", [])
            counts[cls] += 1

            conn.execute(
                """
                INSERT INTO birdbrain_profiles (
                    profile_key, host_mac, host_ip, observed_ips_json,
                    host_name, vlan_or_role, first_seen_ms, days_observed,
                    observed_days_json, maturity, baseline_frozen,
                    baseline_lan_peers_json, baseline_dst_ports_json,
                    baseline_ext_asns_json, baseline_domains_json,
                    domain_stats_json, relearn_reason,
                    baseline_hour_mask, baseline_median_events,
                    live_hour_mask, live_events_24h, live_deviation_score,
                    live_classification, live_severity, suppress_eligible,
                    reason_codes_json, last_evaluated_ms, frozen_at_ms, updated_ms
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                ON CONFLICT(profile_key) DO UPDATE SET
                    host_mac                = excluded.host_mac,
                    host_ip                 = excluded.host_ip,
                    observed_ips_json       = excluded.observed_ips_json,
                    host_name               = excluded.host_name,
                    vlan_or_role            = excluded.vlan_or_role,
                    days_observed           = excluded.days_observed,
                    observed_days_json      = excluded.observed_days_json,
                    maturity                = excluded.maturity,
                    baseline_frozen         = excluded.baseline_frozen,
                    baseline_lan_peers_json = excluded.baseline_lan_peers_json,
                    baseline_dst_ports_json = excluded.baseline_dst_ports_json,
                    baseline_ext_asns_json  = excluded.baseline_ext_asns_json,
                    baseline_domains_json   = excluded.baseline_domains_json,
                    domain_stats_json       = excluded.domain_stats_json,
                    relearn_reason          = excluded.relearn_reason,
                    baseline_hour_mask      = excluded.baseline_hour_mask,
                    baseline_median_events  = excluded.baseline_median_events,
                    live_hour_mask          = excluded.live_hour_mask,
                    live_events_24h         = excluded.live_events_24h,
                    live_deviation_score    = excluded.live_deviation_score,
                    live_classification     = excluded.live_classification,
                    live_severity           = excluded.live_severity,
                    suppress_eligible       = excluded.suppress_eligible,
                    reason_codes_json       = excluded.reason_codes_json,
                    last_evaluated_ms       = excluded.last_evaluated_ms,
                    frozen_at_ms            = excluded.frozen_at_ms,
                    updated_ms              = excluded.updated_ms
                """,
                (
                    rec["profile_key"],
                    rec["host_mac"],
                    rec["host_ip"],
                    rec["observed_ips_json"],
                    rec["host_name"],
                    rec["vlan_or_role"],
                    rec["first_seen_ms"],
                    rec["days_observed"],
                    rec["observed_days_json"],
                    rec["maturity"],
                    rec["baseline_frozen"],
                    rec["baseline_lan_peers_json"],
                    rec["baseline_dst_ports_json"],
                    rec["baseline_ext_asns_json"],
                    rec["baseline_domains_json"],
                    rec["domain_stats_json"],
                    rec["relearn_reason"],
                    rec["baseline_hour_mask"],
                    rec["baseline_median_events"],
                    rec["live_hour_mask"],
                    rec["live_events_24h"],
                    score,
                    cls,
                    sev,
                    supp,
                    json.dumps(reasons),
                    now_ms,
                    rec["frozen_at_ms"],
                    now_ms,
                ),
            )

            # Only emit GooseWatch alert events for genuine anomalies (never spam LEARNING)
            if verdict.get("alertable"):
                # Repeat grouping: post an unchanged alert once, then group it
                # until its reasons/admin ports change, severity rises, or the
                # reminder interval passes. Look the observation up by
                # profile_key so a MAC-keyed device that changed IP still
                # carries its sensitive admin ports in the signature.
                _obs = obs_by_key.get(profile_key)
                _sig = alert_signature(cls, reasons, getattr(_obs, "sensitive_ports_seen", set()) or set())
                _risk = 4 if sev == "CRITICAL" else (3 if sev == "HIGH" else 2)
                _emit, _repeats = should_emit_alert(conn, host_ip, _sig, _risk, now_ms)
                if not _emit:
                    repeats_grouped += 1
            if verdict.get("alertable") and _emit:
                bucket = now_sec // 1800
                label = rec["host_name"] or host_ip
                alert_events.append({
                    "event_id": f"birdbrain:{host_ip}:{cls}:{bucket}",
                    "ts_ms": now_ms,
                    "kind": "behavioral_drift",
                    "source_api": "birdbrain",
                    "event_code": cls,
                    "severity": sev,
                    "risk_label": sev,
                    "risk_code": 4 if sev == "CRITICAL" else (3 if sev == "HIGH" else 2),
                    "actionable": 1,
                    "src_ip": host_ip,
                    "src_name": rec["host_name"],
                    "src_network": rec["vlan_or_role"],
                    "protocol": "profile",
                    "title": f"BirdBrain {cls}: {label} (score {score}/100)",
                    "message": (
                        f"Host {label} ({host_ip}, {rec['vlan_or_role']}) deviated from its "
                        + (
                            "frozen behavioral baseline"
                            if int(rec.get("baseline_frozen") or 0) == 1
                            # Say "learning" while the profile is not frozen yet.
                            else "behavioral baseline, which is still learning,"
                        )
                        + f" (score={score}/100, reasons={', '.join(reasons)})."
                    ),
                    "raw_json": json.dumps({"host_ip": host_ip, "verdict": verdict}, ensure_ascii=False),
                })

        for (hip, hname, dtype, dval, detail) in new_drift_records:
            upsert_drift_candidate(conn, hip, hname, dtype, dval, detail, now_ms)

        # Familiar-device admin-port probe rule (alert-only). Hosts that already
        # got a BirdBrain sensitive admin-port alert in this pass are not
        # alerted again. Any failure here never breaks the rest of BirdBrain.
        admin_probe_alerts = 0
        try:
            _sens_hosts = {
                str(e.get("src_ip") or "") for e in alert_events
                if "SENSITIVE_ADMIN_PORT_PROBE" in str(e.get("message") or "")
            }
            _ap_events, _ap_grouped = evaluate_admin_probes(conn, ip_to_mac, now_ms, _sens_hosts)
            alert_events.extend(_ap_events)
            repeats_grouped += _ap_grouped
            admin_probe_alerts = len(_ap_events)
        except Exception as exc:
            log(f"WARN: admin-probe evaluation failed (non-fatal): {type(exc).__name__}: {exc}")

        conn.commit()

        # Fetch aggregate counts for feed heartbeat metadata
        total_profiles = conn.execute("SELECT COUNT(*) FROM birdbrain_profiles").fetchone()[0]
        frozen_profiles = conn.execute("SELECT COUNT(*) FROM birdbrain_profiles WHERE baseline_frozen=1").fetchone()[0]
        learning_profiles = conn.execute("SELECT COUNT(*) FROM birdbrain_profiles WHERE baseline_frozen=0").fetchone()[0]
        pending_drift = conn.execute("SELECT COUNT(*) FROM birdbrain_drift_candidates WHERE status='pending'").fetchone()[0]

        # Phase 2: atomically publish read-only verdicts.json for downstream consumers
        # (GooseChain, honksec_dedup). Strictly fail-safe: errors never abort BirdBrain.
        verdict_pub: dict[str, Any] = {"total_profiles": 0, "status": "skipped"}
        try:
            _script_dir = str(Path(__file__).resolve().parent)
            if _script_dir not in sys.path:
                sys.path.insert(0, _script_dir)
            import birdbrain_verdict  # type: ignore

            verdict_pub = birdbrain_verdict.publish_verdicts_from_sqlite(conn, now_ms=now_ms)
        except Exception as exc:
            log(f"WARN: BirdBrain Phase 2 verdict publish failed (non-fatal): {exc}")
    finally:
        conn.close()

    # 5. Post heartbeat + any alertable anomalies to GooseWatch /api/ingest
    dur_ms = int((time.monotonic() - t0) * 1000)
    ingest_payload = {
        "tool_id": TOOL_ID,
        "source_tool": TOOL_ID,
        "display_name": DISPLAY_NAME,
        "version": VERSION,
        "description": DESCRIPTION,
        "status": "ONLINE",
        "metadata": {
            "rattle_core": "birdbrain-audit",
            "hosts_profiled": total_profiles,
            "hosts_active_24h": len(pending_updates),
            "hosts_learning": learning_profiles,
            "hosts_frozen": frozen_profiles,
            "pending_drift_candidates": pending_drift,
            "gw_events_scanned": gw_rows,
            "pihole_groups_local": pihole_stats["local_groups"],
            "pihole_groups_server": pihole_stats["server_groups"],
            "anomalies_24h": counts["BEHAVIORAL_ANOMALY"] + counts["SEVERE_DEVIATION"],
            "verdicts_published": int(verdict_pub.get("total_profiles", 0)),
            "duration_ms": dur_ms,
        },
        "events": alert_events,
    }
    http_post_json(GOOSEWATCH_INGEST_URL, ingest_payload)

    log(
        f"Profiled {len(pending_updates)} active hosts (total={total_profiles}, "
        f"learning={learning_profiles}, frozen={frozen_profiles}, pending_drift={pending_drift}, "
        f"gw_rows={gw_rows}, pihole_local={pihole_stats['local_groups']}, "
        f"pihole_server={pihole_stats['server_groups']}, lanflow_pairs={lanflow_stats['pairs']}, anomalies={len(alert_events)}, repeats_grouped={repeats_grouped}, admin_probe_alerts={admin_probe_alerts}, dur={dur_ms}ms)"
    )
    return 0


def main() -> int:
    if not IOT_VLAN_IDS:
        print("[birdbrain] not checked: IoT VLAN-number classification (BIRDBRAIN_IOT_VLANS is empty)")
    lock_fd = os.open(LOCK_PATH, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            log("Another birdbrain.py instance is already running; skipping.")
            return 0
        return run_once()
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)


if __name__ == "__main__":
    sys.exit(main())
