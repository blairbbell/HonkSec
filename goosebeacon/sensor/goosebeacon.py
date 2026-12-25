#!/usr/bin/env python3
"""
===============================================================================
File: goosebeacon.py
Location: /opt/honksec/bin/goosebeacon.py
          (symlinked to /opt/honksec/bin/goosebeacon.py)
Project: HonkSec / GooseBeacon — Outbound C2, DNS Tunneling/DGA & Exfiltration
         Detector (Plugin #3)

Purpose:
  100% passive, read-only outbound C2 beaconing, DNS tunneling/DGA, and
  data-exfiltration sensor. Evaluates rolling 30-minute windows of Pi-hole
  FTL DNS queries (both local host and Server, ?mode=ro) plus UniFi gateway
  traffic-flows, classifies every candidate finding through Server's formally
  verified #![total] Rattle engine (/usr/local/bin/goosebeacon-audit --classify),
  and pushes live heartbeats + findings into GooseWatch Commander
  (POST /api/ingest).

Passive Signals Analyzed (Rolling 30-Minute Window):
  1. Pi-hole FTL DNS queries (read-only SQLite on Local & Server):
     - Periodic beaconing: >= 6 queries for the same (client, domain) with
       low inter-arrival jitter (CV <= 0.18, mean interval 15s..900s).
     - DNS tunneling labels: abnormally long subdomain labels (>= 42 chars)
       or deep/high-entropy encoded labels (>= 100 chars, >= 4 labels, H >= 3.6).
     - DGA suspect: client issuing >= 6 distinct high-entropy algorithmic-looking
       domains or NXDOMAIN bursts (reply_type = 3).
     - High TXT / NULL / OTHER DNS bursts: >= 12 TXT (type=7) or OTHER/NULL
       (type=14) queries to the same non-telemetry base domain.
  2. UniFi v2 traffic-flows (read-only HTTPS API):
     - Outbound upload spike / exfiltration: >= 100 MiB upload to an external
       destination, or >= 25 MiB with upload/download ratio >= 4.0.
     - Periodic outbound flow beaconing: >= 6 outbound flows with low jitter.
     - IoT VLAN raw-IP / odd-port egress: IoT VLAN device talking
       directly to a raw external IP (no domain) or unusual non-web/DNS/NTP port.
  3. Baseline tracking (/var/lib/honksec/goosebeacon/state.json):
     - Tracks seen (client, external_dest) pairs across runs so genuinely new
       or rare external destinations are flagged without false alarms on
       routine cloud telemetry, NTP, or OS updates.

Safety & Security Invariants:
  - 100% passive and read-only: NEVER sends probes, modifies firewall rules,
    or touches running containers.
  - Never prints or logs API keys or secrets.
  - Zero external Python dependencies (standard library only).
===============================================================================
"""

from __future__ import annotations

import argparse
import collections
import datetime
import fcntl
import ipaddress
import json
import math
import os
import sqlite3
import ssl
import statistics
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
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
# Configuration (overridable via environment variables)
# ---------------------------------------------------------------------------
VERSION = "1.1.0"
TOOL_ID = "goosebeacon"

try:
    import honksec_registry as _gb_registry
except Exception:
    _gb_registry = None  # type: ignore[assignment]
DISPLAY_NAME = "GooseBeacon"
DESCRIPTION = (
    "Passive outbound C2 beaconing, DNS tunneling/DGA, and data-exfiltration "
    "detector (Pi-hole FTL + UniFi traffic-flows; Rattle goosebeacon-audit)"
)

LOCAL_TZ = ZoneInfo(os.environ["GOOSEBEACON_TZ"]) if os.environ.get("GOOSEBEACON_TZ") else datetime.datetime.now().astimezone().tzinfo
GOOSEWATCH_INGEST_URL = os.environ.get(
    "GOOSEWATCH_INGEST_URL", "http://192.0.2.33:8095/api/ingest"
)
GOOSEWATCH_DB_PATH = os.environ.get(
    "GOOSEWATCH_DB_PATH", "/var/lib/honksec/honeypot-audit/events.db"
)
SERVER_HOST = os.environ.get("GOOSEBEACON_SERVER_HOST", "audit@192.0.2.34")
RATTLE_BIN = os.environ.get("GOOSEBEACON_RATTLE_BIN", "/usr/local/bin/goosebeacon-audit")
LOCAL_PIHOLE_DB = os.environ.get("GOOSEBEACON_LOCAL_PIHOLE_DB", "/etc/pihole/pihole-FTL.db")
SERVER_PIHOLE_DB = os.environ.get(
    "GOOSEBEACON_SERVER_PIHOLE_DB", "/var/lib/docker-appdata/pihole/etc-pihole/pihole-FTL.db"
)
UNIFI_BASE = os.environ.get("GOOSEBEACON_UNIFI_BASE", "https://192.0.2.35/proxy/network")
UNIFI_KEY_PATH = os.path.expanduser(
    os.environ.get("GOOSEBEACON_UNIFI_KEY_PATH", "~/.config/honksec/unifi-key")
)
STATE_PATH = os.environ.get("GOOSEBEACON_STATE_PATH", "/var/lib/honksec/goosebeacon/state.json")
LOCK_PATH = os.environ.get("GOOSEBEACON_LOCK_PATH", "/tmp/goosebeacon.lock")

# Rolling window and detection thresholds
WINDOW_MINUTES = int(os.environ.get("GOOSEBEACON_WINDOW_MIN", "30"))
BEACON_MIN_HITS = int(os.environ.get("GOOSEBEACON_BEACON_MIN_HITS", "6"))
BEACON_MAX_CV = float(os.environ.get("GOOSEBEACON_BEACON_MAX_CV", "0.18"))
BEACON_MIN_INTERVAL_SEC = float(os.environ.get("GOOSEBEACON_BEACON_MIN_INTERVAL", "15.0"))
BEACON_MAX_INTERVAL_SEC = float(os.environ.get("GOOSEBEACON_BEACON_MAX_INTERVAL", "900.0"))
TUNNEL_LABEL_LEN = int(os.environ.get("GOOSEBEACON_TUNNEL_LABEL_LEN", "42"))
TUNNEL_DOMAIN_LEN = int(os.environ.get("GOOSEBEACON_TUNNEL_DOMAIN_LEN", "100"))
TUNNEL_ENTROPY_MIN = float(os.environ.get("GOOSEBEACON_TUNNEL_ENTROPY", "3.6"))
DGA_MIN_DOMAINS = int(os.environ.get("GOOSEBEACON_DGA_MIN_DOMAINS", "6"))
DGA_ENTROPY_MIN = float(os.environ.get("GOOSEBEACON_DGA_ENTROPY", "3.5"))
TXT_NULL_THRESHOLD = int(os.environ.get("GOOSEBEACON_TXT_NULL_MIN", "12"))
EXFIL_ABS_MB = float(os.environ.get("GOOSEBEACON_EXFIL_ABS_MB", "100.0"))
EXFIL_RATIO_MB = float(os.environ.get("GOOSEBEACON_EXFIL_RATIO_MB", "25.0"))
EXFIL_RATIO_MIN = float(os.environ.get("GOOSEBEACON_EXFIL_RATIO_MIN", "4.0"))
def _env_int(name: str, default: str = "0") -> int:
    """Parse an integer setting. Empty or invalid values use the default instead of crashing."""
    raw = os.environ.get(name, default)
    raw = (raw or "").strip()
    if not raw:
        raw = default
    try:
        return int(raw)
    except ValueError:
        return int(default)


# IoT VLAN ID used to mark IoT egress. Default 0 means not configured:
# the IoT VLAN check is off until GOOSEBEACON_IOT_VLAN is set.
IOT_VLAN_ID = _env_int("GOOSEBEACON_IOT_VLAN", "0")
IOT_SUBNET_PREFIX = os.environ.get("GOOSEBEACON_IOT_PREFIX", "").strip()
UNIFI_MAX_PAGES = int(os.environ.get("GOOSEBEACON_UNIFI_MAX_PAGES", "15"))

# New-destination egress: flows to one new destination in the window, and the
# number of separate 5-minute slots they must fall in to count as sustained.
NEW_EGRESS_MIN_FLOWS = 20
NEW_EGRESS_MIN_SLOTS = 3
NEW_EGRESS_SLOT_SEC = 300
# Sustained traffic that is almost all download (video, music, app updates).
NEW_EGRESS_STREAM_MIN_RX = 20 * 1024 * 1024
NEW_EGRESS_STREAM_RATIO = 20
# How long after the first web rating heavy download still counts as streaming.
NEW_EGRESS_STREAM_MAX_MS = 6 * 3600000
# How long a destination first rated as web use is re-checked. Longer than the
# streaming limit, so a stream that outlasts the limit is still seen.
NEW_EGRESS_RECHECK_MS = 12 * 3600000
# An upload this large that exceeds the download is never web use.
NEW_EGRESS_UPLOAD_MIN_TX = 5 * 1024 * 1024
WEB_PORTS = {80, 443}

STANDARD_EGRESS_PORTS = {53, 80, 123, 443, 853}

# Routine cloud telemetry, CDN, NTP, OS update, and common homelab SaaS suffixes
# flagged with known_telemetry (bit 7) so routine background chatter does not
# drown out real alerts. Note: Rattle's non-bypassable CRITICAL combinations
# CANNOT be silenced even when known_telemetry is set.
# Broad, well-known CDN, OS-update, and time-service suffixes flagged with
# known_telemetry (bit 7) so routine background chatter does not drown out real
# alerts. Site-specific services belong in HONKSEC_EXTRA_BENIGN_DOMAINS (default
# empty). Fewer built-in benign domains means more alerts, never fewer.
# Note: Rattle's non-bypassable CRITICAL combinations CANNOT be silenced even
# when known_telemetry is set.
KNOWN_TELEMETRY_SUFFIXES = (
    "apple.com", "icloud.com", "mzstatic.com", "aaplimg.com", "cdn-apple.com",
    "google.com", "googleapis.com", "gstatic.com", "googlevideo.com", "gvt1.com",
    "gvt2.com", "1e100.net", "googleusercontent.com",
    "cloudflare.com", "cloudflare-dns.com",
    "ntp.org", "pool.ntp.org", "time.apple.com", "time.google.com", "time.windows.com",
    "ubuntu.com", "canonical.com", "debian.org", "fedoraproject.org", "archlinux.org",
    "microsoft.com", "windows.com", "windowsupdate.com",
    "amazonaws.com", "cloudfront.net",
    "akamai.net", "akamaiedge.net", "akadns.net", "edgekey.net", "fastly.net", "akamaihd.net",
)
# Extra routine-noise suffixes (comma-separated) appended to KNOWN_TELEMETRY_SUFFIXES.
EXTRA_TELEMETRY_SUFFIXES = tuple(
    x.strip().lower().lstrip(".")
    for x in os.environ.get("GOOSEBEACON_EXTRA_TELEMETRY_SUFFIXES", "").split(",")
    if x.strip()
)
# Malformed local search-domain suffixes (e.g. a search domain typed with a typo)
# that are not real external destinations; queries under them are ignored entirely.
# Optional extra benign domain suffixes (comma-separated), default empty.
# Use this for site-specific routine services that are not broad CDN, OS-update,
# or time-service domains. Leaving it empty can only add alerts, never remove them.
EXTRA_BENIGN_DOMAINS = tuple(
    x.strip().lower().lstrip(".")
    for x in os.environ.get("HONKSEC_EXTRA_BENIGN_DOMAINS", "").split(",")
    if x.strip()
)

IGNORED_DOMAIN_SUFFIXES = tuple(
    x.strip().lower().lstrip(".")
    for x in os.environ.get("GOOSEBEACON_IGNORED_DOMAIN_SUFFIXES", "").split(",")
    if x.strip()
)


SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE


@dataclass
class DestBeaconSignals:
    """Aggregated outbound C2, DNS-tunnel, and exfil signals for (src_ip, dest)."""
    src_ip: str
    dest: str
    dns_timestamps: list[float] = field(default_factory=list)
    flow_timestamps: list[float] = field(default_factory=list)
    tunnel_domains: set[str] = field(default_factory=set)
    max_label_len: int = 0
    max_entropy: float = 0.0
    txt_null_count: int = 0
    dga_domains: set[str] = field(default_factory=set)
    tx_bytes: int = 0
    rx_bytes: int = 0
    flow_count: int = 0
    iot_raw_ip: bool = False
    iot_odd_ports: set[int] = field(default_factory=set)
    sample_dst_ip: str = ""
    sample_dst_port: int = 0
    sample_proto: str = ""
    src_vlan: int = 0
    flow_ports: set[int] = field(default_factory=set)


def log(msg: str) -> None:
    """Write a timestamped log line in local time."""
    ts = datetime.datetime.now(LOCAL_TZ).strftime("%Y-%m-%d %H:%M:%S %Z")
    print(f"[{ts}] [goosebeacon] {msg}", flush=True)


def is_private_ip(ip_str: str) -> bool:
    """Return True iff ip_str is a private LAN address (excluding loopback)."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
        return addr.is_private and not addr.is_loopback
    except ValueError:
        return False


def is_public_ip(ip_str: str) -> bool:
    """Return True iff ip_str is a globally routable public IP address."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
        return addr.is_global
    except ValueError:
        return False


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits/character for a DNS label."""
    if not text:
        return 0.0
    counts = collections.Counter(text)
    length = float(len(text))
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def extract_base_domain(domain: str) -> str:
    """Return a normalized registrable-like base domain (last 2 labels, or 3 for co.uk-style)."""
    d = domain.strip().lower().rstrip(".")
    parts = [p for p in d.split(".") if p]
    if len(parts) <= 2:
        return d
    if len(parts[-1]) == 2 and len(parts[-2]) <= 3 and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def is_known_telemetry_domain(domain: str) -> bool:
    """Return True if domain matches a known routine cloud/CDN/NTP/OS telemetry suffix."""
    d = domain.strip().lower().rstrip(".")
    if not d:
        return False
    for suf in KNOWN_TELEMETRY_SUFFIXES + EXTRA_TELEMETRY_SUFFIXES + EXTRA_BENIGN_DOMAINS:
        if d == suf or d.endswith("." + suf):
            return True
    return False


def is_local_or_arpa(domain: str) -> bool:
    """Return True if domain is local/mDNS/reverse-DNS rather than external egress."""
    d = domain.strip().lower().rstrip(".")
    if not d or "." not in d:
        return True
    if d.endswith((".lan", ".local", ".home", ".internal", ".arpa", ".localdomain")):
        return True
    # Ignore configured malformed/local search-domain suffixes (never external egress).
    return any(d == suf or d.endswith("." + suf) for suf in IGNORED_DOMAIN_SUFFIXES)


def is_periodic_sequence(timestamps: list[float]) -> tuple[bool, float, float]:
    """
    Detect low-jitter periodic beaconing from sorted event timestamps.
    Returns (is_periodic, mean_interval_sec, cv).
    """
    if len(timestamps) < BEACON_MIN_HITS:
        return False, 0.0, 99.0
    ts_sorted = sorted(timestamps)
    # Collapse duplicate sub-second bursts into distinct check-in beats
    dedup = [ts_sorted[0]]
    for t in ts_sorted[1:]:
        if t - dedup[-1] >= 2.0:
            dedup.append(t)
    if len(dedup) < BEACON_MIN_HITS:
        return False, 0.0, 99.0
    deltas = [dedup[i + 1] - dedup[i] for i in range(len(dedup) - 1)]
    mean_d = statistics.mean(deltas)
    if mean_d < BEACON_MIN_INTERVAL_SEC or mean_d > BEACON_MAX_INTERVAL_SEC:
        return False, mean_d, 99.0
    stdev_d = statistics.pstdev(deltas)
    cv = stdev_d / mean_d if mean_d > 0 else 99.0
    return (cv <= BEACON_MAX_CV), mean_d, cv


def looks_like_dga_label(label: str) -> bool:
    """Heuristic check for algorithmic/DGA-like domain labels."""
    lbl = label.strip().lower()
    if len(lbl) < 12 or lbl.startswith(("xn--", "_")):
        return False
    # Ignore pure hex UUIDs or CDN hashes with hyphens in known patterns
    clean = lbl.replace("-", "")
    if len(clean) < 12:
        return False
    ent = shannon_entropy(clean)
    if ent < DGA_ENTROPY_MIN:
        return False
    vowels = sum(1 for ch in clean if ch in "aeiou")
    digits = sum(1 for ch in clean if ch.isdigit())
    vowel_ratio = vowels / len(clean)
    digit_ratio = digits / len(clean)
    return vowel_ratio < 0.22 or (digit_ratio >= 0.25 and ent >= 3.6)


def load_goosewatch_clients() -> dict[str, dict]:
    """Read known LAN clients from GooseWatch's SQLite DB in strictly read-only mode."""
    by_ip: dict[str, dict] = {}
    if not os.path.exists(GOOSEWATCH_DB_PATH):
        return by_ip
    conn = sqlite3.connect(f"file:{GOOSEWATCH_DB_PATH}?mode=ro", uri=True, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        for row in conn.execute("SELECT * FROM clients").fetchall():
            d = dict(row)
            if d.get("ip"):
                by_ip[d["ip"]] = d
    finally:
        conn.close()
    return by_ip


def load_state() -> dict:
    """Load persistent destination baseline state from JSON."""
    if not os.path.exists(STATE_PATH):
        return {"runs": 0, "seen": {}}
    try:
        with open(STATE_PATH, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict) and isinstance(data.get("seen"), dict):
            return data
    except Exception as exc:
        log(f"State load warning (starting fresh): {exc}")
    return {"runs": 0, "seen": {}}


def save_state(state: dict) -> None:
    """Atomically persist updated baseline state to JSON."""
    os.makedirs(os.path.dirname(STATE_PATH), exist_ok=True)
    # Prune very old entries (> 30 days) so state stays compact
    cutoff = int(datetime.datetime.now(LOCAL_TZ).timestamp()) - (30 * 86400)
    seen = state.get("seen", {})
    if len(seen) > 20000:
        state["seen"] = {
            k: v for k, v in seen.items()
            if isinstance(v, dict) and int(v.get("last", 0)) >= cutoff
        }
    tmp = STATE_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, separators=(",", ":"))
    os.replace(tmp, STATE_PATH)


def collect_pihole_dns_signals(
    signals: dict[tuple[str, str], DestBeaconSignals],
    since_epoch: int,
) -> dict[str, int]:
    """
    Passively read Pi-hole FTL DNS queries (?mode=ro) from both local host and
    Server to detect periodic DNS beaconing, DNS tunneling labels, DGA bursts,
    and high TXT/NULL query volumes.
    """
    stats = {"local_rows": 0, "server_rows": 0}
    sql = (
        f"SELECT client, domain, type, reply_type, timestamp "
        f"FROM queries "
        f"WHERE timestamp >= {int(since_epoch)} "
        f"ORDER BY timestamp ASC;"
    )

    # Track per-client DGA candidates across domains
    client_dga: dict[str, set[str]] = collections.defaultdict(set)

    def ingest_rows(stdout: str, stat_key: str) -> None:
        for line in stdout.splitlines():
            parts = line.split("\t")
            if len(parts) < 5:
                continue
            client_ip = parts[0].strip()
            domain = parts[1].strip().lower().rstrip(".")
            if not client_ip or not is_private_ip(client_ip) or is_local_or_arpa(domain):
                continue
            try:
                qtype = int(parts[2].strip())
                reply_type = int(parts[3].strip())
                ts = float(parts[4].strip())
            except ValueError:
                continue

            stats[stat_key] += 1
            base = extract_base_domain(domain)
            key = (client_ip, base)
            sig = signals.get(key)
            if sig is None:
                sig = DestBeaconSignals(src_ip=client_ip, dest=base, sample_proto="DNS", sample_dst_port=53)
                if IOT_SUBNET_PREFIX and client_ip.startswith(IOT_SUBNET_PREFIX):
                    sig.src_vlan = IOT_VLAN_ID
                signals[key] = sig

            sig.dns_timestamps.append(ts)

            # TXT (7) or OTHER/NULL (14) queries
            if qtype in (7, 14) and not domain.startswith(("_dmarc.", "_domainkey.", "_acme-challenge.")):
                sig.txt_null_count += 1

            # Inspect subdomain labels for DNS tunneling or DGA
            labels = [lbl for lbl in domain.split(".") if lbl]
            sub_labels = labels[:-2] if len(labels) > 2 else []
            if sub_labels and not is_known_telemetry_domain(domain):
                longest = max(sub_labels, key=len)
                ent = shannon_entropy(longest)
                if len(longest) > sig.max_label_len:
                    sig.max_label_len = len(longest)
                if ent > sig.max_entropy:
                    sig.max_entropy = ent
                if (
                    len(longest) >= TUNNEL_LABEL_LEN and ent >= 3.2
                ) or (
                    len(domain) >= TUNNEL_DOMAIN_LEN and len(labels) >= 4 and ent >= TUNNEL_ENTROPY_MIN
                ):
                    sig.tunnel_domains.add(domain)

            # DGA check on registrable SLD (or NXDOMAIN random-looking labels)
            if not is_known_telemetry_domain(domain) and len(labels) >= 2:
                sld = labels[-2]
                if reply_type == 3 and looks_like_dga_label(sld):
                    client_dga[client_ip].add(base)
                    sig.dga_domains.add(domain)

    # 1. Local host secondary Pi-hole (read-only)
    if os.path.exists(LOCAL_PIHOLE_DB):
        try:
            proc = subprocess.run(
                ["sudo", "-n", "sqlite3", "-separator", "\t", f"file:{LOCAL_PIHOLE_DB}?mode=ro", sql],
                capture_output=True, text=True, timeout=25, check=False,
            )
            if proc.returncode == 0:
                ingest_rows(proc.stdout, "local_rows")
        except Exception as exc:
            log(f"Local Pi-hole read skipped: {exc}")

    # 2. Server primary Pi-hole (read-only via SSH + sqlite3 ?mode=ro)
    if SERVER_HOST and SERVER_PIHOLE_DB:
        try:
            remote_cmd = f'sqlite3 -separator "\t" "file:{SERVER_PIHOLE_DB}?mode=ro" "{sql}"'
            proc = subprocess.run(
                ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", SERVER_HOST, remote_cmd],
                capture_output=True, text=True, timeout=30, check=False,
            )
            if proc.returncode == 0:
                ingest_rows(proc.stdout, "server_rows")
        except Exception as exc:
            log(f"Server Pi-hole read skipped: {exc}")

    # Promote client-level DGA bursts into a dedicated synthetic destination key
    for client_ip, doms in client_dga.items():
        if len(doms) >= DGA_MIN_DOMAINS:
            key = (client_ip, "dga-burst.nxdomain")
            sig = signals.get(key)
            if sig is None:
                sig = DestBeaconSignals(
                    src_ip=client_ip,
                    dest="dga-burst.nxdomain",
                    sample_proto="DNS",
                    sample_dst_port=53,
                )
                if IOT_SUBNET_PREFIX and client_ip.startswith(IOT_SUBNET_PREFIX):
                    sig.src_vlan = IOT_VLAN_ID
                signals[key] = sig
            sig.dga_domains.update(doms)

    return stats


def collect_unifi_flow_signals(
    signals: dict[tuple[str, str], DestBeaconSignals],
    since_ms: int,
    now_ms: int,
) -> dict[str, int]:
    """
    Passively read UniFi v2 traffic-flows (read-only HTTPS API) over the rolling
    window to detect outbound upload spikes (exfiltration), periodic external
    flows, and IoT VLAN raw-IP / unusual-port egress.
    """
    stats = {"flows_scanned": 0, "outbound_flows": 0, "pages": 0}
    if not os.path.exists(UNIFI_KEY_PATH):
        log("UniFi API key file not found; skipping traffic-flows.")
        return stats

    try:
        with open(UNIFI_KEY_PATH, "r", encoding="utf-8") as fh:
            api_key = fh.read().strip()
    except Exception as exc:
        log(f"Unable to read UniFi API key: {exc}")
        return stats

    for page in range(UNIFI_MAX_PAGES):
        body = json.dumps({
            "timestampFrom": since_ms,
            "timestampTo": now_ms,
            "pageNumber": page,
            "pageSize": 100,
        }).encode("utf-8")
        req = urllib.request.Request(
            f"{UNIFI_BASE}/v2/api/site/default/traffic-flows",
            data=body,
            headers={
                "X-API-KEY": api_key,
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )
        try:
            with unifi_urlopen(req, context=SSL_CTX, timeout=20) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            log(f"UniFi traffic-flows fetch stopped at page {page}: {exc}")
            break

        batch = data.get("data") or []
        stats["pages"] += 1
        for item in batch:
            stats["flows_scanned"] += 1
            src = item.get("source") or {}
            dst = item.get("destination") or {}
            src_ip = str(src.get("ip") or "").strip()
            dst_ip = str(dst.get("ip") or "").strip()
            if not is_private_ip(src_ip) or not is_public_ip(dst_ip):
                continue

            stats["outbound_flows"] += 1
            domains = [str(d).strip().lower() for d in (dst.get("domains") or []) if d]
            dest_label = extract_base_domain(domains[0]) if domains else dst_ip
            key = (src_ip, dest_label)
            sig = signals.get(key)
            if sig is None:
                sig = DestBeaconSignals(src_ip=src_ip, dest=dest_label)
                signals[key] = sig

            ts_ms = int(item.get("time") or now_ms)
            sig.flow_timestamps.append(ts_ms / 1000.0)
            sig.flow_count += int(item.get("count") or 1)
            sig.sample_dst_ip = dst_ip
            dst_port = int(dst.get("port") or 0)
            if dst_port:
                sig.sample_dst_port = dst_port
            sig.flow_ports.add(dst_port)
            proto = str(item.get("protocol") or "").upper()
            if proto:
                sig.sample_proto = proto

            td = item.get("traffic_data") or {}
            sig.tx_bytes += int(td.get("bytes_tx") or 0)
            sig.rx_bytes += int(td.get("bytes_rx") or 0)

            src_net_name = str(src.get("network_name") or "").lower()
            is_iot = bool(IOT_SUBNET_PREFIX and src_ip.startswith(IOT_SUBNET_PREFIX)) or ("iot" in src_net_name)
            if is_iot:
                sig.src_vlan = IOT_VLAN_ID
                if not domains:
                    sig.iot_raw_ip = True
                if dst_port and dst_port not in STANDARD_EGRESS_PORTS:
                    sig.iot_odd_ports.add(dst_port)

        total_pages = int(data.get("total_page_count") or 0)
        if not batch or page + 1 >= total_pages:
            break

    return stats


def classify_with_rattle(rows: list[dict]) -> dict[str, tuple[int, str, int, str, int, int]]:
    """
    Invoke Server's formally verified #![total] Rattle goosebeacon-audit binary
    over SSH to score all candidate outbound C2/exfil events deterministically.
    Returns map: event_id -> (risk_code, risk_label, flags_mask, flags_csv, signals, actionable).
    """
    if not rows:
        return {}
    lines = []
    for r in rows:
        lines.append("\t".join([
            r["id"],
            "1" if r["periodic_beacon"] else "0",
            "1" if r["dns_tunnel_label"] else "0",
            "1" if r["dga_suspect"] else "0",
            "1" if r["high_txt_null_dns"] else "0",
            "1" if r["exfil_upload_spike"] else "0",
            "1" if r["iot_raw_ip_egress"] else "0",
            "1" if r["rare_external_dest"] else "0",
            "1" if r["known_telemetry"] else "0",
            str(min(65535, int(r["hit_count"]))),
            str(min(65535, int(r["upload_mb"]))),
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
    """POST heartbeat + classified GooseBeacon events to GooseWatch Commander (/api/ingest)."""
    payload = {
        "tool_id": TOOL_ID,
        "display_name": DISPLAY_NAME,
        "version": VERSION,
        "description": DESCRIPTION,
        "metadata": metadata,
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


def is_web_use(sig: DestBeaconSignals, allow_streaming: bool = True) -> bool:
    """
    True when flows to a new destination look like opening a website or
    streaming: a named domain, web ports only, and either activity in fewer than
    NEW_EGRESS_MIN_SLOTS five-minute slots or, while allow_streaming is set, traffic
    that is almost all download. Mostly-upload traffic is never web use, and missing
    byte counts never look like streaming.
    """
    if is_public_ip(sig.dest) or not sig.flow_ports or not sig.flow_ports <= WEB_PORTS:
        return False
    if sig.tx_bytes >= NEW_EGRESS_UPLOAD_MIN_TX and sig.tx_bytes > sig.rx_bytes:
        return False
    if allow_streaming and sig.rx_bytes >= max(NEW_EGRESS_STREAM_MIN_RX, sig.tx_bytes * NEW_EGRESS_STREAM_RATIO):
        return True
    slots = {int(t // NEW_EGRESS_SLOT_SEC) for t in sig.flow_timestamps}
    return len(slots) < NEW_EGRESS_MIN_SLOTS


def run_scan(dry_run: bool = False) -> int:
    """Execute one passive GooseBeacon scan cycle and push results to GooseWatch."""
    now_dt = datetime.datetime.now(LOCAL_TZ)
    now_sec = int(now_dt.timestamp())
    now_ms = now_sec * 1000
    since_sec = now_sec - (WINDOW_MINUTES * 60)
    since_ms = since_sec * 1000
    bucket = now_sec // (WINDOW_MINUTES * 60)

    clients_by_ip = load_goosewatch_clients()
    state = load_state()
    prev_runs = int(state.get("runs", 0))
    seen_map: dict[str, dict] = state.get("seen", {})
    baseline_warm = prev_runs >= 2
    since_sec_for_egress = now_sec - WINDOW_MINUTES * 60

    signals: dict[tuple[str, str], DestBeaconSignals] = {}
    pihole_stats = collect_pihole_dns_signals(signals, since_sec)
    flow_stats = collect_unifi_flow_signals(signals, since_ms, now_ms)

    candidates: list[dict] = []
    for (src_ip, dest), sig in sorted(signals.items()):
        pair_key = f"{src_ip}|{dest}"
        prev = seen_map.get(pair_key)
        seen_runs = int(prev.get("runs", 0)) if isinstance(prev, dict) else 0
        # Update baseline state for this pair
        seen_map[pair_key] = {
            "first": int(prev.get("first", now_sec)) if isinstance(prev, dict) else now_sec,
            "last": now_sec,
            "runs": seen_runs + 1,
        }

        dns_per, dns_mean, dns_cv = is_periodic_sequence(sig.dns_timestamps)
        flow_per, flow_mean, flow_cv = is_periodic_sequence(sig.flow_timestamps)
        periodic_beacon = dns_per or flow_per

        dns_tunnel_label = len(sig.tunnel_domains) > 0
        dga_suspect = len(sig.dga_domains) >= DGA_MIN_DOMAINS
        high_txt_null_dns = sig.txt_null_count >= TXT_NULL_THRESHOLD

        upload_mb_f = sig.tx_bytes / (1024.0 * 1024.0)
        ul_dl_ratio = (sig.tx_bytes / float(max(sig.rx_bytes, 1))) if sig.tx_bytes > 0 else 0.0
        exfil_upload_spike = (
            upload_mb_f >= EXFIL_ABS_MB
            or (upload_mb_f >= EXFIL_RATIO_MB and ul_dl_ratio >= EXFIL_RATIO_MIN)
        )

        iot_raw_ip_egress = sig.iot_raw_ip or (len(sig.iot_odd_ports) > 0)
        known_telemetry = is_known_telemetry_domain(dest)

        # Only flag rare_external_dest once baseline has warmed up and alongside
        # another signal or non-telemetry destination with meaningful activity.
        rare_external_dest = baseline_warm and (seen_runs < 2) and (not known_telemetry)

        # Skip destinations with no active security signals
        primary_signals = any([
            periodic_beacon,
            dns_tunnel_label,
            dga_suspect,
            high_txt_null_dns,
            exfil_upload_spike,
            iot_raw_ip_egress,
        ])
        if not primary_signals:
            continue
        # Suppress pure known-telemetry periodic check-ins unless another serious signal fired
        if known_telemetry and periodic_beacon and not any([
            dns_tunnel_label, dga_suspect, high_txt_null_dns, exfil_upload_spike, iot_raw_ip_egress
        ]):
            continue

        hit_count = len(sig.dns_timestamps) + sig.flow_count + len(sig.dga_domains)
        upload_mb_int = int(round(upload_mb_f))

        client = clients_by_ip.get(src_ip) or {}
        dev_label = client.get("name") or client.get("hostname") or src_ip

        triggered_labels = []
        detail_parts = []
        if periodic_beacon:
            triggered_labels.append("Periodic Beacon")
            if dns_per:
                detail_parts.append(f"DNS interval={dns_mean:.1f}s CV={dns_cv:.2f} ({len(sig.dns_timestamps)} hits)")
            if flow_per:
                detail_parts.append(f"Flow interval={flow_mean:.1f}s CV={flow_cv:.2f} ({len(sig.flow_timestamps)} flows)")
        if dns_tunnel_label:
            triggered_labels.append("DNS Tunnel")
            detail_parts.append(
                f"tunnel_domains={len(sig.tunnel_domains)} max_label={sig.max_label_len} H={sig.max_entropy:.2f}"
            )
        if dga_suspect:
            triggered_labels.append("DGA Suspect")
            detail_parts.append(f"dga_domains={len(sig.dga_domains)}")
        if high_txt_null_dns:
            triggered_labels.append("TXT/NULL Burst")
            detail_parts.append(f"txt_null_queries={sig.txt_null_count}")
        if exfil_upload_spike:
            triggered_labels.append("Upload Exfil Spike")
            detail_parts.append(f"upload={upload_mb_f:.1f}MiB ratio={ul_dl_ratio:.1f}x")
        if iot_raw_ip_egress:
            triggered_labels.append("IoT Raw-IP/Port Egress")
            ports_s = ",".join(str(p) for p in sorted(sig.iot_odd_ports)) or "raw-ip"
            detail_parts.append(f"iot_egress={ports_s}")
        if rare_external_dest:
            triggered_labels.append("Rare Dest")
            detail_parts.append(f"seen_runs={seen_runs}")

        ev_id = f"goosebeacon:{bucket}:{src_ip}:{dest}"
        candidates.append({
            "id": ev_id,
            "src_ip": src_ip,
            "src_mac": client.get("mac") or "",
            "src_name": dev_label,
            "src_hostname": client.get("hostname") or "",
            "src_vendor": client.get("vendor") or "",
            "src_vlan": sig.src_vlan or int(client.get("vlan") or 0),
            "dest": dest,
            "dst_ip": sig.sample_dst_ip,
            "dst_port": sig.sample_dst_port,
            "protocol": sig.sample_proto or "DNS",
            "periodic_beacon": periodic_beacon,
            "dns_tunnel_label": dns_tunnel_label,
            "dga_suspect": dga_suspect,
            "high_txt_null_dns": high_txt_null_dns,
            "exfil_upload_spike": exfil_upload_spike,
            "iot_raw_ip_egress": iot_raw_ip_egress,
            "rare_external_dest": rare_external_dest,
            "known_telemetry": known_telemetry,
            "hit_count": hit_count,
            "upload_mb": upload_mb_int,
            "title": f"GooseBeacon: {', '.join(triggered_labels)} ({dev_label} -> {dest})",
            "message": f"{dev_label} ({src_ip}) -> {dest} | " + "; ".join(detail_parts),
        })

    # Persist baseline state
    state["runs"] = prev_runs + 1
    state["seen"] = seen_map
    if not dry_run:
        save_state(state)

    verdicts = classify_with_rattle(candidates)

    ingest_events: list[dict] = []
    for c in candidates:
        v = verdicts.get(c["id"])
        if not v:
            continue
        risk_code, risk_label, flags_mask, flags_csv, sig_count, actionable = v
        # v1.1.0: CDN/platform DNS chatter that only trips the long-label
        # "DNS tunnel" heuristic is routine app traffic; record it as LOW
        # known noise instead of a HIGH alert.
        cdn_chatter = (
            bool(c["dns_tunnel_label"])
            and is_known_telemetry_domain(c["dest"])
            and not any([
                c["dga_suspect"], c["high_txt_null_dns"], c["exfil_upload_spike"],
            ])
        )
        if cdn_chatter and risk_code > 1:
            risk_code, risk_label, actionable = 1, "LOW", 0
        ingest_events.append({
            "event_id": c["id"],
            "ts_ms": now_ms,
            "kind": "beacon",
            "event_code": f"GOOSEBEACON_{risk_label}",
            "title": c["title"],
            "message": c["message"],
            "src_ip": c["src_ip"],
            "src_mac": c["src_mac"],
            "src_name": c["src_name"],
            "src_hostname": c["src_hostname"],
            "src_vendor": c["src_vendor"],
            "src_vlan": c["src_vlan"],
            "dst_ip": c["dst_ip"] or c["dest"],
            "dst_port": c["dst_port"],
            "protocol": c["protocol"],
            "policy_name": f"GooseBeacon ({flags_csv})",
            "risk_code": risk_code,
            "risk_label": risk_label,
            "flags_mask": flags_mask,
            "flags_csv": flags_csv,
            "actionable": actionable,
            "known_noise": 1 if (cdn_chatter or (c["known_telemetry"] and risk_code == 0)) else 0,
            "noise_reason": (
                "cdn-dns-chatter" if cdn_chatter
                else ("known-telemetry" if c["known_telemetry"] and risk_code == 0 else "")
            ),
            "raw_json": json.dumps({
                "window_minutes": WINDOW_MINUTES,
                "dest": c["dest"],
                "hit_count": c["hit_count"],
                "upload_mb": c["upload_mb"],
                "signals": sig_count,
                "flags_csv": flags_csv,
                "rattle_core": "goosebeacon-audit",
                "asset_context": (_gb_registry.load_registry().context_summary(ip=c["src_ip"], mac=c.get("src_mac", "")) if _gb_registry is not None else {}),
            }),
        })

    # v1.1.0 high-signal: previously unseen (client, external destination)
    # pairs with sustained outbound activity or a large upload. Only evaluated
    # once the baseline is warm, and deduplicated per pair per 6h.
    # Web use is MEDIUM instead of HIGH, and stays under re-check so it still
    # becomes HIGH if the traffic turns into sustained egress, streams for longer
    # than NEW_EGRESS_STREAM_MAX_MS, or uploads a lot.
    egress_seen: dict = state.get("egress_emitted") or {}
    egress_web: dict = {
        k: v for k, v in (state.get("egress_web") or {}).items()
        if now_ms - int(v) < NEW_EGRESS_RECHECK_MS
    }
    if baseline_warm:
        for (src_ip, dest), sig in sorted(signals.items()):
            if is_known_telemetry_domain(dest):
                continue
            first_seen = int((seen_map.get(f"{src_ip}|{dest}") or {}).get("first", now_sec))
            dedupe_key = f"{src_ip}|{dest}"
            # Pair must be new in this window, or recent web use under re-check.
            if first_seen < since_sec_for_egress and dedupe_key not in egress_web:
                continue
            flows = int(sig.flow_count)
            upload_mb = sig.tx_bytes / (1024.0 * 1024.0)
            sustained = flows >= NEW_EGRESS_MIN_FLOWS
            large = upload_mb >= 50.0
            if not (sustained or large):
                continue
            if now_ms - int(egress_seen.get(dedupe_key, 0)) < 6 * 3600000:
                continue
            first_web_ms = int(egress_web.get(dedupe_key, now_ms))
            web_use = not large and is_web_use(
                sig, allow_streaming=now_ms - first_web_ms < NEW_EGRESS_STREAM_MAX_MS
            )
            if web_use:
                if dedupe_key in egress_web:
                    continue
                egress_web[dedupe_key] = now_ms
            else:
                egress_seen[dedupe_key] = now_ms
                egress_web.pop(dedupe_key, None)
            client = clients_by_ip.get(src_ip) or {}
            dev_label = client.get("name") or client.get("hostname") or src_ip
            if web_use:
                code, pace = "GOOSEBEACON_NEW_WEB_DEST", "web "
            elif sustained:
                code, pace = "GOOSEBEACON_NEW_SUSTAINED_EGRESS", "sustained "
            else:
                code, pace = "GOOSEBEACON_NEW_EGRESS_VOLUME", ""
            ingest_events.append({
                "event_id": f"goosebeacon:{'web' if web_use else 'hs'}:{dedupe_key}:{now_ms // 21600000}",
                "ts_ms": now_ms,
                "kind": "beacon",
                "event_code": code,
                "title": f"GooseBeacon{'' if web_use else ' high-signal'}: new external destination {dest} from {dev_label}",
                "message": (
                    f"{dev_label} ({src_ip}) opened {pace}outbound traffic "
                    f"to brand-new external destination {dest}: flows={flows}, upload={upload_mb:.1f}MiB "
                    f"in {WINDOW_MINUTES}m."
                ),
                "src_ip": src_ip,
                "src_mac": client.get("mac") or "",
                "src_name": dev_label,
                "dst_ip": sig.sample_dst_ip or dest,
                "dst_port": sig.sample_dst_port,
                "risk_code": 2 if web_use else 3,
                "risk_label": "MEDIUM" if web_use else "HIGH",
                "flags_csv": "new-web-dest" if web_use else "high_signal,new-sustained-egress",
                "actionable": 0 if web_use else 1,
                "known_noise": 0,
                "raw_json": json.dumps({"high_signal": not web_use, "dest": dest, "flows": flows}),
            })
    state["egress_emitted"] = {
        k: v for k, v in egress_seen.items() if now_ms - int(v) < 48 * 3600000
    }
    state["egress_web"] = egress_web
    if not dry_run:
        save_state(state)

    metadata = {
        "window_minutes": WINDOW_MINUTES,
        "rattle_core": "goosebeacon-audit",
        "baseline_runs": state["runs"],
        "baseline_pairs": len(seen_map),
        "pihole_local_rows": pihole_stats["local_rows"],
        "pihole_server_rows": pihole_stats["server_rows"],
        "unifi_flows_scanned": flow_stats["flows_scanned"],
        "unifi_outbound_flows": flow_stats["outbound_flows"],
        "pairs_evaluated": len(signals),
        "findings_in_window": len(ingest_events),
    }

    log(
        f"Scan window={WINDOW_MINUTES}m pairs={len(signals)} findings={len(ingest_events)} "
        f"pihole(local={pihole_stats['local_rows']},server={pihole_stats['server_rows']}) "
        f"unifi_flows(total={flow_stats['flows_scanned']},outbound={flow_stats['outbound_flows']})"
    )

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
    resp = push_to_goosewatch(ingest_events, metadata)
    log(f"Pushed to GooseWatch Commander: {resp}")
    return 0


def main() -> int:
    """CLI entry point with single-instance flock protection."""
    parser = argparse.ArgumentParser(
        description="HonkSec GooseBeacon passive outbound C2, DNS tunnel/DGA & exfil sensor"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print findings JSON instead of posting to GooseWatch",
    )
    args = parser.parse_args()
    if IOT_VLAN_ID == 0:
        print("[goosebeacon] not checked: IoT VLAN egress (GOOSEBEACON_IOT_VLAN is empty or 0)")

    lock_fh = open(LOCK_PATH, "w", encoding="utf-8")
    try:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log("Another goosebeacon instance is already running; exiting cleanly.")
        return 0

    try:
        return run_scan(dry_run=args.dry_run)
    finally:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
        lock_fh.close()


if __name__ == "__main__":
    sys.exit(main())

