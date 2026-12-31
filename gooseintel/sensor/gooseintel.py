#!/usr/bin/env python3
"""
===============================================================================
File: gooseintel.py
Location: /opt/honksec/bin/gooseintel.py
          (symlinked to /opt/honksec/bin/gooseintel.py)
Project: HonkSec / GooseIntel v1.1.0 (Plugin #9 — Strictly Passive Threat-Intel
         Enricher, Local Attack Profiler & FlockWatch 24h Performance Compiler)

Purpose:
  1. Strictly passive threat-intelligence & local attack-profile enricher for
     recent (24h) external public IPs observed in GooseWatch SQLite
     (/var/lib/honksec/honeypot-audit/events.db, opened read-only ?mode=ro).
  2. Computes a "What It Did to Us" local attack profile per IP:
       - Blocked vs Allowed counts (24h) and reached_lan boolean
       - Top targeted destination ports & service labels on our network
       - Distinct sensors that saw the IP (excluding gooseintel self-events)
       - Tempo (one_shot_burst / intermittent / persistent_multi_hour / multi_day_repeat)
       - 30-day archive history (first_seen_ever, last_seen, active_days_30d, total_events_30d)
       - Campaign clustering (other active 24h IPs in same /24 subnet & same ASN)
  3. Enriches each IP with strictly passive third-party intelligence:
       - Team Cymru passive DNS ASN & Country lookup (origin.asn.cymru.com / asn.cymru.com)
       - Public RDAP/WHOIS (rdap.arin.net / rdap.org) + RIPEstat fallback
       - Standard reverse DNS PTR via local resolver
       - Shodan InternetDB passive cache (ports, vulns, tags, hostnames, CPEs)
       - Cached Tor Project bulk exit list (refreshed at most every 6h)
       - Locally cached passive blocklists (/var/lib/honksec/gooseintel/feeds/, refreshed
         at most every 18h): Spamhaus DROP, FireHOL Level 1, Feodo Tracker C2,
         and Emerging Threats Compromised IPs
       - Local CrowdSec LAPI passive cache / existing local GooseWatch telemetry
  4. Syncs scoring with HonkSec v1.1.0 noise rules (separating 100% blocked WAN
     scans from traffic that actually reached the LAN or hit internal/post-auth
     stages) before piping rows into Server's formally verified Rattle classifier
     (/usr/local/bin/gooseintel-audit --audit --summary) over SSH.
  5. Generates a plain-English "So What?" verdict for every dossier.
  6. Compiles the FlockWatch 24h Performance & Health Summary for PelicanBrief.

STRICTLY PASSIVE INVARIANT (ZERO ACTIVE PROBING):
  GooseIntel NEVER sends a single packet (no ping, no port scan, no TCP
  connect, no HTTP fetch, no banner grab, no traceroute) to any attacker IP.
  Every lookup goes ONLY to local SQLite/caches, neutral passive DNS/RDAP/
  RIPEstat/Shodan InternetDB endpoints, or cached public blocklist feeds.

Operational Guarantees:
  - Stdlib-only Python 3, guarded by non-blocking fcntl.flock.
  - 24-hour local JSON dossier cache (schema v2) + polite rate limit per run.
  - Read-only SQLite access (?mode=ro) to events.db.
  - Deterministic event_id hashing ensures 0 duplicate events on re-runs.
===============================================================================
"""

from __future__ import annotations

import concurrent.futures
import datetime
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from zoneinfo import ZoneInfo

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
TOOL_ID = "gooseintel"
DISPLAY_NAME = "GooseIntel"
VERSION = "1.1.0"
CACHE_SCHEMA_VERSION = 2
DESCRIPTION = (
    "Strictly passive threat-intelligence enricher (Team Cymru DNS, RDAP, PTR, "
    "Shodan InternetDB + CPEs/hostnames, Tor, Spamhaus/FireHOL/Feodo/ET feeds, "
    "local attack profiling; Rattle gooseintel-audit) & FlockWatch 24h summary"
)

GOOSEWATCH_BASE_URL = os.environ.get("GOOSEINTEL_GOOSEWATCH_URL", "http://192.0.2.33:8095").rstrip("/")
DB_PATH = os.environ.get("GOOSEINTEL_DB_PATH", "/var/lib/honksec/honeypot-audit/events.db")
SERVER_HOST = os.environ.get("GOOSEINTEL_SERVER_HOST", "audit@192.0.2.34")
RATTLE_BIN = os.environ.get("GOOSEINTEL_RATTLE_BIN", "/usr/local/bin/gooseintel-audit")
STATE_DIR = Path(os.environ.get("GOOSEINTEL_STATE_DIR", "/var/lib/honksec/state/gooseintel"))
FEEDS_DIR = Path(os.environ.get("GOOSEINTEL_FEEDS_DIR", "/var/lib/honksec/gooseintel/feeds"))
OUTBOUND_INTEL_PATH = Path(
    os.environ.get("GOOSEINTEL_OUTBOUND_PATH", "/var/lib/honksec/gooseintel/outbound_intel.json")
)
LOCK_PATH = Path(os.environ.get("GOOSEINTEL_LOCK_PATH", "/tmp/gooseintel.lock"))
LOCAL_TZ = datetime.datetime.now().astimezone().tzinfo

DOSSIER_CACHE_PATH = STATE_DIR / "dossier_cache.json"
TOR_LIST_PATH = STATE_DIR / "tor-exits.txt"
EMITTED_STATE_PATH = STATE_DIR / "emitted_events.json"

DOSSIER_TTL_SEC = 24 * 3600       # 24-hour cache TTL per external IP
TOR_REFRESH_SEC = 6 * 3600        # Refresh Tor bulk exit list at most every 6h
FEED_REFRESH_SEC = 18 * 3600      # Refresh passive blocklists at most every 18h
MAX_NEW_IPS_PER_RUN = int(os.environ.get("GOOSEINTEL_MAX_NEW_PER_RUN", "15"))
HTTP_TIMEOUT_SEC = 7
PTR_TIMEOUT_SEC = 2.0
DIG_TIMEOUT_SEC = 3.5

USER_AGENT = "HonkSec-GooseIntel/1.1.0 (strictly-passive-homelab-research)"
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")

# Free, keyless passive blocklist feeds cached locally on disk
PASSIVE_BLOCKLIST_FEEDS: list[tuple[str, str, str]] = [
    ("spamhaus_drop", "https://www.spamhaus.org/drop/drop.txt", "cidr"),
    (
        "firehol_level1",
        "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
        "mixed",
    ),
    ("feodo_c2", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "ip"),
    (
        "et_compromised",
        "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        "ip",
    ),
]

# Common destination port labels for local attack profile display
PORT_SERVICE_LABELS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    111: "RPC",
    123: "NTP",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    587: "SMTP-Sub",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1883: "MQTT",
    2086: "WHM",
    2096: "Webmail",
    2375: "Docker",
    3306: "MySQL",
    3389: "RDP",
    5060: "SIP",
    5432: "Postgres",
    5900: "VNC",
    6379: "Redis",
    7080: "HTTP-Alt",
    7443: "HTTPS-Alt",
    8000: "HTTP-Alt",
    8080: "HTTP-Alt",
    8095: "GooseWatch",
    8123: "HTTP-Alt",
    8181: "HTTP-Alt",
    8443: "HTTPS-Alt",
    9090: "Mgmt",
    27017: "MongoDB",
    32400: "Media",
    51820: "WireGuard",
}

SCANNER_KEYWORDS = (
    "shodan", "censys", "binaryedge", "shadowserver", "stretchoid",
    "internet-measurement", "onyphe", "leakix", "rapid7", "project-sonar",
    "driftnet", "alpha-strike", "netcraft", "securitytrails", "criminalip",
    "zmap", "masscan", "scanner", "research", "university",
)

CLOUD_VPS_KEYWORDS = (
    "amazon", "aws", "digitalocean", "linode", "akamai connected cloud",
    "vultr", "hetzner", "ovh", "microsoft", "azure", "google cloud",
    "google llc", "oracle cloud", "alibaba", "tencent", "choopa",
    "contabo", "scaleway", "upcloud", "ionos", "leaseweb", "m247",
    "datacamp", "frantech", "buyvm", "hostinger", "kamatera", "racknerd",
    "colocrossing", "psychz", "quadranet", "hostwinds", "ramnode",
)

PROXY_BULLETPROOF_KEYWORDS = (
    "vpn", "proxy", "anonymizer", "tor-exit", "exit-node", "bulletproof",
    "stark industries", "aeza", "pfcloud", "changway", "privatelayer",
)
# Extra organization-name keywords for proxy/VPN providers whose names do not
# contain a generic word such as "vpn" or "proxy" (comma-separated,
# case-insensitive). Default: empty. Example placeholder: example-proxy,example-vpn.
EXTRA_PROXY_ORG_KEYWORDS = tuple(
    k.strip().lower()
    for k in os.environ.get("GOOSEINTEL_PROXY_ORG_KEYWORDS", "").split(",")
    if k.strip()
)

# Policy-name fragments that unambiguously indicate a perimeter block/drop
BLOCK_POLICY_TOKENS = (
    "block", "drop", "deny", "reject", "dshield", "region blocking",
    "geoblock", "crowdsec", "honeypot block", "blackhole",
)

# Sensors whose events originate inside the LAN / host (not WAN perimeter drops)
INTERNAL_POST_PERIMETER_TOOLS = (
    "goosetrap", "goosesentinel", "gooseeye", "goosebeacon", "goosesupply",
)

SEV_MAP = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def log(msg: str) -> None:
    """Emit a timestamped log line in local time."""
    now = datetime.datetime.now(LOCAL_TZ).strftime("%Y-%m-%d %H:%M:%S %Z")
    print(f"[{now}] [gooseintel] {msg}", flush=True)


def format_ts_local(ts_ms: int) -> str:
    """Format an epoch-millisecond timestamp into local readable time."""
    if not ts_ms or ts_ms <= 0:
        return ""
    dt = datetime.datetime.fromtimestamp(ts_ms / 1000.0, tz=LOCAL_TZ)
    return dt.strftime("%Y-%m-%d %H:%M %Z")


def is_public_routable_ip(ip_str: str) -> bool:
    """
    Return True ONLY for globally routable public IPv4/IPv6 addresses.
    Strictly skips RFC1918, loopback, link-local, multicast, reserved,
    unspecified, CGNAT/Tailscale (100.64.0.0/10), and IPv6 ULA/link-local.
    """
    s = (ip_str or "").strip()
    if not s:
        return False
    try:
        addr = ipaddress.ip_address(s)
    except ValueError:
        return False
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return False
    if addr.version == 4 and addr in CGNAT_NET:
        return False
    return bool(addr.is_global)


def is_rfc1918_or_lan_ip(ip_str: str) -> bool:
    """Return True if ip_str is an RFC1918 private LAN address or Tailscale CGNAT."""
    s = (ip_str or "").strip()
    if not s:
        return False
    try:
        addr = ipaddress.ip_address(s)
    except ValueError:
        return False
    return bool(addr.is_private or (addr.version == 4 and addr in CGNAT_NET))


def ipv4_slash24(ip_str: str) -> str:
    """Return the /24 prefix string for an IPv4 address, or '' for IPv6/invalid."""
    try:
        addr = ipaddress.ip_address(ip_str)
        if addr.version == 4:
            parts = ip_str.split(".")
            return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    except ValueError:
        pass
    return ""


def format_port_label(port: int) -> str:
    """Format a destination port as '<port>/<Service>' when known, else '<port>'."""
    svc = PORT_SERVICE_LABELS.get(port)
    return f"{port}/{svc}" if svc else str(port)


# ---------------------------------------------------------------------------
# Strictly Passive HTTP / Local Cache Helpers
# ---------------------------------------------------------------------------
def http_get_json(url: str, timeout: int = HTTP_TIMEOUT_SEC) -> dict | None:
    """Perform a passive HTTP GET against a neutral third-party API or local GooseWatch."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception:
        return None


def http_get_text(url: str, timeout: int = HTTP_TIMEOUT_SEC) -> str | None:
    """Perform a passive HTTP GET for a plain-text public blocklist feed."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            return resp.read().decode("utf-8", errors="replace")
    except Exception:
        return None


def http_post_json(url: str, payload: dict, timeout: int = 10) -> dict | None:
    """POST JSON payload to local GooseWatch Commander API."""
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def load_tor_exit_set() -> set[str]:
    """
    Load the cached Tor Project bulk exit list, refreshing from
    https://check.torproject.org/torbulkexitlist at most once every 6 hours.
    """
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    need_refresh = True
    if TOR_LIST_PATH.exists():
        age = time.time() - TOR_LIST_PATH.stat().st_mtime
        if age < TOR_REFRESH_SEC and TOR_LIST_PATH.stat().st_size > 100:
            need_refresh = False

    if need_refresh:
        body = http_get_text("https://check.torproject.org/torbulkexitlist", timeout=HTTP_TIMEOUT_SEC)
        if body and len(body) > 100:
            tmp = TOR_LIST_PATH.with_suffix(".tmp")
            tmp.write_text(body, encoding="utf-8")
            tmp.replace(TOR_LIST_PATH)
        else:
            log("Tor exit list refresh skipped (using cache if present)")

    exits: set[str] = set()
    if TOR_LIST_PATH.exists():
        for line in TOR_LIST_PATH.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if s and not s.startswith("#"):
                exits.add(s)
    return exits


# ---------------------------------------------------------------------------
# Locally Cached Passive Blocklist Engine (Spamhaus DROP, FireHOL L1, Feodo, ET)
# ---------------------------------------------------------------------------
class PassiveBlocklistIndex:
    """
    Lightweight in-memory matcher for locally cached passive IP/CIDR blocklists.
    Refreshes feeds on disk at most once every FEED_REFRESH_SEC (18h) and
    gracefully skips any unreachable feed without failing the run.
    """

    def __init__(self) -> None:
        self.exact_ips: dict[str, set[str]] = {}
        self.v4_cidrs: dict[str, list[ipaddress.IPv4Network]] = {}
        self.loaded_counts: dict[str, int] = {}

    def load_all(self) -> None:
        FEEDS_DIR.mkdir(parents=True, exist_ok=True)
        for feed_name, url, mode in PASSIVE_BLOCKLIST_FEEDS:
            cache_file = FEEDS_DIR / f"{feed_name}.txt"
            need_refresh = True
            if cache_file.exists():
                age = time.time() - cache_file.stat().st_mtime
                if age < FEED_REFRESH_SEC and cache_file.stat().st_size > 20:
                    need_refresh = False

            if need_refresh:
                body = http_get_text(url, timeout=10)
                if body and len(body) > 20:
                    tmp = cache_file.with_suffix(".tmp")
                    tmp.write_text(body, encoding="utf-8")
                    tmp.replace(cache_file)
                else:
                    log(f"Passive feed '{feed_name}' refresh failed; using existing cache if present")

            if not cache_file.exists():
                self.loaded_counts[feed_name] = 0
                continue

            ips: set[str] = set()
            nets: list[ipaddress.IPv4Network] = []
            for raw_line in cache_file.read_text(encoding="utf-8", errors="replace").splitlines():
                line = raw_line.split(";", 1)[0].split("#", 1)[0].strip()
                if not line:
                    continue
                token = line.split()[0]
                if "/" in token:
                    try:
                        net = ipaddress.ip_network(token, strict=False)
                        if isinstance(net, ipaddress.IPv4Network):
                            nets.append(net)
                    except ValueError:
                        continue
                else:
                    try:
                        addr = ipaddress.ip_address(token)
                        ips.add(str(addr))
                    except ValueError:
                        continue

            self.exact_ips[feed_name] = ips
            self.v4_cidrs[feed_name] = nets
            self.loaded_counts[feed_name] = len(ips) + len(nets)

    def match_ip(self, ip_str: str) -> list[str]:
        """Return sorted list of passive blocklist names matching ip_str."""
        hits: list[str] = []
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return hits

        norm = str(addr)
        for feed_name, _, _ in PASSIVE_BLOCKLIST_FEEDS:
            if norm in self.exact_ips.get(feed_name, ()):
                hits.append(feed_name)
                continue
            if isinstance(addr, ipaddress.IPv4Address):
                for net in self.v4_cidrs.get(feed_name, ()):
                    if addr in net:
                        hits.append(feed_name)
                        break
        return sorted(hits)


# ---------------------------------------------------------------------------
# Strictly Passive Third-Party Enrichers (Team Cymru DNS, RDAP, RIPEstat, PTR, Shodan)
# ---------------------------------------------------------------------------
def _dig_txt(qname: str) -> str:
    """Run a single bounded passive DNS TXT lookup via local resolver."""
    try:
        proc = subprocess.run(
            ["dig", "+short", "+time=3", "+tries=1", "TXT", qname],
            text=True,
            capture_output=True,
            timeout=DIG_TIMEOUT_SEC,
        )
        if proc.returncode != 0:
            return ""
        for line in proc.stdout.splitlines():
            cleaned = line.strip().strip('"').strip()
            if cleaned:
                return cleaned
    except Exception:
        return ""
    return ""


def passive_cymru_asn_lookup(ip: str) -> dict:
    """
    Strictly passive Team Cymru DNS ASN & Country lookup:
      - IPv4: <d.c.b.a>.origin.asn.cymru.com TXT -> "ASN | BGP Prefix | CC | RIR | Date"
      - AS org: AS<num>.asn.cymru.com TXT -> "ASN | CC | RIR | Date | Org Name"
    Queries DNS resolvers only; never sends a single packet to the attacker IP.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return {"asn": "", "country": "", "network_cidr": "", "org": ""}

    if addr.version == 4:
        rev = ".".join(reversed(ip.split(".")))
        qname = f"{rev}.origin.asn.cymru.com"
    else:
        # IPv6 nibble reversal for origin6.asn.cymru.com
        nibbles = ".".join(reversed(addr.exploded.replace(":", "")))
        qname = f"{nibbles}.origin6.asn.cymru.com"

    txt = _dig_txt(qname)
    if not txt or "|" not in txt:
        return {"asn": "", "country": "", "network_cidr": "", "org": ""}

    parts = [p.strip() for p in txt.split("|")]
    raw_asn = parts[0].split()[0] if len(parts) >= 1 and parts[0] else ""
    asn = f"AS{raw_asn}" if raw_asn.isdigit() else ""
    bgp_prefix = parts[1] if len(parts) >= 2 else ""
    country = parts[2].upper()[:16] if len(parts) >= 3 else ""

    org = ""
    if asn:
        as_txt = _dig_txt(f"{asn}.asn.cymru.com")
        if as_txt and "|" in as_txt:
            as_parts = [p.strip() for p in as_txt.split("|")]
            if len(as_parts) >= 5 and as_parts[4]:
                org = as_parts[4][:256]

    return {
        "asn": asn[:64],
        "country": country[:16],
        "network_cidr": bgp_prefix[:64],
        "org": org[:256],
    }


def passive_ripestat_fallback(ip: str) -> dict:
    """
    Strictly passive RIPEstat network-info fallback when Team Cymru & RDAP
    leave ASN empty. Queries stat.ripe.net only, never the attacker IP.
    """
    data = http_get_json(f"https://stat.ripe.net/data/network-info/data.json?resource={ip}")
    if not isinstance(data, dict):
        return {"asn": "", "network_cidr": ""}
    inner = data.get("data") or {}
    asns = inner.get("asns") or []
    asn = f"AS{asns[0]}" if asns and str(asns[0]).isdigit() else ""
    prefix = str(inner.get("prefix") or "").strip()[:64]
    return {"asn": asn[:64], "network_cidr": prefix}


def passive_rdap_lookup(ip: str) -> dict:
    """
    Query public RDAP registries (ARIN with redirect fallback to rdap.org)
    for ASN, organization name, country, and network CIDR. Never touches the IP.
    """
    data = http_get_json(f"https://rdap.arin.net/registry/ip/{ip}")
    if not data:
        data = http_get_json(f"https://rdap.org/ip/{ip}")
    if not isinstance(data, dict):
        return {"asn": "", "org": "", "country": "", "network_cidr": ""}

    country = str(data.get("country") or "").strip().upper()[:16]
    cidr = ""
    cidrs = data.get("cidr0_cidrs")
    if isinstance(cidrs, list) and cidrs:
        c0 = cidrs[0]
        if isinstance(c0, dict):
            pfx = c0.get("v4prefix") or c0.get("v6prefix") or ""
            ln = c0.get("length")
            if pfx and ln is not None:
                cidr = f"{pfx}/{ln}"
    if not cidr and data.get("startAddress") and data.get("endAddress"):
        cidr = f"{data['startAddress']}-{data['endAddress']}"

    asn = ""
    for k in ("arin_originas0_originautnums", "originAutnums"):
        vals = data.get(k)
        if isinstance(vals, list) and vals:
            asn = f"AS{vals[0]}"
            break

    org = str(data.get("name") or "").strip()
    entities = data.get("entities")
    if isinstance(entities, list):
        for ent in entities:
            if not isinstance(ent, dict):
                continue
            vcard = ent.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
                for item in vcard[1]:
                    if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                        fn_val = str(item[3]).strip()
                        if fn_val and fn_val.lower() != "abuse contact role object":
                            org = fn_val if not org else f"{fn_val} ({org})" if fn_val.lower() not in org.lower() else org
                            break
            if org:
                break

    return {
        "asn": asn[:64],
        "org": org[:256],
        "country": country[:16],
        "network_cidr": cidr[:64],
    }


def passive_ptr_lookup(ip: str) -> str:
    """
    Resolve reverse DNS PTR via the local system DNS resolver with a strict
    timeout. Queries DNS infrastructure only, never contacts the target IP.
    """
    def _resolve() -> str:
        try:
            host, _, _ = socket.gethostbyaddr(ip)
            return str(host).strip()[:256]
        except Exception:
            return ""

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        fut = pool.submit(_resolve)
        try:
            return fut.result(timeout=PTR_TIMEOUT_SEC)
        except Exception:
            return ""


def passive_shodan_internetdb(ip: str) -> dict:
    """
    Query Shodan's free passive InternetDB cache (https://internetdb.shodan.io/<ip>).
    Captures ports, vulns, tags, hostnames, and CPEs without touching the IP.
    """
    data = http_get_json(f"https://internetdb.shodan.io/{ip}")
    if not isinstance(data, dict) or data.get("detail"):
        return {"ports": [], "vulns": [], "tags": [], "hostnames": [], "cpes": []}
    return {
        "ports": [int(p) for p in (data.get("ports") or []) if isinstance(p, int)][:100],
        "vulns": [str(v) for v in (data.get("vulns") or [])][:100],
        "tags": [str(t).lower() for t in (data.get("tags") or [])][:50],
        "hostnames": [str(h) for h in (data.get("hostnames") or [])][:30],
        "cpes": [str(c) for c in (data.get("cpes") or [])][:40],
    }


# ---------------------------------------------------------------------------
# Upgrade 1 + Upgrade 4: GooseWatch SQLite Local Attack Profiler (?mode=ro)
# ---------------------------------------------------------------------------
# Tokens that indicate a failed, unauthorized, or security-sensitive admin
# audit event; such events are NEVER treated as benign owner admin logins.
_ADMIN_AUDIT_DENY_TOKENS = (
    "fail", "failed", "denied", "reject", "invalid", "unauthorized",
    "brute", "locked", "blocked", "suspicious", "compromis",
)
_ADMIN_AUDIT_MUTATION_TOKENS = (
    "firewall", "nat", "vpn", "role", "user_added", "admin_added",
    "password", "ssh_key", "authorized_keys", "policy", "port_forward",
)
_ADMIN_AUDIT_SUCCESS_PHRASES = (
    "accessed network",
    "admin accessed",
    "logged in to unifi",
    "accessed unifi",
)


def _row_field(row: sqlite3.Row | dict, key: str, default: str = "") -> str:
    """Safely read a string field from either a sqlite3.Row or a plain dict."""
    try:
        if isinstance(row, dict):
            val = row.get(key, default)
        else:
            val = row[key] if key in row.keys() else default
    except (KeyError, IndexError, TypeError):
        val = default
    return str(val if val is not None else default)


def _is_event_owner_admin_audit(row: sqlite3.Row | dict) -> bool:
    """
    Return True ONLY when an event is a successful, routine owner admin-audit
    access event (for example, GooseSentinel/UniFi "Network Accessed" when the
    owner opens the gateway UI or mobile app from a public IP).

    Why this exists:
      GooseSentinel is an internal sensor, so without this guard its UniFi
      admin-login audit events look like post-perimeter "reached LAN" attacks
      and get floored to score >= 70 (HIGH/CRITICAL).

    Safety invariants:
      - Only matches source_tool in ("goosesentinel", "unifi").
      - Never matches failed/denied/brute-force logins.
      - Never matches firewall, NAT, VPN, role, user, password, or SSH-key
        mutations, so an attacker modifying gateway policy still scores high.
    """
    tool = _row_field(row, "source_tool").strip().lower()
    if tool not in ("goosesentinel", "unifi"):
        return False

    code = _row_field(row, "event_code").strip().lower()
    title = _row_field(row, "title").strip().lower()
    msg = _row_field(row, "message").strip().lower()
    noise_reason = _row_field(row, "noise_reason").strip().lower()
    combined = f"{code} {title} {msg}"

    if any(tok in combined for tok in _ADMIN_AUDIT_DENY_TOKENS):
        return False
    if any(tok in combined for tok in _ADMIN_AUDIT_MUTATION_TOKENS):
        return False

    if code.startswith("unifi_audit_network_accessed") or "network accessed" in title:
        return True
    if noise_reason == "routine-unifi-client-audit":
        return True
    if code.startswith("unifi_audit_") and any(p in combined for p in _ADMIN_AUDIT_SUCCESS_PHRASES):
        return True
    return False


def _is_event_blocked(row: sqlite3.Row) -> bool:
    """
    Determine whether an event represents traffic blocked/dropped at the WAN
    perimeter (firewall, DShield, CrowdSec) rather than
    traffic that reached an internal LAN host/service.
    """
    if int(row["crowdsec_blocked"] or 0) >= 1:
        return True
    pol = str(row["policy_name"] or "").lower()
    if any(tok in pol for tok in BLOCK_POLICY_TOKENS):
        return True
    title = str(row["title"] or "").lower() if "title" in row.keys() else ""
    if any(tok in title for tok in ("blocked", "dropped", "denied", "rejected")):
        return True
    kind = str(row["kind"] or "").lower()
    tool = str(row["source_tool"] or "").lower()
    if tool == "unifi" and kind == "flow" and int(row["wan_inbound"] or 0) == 1:
        # Inbound WAN flows with an explicit block policy or marked known_noise are blocked
        if int(row["known_noise"] or 0) == 1:
            return True
    return False


def _is_event_reached_lan(row: sqlite3.Row, is_blocked: bool) -> bool:
    """
    Return True ONLY when an event shows an external IP genuinely reached an
    internal host/service, triggered an internal sensor (GooseTrap/Sentinel/Eye/
    Beacon), or passed through the perimeter without being blocked.
    Successful owner admin-audit access events (e.g. UniFi "Network Accessed")
    are excluded so routine gateway logins never count as reached-LAN attacks.
    """
    if is_blocked:
        return False
    if _is_event_owner_admin_audit(row):
        return False
    tool = str(row["source_tool"] or "").lower()
    kind = str(row["kind"] or "").lower()
    if tool in ("gooseintel", "pelicanbrief", "flockwatch", "goosechain"):
        return False
    if tool in INTERNAL_POST_PERIMETER_TOOLS:
        return True
    dst_ip = str(row["dst_ip"] or "").strip()
    if is_rfc1918_or_lan_ip(dst_ip):
        return True
    pol = str(row["policy_name"] or "").lower()
    if any(tok in pol for tok in ("allow", "accept", "forward", "nat")):
        return True
    if kind == "ips" and not is_blocked:
        # UniFi IPS alert on an exposed service that was not a firewall drop
        return True
    return False


def _compute_tempo(
    active_days_30d: int,
    first_24h_ms: int,
    last_24h_ms: int,
    distinct_hours_24h: int,
) -> str:
    """Classify attacker tempo deterministically from archive & 24h span."""
    if active_days_30d >= 2:
        return "multi_day_repeat"
    span_ms = max(0, last_24h_ms - first_24h_ms)
    if span_ms >= 2 * 3600 * 1000 and distinct_hours_24h >= 3:
        return "persistent_multi_hour"
    if distinct_hours_24h >= 2 or span_ms >= 30 * 60 * 1000:
        return "intermittent"
    return "one_shot_burst"


def scan_external_ips_with_profiles() -> dict[str, dict]:
    """
    Read GooseWatch SQLite (?mode=ro) to discover recent (24h) external public
    IPs + any existing dossier IPs, and build each IP's full "What It Did to Us"
    local attack profile:
      - blocked_count_24h, allowed_count_24h, reached_lan
      - target_ports (top 8 with service names), sensors_seen
      - tempo, first_seen_ever_ms, last_seen_ms, active_days_30d, total_events_30d
      - subnet_24_peers_24h (campaign clustering across all 24h public IPs)
      - v1.1.0-aligned in_kill_chain & max_event_sev (never self-counting gooseintel)
    """
    if not os.path.exists(DB_PATH):
        log(f"SQLite DB not found at {DB_PATH}")
        return {}

    now_sec = time.time()
    cutoff_24h_ms = int((now_sec - 86400) * 1000)
    cutoff_30d_ms = int((now_sec - 30 * 86400) * 1000)

    con = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=8)
    con.row_factory = sqlite3.Row
    try:
        # Track existing dossier IPs so we re-score/upgrade all of them cleanly
        existing_dossier_ips: set[str] = set()
        try:
            for dr in con.execute("SELECT ip FROM intel_dossiers"):
                dip = str(dr["ip"] or "").strip()
                if is_public_routable_ip(dip):
                    existing_dossier_ips.add(dip)
        except sqlite3.OperationalError:
            pass

        # 1. Scan all 24h events with a public src_ip (excluding gooseintel self-events)
        rows_24h = con.execute(
            """
            SELECT ts_ms, src_ip, dst_ip, dst_port, severity, risk_code, risk_label,
                   source_tool, kind, event_code, title, message, policy_name, wan_inbound,
                   known_noise, noise_reason, crowdsec_blocked, actionable, raw_json
            FROM events
            WHERE ts_ms >= ?
              AND src_ip != ''
              AND source_tool != 'gooseintel'
              AND kind != 'brief'
            """,
            (cutoff_24h_ms,),
        ).fetchall()

        per_ip: dict[str, dict] = {}
        subnet_ips_24h: dict[str, set[str]] = {}

        for r in rows_24h:
            ip = str(r["src_ip"] or "").strip()
            if not is_public_routable_ip(ip):
                continue

            # Successful owner admin-audit events (e.g. UniFi "Network Accessed")
            # are legitimate gateway management activity, not attack evidence.
            if _is_event_owner_admin_audit(r):
                continue

            s24 = ipv4_slash24(ip)
            if s24:
                subnet_ips_24h.setdefault(s24, set()).add(ip)

            tool = str(r["source_tool"] or "").lower()
            kind = str(r["kind"] or "").lower()
            sev_str = str(r["risk_label"] or r["severity"] or "INFO").upper()
            sev_num = max(int(r["risk_code"] or 0), SEV_MAP.get(sev_str, 0))
            ts_ms = int(r["ts_ms"] or 0)
            dst_port = int(r["dst_port"] or 0)
            cs_blk = int(r["crowdsec_blocked"] or 0)

            entry = per_ip.setdefault(
                ip,
                {
                    "ip": ip,
                    "event_count_24h": 0,
                    "raw_max_event_sev": 0,
                    "reached_max_event_sev": 0,
                    "blocked_count_24h": 0,
                    "allowed_count_24h": 0,
                    "reached_lan": False,
                    "raw_in_kill_chain": False,
                    "real_internal_kill_chain": False,
                    "crowdsec_banned": False,
                    "port_counts": {},
                    "sensors": set(),
                    "first_24h_ms": ts_ms,
                    "last_24h_ms": ts_ms,
                    "hours_24h": set(),
                },
            )

            if ts_ms > 0:
                if entry["first_24h_ms"] == 0 or ts_ms < entry["first_24h_ms"]:
                    entry["first_24h_ms"] = ts_ms
                if ts_ms > entry["last_24h_ms"]:
                    entry["last_24h_ms"] = ts_ms
                entry["hours_24h"].add(ts_ms // 3600000)

            if tool:
                entry["sensors"].add(tool)
            if cs_blk >= 1 or "crowdsec" in kind or "crowdsec" in tool:
                entry["crowdsec_banned"] = True

            # GooseChain correlation events: do NOT inflate raw packet counts,
            # and check whether they represent genuine post-perimeter activity
            if tool == "goosechain" or kind == "chain":
                entry["raw_in_kill_chain"] = True
                continue

            entry["event_count_24h"] += 1
            if sev_num > entry["raw_max_event_sev"]:
                entry["raw_max_event_sev"] = sev_num

            is_blk = _is_event_blocked(r)
            is_lan = _is_event_reached_lan(r, is_blk)
            if is_blk:
                entry["blocked_count_24h"] += 1
            else:
                entry["allowed_count_24h"] += 1
            if is_lan:
                entry["reached_lan"] = True
                if sev_num > entry["reached_max_event_sev"]:
                    entry["reached_max_event_sev"] = sev_num

            if dst_port > 0:
                entry["port_counts"][dst_port] = entry["port_counts"].get(dst_port, 0) + 1

        # Select candidates:
        #   - Any existing dossier IP (so stale pre-v1.1.0 scores get cleanly refreshed)
        #   - Any IP that reached LAN or had allowed traffic
        #   - Any IP with raw HIGH/CRITICAL event or kill-chain tag
        candidates: dict[str, dict] = {}
        target_ips = set(existing_dossier_ips)
        for ip, info in per_ip.items():
            if (
                info["reached_lan"]
                or info["allowed_count_24h"] > 0
                or info["raw_max_event_sev"] >= 3
                or info["raw_in_kill_chain"]
            ):
                target_ips.add(ip)

        # 2. Query 30-day & all-time archive history for candidate IPs
        hist_by_ip: dict[str, dict] = {}
        if target_ips:
            ip_list = sorted(target_ips)
            # Chunk IN-clauses safely (max 200 per batch)
            for i in range(0, len(ip_list), 200):
                batch = ip_list[i : i + 200]
                ph = ",".join("?" for _ in batch)
                h_rows = con.execute(
                    f"""
                    SELECT src_ip, ts_ms
                    FROM events
                    WHERE src_ip IN ({ph})
                      AND source_tool != 'gooseintel'
                      AND kind != 'brief'
                    """,
                    batch,
                ).fetchall()
                for hr in h_rows:
                    hip = str(hr["src_ip"] or "").strip()
                    hts = int(hr["ts_ms"] or 0)
                    if not hip or hts <= 0:
                        continue
                    he = hist_by_ip.setdefault(
                        hip,
                        {
                            "first_seen_ever_ms": hts,
                            "last_seen_ms": hts,
                            "total_events_30d": 0,
                            "days_30d": set(),
                        },
                    )
                    if hts < he["first_seen_ever_ms"]:
                        he["first_seen_ever_ms"] = hts
                    if hts > he["last_seen_ms"]:
                        he["last_seen_ms"] = hts
                    if hts >= cutoff_30d_ms:
                        he["total_events_30d"] += 1
                        day_str = datetime.datetime.fromtimestamp(hts / 1000.0, tz=LOCAL_TZ).strftime("%Y-%m-%d")
                        he["days_30d"].add(day_str)

        # 3. Assemble final per-IP local attack profile
        for ip in sorted(target_ips):
            info = per_ip.get(
                ip,
                {
                    "ip": ip,
                    "event_count_24h": 0,
                    "raw_max_event_sev": 0,
                    "reached_max_event_sev": 0,
                    "blocked_count_24h": 0,
                    "allowed_count_24h": 0,
                    "reached_lan": False,
                    "raw_in_kill_chain": False,
                    "real_internal_kill_chain": False,
                    "crowdsec_banned": False,
                    "port_counts": {},
                    "sensors": set(),
                    "first_24h_ms": 0,
                    "last_24h_ms": 0,
                    "hours_24h": set(),
                },
            )
            hist = hist_by_ip.get(ip) or {}
            active_days_30d = len(hist.get("days_30d") or ())
            total_events_30d = int(hist.get("total_events_30d") or info["event_count_24h"])
            first_seen_ever_ms = int(hist.get("first_seen_ever_ms") or info["first_24h_ms"] or 0)
            last_seen_ms = int(hist.get("last_seen_ms") or info["last_24h_ms"] or 0)

            top_ports = [
                format_port_label(p)
                for p, _ in sorted(info["port_counts"].items(), key=lambda kv: (-kv[1], kv[0]))[:8]
            ]
            s24 = ipv4_slash24(ip)
            peers_24 = max(0, len(subnet_ips_24h.get(s24, set())) - (1 if ip in subnet_ips_24h.get(s24, set()) else 0))

            tempo = _compute_tempo(
                active_days_30d=active_days_30d,
                first_24h_ms=int(info["first_24h_ms"]),
                last_24h_ms=int(info["last_24h_ms"]),
                distinct_hours_24h=len(info["hours_24h"]),
            )

            # v1.1.0 kill-chain alignment: blocked WAN probes are NOT an active
            # internal kill chain unless the IP also reached LAN or triggered an
            # explicit post-perimeter/internal stage.
            effective_kill_chain = bool(
                info["raw_in_kill_chain"] and (info["reached_lan"] or info["allowed_count_24h"] > 0)
            )
            info["real_internal_kill_chain"] = effective_kill_chain

            candidates[ip] = {
                "ip": ip,
                "event_count_24h": int(info["event_count_24h"]),
                "blocked_count_24h": int(info["blocked_count_24h"]),
                "allowed_count_24h": int(info["allowed_count_24h"]),
                "reached_lan": bool(info["reached_lan"]),
                "raw_max_event_sev": int(info["raw_max_event_sev"]),
                "reached_max_event_sev": int(info["reached_max_event_sev"]),
                "in_kill_chain": effective_kill_chain,
                "real_internal_kill_chain": bool(info["real_internal_kill_chain"]),
                "crowdsec_banned": bool(info["crowdsec_banned"]),
                "target_ports": top_ports,
                "sensors_seen": sorted(info["sensors"]),
                "tempo": tempo,
                "first_seen_ever_ms": first_seen_ever_ms,
                "last_seen_ms": last_seen_ms,
                "active_days_30d": active_days_30d,
                "total_events_30d": total_events_30d,
                "subnet_24_peers_24h": peers_24,
            }
    finally:
        con.close()
    return candidates


def load_local_crowdsec_cache() -> set[str]:
    """
    Passively read any local CrowdSec decision cache file on the Local if present.
    Never probes external IPs.
    """
    banned: set[str] = set()
    for p in (
        Path("/var/lib/honksec/state/crowdsec-decisions.json"),
        Path("/var/lib/honksec/state/gooseintel/crowdsec_decisions.json"),
    ):
        if p.exists():
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(data, list):
                    for item in data:
                        val = item.get("value") if isinstance(item, dict) else str(item)
                        if val and is_public_routable_ip(val.split("/")[0]):
                            banned.add(val.split("/")[0])
            except Exception:
                pass
    return banned


# ---------------------------------------------------------------------------
# Cache + Passive Enrichment + Plain-English Verdict + Server Rattle Scoring
# ---------------------------------------------------------------------------
def load_json_file(path: Path, default):
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return default
    return default


def save_json_file(path: Path, data) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)


def enrich_ip_passive(ip: str, tor_exits: set[str]) -> dict:
    """
    Gather all strictly passive third-party intelligence for one public IP:
      1. Team Cymru DNS (ASN, BGP prefix, Country, AS Org)
      2. Public RDAP (org, country, CIDR, ASN) + RIPEstat fallback if ASN blank
      3. Reverse DNS PTR
      4. Shodan InternetDB (ports, vulns, tags, hostnames, CPEs)
      5. Tor exit list membership
    """
    cymru = passive_cymru_asn_lookup(ip)
    rdap = passive_rdap_lookup(ip)
    ptr = passive_ptr_lookup(ip)
    shodan = passive_shodan_internetdb(ip)

    asn = cymru.get("asn") or rdap.get("asn") or ""
    country = cymru.get("country") or rdap.get("country") or ""
    cidr = rdap.get("network_cidr") or cymru.get("network_cidr") or ""

    if not asn:
        ripe = passive_ripestat_fallback(ip)
        asn = ripe.get("asn") or ""
        if not cidr:
            cidr = ripe.get("network_cidr") or ""

    # Prefer descriptive RDAP org; fall back to Team Cymru AS org name
    rdap_org = rdap.get("org") or ""
    cymru_org = cymru.get("org") or ""
    if rdap_org and "abuse contact role" not in rdap_org.lower():
        org = rdap_org
    elif cymru_org:
        org = cymru_org
    else:
        org = rdap_org

    haystack = " ".join(
        [
            org,
            asn,
            cidr,
            ptr,
            " ".join(shodan.get("tags", [])),
            " ".join(shodan.get("hostnames", [])),
            " ".join(shodan.get("cpes", [])),
        ]
    ).lower()

    is_tor = (ip in tor_exits) or ("tor" in shodan.get("tags", []))
    is_scanner = any(k in haystack for k in SCANNER_KEYWORDS)
    is_cloud = any(k in haystack for k in CLOUD_VPS_KEYWORDS) or ("cloud" in shodan.get("tags", []))
    is_proxy = any(k in haystack for k in PROXY_BULLETPROOF_KEYWORDS) or any(k in haystack for k in EXTRA_PROXY_ORG_KEYWORDS) or any(
        t in shodan.get("tags", []) for t in ("vpn", "proxy", "tor")
    )

    return {
        "schema_version": CACHE_SCHEMA_VERSION,
        "ip": ip,
        "enriched_at": int(time.time()),
        "asn": asn[:64],
        "org": org[:256],
        "country": country[:16],
        "network_cidr": cidr[:64],
        "ptr_host": ptr,
        "is_tor": bool(is_tor),
        "shodan_ports": shodan.get("ports", []),
        "shodan_vulns": shodan.get("vulns", []),
        "shodan_tags": shodan.get("tags", []),
        "shodan_hostnames": shodan.get("hostnames", []),
        "shodan_cpes": shodan.get("cpes", []),
        "shodan_open_ports": len(shodan.get("ports", [])),
        "shodan_vuln_count": len(shodan.get("vulns", [])),
        "is_scanner_tag": bool(is_scanner),
        "is_cloud_vps": bool(is_cloud),
        "is_bulletproof_or_proxy": bool(is_proxy),
    }


# Bitmask constants mirroring gooseintel/rattle/core/src/lib.rt (GUARD_FLAG_*).
GUARD_FLAG_REACHED_LAN = 1
GUARD_FLAG_REAL_KILL_CHAIN = 2
GUARD_FLAG_BL_FEODO = 4
GUARD_FLAG_BL_SPAMHAUS = 8
GUARD_FLAG_BL_FIREHOL = 16
GUARD_FLAG_BL_OTHER = 32
GUARD_FLAG_IS_TOR = 64
GUARD_FLAG_REPEAT_30D = 128

_SEV_NAME_TO_CODE = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_SEV_CODE_TO_NAME = {0: "INFO", 1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}


def build_guardrail_flags(row: dict) -> int:
    """
    Pack a GooseIntel dossier row's guardrail booleans into the 8-bit bitmask
    consumed by the formally verified Rattle core (//core:gooseintel_audit_core).
    """
    flags = 0
    if bool(row.get("reached_lan")) or int(row.get("allowed_count_24h", 0)) > 0:
        flags |= GUARD_FLAG_REACHED_LAN
    if bool(row.get("real_internal_kill_chain")):
        flags |= GUARD_FLAG_REAL_KILL_CHAIN
    bl_hits = row.get("blocklist_hits") or []
    for b in bl_hits:
        if b == "feodo_c2":
            flags |= GUARD_FLAG_BL_FEODO
        elif b == "spamhaus_drop":
            flags |= GUARD_FLAG_BL_SPAMHAUS
        elif b == "firehol_level1":
            flags |= GUARD_FLAG_BL_FIREHOL
        elif b:
            flags |= GUARD_FLAG_BL_OTHER
    if bool(row.get("is_tor")):
        flags |= GUARD_FLAG_IS_TOR
    if int(row.get("active_days_30d", 0)) >= 2:
        flags |= GUARD_FLAG_REPEAT_30D
    return flags


def _compute_v11_rattle_max_sev_py(flags: int, reached_max_sev: int, raw_max_sev: int) -> int:
    """
    Pure-Python fallback for guardrail_rattle_max_sev in exact parity with
    gooseintel/rattle/core/src/lib.rt.
    """
    reached = bool(flags & GUARD_FLAG_REACHED_LAN)
    real_kc = bool(flags & GUARD_FLAG_REAL_KILL_CHAIN)
    has_feodo = bool(flags & GUARD_FLAG_BL_FEODO)
    has_high_bl = bool(flags & (GUARD_FLAG_BL_FEODO | GUARD_FLAG_BL_SPAMHAUS | GUARD_FLAG_BL_FIREHOL))
    has_any_bl = bool(flags & (GUARD_FLAG_BL_FEODO | GUARD_FLAG_BL_SPAMHAUS | GUARD_FLAG_BL_FIREHOL | GUARD_FLAG_BL_OTHER))
    is_tor = bool(flags & GUARD_FLAG_IS_TOR)
    is_repeat = bool(flags & GUARD_FLAG_REPEAT_30D)

    if reached or real_kc:
        base = max(int(reached_max_sev), int(raw_max_sev), 3)
        if has_feodo:
            base = max(base, 4)
        elif has_high_bl:
            base = max(base, 3)
        return min(4, base)

    if has_any_bl or is_tor or is_repeat:
        return 2
    return 1


def _run_local_guardrails_rattle(
    raw_score: int,
    raw_sev: str,
    raw_actionable: bool,
    flags: int,
    reached_max_sev: int,
    raw_max_sev: int,
    ip: str = "198.51.100.1",
) -> dict | None:
    """
    Invoke a local compiled gooseintel-audit binary in --guardrails mode when
    GOOSEINTEL_LOCAL_RATTLE_BIN points to an executable file. Returns None if
    not configured or if the binary does not support --guardrails, allowing the
    caller to fall back cleanly to the exact-parity Python implementation.
    """
    local_bin = os.environ.get("GOOSEINTEL_LOCAL_RATTLE_BIN", "").strip()
    if not local_bin or not os.path.isfile(local_bin) or not os.access(local_bin, os.X_OK):
        return None
    sev_code = _SEV_NAME_TO_CODE.get(str(raw_sev or "INFO").upper(), 0)
    clamped_score = max(0, min(255, int(raw_score)))
    payload = (
        f"{ip}\t{clamped_score}\t{sev_code}\t{1 if raw_actionable else 0}\t"
        f"{flags & 0xFF}\t{max(0, min(255, int(reached_max_sev)))}\t{max(0, min(255, int(raw_max_sev)))}\n"
    )
    try:
        proc = subprocess.run(
            [local_bin, "--guardrails"],
            input=payload,
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )
    except Exception:
        return None
    if proc.returncode != 0:
        return None
    for line in proc.stdout.splitlines():
        cols = line.split("\t")
        if len(cols) == 5 and cols[0] == ip:
            return {
                "rattle_max_sev": int(cols[1]),
                "risk_score": int(cols[2]),
                "severity": cols[3],
                "actionable": cols[4] == "1",
            }
    return None


def compute_v11_rattle_max_sev(row: dict) -> int:
    """
    Sync max_event_sev fed into Server's formally verified Rattle classifier
    with HonkSec v1.1.0 noise rules (backed by //core:gooseintel_audit_core
    guardrail_rattle_max_sev when GOOSEINTEL_LOCAL_RATTLE_BIN is set, with
    exact-parity Python fallback):
      - 100% blocked WAN probes (not reached_lan and allowed_count_24h == 0):
        capped at LOW (1) for routine drive-by scans, or MEDIUM (2) if the IP
        is on a passive blocklist, Tor exit, or multi-day repeat offender.
      - Reached LAN / allowed traffic / internal kill-chain: pass real severity
        (elevated to >= 3 if also matched on Feodo C2, Spamhaus DROP, or FireHOL L1).
    """
    flags = build_guardrail_flags(row)
    reached_max = int(row.get("reached_max_event_sev", 0))
    raw_max = int(row.get("raw_max_event_sev", 0))
    rattle_res = _run_local_guardrails_rattle(
        raw_score=0,
        raw_sev="INFO",
        raw_actionable=False,
        flags=flags,
        reached_max_sev=reached_max,
        raw_max_sev=raw_max,
        ip=str(row.get("ip") or "198.51.100.1"),
    )
    if rattle_res is not None:
        return rattle_res["rattle_max_sev"]
    return _compute_v11_rattle_max_sev_py(flags, reached_max, raw_max)


def classify_with_rattle(rows: list[dict]) -> dict[str, dict]:
    """
    Pipe 11-column TSV rows into Server's formally verified Rattle binary
    (/usr/local/bin/gooseintel-audit --audit --summary) over SSH and parse
    the 6-column deterministic verdicts.
    """
    if not rows:
        return {}

    lines = [
        "ip\tis_tor\tcrowdsec_banned\tshodan_vuln_count\tshodan_open_ports\t"
        "is_scanner_tag\tis_cloud_vps\tis_bulletproof_or_proxy\t"
        "event_count_24h\tmax_event_sev\tin_kill_chain"
    ]
    for r in rows:
        lines.append(
            "\t".join(
                [
                    str(r["ip"]),
                    "1" if r.get("is_tor") else "0",
                    "1" if r.get("crowdsec_banned") else "0",
                    str(int(r.get("shodan_vuln_count", 0))),
                    str(int(r.get("shodan_open_ports", 0))),
                    "1" if r.get("is_scanner_tag") else "0",
                    "1" if r.get("is_cloud_vps") else "0",
                    "1" if r.get("is_bulletproof_or_proxy") else "0",
                    str(int(r.get("event_count_24h", 0))),
                    str(int(r.get("rattle_max_event_sev", 1))),
                    "1" if r.get("in_kill_chain") else "0",
                ]
            )
        )

    tsv_payload = "\n".join(lines) + "\n"
    proc = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", SERVER_HOST, f"{RATTLE_BIN} --audit --summary"],
        input=tsv_payload,
        text=True,
        capture_output=True,
        timeout=30,
        check=True,
    )

    verdicts: dict[str, dict] = {}
    for line in proc.stdout.splitlines():
        cols = line.split("\t")
        if len(cols) != 6:
            continue
        verdicts[cols[0]] = {
            "category": cols[1],
            "severity": cols[2],
            "risk_score": int(cols[3]),
            "actionable": cols[4] == "1",
            "attribution_note": cols[5],
        }
    return verdicts


def _apply_v11_scoring_guardrails_py(
    raw_score: int,
    raw_sev: str,
    raw_actionable: bool,
    flags: int,
) -> tuple[int, str, bool]:
    """
    Pure-Python fallback for apply_guardrails_{score,severity,actionable} in
    exact parity with gooseintel/rattle/core/src/lib.rt.
    """
    reached = bool(flags & GUARD_FLAG_REACHED_LAN)
    real_kc = bool(flags & GUARD_FLAG_REAL_KILL_CHAIN)
    has_feodo = bool(flags & GUARD_FLAG_BL_FEODO)
    has_spamhaus = bool(flags & GUARD_FLAG_BL_SPAMHAUS)
    has_any_bl = bool(flags & (GUARD_FLAG_BL_FEODO | GUARD_FLAG_BL_SPAMHAUS | GUARD_FLAG_BL_FIREHOL | GUARD_FLAG_BL_OTHER))
    is_tor = bool(flags & GUARD_FLAG_IS_TOR)
    is_repeat = bool(flags & GUARD_FLAG_REPEAT_30D)

    score = max(0, min(100, int(raw_score)))
    sev_code = _SEV_NAME_TO_CODE.get(str(raw_sev or "INFO").upper(), 0)
    actionable = bool(raw_actionable)

    # Boost score when passive blocklists confirm malicious infrastructure
    if has_any_bl:
        bl_boost = 15 if has_feodo else (10 if has_spamhaus else 6)
        score = min(100, score + bl_boost)

    if not reached and not real_kc:
        # 100% blocked at WAN perimeter -> cap at MEDIUM (max 49) & non-actionable
        cap = 49 if (has_any_bl or is_tor or is_repeat) else 34
        score = min(score, cap)
        actionable = False
        sev_code = 2 if score >= 35 else (1 if score >= 15 else 0)
    else:
        # Reached LAN or triggered internal kill chain -> ensure high visibility
        if has_feodo:
            score = max(score, 90)
            sev_code = 4
            actionable = True
        elif score >= 70 or reached:
            score = max(score, 70)
            if sev_code <= 2:
                sev_code = 3
            actionable = True

    return max(0, min(100, score)), _SEV_CODE_TO_NAME[sev_code], actionable


def apply_v11_scoring_guardrails(row: dict, verdict: dict) -> dict:
    """
    Apply HonkSec v1.1.0 post-classification guardrails so blocked-at-WAN
    background radiation never crowds out real threats that reached the LAN
    or matched high-confidence C2 / blocklist feeds.

    Uses the formally verified Rattle core (gooseintel-audit --guardrails)
    when GOOSEINTEL_LOCAL_RATTLE_BIN is configured, with exact-parity Python
    fallback.
    """
    v = dict(verdict)
    flags = build_guardrail_flags(row)
    raw_score = max(0, min(100, int(v.get("risk_score", 0))))
    raw_sev = str(v.get("severity", "INFO")).upper()
    raw_actionable = bool(v.get("actionable", False))

    rattle_res = _run_local_guardrails_rattle(
        raw_score=raw_score,
        raw_sev=raw_sev,
        raw_actionable=raw_actionable,
        flags=flags,
        reached_max_sev=int(row.get("reached_max_event_sev", 0)),
        raw_max_sev=int(row.get("raw_max_event_sev", 0)),
        ip=str(row.get("ip") or "198.51.100.1"),
    )
    if rattle_res is not None:
        v["risk_score"] = rattle_res["risk_score"]
        v["severity"] = rattle_res["severity"]
        v["actionable"] = rattle_res["actionable"]
        return v

    score, sev, actionable = _apply_v11_scoring_guardrails_py(
        raw_score=raw_score,
        raw_sev=raw_sev,
        raw_actionable=raw_actionable,
        flags=flags,
    )
    v["risk_score"] = score
    v["severity"] = sev
    v["actionable"] = actionable
    return v


def build_verdict_text(dossier: dict) -> str:
    """
    Generate a concise, plain-English "So What?" verdict explaining who the
    IP belongs to, what it actually did to the monitored network, any passive
    blocklist/repeat-offender context, and whether action is needed.
    """
    org = dossier.get("org") or "Unknown network"
    asn = dossier.get("asn") or ""
    cc = dossier.get("country") or ""
    meta_bits = [b for b in (asn, cc) if b]
    who = f"{org} ({', '.join(meta_bits)})" if meta_bits else org

    blocked = int(dossier.get("blocked_count_24h", 0))
    allowed = int(dossier.get("allowed_count_24h", 0))
    reached = bool(dossier.get("reached_lan"))
    ports = dossier.get("target_ports") or []
    ports_str = ", ".join(ports[:3]) if ports else ""
    bl_hits = dossier.get("blocklist_hits") or []
    days = int(dossier.get("active_days_30d", 0))
    peers_24 = int(dossier.get("subnet_24_peers_24h", 0))
    cs_banned = bool(dossier.get("crowdsec_banned"))
    is_tor = bool(dossier.get("is_tor"))

    cat_label = {
        "targeted_cloud_vps": "Cloud/VPS host",
        "known_mass_scanner": "Known internet scanner",
        "tor_exit_node": "Tor exit node",
        "bulletproof_or_proxy": "VPN/proxy host",
        "compromised_host": "Compromised host",
        "active_c2_or_botnet": "Suspected C2/botnet host",
    }.get(str(dossier.get("category") or ""), "External host")

    # Opening: what it did locally
    if reached or allowed > 0:
        port_clause = f" targeting {ports_str}" if ports_str else ""
        action_summary = (
            f"{cat_label} on {who} reached LAN / passed perimeter "
            f"({allowed} allowed, {blocked} blocked in 24h{port_clause})"
        )
    elif blocked > 0:
        port_clause = f" probing {ports_str}" if ports_str else ""
        action_summary = (
            f"Blocked drive-by probe from {cat_label.lower()} on {who} — "
            f"all {blocked} packet(s) dropped at WAN{port_clause}, 0 reached LAN"
        )
    else:
        action_summary = f"Historical {cat_label.lower()} on {who} — 0 active packets in the last 24h"

    # Middle context: repeat offender, campaign peers, blocklists
    extras: list[str] = []
    if days >= 2:
        extras.append(f"repeat offender ({days} active days in 30d)")
    if peers_24 >= 2:
        extras.append(f"{peers_24} other peer IP(s) active in same /24")
    if bl_hits:
        extras.append("listed on " + ", ".join(bl_hits))
    if is_tor:
        extras.append("Tor exit node")
    if cs_banned:
        extras.append("CrowdSec banned")

    mid = ("; " + "; ".join(extras)) if extras else ""

    # Closing: plain-English action cue
    if reached or allowed > 0:
        cue = "Verify CrowdSec ban and review targeted service logs." if not cs_banned else "CrowdSec ban active — confirm no post-auth activity."
    elif "feodo_c2" in bl_hits:
        cue = "High-confidence C2 list hit — confirm zero outbound LAN traffic to this IP."
    elif bl_hits or days >= 3:
        cue = "Perimeter held; keep under passive watch."
    else:
        cue = "No action needed."

    return f"{action_summary}{mid}. {cue}"


# ---------------------------------------------------------------------------
# FlockWatch 24h Performance & Health Summary Compiler (for PelicanBrief)
# ---------------------------------------------------------------------------
def compile_flockwatch_perf_summary() -> dict | None:
    """
    Read GET http://192.0.2.33:8095/api/flockwatch and compile a structured,
    PelicanBrief-ready 24h Performance & Health Summary with plain-English
    operational takeaways.
    """
    fw = http_get_json(f"{GOOSEWATCH_BASE_URL}/api/flockwatch", timeout=8)
    if not isinstance(fw, dict):
        log("FlockWatch API unavailable; skipping performance summary this run")
        return None

    latest = fw.get("latest") or {}
    rollups = fw.get("rollups_24h") or {}
    resources = fw.get("resources") or []
    heals = fw.get("heals") or []

    health_score = int(latest.get("health_score") if latest.get("health_score") is not None else 100)
    health_grade = str(latest.get("health_grade") or "A+")
    local_host = latest.get("local_host") or {}
    sqlite_db = latest.get("sqlite_db") or {}
    goosewatch = latest.get("goosewatch") or {}
    flags = latest.get("flags") or {}

    hung_count = int(flags.get("hung_count") or 0)
    retry_loop_count = int(flags.get("retry_loop_count") or 0)
    stale_count = int(flags.get("stale_count") or 0)
    heals_24h = int(rollups.get("heals_24h") if rollups.get("heals_24h") is not None else len(heals))

    flagged_resources = []
    healthy_resources = 0
    for res in resources:
        if not isinstance(res, dict):
            continue
        cls = str(res.get("classification") or "healthy")
        if cls == "healthy":
            healthy_resources += 1
        else:
            flagged_resources.append(
                {
                    "resource": res.get("resource", "unknown"),
                    "classification": cls,
                    "severity": res.get("severity", "INFO"),
                    "reason": res.get("reason", ""),
                }
            )

    status = "HEALTHY" if health_score >= 90 and not flagged_resources else (
        "DEGRADED" if health_score >= 70 else "CRITICAL"
    )

    takeaways: list[str] = []
    if status == "HEALTHY":
        takeaways.append(
            f"FlockWatch Health: {health_score}/100 ({health_grade}) — HonkSec is running smoothly on the monitoring host."
        )
    else:
        takeaways.append(f"FlockWatch Health: {health_score}/100 ({health_grade}).")

    takeaways.append(
        f"Local vitals: load {local_host.get('load_1m', 0):.2f} (24h peak {rollups.get('peak_load_1m', local_host.get('load_1m', 0)):.2f}), "
        f"RAM {local_host.get('mem_used_mb', 0)}/{local_host.get('mem_total_mb', 0)} MiB used ({local_host.get('mem_avail_mb', 0)} MiB free), "
        f"temp {local_host.get('temp_c', 0):.1f}C (24h peak {rollups.get('peak_temp_c', local_host.get('temp_c', 0)):.1f}C), "
        f"disk {local_host.get('disk_pct', 0):.1f}% ({local_host.get('disk_free_gb', 0):.1f} GB free)."
    )
    takeaways.append(
        f"GooseWatch SQLite DB: {sqlite_db.get('db_size_mb', 0):.1f} MB, WAL {sqlite_db.get('wal_size_mb', 0):.1f} MB "
        f"(24h peak WAL {rollups.get('peak_wal_mb', sqlite_db.get('wal_size_mb', 0)):.1f} MB)."
    )

    if flagged_resources:
        names = ", ".join(f"{r['resource']} ({r['classification']}/{r['severity']})" for r in flagged_resources[:5])
        takeaways.append(
            f"Resource alerts ({len(flagged_resources)} of {len(resources)} flagged; hung={hung_count}, retry_loops={retry_loop_count}, stale={stale_count}): {names}."
        )
    else:
        takeaways.append(
            f"All {healthy_resources} monitored HonkSec resources are healthy with zero hangs, zero toxic retry loops, and zero stale feeds."
        )

    if heals_24h > 0:
        takeaways.append(f"Bounded self-healing ran {heals_24h} intervention(s) in the last 24h.")
    else:
        takeaways.append("Zero self-heal interventions needed in the last 24h.")

    summary_text = " ".join(takeaways)
    now_ms = int(time.time() * 1000)

    return {
        "ts_ms": now_ms,
        "window_hours": 24,
        "health_score": health_score,
        "health_grade": health_grade,
        "status": status,
        "summary_text": summary_text,
        "takeaways": takeaways,
        "local_host": {
            "load_1m": local_host.get("load_1m", 0.0),
            "load_5m": local_host.get("load_5m", 0.0),
            "load_15m": local_host.get("load_15m", 0.0),
            "peak_load_1m_24h": rollups.get("peak_load_1m", local_host.get("load_1m", 0.0)),
            "mem_used_mb": local_host.get("mem_used_mb", 0),
            "mem_avail_mb": local_host.get("mem_avail_mb", 0),
            "mem_total_mb": local_host.get("mem_total_mb", 0),
            "min_mem_avail_mb_24h": rollups.get("min_mem_avail_mb", local_host.get("mem_avail_mb", 0)),
            "temp_c": local_host.get("temp_c", 0.0),
            "peak_temp_c_24h": rollups.get("peak_temp_c", local_host.get("temp_c", 0.0)),
            "disk_pct": local_host.get("disk_pct", 0.0),
            "disk_free_gb": local_host.get("disk_free_gb", 0.0),
        },
        "sqlite_db": {
            "db_size_mb": sqlite_db.get("db_size_mb", 0.0),
            "wal_size_mb": sqlite_db.get("wal_size_mb", 0.0),
            "peak_wal_mb_24h": rollups.get("peak_wal_mb", sqlite_db.get("wal_size_mb", 0.0)),
        },
        "goosewatch": {
            "rss_mb": goosewatch.get("rss_mb", 0.0),
            "cpu_pct": goosewatch.get("cpu_pct", 0.0),
            "restarts_1h": goosewatch.get("restarts_1h", 0),
        },
        "flags": {
            "hung_count": hung_count,
            "retry_loop_count": retry_loop_count,
            "stale_count": stale_count,
            "heals_24h": heals_24h,
        },
        "resources_total": len(resources),
        "resources_healthy": healthy_resources,
        "flagged_resources": flagged_resources,
        "recent_heals": heals[:10],
        "rollups_24h": rollups,
    }


# ---------------------------------------------------------------------------
# Main Run Loop
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Phase 3: Strictly Passive Outbound Destination Enrichment (GooseBeacon)
# ---------------------------------------------------------------------------
def enrich_passive_outbound_destinations(
    db_path: Path,
    bl_index: dict,
    known_dossiers: dict[str, dict],
    now_ms: int,
) -> dict:
    """
    Passively enrich GooseBeacon outbound destination domains and public IPs
    using ONLY local SQLite telemetry, cached local blocklists, and already-
    cached passive intel_dossiers. Strictly ZERO active packets or outbound
    probes are ever sent to any external target IP or domain.
    """
    result: dict = {
        "schema_version": "1.0.0",
        "passive_only": True,
        "generated_ms": now_ms,
        "destinations": {},
        "by_client_ip": {},
    }
    if not Path(db_path).is_file():
        return result

    cutoff_24h_ms = now_ms - 24 * 3600 * 1000
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10.0)
    con.row_factory = sqlite3.Row
    try:
        rows = con.execute(
            """
            SELECT src_ip, dst_ip, risk_code, flags_csv, known_noise, noise_reason
            FROM events
            WHERE ts_ms >= ?
              AND source_tool = 'goosebeacon'
              AND dst_ip != ''
            """,
            (cutoff_24h_ms,),
        ).fetchall()
    except sqlite3.OperationalError:
        rows = []
    finally:
        con.close()

    suspicious_tlds = (".ru", ".cn", ".tk", ".top", ".xyz", ".pw", ".cc", ".su", ".onion")
    dest_agg: dict[str, dict] = {}
    for r in rows:
        # Events quieted only because BirdBrain finds the device nominal
        # (honksec_dedup.py) still count toward destination reputation.
        if int(r["known_noise"] or 0) == 1 and r["noise_reason"] != "birdbrain-nominal":
            continue
        dest = str(r["dst_ip"] or "").strip().lower()
        src_ip = str(r["src_ip"] or "").strip()
        if not dest:
            continue
        entry = dest_agg.setdefault(
            dest,
            {
                "dest": dest,
                "is_ip": is_public_routable_ip(dest),
                "clients": set(),
                "max_risk_code": 0,
                "flags": set(),
                "hits_24h": 0,
            },
        )
        entry["hits_24h"] += 1
        if src_ip:
            entry["clients"].add(src_ip)
        rc = int(r["risk_code"] or 0)
        if rc > entry["max_risk_code"]:
            entry["max_risk_code"] = rc
        for fl in str(r["flags_csv"] or "").lower().split(","):
            fl = fl.strip()
            if fl and fl != "none":
                entry["flags"].add(fl)

    by_client: dict[str, dict] = {}
    for dest, info in sorted(dest_agg.items()):
        score = 0
        bl_hits: list[str] = []
        category = "outbound_benign"
        dossier_ref = known_dossiers.get(dest)

        if info["is_ip"]:
            bl_hits = bl_index.match_ip(dest) if bl_index is not None else []
            if bl_hits:
                score += min(65, 35 + 15 * len(bl_hits))
                category = "outbound_blocklist_ip"
            if dossier_ref:
                score = max(score, int(dossier_ref.get("risk_score") or 0))
                if dossier_ref.get("is_tor"):
                    score = min(100, score + 25)
                    category = "outbound_tor_exit"
            if "iot-raw-ip-egress" in info["flags"]:
                score = min(100, score + 20)
                if category == "outbound_benign":
                    category = "outbound_raw_ip_egress"
        else:
            if any(dest.endswith(tld) for tld in suspicious_tlds):
                score += 20
            if "dga-suspect" in info["flags"] or "dga" in info["flags"]:
                score += 40
                category = "outbound_dga_domain"
            if "dns-tunnel-label" in info["flags"] or "dns-tunnel" in info["flags"]:
                score += 35
                category = "outbound_dns_tunnel"
            if "rare-external-dest" in info["flags"] and info["max_risk_code"] >= 3:
                score += 20
                if category == "outbound_benign":
                    category = "outbound_rare_dest"

        score = max(0, min(100, score))
        clients_sorted = sorted(info["clients"])
        result["destinations"][dest] = {
            "dest": dest,
            "is_ip": info["is_ip"],
            "risk_score": score,
            "category": category,
            "blocklist_hits": bl_hits,
            "flags": sorted(info["flags"]),
            "hits_24h": info["hits_24h"],
            "clients": clients_sorted,
            "passive_only": True,
        }
        for cip in clients_sorted:
            ce = by_client.setdefault(cip, {"max_outbound_risk": 0, "flagged_destinations": []})
            if score > ce["max_outbound_risk"]:
                ce["max_outbound_risk"] = score
            if score >= 30:
                ce["flagged_destinations"].append(
                    {"dest": dest, "risk_score": score, "category": category, "blocklist_hits": bl_hits}
                )

    result["by_client_ip"] = by_client
    try:
        OUTBOUND_INTEL_PATH.parent.mkdir(parents=True, exist_ok=True)
        tmp = OUTBOUND_INTEL_PATH.with_suffix(".json.tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2, sort_keys=True)
        os.replace(tmp, OUTBOUND_INTEL_PATH)
    except Exception as exc:
        log(f"WARN: failed writing outbound_intel.json: {exc}")
    return result


def main() -> int:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    lock_fd = os.open(str(LOCK_PATH), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log("Another gooseintel.py instance is already running; exiting cleanly.")
        return 0

    try:
        now = time.time()
        now_ms = int(now * 1000)
        today_str = datetime.datetime.now(LOCAL_TZ).strftime("%Y-%m-%d")

        # 1. Load cached Tor exits + passive blocklist feeds + CrowdSec cache + dossier cache
        tor_exits = load_tor_exit_set()
        blocklists = PassiveBlocklistIndex()
        blocklists.load_all()
        crowdsec_ips = load_local_crowdsec_cache()
        cache: dict[str, dict] = load_json_file(DOSSIER_CACHE_PATH, {})
        emitted: dict[str, str] = load_json_file(EMITTED_STATE_PATH, {})

        # Prune expired cache entries older than 7 days to keep state compact
        cache = {
            ip: entry
            for ip, entry in cache.items()
            if isinstance(entry, dict) and (now - int(entry.get("enriched_at", 0))) < (7 * 86400)
        }
        emitted = {k: v for k, v in emitted.items() if v == today_str}

        # 2. Scan GooseWatch SQLite (read-only) & build local attack profiles
        candidates = scan_external_ips_with_profiles()
        enriched_this_run = 0
        rows_for_rattle: list[dict] = []

        for ip, ev_ctx in sorted(
            candidates.items(),
            key=lambda kv: (
                kv[1]["reached_lan"],
                kv[1]["allowed_count_24h"],
                kv[1]["in_kill_chain"],
                kv[1]["raw_max_event_sev"],
                kv[1]["event_count_24h"],
            ),
            reverse=True,
        ):
            cached = cache.get(ip)
            is_fresh = (
                isinstance(cached, dict)
                and int(cached.get("schema_version", 1)) >= CACHE_SCHEMA_VERSION
                and (now - int(cached.get("enriched_at", 0))) < DOSSIER_TTL_SEC
            )

            if not is_fresh:
                if enriched_this_run < MAX_NEW_IPS_PER_RUN:
                    cached = enrich_ip_passive(ip, tor_exits)
                    cache[ip] = cached
                    enriched_this_run += 1
                else:
                    if not isinstance(cached, dict):
                        continue

            bl_hits = blocklists.match_ip(ip)
            row = dict(cached)
            row["crowdsec_banned"] = bool(ev_ctx.get("crowdsec_banned") or (ip in crowdsec_ips))
            row["event_count_24h"] = int(ev_ctx.get("event_count_24h", 0))
            row["blocked_count_24h"] = int(ev_ctx.get("blocked_count_24h", 0))
            row["allowed_count_24h"] = int(ev_ctx.get("allowed_count_24h", 0))
            row["reached_lan"] = bool(ev_ctx.get("reached_lan", False))
            row["raw_max_event_sev"] = int(ev_ctx.get("raw_max_event_sev", 0))
            row["reached_max_event_sev"] = int(ev_ctx.get("reached_max_event_sev", 0))
            row["in_kill_chain"] = bool(ev_ctx.get("in_kill_chain", False))
            row["real_internal_kill_chain"] = bool(ev_ctx.get("real_internal_kill_chain", False))
            row["target_ports"] = list(ev_ctx.get("target_ports") or [])
            row["sensors_seen"] = list(ev_ctx.get("sensors_seen") or [])
            row["tempo"] = str(ev_ctx.get("tempo") or "one_shot_burst")
            row["first_seen_ever_ms"] = int(ev_ctx.get("first_seen_ever_ms") or now_ms)
            row["last_seen_ms"] = int(ev_ctx.get("last_seen_ms") or now_ms)
            row["active_days_30d"] = int(ev_ctx.get("active_days_30d", 0))
            row["total_events_30d"] = int(ev_ctx.get("total_events_30d", 0))
            row["subnet_24_peers_24h"] = int(ev_ctx.get("subnet_24_peers_24h", 0))
            row["blocklist_hits"] = bl_hits
            row["blocklist_count"] = len(bl_hits)
            row["rattle_max_event_sev"] = compute_v11_rattle_max_sev(row)
            rows_for_rattle.append(row)

        # Compute ASN peer counts across active 24h enriched IPs
        asn_counts: dict[str, int] = {}
        for r in rows_for_rattle:
            a = str(r.get("asn") or "").strip()
            if a:
                asn_counts[a] = asn_counts.get(a, 0) + 1
        for r in rows_for_rattle:
            a = str(r.get("asn") or "").strip()
            r["asn_peers_24h"] = max(0, asn_counts.get(a, 0) - 1) if a else 0

        save_json_file(DOSSIER_CACHE_PATH, cache)

        # 3. Classify all active external IP dossiers with Server's verified Rattle core
        verdicts = classify_with_rattle(rows_for_rattle) if rows_for_rattle else {}
        dossiers_to_post: list[dict] = []
        ingest_events: list[dict] = []
        actionable_dossiers = 0

        for row in rows_for_rattle:
            ip = row["ip"]
            raw_v = verdicts.get(ip)
            if not raw_v:
                continue
            v = apply_v11_scoring_guardrails(row, raw_v)

            dossier = {
                "ip": ip,
                "first_seen_ms": row["first_seen_ever_ms"] or now_ms,
                "last_enriched_ms": now_ms,
                "category": v["category"],
                "severity": v["severity"],
                "risk_score": v["risk_score"],
                "actionable": bool(v["actionable"]),
                "attribution_note": v["attribution_note"],
                "asn": row.get("asn", ""),
                "org": row.get("org", ""),
                "country": row.get("country", ""),
                "network_cidr": row.get("network_cidr", ""),
                "ptr_host": row.get("ptr_host", ""),
                "is_tor": bool(row.get("is_tor")),
                "crowdsec_banned": bool(row.get("crowdsec_banned")),
                "shodan_vuln_count": int(row.get("shodan_vuln_count", 0)),
                "shodan_open_ports": int(row.get("shodan_open_ports", 0)),
                "is_scanner_tag": bool(row.get("is_scanner_tag")),
                "is_cloud_vps": bool(row.get("is_cloud_vps")),
                "is_bulletproof_or_proxy": bool(row.get("is_bulletproof_or_proxy")),
                "event_count_24h": int(row.get("event_count_24h", 0)),
                "max_event_sev": int(row.get("rattle_max_event_sev", 1)),
                "in_kill_chain": bool(row.get("in_kill_chain")),
                "shodan_tags": row.get("shodan_tags", []),
                "shodan_ports": row.get("shodan_ports", []),
                "shodan_vulns": row.get("shodan_vulns", []),
                "shodan_hostnames": row.get("shodan_hostnames", []),
                "shodan_cpes": row.get("shodan_cpes", []),
                # Upgrade 1: Local attack profile
                "blocked_count_24h": int(row.get("blocked_count_24h", 0)),
                "allowed_count_24h": int(row.get("allowed_count_24h", 0)),
                "reached_lan": bool(row.get("reached_lan", False)),
                "target_ports": row.get("target_ports", []),
                "sensors_seen": row.get("sensors_seen", []),
                "tempo": row.get("tempo", "one_shot_burst"),
                "first_seen_ever_ms": int(row.get("first_seen_ever_ms", 0)),
                "last_seen_ms": int(row.get("last_seen_ms", 0)),
                "active_days_30d": int(row.get("active_days_30d", 0)),
                "total_events_30d": int(row.get("total_events_30d", 0)),
                "subnet_24_peers_24h": int(row.get("subnet_24_peers_24h", 0)),
                "asn_peers_24h": int(row.get("asn_peers_24h", 0)),
                # Upgrade 2: Passive blocklists
                "blocklist_hits": row.get("blocklist_hits", []),
                "blocklist_count": int(row.get("blocklist_count", 0)),
            }
            dossier["verdict_text"] = build_verdict_text(dossier)
            dossier["raw_intel"] = dict(dossier)
            dossiers_to_post.append(dossier)

            # Only emit GooseIntel alert events for genuinely actionable dossiers (reached LAN / C2)
            if v["actionable"] and v["severity"] in ("HIGH", "CRITICAL"):
                actionable_dossiers += 1
                dedup_key = f"{ip}:{v['category']}:{v['severity']}"
                if dedup_key not in emitted:
                    ev_id = "gooseintel:" + hashlib.sha256(f"{today_str}:{dedup_key}".encode()).hexdigest()[:16]
                    risk_code = SEV_MAP.get(v["severity"], 3)
                    ingest_events.append(
                        {
                            "event_id": ev_id,
                            "ts_ms": now_ms,
                            "kind": "intel",
                            "source_api": "gooseintel",
                            "source_tool": TOOL_ID,
                            "event_code": f"INTEL_{v['category'].upper()}",
                            "severity": v["severity"],
                            "risk_code": risk_code,
                            "risk_label": v["severity"],
                            "actionable": 1,
                            "known_noise": 0,
                            "src_ip": ip,
                            "direction": "internal",
                            "policy_name": f"INTEL_{v['category'].upper()}",
                            "title": f"GooseIntel: {ip} ({dossier['asn'] or 'ASN?'} {dossier['country'] or ''}) — {v['category']} [score {v['risk_score']}]",
                            "message": dossier["verdict_text"],
                            "raw_json": json.dumps(dossier, ensure_ascii=False),
                        }
                    )
                    emitted[dedup_key] = today_str

        save_json_file(EMITTED_STATE_PATH, emitted)

        if dossiers_to_post:
            http_post_json(f"{GOOSEWATCH_BASE_URL}/api/intel/dossier", {"dossiers": dossiers_to_post})

        # 3b. Strictly passive outbound GooseBeacon destination enrichment
        dossier_map = {str(d.get("ip") or ""): d for d in dossiers_to_post if d.get("ip")}
        outbound_summary = enrich_passive_outbound_destinations(
            DB_PATH, blocklists, dossier_map, now_ms
        )

        # 4. Compile & post FlockWatch 24h Performance Summary for PelicanBrief
        perf_summary = compile_flockwatch_perf_summary()
        perf_ok = False
        if perf_summary:
            http_post_json(f"{GOOSEWATCH_BASE_URL}/api/intel/perf-summary", perf_summary)
            perf_ok = True

        # 5. Post GooseIntel heartbeat + any new deduplicated actionable dossier events
        ingest_payload = {
            "tool_id": TOOL_ID,
            "source_tool": TOOL_ID,
            "display_name": DISPLAY_NAME,
            "version": VERSION,
            "description": DESCRIPTION,
            "status": "ONLINE",
            "metadata": {
                "rattle_core": "gooseintel-audit",
                "passive_only": True,
                "outbound_destinations_enriched": len(outbound_summary.get("destinations") or {}),
                "public_ips_24h": len(candidates),
                "dossiers_enriched_run": enriched_this_run,
                "dossiers_active": len(dossiers_to_post),
                "dossiers_cached": len(cache),
                "actionable_dossiers": actionable_dossiers,
                "events_emitted": len(ingest_events),
                "tor_exits_loaded": len(tor_exits),
                "blocklist_feeds": blocklists.loaded_counts,
                "perf_summary_ok": perf_ok,
                "flockwatch_health_score": perf_summary["health_score"] if perf_summary else None,
                "flockwatch_health_grade": perf_summary["health_grade"] if perf_summary else None,
            },
            "events": ingest_events,
        }
        http_post_json(f"{GOOSEWATCH_BASE_URL}/api/ingest", ingest_payload)

        log(
            f"Run complete: public_ips_24h={len(candidates)} enriched_now={enriched_this_run} "
            f"dossiers_posted={len(dossiers_to_post)} actionable={actionable_dossiers} "
            f"events_emitted={len(ingest_events)} tor_exits={len(tor_exits)} "
            f"feeds={blocklists.loaded_counts} perf_summary_ok={perf_ok}"
            + (
                f" flockwatch={perf_summary['health_score']}/100 ({perf_summary['health_grade']})"
                if perf_summary
                else ""
            )
        )
        return 0
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)


if __name__ == "__main__":
    sys.exit(main())
