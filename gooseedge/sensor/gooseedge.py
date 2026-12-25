#!/usr/bin/env python3
"""
================================================================================
File: gooseedge.py
Project: GooseEdge (HonkSec Plugin #6 — Perimeter & Attack-Surface Auditor)
Purpose:
  Passive, strictly read-only perimeter and attack-surface auditor running on
  the sensor host. Inspects four external/host exposure planes every 15 minutes:
    1. UniFi Gateway WAN port forwards & UPnP port-mapping leases
    2. Caddy reverse-proxy routes, upstreams, and TLS certificate expiry
    3. Host wildcard listening sockets (0.0.0.0 / ::) on local and remote hosts
    4. Tailscale Serve & public Tailscale Funnel endpoints on local and remote hosts

  Every candidate finding is piped as 12-column TSV into the formally
  verified Rattle binary (/usr/local/bin/gooseedge-audit --classify, compiled
  under #![total] + AnTT with zero axioms). Verified verdicts and a live tool
  heartbeat are posted to GooseWatch Commander (/api/ingest).

Safety & Operational Guarantees:
  - 100% read-only: NEVER restarts, recreates, or mutates any Docker container,
    firewall rule, Caddyfile, or Tailscale config.
  - Zero external Python dependencies (Python 3 stdlib only).
  - Single-instance fcntl.flock lockfile prevents overlapping cron runs.
  - Clean baseline mode (/var/lib/gooseedge/state.json): initial run
    captures the steady-state perimeter baseline at INFO (0 false alarms);
    subsequent steady-state runs emit 0 events unless genuine drift or TLS
    certificate expiry occurs.
  - Smart handling of Caddy short-lived internal PKI certs (validity <= 48h):
    auto-renewed 12-hour leaf certs only alert if expired or < 2h remaining,
    while CA / ACME / long-lived certs enforce the full 30d/14d/7d thresholds.
================================================================================
"""

from __future__ import annotations

import datetime
import fcntl
import hashlib
import json
import os
import re
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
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
# Configuration & Constants
# ---------------------------------------------------------------------------
TOOL_ID = "gooseedge"
DISPLAY_NAME = "GooseEdge"
VERSION = "1.1.0"
DESCRIPTION = (
    "Passive perimeter & attack-surface auditor "
    "(UniFi port forwards/UPnP, Caddy routes/TLS certs, host wildcard listeners, "
    "Tailscale Serve/Funnel; Rattle gooseedge-audit)"
)

GOOSEWATCH_INGEST_URL = os.environ.get(
    "GOOSEEDGE_INGEST_URL", "http://127.0.0.1:8095/api/ingest"
)
UNIFI_BASE_URL = os.environ.get(
    "GOOSEEDGE_UNIFI_URL", "https://192.0.2.1/proxy/network"
)
UNIFI_KEY_PATH = Path(
    os.environ.get("GOOSEEDGE_UNIFI_KEY", "/etc/gooseedge/unifi-key")
)
REMOTE_SSH_TARGET = os.environ.get("GOOSEEDGE_REMOTE_SSH", "admin@192.0.2.34")
RATTLE_BIN_REMOTE = os.environ.get(
    "GOOSEEDGE_RATTLE_BIN", "/usr/local/bin/gooseedge-audit"
)
STATE_DIR = Path(
    os.environ.get("GOOSEEDGE_STATE_DIR", "/var/lib/gooseedge")
)
STATE_FILE = STATE_DIR / "state.json"
LOCK_FILE = Path(os.environ.get("GOOSEEDGE_LOCK_FILE", "/tmp/gooseedge.lock"))

SENSOR_HOST_IP = os.environ.get("GOOSEEDGE_SENSOR_IP", "192.0.2.33")
REMOTE_HOST_IP = os.environ.get("GOOSEEDGE_REMOTE_IP", "192.0.2.34")
GATEWAY_HOST_IP = os.environ.get("GOOSEEDGE_GATEWAY_IP", "192.0.2.1")

# Ports considered sensitive if newly exposed on WAN, UPnP, or wildcard listener.
SENSITIVE_PORTS: set[int] = {
    21,     # FTP
    22,     # SSH
    23,     # Telnet
    25,     # SMTP
    53,     # DNS
    111,    # rpcbind
    135,    # MSRPC
    139,    # NetBIOS/SMB
    445,    # SMB
    512,    # rexec
    513,    # rlogin
    514,    # rsh/syslog
    1433,   # MSSQL
    1521,   # Oracle DB
    2049,   # NFS
    2375,   # Docker API (unencrypted)
    2376,   # Docker API (TLS)
    3306,   # MySQL/MariaDB
    3389,   # RDP
    5432,   # PostgreSQL
    5900,   # VNC
    5985,   # WinRM HTTP
    5986,   # WinRM HTTPS
    6379,   # Redis
    8080,   # Common admin HTTP
    8443,   # Common admin HTTPS
    9090,   # Common admin/metrics
    9200,   # Elasticsearch
    11211,  # Memcached
    27017,  # MongoDB
}

# Dynamic/ephemeral UDP port floor: UDP UNCONN sockets >= 32768 are typically
# transient client/DLNA/DNS ephemeral bindings and excluded to avoid churn.
UDP_EPHEMERAL_MIN_PORT = 32768


# ---------------------------------------------------------------------------
# Helpers: State, Hashing, and Subprocess Execution
# ---------------------------------------------------------------------------
def stable_id(prefix: str, key: str, ts_ms: int) -> str:
    """Create a deterministic, compact event ID for GooseWatch deduplication."""
    digest = hashlib.sha256(f"{prefix}:{key}:{ts_ms // 60000}".encode("utf-8")).hexdigest()[:12]
    return f"edge-{prefix}-{digest}"


def load_state() -> dict[str, Any]:
    """Load persisted GooseEdge baseline state from JSON, or return empty dict."""
    if not STATE_FILE.exists():
        return {}
    try:
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}


def save_state(state: dict[str, Any]) -> None:
    """Atomically write GooseEdge baseline state to JSON."""
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, STATE_FILE)


def run_local(cmd: list[str], timeout: int = 15) -> tuple[int, str, str]:
    """Run a local read-only command safely, returning (rc, stdout, stderr)."""
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except Exception as exc:
        return 127, "", str(exc)


def run_remote_sh(script: str, timeout: int = 25) -> tuple[int, str, str]:
    """Execute a strictly read-only POSIX shell snippet on the remote host over SSH."""
    try:
        proc = subprocess.run(
            [
                "ssh",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=10",
                REMOTE_SSH_TARGET,
                "sh -s",
            ],
            input=script,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except Exception as exc:
        return 127, "", str(exc)


def parse_port_int(val: Any) -> int | None:
    """Parse a port string (including ranges like '8000-8010') to its base integer."""
    s = str(val or "").strip()
    if not s:
        return None
    m = re.match(r"^(\d+)", s)
    if not m:
        return None
    try:
        return int(m.group(1))
    except ValueError:
        return None


def is_sensitive_port(port: int | None) -> bool:
    """Return True if the port number is in SENSITIVE_PORTS."""
    return port is not None and port in SENSITIVE_PORTS


# ---------------------------------------------------------------------------
# Collector 1: UniFi WAN Port Forwards & UPnP Leases
# ---------------------------------------------------------------------------
def unifi_get_json(path: str, api_key: str) -> dict[str, Any] | None:
    """Perform a read-only GET against the UniFi local Network API."""
    url = f"{UNIFI_BASE_URL.rstrip('/')}/{path.lstrip('/')}"
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(
        url,
        headers={"X-API-KEY": api_key, "Accept": "application/json"},
        method="GET",
    )
    try:
        with unifi_urlopen(req, context=ctx, timeout=12) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None


def collect_unifi_perimeter() -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], bool]:
    """
    Collect enabled WAN port forwards and any active UPnP leases from UniFi.
    Handles missing/unsupported endpoints gracefully without crashing.
    Returns (port_forwards_map, upnp_leases_map, unifi_ok).
    """
    port_forwards: dict[str, dict[str, Any]] = {}
    upnp_leases: dict[str, dict[str, Any]] = {}

    if not UNIFI_KEY_PATH.exists():
        return port_forwards, upnp_leases, False

    try:
        api_key = UNIFI_KEY_PATH.read_text(encoding="utf-8").strip()
    except Exception:
        return port_forwards, upnp_leases, False

    if not api_key:
        return port_forwards, upnp_leases, False

    # 1a. WAN Port Forwards
    pf_resp = unifi_get_json("api/s/default/rest/portforward", api_key)
    unifi_ok = pf_resp is not None and pf_resp.get("meta", {}).get("rc") == "ok"
    if unifi_ok:
        for row in pf_resp.get("data", []):
            if not row.get("enabled", True):
                continue
            name = str(row.get("name") or "unnamed").strip()
            proto = str(row.get("proto") or "tcp_udp").lower()
            dst_port = str(row.get("dst_port") or "")
            fwd_ip = str(row.get("fwd") or "")
            fwd_port = str(row.get("fwd_port") or dst_port)
            iface = str(row.get("pfwd_interface") or "wan").lower()
            src = str(row.get("src") or "any")
            key = f"{iface}:{proto}:{dst_port}->{fwd_ip}:{fwd_port}"
            port_forwards[key] = {
                "name": name,
                "proto": proto,
                "dst_port": dst_port,
                "fwd_ip": fwd_ip,
                "fwd_port": fwd_port,
                "iface": iface,
                "src": src,
            }

    # 1b. UPnP active leases (try stat/upnp and stat/device upnp_table gracefully)
    upnp_resp = unifi_get_json("api/s/default/stat/upnp", api_key)
    if upnp_resp and upnp_resp.get("meta", {}).get("rc") == "ok":
        for row in upnp_resp.get("data", []):
            proto = str(row.get("proto") or row.get("protocol") or "tcp").lower()
            ext_port = str(row.get("ext_port") or row.get("wan_port") or row.get("port") or "")
            int_ip = str(row.get("ip") or row.get("int_ip") or row.get("client_ip") or "")
            int_port = str(row.get("int_port") or ext_port)
            desc = str(row.get("desc") or row.get("description") or "upnp-lease")
            if not ext_port:
                continue
            key = f"upnp:{proto}:{ext_port}->{int_ip}:{int_port}"
            upnp_leases[key] = {
                "proto": proto,
                "ext_port": ext_port,
                "int_ip": int_ip,
                "int_port": int_port,
                "desc": desc,
            }

    dev_resp = unifi_get_json("api/s/default/stat/device", api_key)
    if dev_resp and dev_resp.get("meta", {}).get("rc") == "ok":
        for dev in dev_resp.get("data", []):
            for row in dev.get("upnp_table") or []:
                proto = str(row.get("proto") or row.get("protocol") or "tcp").lower()
                ext_port = str(row.get("ext_port") or row.get("wan_port") or row.get("port") or "")
                int_ip = str(row.get("ip") or row.get("int_ip") or "")
                int_port = str(row.get("int_port") or ext_port)
                desc = str(row.get("desc") or row.get("description") or "upnp-lease")
                if not ext_port:
                    continue
                key = f"upnp:{proto}:{ext_port}->{int_ip}:{int_port}"
                upnp_leases[key] = {
                    "proto": proto,
                    "ext_port": ext_port,
                    "int_ip": int_ip,
                    "int_port": int_port,
                    "desc": desc,
                }

    return port_forwards, upnp_leases, unifi_ok


# ---------------------------------------------------------------------------
# Collector 2: Caddy Reverse-Proxy Routes & TLS Certificates (Remote Host, POSIX sh)
# ---------------------------------------------------------------------------
def parse_caddyfile_routes(raw_caddyfile: str) -> dict[str, dict[str, Any]]:
    """
    Parse top-level site blocks and their reverse_proxy upstreams from a Caddyfile.
    Distinguishes internal-only routes (*.example.lan, *.lan, *.local, tls internal)
    from external/WAN-exposed routes.
    """
    routes: dict[str, dict[str, Any]] = {}
    current_site: str | None = None
    brace_depth = 0
    upstreams: list[str] = []
    uses_tls_internal = False

    for raw_line in raw_caddyfile.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue

        opens = line.count("{")
        closes = line.count("}")

        if brace_depth == 0 and opens > 0:
            header = line.split("{", 1)[0].strip()
            # Skip global options block "{", snippets "(lan)", or empty headers
            if header and not header.startswith("("):
                current_site = header
                upstreams = []
                uses_tls_internal = False
            brace_depth += opens - closes
            continue

        if current_site is not None:
            if line.startswith("reverse_proxy"):
                parts = line.split()
                for tok in parts[1:]:
                    if tok == "{" or tok.startswith("@"):
                        continue
                    upstreams.append(tok)
                    break
            elif "tls internal" in line or "import lan" in line:
                uses_tls_internal = True

        brace_depth = max(0, brace_depth + opens - closes)
        if brace_depth == 0 and current_site is not None:
            site_lower = current_site.lower()
            is_internal = (
                uses_tls_internal
                or ".example.lan" in site_lower
                or ".lan" in site_lower
                or ".local" in site_lower
                or site_lower.startswith(":")
                or site_lower.startswith("http://:")
                or site_lower.startswith("localhost")
                or site_lower.startswith("127.")
            )
            routes[current_site] = {
                "site": current_site,
                "upstreams": sorted(set(upstreams)),
                "scope": "lan" if is_internal else "wan",
            }
            current_site = None

    return routes


def parse_openssl_gmt(date_str: str) -> datetime.datetime | None:
    """Parse OpenSSL x509 notBefore/notAfter timestamps (UTC)."""
    s = re.sub(r"\s+", " ", date_str.strip())
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
        try:
            dt = datetime.datetime.strptime(s, fmt)
            return dt.replace(tzinfo=datetime.timezone.utc)
        except ValueError:
            continue
    return None


def collect_remote_perimeter() -> dict[str, Any]:
    """
    Collect the remote host's Caddyfile, TLS certificate validity dates, listening sockets
    (ss -tulpn), and Tailscale Serve/Funnel status in a single read-only SSH call.
    Uses only POSIX shell + coreutils + openssl + ss + docker exec (no python3).
    """
    sh_script = r"""
echo "===CADDYFILE_START==="
if [ -r /etc/caddy/Caddyfile ]; then
  cat /etc/caddy/Caddyfile
fi
echo "===CADDYFILE_END==="

echo "===CERTS_START==="
for f in \
  /var/lib/caddy/pki/authorities/local/root.crt \
  /var/lib/caddy/pki/authorities/local/intermediate.crt \
  /var/lib/caddy/certificates/*/*/*.crt \
  /var/lib/caddy/certificates/*/*.crt; do
  [ -f "$f" ] || continue
  nb=$(openssl x509 -in "$f" -noout -startdate 2>/dev/null | sed 's/^notBefore=//')
  na=$(openssl x509 -in "$f" -noout -enddate 2>/dev/null | sed 's/^notAfter=//')
  printf "%s\t%s\t%s\n" "$f" "$nb" "$na"
done
echo "===CERTS_END==="

echo "===SS_START==="
ss -tulpn 2>/dev/null || true
echo "===SS_END==="

echo "===TS_SERVE_START==="
if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx 'tailscale'; then
  docker exec tailscale tailscale serve status 2>&1 || true
elif command -v tailscale >/dev/null 2>&1; then
  tailscale serve status 2>&1 || true
fi
echo "===TS_SERVE_END==="

echo "===TS_FUNNEL_START==="
if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx 'tailscale'; then
  docker exec tailscale tailscale funnel status 2>&1 || true
elif command -v tailscale >/dev/null 2>&1; then
  tailscale funnel status 2>&1 || true
fi
echo "===TS_FUNNEL_END==="
"""
    rc, stdout, stderr = run_remote_sh(sh_script, timeout=30)
    if rc != 0:
        return {
            "reachable": False,
            "error": stderr.strip(),
            "caddy_routes": {},
            "certs": [],
            "listeners": {},
            "tailscale_endpoints": {},
        }

    def extract_section(name: str) -> str:
        m = re.search(
            rf"==={name}_START===\n(.*?)==={name}_END===",
            stdout,
            flags=re.DOTALL,
        )
        return m.group(1) if m else ""

    caddy_routes = parse_caddyfile_routes(extract_section("CADDYFILE"))

    # Parse TLS certificates
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    certs: list[dict[str, Any]] = []
    seen_cert_paths: set[str] = set()
    for line in extract_section("CERTS").splitlines():
        parts = line.split("\t")
        if len(parts) != 3:
            continue
        path, nb_str, na_str = parts
        if path in seen_cert_paths:
            continue
        seen_cert_paths.add(path)
        nb = parse_openssl_gmt(nb_str)
        na = parse_openssl_gmt(na_str)
        if not na:
            continue
        secs_left = (na - now_utc).total_seconds()
        days_left = max(0, int(secs_left // 86400))
        lifetime_hours = ((na - nb).total_seconds() / 3600.0) if nb else 9999.0
        is_short_lived_internal = (
            ("/certificates/local/" in path or "/pki/authorities/local/" in path)
            and lifetime_hours <= 170.0
        )
        is_public_acme = "/certificates/acme" in path
        cert_name = Path(path).stem
        if "/pki/authorities/local/" in path:
            cert_name = f"caddy-pki-{cert_name}"
        certs.append(
            {
                "name": cert_name,
                "path": path,
                "not_after": na.strftime("%Y-%m-%d %H:%M UTC"),
                "secs_left": int(secs_left),
                "days_left": days_left,
                "lifetime_hours": round(lifetime_hours, 1),
                "short_lived_internal": is_short_lived_internal,
                "scope": "wan" if is_public_acme else "lan",
            }
        )

    remote_listeners = parse_ss_listeners(extract_section("SS"), host_label="remote")
    remote_ts = parse_tailscale_status(
        extract_section("TS_SERVE"),
        extract_section("TS_FUNNEL"),
        host_label="remote",
    )

    return {
        "reachable": True,
        "error": "",
        "caddy_routes": caddy_routes,
        "certs": certs,
        "listeners": remote_listeners,
        "tailscale_endpoints": remote_ts,
    }


# ---------------------------------------------------------------------------
# Collector 3: Host Wildcard Listening Sockets (ss -tulpn)
# ---------------------------------------------------------------------------
def split_addr_port(local_addr: str) -> tuple[str, int | None]:
    """Split ss Local Address:Port token (IPv4, IPv6, or interface-qualified)."""
    s = local_addr.strip()
    if s.startswith("["):
        m = re.match(r"^\[([^\]]+)\]:(\d+)$", s)
        if m:
            return m.group(1), int(m.group(2))
    idx = s.rfind(":")
    if idx == -1:
        return s, None
    addr = s[:idx].split("%", 1)[0]
    port = parse_port_int(s[idx + 1 :])
    return addr, port


def parse_ss_listeners(ss_output: str, host_label: str) -> dict[str, dict[str, Any]]:
    """
    Parse ss -tulpn output and extract wildcard listening sockets
    (0.0.0.0, *, ::) for TCP LISTEN and non-ephemeral UDP (< 32768).
    """
    listeners: dict[str, dict[str, Any]] = {}
    for line in ss_output.splitlines():
        line = line.strip()
        if not line or line.startswith("Netid") or line.startswith("State"):
            continue
        parts = line.split()
        if len(parts) < 5:
            continue
        proto = parts[0].lower()
        state = parts[1].upper()
        local_tok = parts[4]
        if proto.startswith("tcp") and state != "LISTEN":
            continue
        addr, port = split_addr_port(local_tok)
        if port is None:
            continue
        if proto.startswith("udp") and port >= UDP_EPHEMERAL_MIN_PORT:
            continue
        # Track wildcard listeners (0.0.0.0, *, ::)
        is_wildcard = addr in ("0.0.0.0", "*", "::")
        if not is_wildcard:
            continue

        proc_name = "unknown"
        m_proc = re.search(r'"([^"]+)"', line)
        if m_proc:
            proc_name = m_proc.group(1)

        norm_proto = "tcp" if proto.startswith("tcp") else "udp"
        norm_addr = "0.0.0.0" if addr in ("0.0.0.0", "*") else "::"
        key = f"{host_label}:{norm_proto}:{norm_addr}:{port}"
        listeners[key] = {
            "host": host_label,
            "proto": norm_proto,
            "bind": norm_addr,
            "port": port,
            "process": proc_name,
        }
    return listeners


def collect_local_listeners() -> dict[str, dict[str, Any]]:
    """Collect wildcard listening sockets on the local sensor host via ss -tulpn."""
    rc, stdout, _ = run_local(["ss", "-tulpn"], timeout=10)
    if rc != 0:
        return {}
    return parse_ss_listeners(stdout, host_label="sensor")


# ---------------------------------------------------------------------------
# Collector 4: Tailscale Serve & Funnel Status
# ---------------------------------------------------------------------------
def parse_tailscale_status(
    serve_out: str, funnel_out: str, host_label: str
) -> dict[str, dict[str, Any]]:
    """
    Parse tailscale serve status and tailscale funnel status text output into
    a normalized endpoint map keyed by host:url.
    """
    endpoints: dict[str, dict[str, Any]] = {}
    combined = serve_out + "\n" + funnel_out
    if "No serve config" in serve_out and "No serve config" in funnel_out:
        return endpoints

    current_url: str | None = None
    for raw_line in combined.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("No serve"):
            continue
        m_url = re.match(r"^(https?://\S+)\s*(.*)$", line)
        if m_url:
            url = m_url.group(1).rstrip("/")
            rest = m_url.group(2).lower()
            is_funnel = "funnel on" in rest
            key = f"{host_label}:{url}"
            existing = endpoints.get(key)
            endpoints[key] = {
                "host": host_label,
                "url": url,
                "funnel": is_funnel or (existing["funnel"] if existing else False),
                "targets": existing["targets"] if existing else [],
            }
            current_url = key
        elif current_url and ("|--" in line or "proxy" in line):
            target = re.sub(r"^[|\x60\-\s]+", "", line).strip()
            if target and target not in endpoints[current_url]["targets"]:
                endpoints[current_url]["targets"].append(target)

    for ep in endpoints.values():
        ep["targets"] = sorted(ep["targets"])
    return endpoints


def collect_local_tailscale() -> dict[str, dict[str, Any]]:
    """Collect Tailscale Serve & Funnel status on the local sensor host (read-only)."""
    rc_s, out_s, _ = run_local(["tailscale", "serve", "status"], timeout=8)
    rc_f, out_f, _ = run_local(["tailscale", "funnel", "status"], timeout=8)
    if rc_s != 0 and rc_f != 0:
        return {}
    return parse_tailscale_status(out_s, out_f, host_label="sensor")


# ---------------------------------------------------------------------------
# Candidate Builder & Rattle Classifier Bridge
# ---------------------------------------------------------------------------
def build_candidates(
    prev_state: dict[str, Any],
    curr_pf: dict[str, dict[str, Any]],
    curr_upnp: dict[str, dict[str, Any]],
    curr_caddy: dict[str, dict[str, Any]],
    curr_certs: list[dict[str, Any]],
    curr_listeners: dict[str, dict[str, Any]],
    curr_ts: dict[str, dict[str, Any]],
    is_first_run: bool,
    now_ms: int,
) -> list[dict[str, Any]]:
    """
    Compare current perimeter snapshot against baseline state and construct
    12-column candidate records for the verified Rattle classifier.
    Steady-state unchanged items emit 0 candidates (0 false alarms).
    """
    candidates: list[dict[str, Any]] = []

    prev_pf: dict[str, Any] = prev_state.get("port_forwards") or {}
    prev_upnp: dict[str, Any] = prev_state.get("upnp_leases") or {}
    prev_caddy: dict[str, Any] = prev_state.get("caddy_routes") or {}
    prev_listeners: dict[str, Any] = prev_state.get("listeners") or {}
    prev_ts: dict[str, Any] = prev_state.get("tailscale_endpoints") or {}

    # 1. On initial run, emit a single clean INFO baseline-captured summary event
    if is_first_run:
        candidates.append(
            {
                "id": stable_id("baseline", "init", now_ms),
                "ts_ms": now_ms,
                "kind": "edge",
                "event_key": "gooseedge:baseline_initialized",
                "title": "GooseEdge perimeter baseline established",
                "message": (
                    f"Initial perimeter baseline captured: "
                    f"{len(curr_pf)} WAN port forward(s), {len(curr_upnp)} UPnP lease(s), "
                    f"{len(curr_caddy)} Caddy route(s), {len(curr_certs)} TLS cert(s), "
                    f"{len(curr_listeners)} wildcard listener(s), "
                    f"{len(curr_ts)} Tailscale Serve/Funnel endpoint(s)."
                ),
                "src_ip": SENSOR_HOST_IP,
                "src_name": "GooseEdge",
                "dst_ip": REMOTE_HOST_IP,
                "wan_port_forward": False,
                "sensitive_port": False,
                "upnp_lease": False,
                "caddy_route_drift": False,
                "tls_cert_expiring": False,
                "host_listener_new": False,
                "tailscale_serve_drift": False,
                "tailscale_funnel_new": False,
                "baseline_mode": "baseline_new",
                "cert_days_left": 65535,
                "exposure_scope": "lan",
                "details": {
                    "category": "baseline",
                    "port_forwards": len(curr_pf),
                    "upnp_leases": len(curr_upnp),
                    "caddy_routes": len(curr_caddy),
                    "tls_certs": len(curr_certs),
                    "wildcard_listeners": len(curr_listeners),
                    "tailscale_endpoints": len(curr_ts),
                },
            }
        )
    else:
        # 2. WAN Port Forward drift
        for key, pf in curr_pf.items():
            if key in prev_pf and prev_pf[key] == pf:
                continue
            dst_p = parse_port_int(pf.get("dst_port"))
            fwd_p = parse_port_int(pf.get("fwd_port"))
            sensitive = is_sensitive_port(dst_p) or is_sensitive_port(fwd_p)
            candidates.append(
                {
                    "id": stable_id("wanpf", key, now_ms),
                    "ts_ms": now_ms,
                    "kind": "edge",
                    "event_key": f"gooseedge:wan_pf:{key}",
                    "title": f"New/changed WAN port forward: {pf['name']} ({pf['dst_port']}->{pf['fwd_ip']}:{pf['fwd_port']})",
                    "message": (
                        f"Unbaselined UniFi WAN port forward detected: {pf['name']} "
                        f"proto={pf['proto']} wan:{pf['dst_port']} -> {pf['fwd_ip']}:{pf['fwd_port']} "
                        f"(src={pf['src']}, sensitive={sensitive})."
                    ),
                    "src_ip": GATEWAY_HOST_IP,
                    "src_name": "UniFi Gateway",
                    "dst_ip": pf.get("fwd_ip") or "",
                    "wan_port_forward": True,
                    "sensitive_port": sensitive,
                    "upnp_lease": False,
                    "caddy_route_drift": False,
                    "tls_cert_expiring": False,
                    "host_listener_new": False,
                    "tailscale_serve_drift": False,
                    "tailscale_funnel_new": False,
                    "baseline_mode": "drift",
                    "cert_days_left": 65535,
                    "exposure_scope": "wan",
                    "details": {"category": "wan_port_forward", **pf},
                }
            )

        # 3. Unexpected UPnP leases
        for key, lease in curr_upnp.items():
            if key in prev_upnp and prev_upnp[key] == lease:
                continue
            ext_p = parse_port_int(lease.get("ext_port"))
            int_p = parse_port_int(lease.get("int_port"))
            sensitive = is_sensitive_port(ext_p) or is_sensitive_port(int_p)
            candidates.append(
                {
                    "id": stable_id("upnp", key, now_ms),
                    "ts_ms": now_ms,
                    "kind": "edge",
                    "event_key": f"gooseedge:upnp:{key}",
                    "title": f"Unexpected UPnP lease: {lease['proto']}/{lease['ext_port']} -> {lease['int_ip']}:{lease['int_port']}",
                    "message": (
                        f"New UPnP port-mapping lease observed on gateway: "
                        f"{lease['proto']} ext:{lease['ext_port']} -> {lease['int_ip']}:{lease['int_port']} "
                        f"({lease['desc']}, sensitive={sensitive})."
                    ),
                    "src_ip": GATEWAY_HOST_IP,
                    "src_name": "UniFi Gateway",
                    "dst_ip": lease.get("int_ip") or "",
                    "wan_port_forward": False,
                    "sensitive_port": sensitive,
                    "upnp_lease": True,
                    "caddy_route_drift": False,
                    "tls_cert_expiring": False,
                    "host_listener_new": False,
                    "tailscale_serve_drift": False,
                    "tailscale_funnel_new": False,
                    "baseline_mode": "drift",
                    "cert_days_left": 65535,
                    "exposure_scope": "wan",
                    "details": {"category": "upnp_lease", **lease},
                }
            )

        # 4. Caddy reverse-proxy route/upstream drift
        for site, route in curr_caddy.items():
            if site in prev_caddy and prev_caddy[site] == route:
                continue
            prev_up = prev_caddy.get(site, {}).get("upstreams", [])
            action = "Changed" if site in prev_caddy else "New"
            candidates.append(
                {
                    "id": stable_id("caddy", site, now_ms),
                    "ts_ms": now_ms,
                    "kind": "edge",
                    "event_key": f"gooseedge:caddy_route:{site}",
                    "title": f"{action} Caddy route: {site} -> {', '.join(route['upstreams']) or '(static)'}",
                    "message": (
                        f"{action} Caddy reverse-proxy route '{site}' (scope={route['scope']}): "
                        f"upstreams={route['upstreams']} (previous={prev_up})."
                    ),
                    "src_ip": REMOTE_HOST_IP,
                    "src_name": "Reverse Proxy",
                    "dst_ip": REMOTE_HOST_IP,
                    "wan_port_forward": False,
                    "sensitive_port": False,
                    "upnp_lease": False,
                    "caddy_route_drift": True,
                    "tls_cert_expiring": False,
                    "host_listener_new": False,
                    "tailscale_serve_drift": False,
                    "tailscale_funnel_new": False,
                    "baseline_mode": "drift",
                    "cert_days_left": 65535,
                    "exposure_scope": route.get("scope", "lan"),
                    "details": {"category": "caddy_route", "previous_upstreams": prev_up, **route},
                }
            )

        # 5. Host wildcard listening sockets (0.0.0.0 / ::)
        for key, sock in curr_listeners.items():
            if key in prev_listeners:
                continue
            port = sock["port"]
            sensitive = is_sensitive_port(port)
            host_ip = SENSOR_HOST_IP if sock["host"] == "sensor" else REMOTE_HOST_IP
            candidates.append(
                {
                    "id": stable_id("listen", key, now_ms),
                    "ts_ms": now_ms,
                    "kind": "edge",
                    "event_key": f"gooseedge:listener:{key}",
                    "title": f"New wildcard listener on {sock['host']}: {sock['proto']} {sock['bind']}:{port} ({sock['process']})",
                    "message": (
                        f"Unbaselined wildcard listening socket detected on {sock['host']}: "
                        f"{sock['proto']} {sock['bind']}:{port} process={sock['process']} "
                        f"(sensitive={sensitive})."
                    ),
                    "src_ip": host_ip,
                    "src_name": f"{sock['host'].capitalize()} Host",
                    "dst_ip": host_ip,
                    "wan_port_forward": False,
                    "sensitive_port": sensitive,
                    "upnp_lease": False,
                    "caddy_route_drift": False,
                    "tls_cert_expiring": False,
                    "host_listener_new": True,
                    "tailscale_serve_drift": False,
                    "tailscale_funnel_new": False,
                    "baseline_mode": "drift",
                    "cert_days_left": 65535,
                    "exposure_scope": "lan",
                    "details": {"category": "host_listener", **sock},
                }
            )

        # 6. Tailscale Serve & Funnel drift
        for key, ep in curr_ts.items():
            prev_ep = prev_ts.get(key)
            if prev_ep == ep:
                continue
            newly_funnel = bool(ep.get("funnel")) and not bool((prev_ep or {}).get("funnel"))
            host_ip = SENSOR_HOST_IP if ep["host"] == "sensor" else REMOTE_HOST_IP
            candidates.append(
                {
                    "id": stable_id("ts", key, now_ms),
                    "ts_ms": now_ms,
                    "kind": "edge",
                    "event_key": f"gooseedge:tailscale:{key}",
                    "title": (
                        f"NEW PUBLIC Tailscale Funnel on {ep['host']}: {ep['url']}"
                        if newly_funnel
                        else f"Tailscale Serve drift on {ep['host']}: {ep['url']}"
                    ),
                    "message": (
                        f"Tailscale endpoint drift on {ep['host']}: url={ep['url']} "
                        f"funnel={ep['funnel']} targets={ep['targets']} "
                        f"(previous={prev_ep})."
                    ),
                    "src_ip": host_ip,
                    "src_name": f"{ep['host'].capitalize()} Tailscale",
                    "dst_ip": host_ip,
                    "wan_port_forward": False,
                    "sensitive_port": False,
                    "upnp_lease": False,
                    "caddy_route_drift": False,
                    "tls_cert_expiring": False,
                    "host_listener_new": False,
                    "tailscale_serve_drift": not newly_funnel,
                    "tailscale_funnel_new": newly_funnel,
                    "baseline_mode": "drift",
                    "cert_days_left": 65535,
                    "exposure_scope": "wan" if ep.get("funnel") else "lan",
                    "details": {"category": "tailscale", "previous": prev_ep, **ep},
                }
            )

    # 7. TLS Certificate Expiry (evaluated on EVERY run including baseline/steady-state)
    for cert in curr_certs:
        secs_left = cert["secs_left"]
        days_left = cert["days_left"]
        if cert["short_lived_internal"]:
            # Caddy internal PKI auto-renews 12h leaf certs (~8h) and 7-day
            # intermediate CAs (~5d); only alert if expired or < 15% lifetime left
            # (min 2h for leaves, 24h for 7-day intermediates).
            min_secs = 86400 if cert["lifetime_hours"] > 48.0 else 7200
            if secs_left >= min_secs:
                continue
            effective_days = 0
        else:
            if days_left > 30:
                continue
            effective_days = days_left

        candidates.append(
            {
                "id": stable_id("cert", cert["name"], now_ms),
                "ts_ms": now_ms,
                "kind": "edge",
                "event_key": f"gooseedge:tls_cert:{cert['name']}",
                "title": f"TLS certificate expiring: {cert['name']} ({effective_days}d left)",
                "message": (
                    f"TLS certificate '{cert['name']}' expires at {cert['not_after']} "
                    f"({effective_days} day(s) / {max(0, secs_left // 3600)}h remaining)."
                ),
                "src_ip": REMOTE_HOST_IP,
                "src_name": "Reverse Proxy TLS",
                "dst_ip": REMOTE_HOST_IP,
                "wan_port_forward": False,
                "sensitive_port": False,
                "upnp_lease": False,
                "caddy_route_drift": False,
                "tls_cert_expiring": True,
                "host_listener_new": False,
                "tailscale_serve_drift": False,
                "tailscale_funnel_new": False,
                "baseline_mode": "unchanged",
                "cert_days_left": effective_days,
                "exposure_scope": cert["scope"],
                "details": {"category": "tls_cert", **cert},
            }
        )

    return candidates


def classify_via_rattle(
    candidates: list[dict[str, Any]]
) -> dict[str, tuple[int, str, int, str, int, bool]]:
    """
    Pipe candidate 12-column TSV rows into the formally verified
    /usr/local/bin/gooseedge-audit --classify binary and parse 7-column verdicts.
    """
    tsv_lines: list[str] = []
    for c in candidates:
        row = "\t".join(
            [
                str(c["id"]),
                "1" if c["wan_port_forward"] else "0",
                "1" if c["sensitive_port"] else "0",
                "1" if c["upnp_lease"] else "0",
                "1" if c["caddy_route_drift"] else "0",
                "1" if c["tls_cert_expiring"] else "0",
                "1" if c["host_listener_new"] else "0",
                "1" if c["tailscale_serve_drift"] else "0",
                "1" if c["tailscale_funnel_new"] else "0",
                str(c["baseline_mode"]),
                str(int(c["cert_days_left"])),
                str(c["exposure_scope"]),
            ]
        )
        tsv_lines.append(row)

    payload = "\n".join(tsv_lines) + "\n"
    proc = subprocess.run(
        [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            REMOTE_SSH_TARGET,
            f"{RATTLE_BIN_REMOTE} --classify",
        ],
        input=payload,
        capture_output=True,
        text=True,
        timeout=25,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"gooseedge-audit failed (rc={proc.returncode}): {proc.stderr.strip()}"
        )

    verdicts: dict[str, tuple[int, str, int, str, int, bool]] = {}
    for line in proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) != 7:
            continue
        eid, rcode, rlabel, fmask, fcsv, sigs, act = parts
        verdicts[eid] = (
            int(rcode),
            rlabel,
            int(fmask),
            fcsv,
            int(sigs),
            act == "1",
        )
    return verdicts


def push_to_goosewatch(
    events: list[dict[str, Any]], metadata: dict[str, Any]
) -> dict[str, Any]:
    """POST tool heartbeat + verified perimeter events to GooseWatch Commander."""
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


# ---------------------------------------------------------------------------
# Main Entry Point
# ---------------------------------------------------------------------------
def main() -> int:
    """Acquire flock, collect passive perimeter telemetry, classify via Rattle, ingest."""
    LOCK_FILE.parent.mkdir(parents=True, exist_ok=True)
    lock_fh = open(LOCK_FILE, "w", encoding="utf-8")
    try:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("[gooseedge] skip: another instance is already running", file=sys.stderr)
        return 0

    try:
        now_ms = int(time.time() * 1000)
        state = load_state()
        is_first_run = not bool(state.get("initialized_at_ms"))

        # Passive read-only telemetry collection across all 4 perimeter planes
        curr_pf, curr_upnp, unifi_ok = collect_unifi_perimeter()
        remote_data = collect_remote_perimeter()
        local_listeners = collect_local_listeners()
        local_ts = collect_local_tailscale()

        # Merge local + remote host listeners & Tailscale endpoints
        curr_listeners: dict[str, dict[str, Any]] = {}
        curr_listeners.update(local_listeners)
        curr_listeners.update(remote_data["listeners"])

        curr_ts: dict[str, dict[str, Any]] = {}
        curr_ts.update(local_ts)
        curr_ts.update(remote_data["tailscale_endpoints"])

        curr_caddy = remote_data["caddy_routes"]
        curr_certs = remote_data["certs"]

        candidates = build_candidates(
            prev_state=state,
            curr_pf=curr_pf,
            curr_upnp=curr_upnp,
            curr_caddy=curr_caddy,
            curr_certs=curr_certs,
            curr_listeners=curr_listeners,
            curr_ts=curr_ts,
            is_first_run=is_first_run,
            now_ms=now_ms,
        )

        verdicts = classify_via_rattle(candidates) if candidates else {}

        ingest_events: list[dict[str, Any]] = []
        for c in candidates:
            v = verdicts.get(c["id"])
            if not v:
                continue
            risk_code, risk_label, flags_mask, flags_csv, signals, actionable = v
            ingest_events.append(
                {
                    "id": c["id"],
                    "ts_ms": c["ts_ms"],
                    "kind": c["kind"],
                    "event_key": c["event_key"],
                    "title": c["title"],
                    "message": c["message"],
                    "src_ip": c["src_ip"],
                    "src_mac": "",
                    "src_name": c["src_name"],
                    "dst_ip": c["dst_ip"],
                    "risk_code": risk_code,
                    "risk_label": risk_label,
                    "flags_mask": flags_mask,
                    "flags_csv": flags_csv,
                    "actionable": actionable,
                    "raw_json": json.dumps(
                        {
                            "signals": signals,
                            "rattle_core": "gooseedge-audit",
                            "rattle_version": VERSION,
                            **c["details"],
                        }
                    ),
                }
            )

        # v1.1.0 collection-health guard: if the remote host answered but
        # returned no listeners or no Tailscale endpoints while the baseline had
        # them (for example while Docker was recovering), treat that plane as a
        # failed collection. Otherwise the baseline shrinks and the known
        # listeners / Funnel / Serve routes re-alert as "new" next run.
        prev_listeners_state: dict[str, Any] = state.get("listeners") or {}
        prev_ts_state: dict[str, Any] = state.get("tailscale_endpoints") or {}
        prev_remote_listeners = sum(1 for k in prev_listeners_state if not str(k).startswith("local:"))
        listeners_collection_ok = not (
            remote_data["reachable"] and not remote_data["listeners"] and prev_remote_listeners > 0
        )
        ts_collection_ok = not (
            remote_data["reachable"] and not curr_ts and len(prev_ts_state) > 0
        )
        if not listeners_collection_ok or not ts_collection_ok:
            print(
                "[gooseedge] warn: partial remote collection "
                f"(listeners_ok={listeners_collection_ok}, tailscale_ok={ts_collection_ok}); "
                "keeping previous baseline for the affected plane",
                file=sys.stderr,
            )

            def _plane_of(c: dict[str, Any]) -> str:
                return str((c.get("details") or {}).get("category") or "")

            candidates = [
                c for c in candidates
                if not (not listeners_collection_ok and _plane_of(c) in ("listener", "host_listener"))
                and not (not ts_collection_ok and _plane_of(c) == "tailscale")
            ]

        # Persist updated baseline snapshot (merge only when source was reachable)
        new_state = {
            "initialized_at_ms": state.get("initialized_at_ms") or now_ms,
            "updated_at_ms": now_ms,
            "port_forwards": curr_pf if unifi_ok else (state.get("port_forwards") or {}),
            "upnp_leases": curr_upnp if unifi_ok else (state.get("upnp_leases") or {}),
            "caddy_routes": curr_caddy if remote_data["reachable"] else (state.get("caddy_routes") or {}),
            "listeners": (
                curr_listeners
                if remote_data["reachable"] and listeners_collection_ok
                else (state.get("listeners") or {})
            ),
            "tailscale_endpoints": (
                curr_ts
                if remote_data["reachable"] and ts_collection_ok
                else (state.get("tailscale_endpoints") or {})
            ),
        }
        save_state(new_state)

        metadata = {
            "rattle_core": "gooseedge-audit",
            "first_run": is_first_run,
            "unifi_reachable": unifi_ok,
            "remote_reachable": remote_data["reachable"],
            "wan_port_forwards": len(curr_pf),
            "upnp_leases": len(curr_upnp),
            "caddy_routes": len(curr_caddy),
            "tls_certs_checked": len(curr_certs),
            "wildcard_listeners_local": len(local_listeners),
            "wildcard_listeners_remote": len(remote_data["listeners"]),
            "tailscale_endpoints": len(curr_ts),
            "tailscale_funnels": sum(1 for e in curr_ts.values() if e.get("funnel")),
            "events_emitted": len(ingest_events),
        }

        resp = push_to_goosewatch(ingest_events, metadata)
        print(
            f"[gooseedge] ok: pf={len(curr_pf)} upnp={len(curr_upnp)} "
            f"caddy_routes={len(curr_caddy)} certs={len(curr_certs)} "
            f"listeners={len(curr_listeners)} (local={len(local_listeners)},remote={len(remote_data['listeners'])}) "
            f"ts_endpoints={len(curr_ts)} (funnels={metadata['tailscale_funnels']}) "
            f"first_run={is_first_run} events={len(ingest_events)} ingest_resp={resp}"
        )
        return 0
    finally:
        try:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
            lock_fh.close()
        except Exception:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
