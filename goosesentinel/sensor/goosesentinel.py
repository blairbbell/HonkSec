#!/usr/bin/env python3
"""
===============================================================================
File: goosesentinel.py
Project: GooseSentinel (HonkSec Plugin #2 - Privilege & Persistence Watchdog)
Purpose:
  100% passive, read-only, state-baselined privilege, access, and persistence
  watchdog for homelab infrastructure. Monitors three security layers:
    1. Host privilege & persistence (local host + remote Server via read-only SSH):
       - SHA256 hashes of auth/access files (/etc/passwd, /etc/group,
         /etc/sudoers, /etc/sudoers.d/*, authorized_keys) without ever reading
         or logging secret contents.
       - Privileged account membership (UID 0 users; sudo/wheel/docker groups).
       - Persistence surfaces (crontabs, systemd unit lists, boot/rc scripts).
       - Recent SSH / sudo authentication anomalies.
    2. Live Docker privilege drift (Server via read-only 'docker inspect'):
       - Tracks running containers' --privileged flag, dangerous capabilities
         (SYS_ADMIN, NET_ADMIN, SYS_PTRACE, SYS_MODULE, DAC_READ_SEARCH, ALL),
         sensitive RW host mounts (/var/run/docker.sock, /etc, /root, /boot, /),
         and brand-new unexpected running containers against baseline.
    3. Gateway admin & policy audit (UniFi v2 system-log/all AUDIT category):
       - Pulls recent AUDIT entries (admin logins, firewall/network/VPN/port-
         forward/role modifications) using read-only API key (never logged).

  Every candidate finding is classified via Server's formally verified #![total]
  Rattle engine (/usr/local/bin/goosesentinel-audit --classify) and posted
  alongside a live heartbeat to GooseWatch Commander (POST /api/ingest).

Safety & Operational Guarantees:
  - Strictly read-only on all monitored targets: never modifies host files,
    never starts/stops/restarts containers, never sends ntfy alerts directly.
  - First run establishes a clean state baseline without false-alarming on
    pre-existing files or containers, while reporting baseline initialization
    and recent UniFi AUDIT visibility into GooseWatch.
  - Never prints or logs API keys, passwords, or private key material.

v1.1.0 noise handling and bad-actor differentiators:
  - Local sudoers, /etc/sudoers.d/*, and root authorized_keys are hashed through
    read-only sudo -n sha256sum (they are root-only readable), and systemd
    unit file contents under /etc/systemd/system are hashed as well.
  - Unexpected changes to authorized_keys, sudoers, passwd/group, systemd
    units, or crontabs are raised to CRITICAL (GOOSESENTINEL_PERSISTENCE_TAMPER).
  - Container baseline keeps previously-seen containers (a Docker restart or
    read-only hiccup does not make known containers unexpected),
    and an empty/failed docker inspect never wipes the baseline.
  - docker.sock mounts are tracked regardless of RO/RW, plus pid=host and
    net=host. A NEW container outside the baseline with --privileged, pid=host,
    net=host, or a docker.sock mount emits CRITICAL
    (GOOSESENTINEL_NEW_PRIVILEGED_CONTAINER).
===============================================================================
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shlex
import re
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime
from zoneinfo import ZoneInfo
import hmac
import http.client

# Optional shared FlightSchool run recognizer (off unless HONKSEC_FLIGHTSCHOOL_RECORDS_DIR is set).
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _REPO_ROOT not in sys.path:
    sys.path.append(_REPO_ROOT)
try:
    from honksec_common.flightschool_runs import drop_registered_containers as _drop_fs_containers
except Exception:
    _drop_fs_containers = None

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
# Tool Metadata & Environment-Configurable Endpoints
# ---------------------------------------------------------------------------
VERSION = "1.1.0"
TOOL_ID = "goosesentinel"

try:
    import honksec_registry as _gs_registry
except Exception:
    _gs_registry = None  # type: ignore[assignment]
DISPLAY_NAME = "GooseSentinel"
DESCRIPTION = (
    "Privilege, access, and persistence watchdog (host auth/persistence hashes, "
    "live Docker privilege drift, gateway AUDIT logs; Rattle goosesentinel-audit)"
)

LOCAL_TZ = ZoneInfo(os.environ["GOOSESENTINEL_TZ"]) if os.environ.get("GOOSESENTINEL_TZ") else datetime.now().astimezone().tzinfo
GOOSEWATCH_INGEST_URL = os.environ.get(
    "GOOSEWATCH_INGEST_URL", "http://192.0.2.33:8095/api/ingest"
)
STATE_PATH = os.environ.get(
    "GOOSESENTINEL_STATE_PATH", "/var/lib/honksec/goosesentinel/state.json"
)
LOCAL_IP = os.environ.get("GOOSESENTINEL_LOCAL_IP", "192.0.2.33")
SERVER_HOST = os.environ.get("GOOSESENTINEL_SERVER_HOST", "audit@192.0.2.34")
SERVER_IP = os.environ.get("GOOSESENTINEL_SERVER_IP", "192.0.2.34")
RATTLE_BIN = os.environ.get(
    "GOOSESENTINEL_RATTLE_BIN", "/usr/local/bin/goosesentinel-audit"
)
UNIFI_BASE = os.environ.get(
    "GOOSESENTINEL_UNIFI_BASE", "https://192.0.2.35/proxy/network"
)
UNIFI_KEY_PATH = os.path.expanduser(
    os.environ.get("GOOSESENTINEL_UNIFI_KEY_PATH", "~/.config/honksec/unifi-key")
)

# Trusted internal management IPs ignored for routine SSH login noise
TRUSTED_MGMT_IPS = {
    ip.strip()
    for ip in os.environ.get(
        "GOOSESENTINEL_TRUSTED_IPS", "127.0.0.1,::1,192.0.2.33,192.0.2.34"
    ).split(",")
    if ip.strip()
}

# Dangerous Linux capabilities monitored for live container privilege drift
DANGEROUS_CAPS = {
    "SYS_ADMIN",
    "NET_ADMIN",
    "SYS_PTRACE",
    "SYS_MODULE",
    "DAC_READ_SEARCH",
    "ALL",
}

# Sensitive host mount sources monitored when mounted read-write (RW=True)
SENSITIVE_RW_SOURCES = {
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/etc",
    "/root",
    "/boot",
    "/",
}

# High-sensitivity keywords in UniFi AUDIT messages/keys
HIGH_SENSITIVITY_AUDIT_KEYWORDS = (
    "FIREWALL",
    "PORT_FORWARD",
    "ADMIN",
    "ROLE",
    "PASSWORD",
    "SSH",
    "VPN",
    "ROUTING",
    "SECURITY",
    "NAT",
)

PARAM_RE = re.compile(r"\{([A-Z0-9_]+)\}")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# Optional / user-started containers (comma-separated names). When one of these
# starts and is not yet in the baseline (e.g. a media container started manually for a
# movie night), GooseSentinel does not raise an "unexpected running container"
# alert; the container is still recorded in the baseline for privilege-drift checks.
OPTIONAL_CONTAINERS = {
    x.strip()
    for x in os.environ.get("GOOSESENTINEL_OPTIONAL_CONTAINERS", "").split(",")
    if x.strip()
}

# UniFi firewall-group name prefix maintained automatically by the CrowdSec UniFi
# bouncer. Audit entries that only report membership updates of those groups are
# routine blocklist syncs (100+ MEDIUM "Config Modified" events per day) and are
# dropped. Set to an empty string to disable the filter.
CROWDSEC_GROUP_PREFIX = os.environ.get("GOOSESENTINEL_CROWDSEC_GROUP_PREFIX", "crowdsec-block").strip().lower()

# Persistence surfaces that change routinely during planned administration
# (cron edits, boot-script edits). A change limited to these keys is reported as
# known maintenance (MEDIUM host drift, known_noise) instead of CRITICAL
# persistence tampering, UNLESS the new content contains unexpected patterns
# (download-and-execute, reverse shells, base64-decoded payloads, etc.).
MAINTENANCE_PERSISTENCE_KEYS = {
    x.strip()
    for x in os.environ.get(
        "GOOSESENTINEL_MAINTENANCE_PERSISTENCE_KEYS", "crontab:local"
    ).split(",")
    if x.strip()
}
SUSPICIOUS_PERSISTENCE_RE = re.compile(
    r"(curl\s[^|\n]*\|\s*(sudo\s+)?(ba|z|da)?sh\b"
    r"|wget\s[^|\n]*\|\s*(sudo\s+)?(ba)?sh\b"
    r"|\|\s*(sudo\s+)?(ba)?sh\b"
    r"|/dev/(tcp|udp)/"
    r"|\b(nc|ncat|netcat)\b[^\n]*\s-e\b"
    r"|\b(ba)?sh\s+-i\b"
    r"|base64\s+(-d|--decode)\b"
    r"|python[0-9.]*\s+-c\s[^\n]*(socket|subprocess)"
    r"|\bsocat\b[^\n]*exec"
    r"|authorized_keys"
    r"|LD_PRELOAD"
    r"|chmod\s+[0-7]*[2367][0-7]{3}\b"
    r"|\bhistory\s+-c\b)",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Utility Helpers
# ---------------------------------------------------------------------------
def sha256_bytes(data: bytes) -> str:
    """Return lowercase hex SHA256 digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_file_sudo(path: str) -> str | None:
    """
    Hash a root-only file via read-only sudo -n sha256sum (never prints the
    file contents). Returns None when the file is absent or sudo is unavailable.
    """
    try:
        proc = subprocess.run(
            ["sudo", "-n", "sha256sum", "--", path],
            capture_output=True, text=True, timeout=10,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.split()[0]
    except Exception:
        pass
    return None


def sha256_tree_sudo(root: str) -> str | None:
    """
    Hash the sorted list of (sha256, path) for unit files under a systemd unit
    directory, so modified unit contents (not just enabled state) are detected.
    Read-only.
    """
    script = (
        "find \"$1\" -type f \\( -name '*.service' -o -name '*.timer' -o -name '*.socket' -o -name '*.path' \\) "
        "-exec sha256sum {} + 2>/dev/null | LC_ALL=C sort | sha256sum"
    )
    try:
        proc = subprocess.run(
            ["sudo", "-n", "sh", "-c", script, "sh", root],
            capture_output=True, text=True, timeout=20,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.split()[0]
    except Exception:
        pass
    return None


def sha256_file(path: str) -> str | None:
    """Return SHA256 hex digest of a local file, or None if unreadable/missing."""
    try:
        with open(path, "rb") as fh:
            h = hashlib.sha256()
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
            return h.hexdigest()
    except OSError:
        return None


def run_cmd(args: list[str], stdin_text: str | None = None, timeout: int = 30) -> tuple[int, str, str]:
    """Execute a read-only subprocess safely without raising on non-zero exit."""
    try:
        proc = subprocess.run(
            args,
            input=stdin_text,
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except Exception as exc:
        return 1, "", str(exc)


def ssh_server(remote_cmd: str, stdin_text: str | None = None, timeout: int = 35) -> tuple[int, str, str]:
    """Run a read-only command on Server over SSH with strict timeouts."""
    return run_cmd(
        [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "StrictHostKeyChecking=accept-new",
            SERVER_HOST,
            remote_cmd,
        ],
        stdin_text=stdin_text,
        timeout=timeout,
    )


def load_state() -> dict:
    """Load persisted baseline JSON state, or return empty dict on first run."""
    if not os.path.exists(STATE_PATH):
        return {}
    try:
        with open(STATE_PATH, "r", encoding="utf-8") as fh:
            data = json.load(fh)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_state(state: dict) -> None:
    """Atomically write updated baseline state JSON."""
    os.makedirs(os.path.dirname(STATE_PATH), exist_ok=True)
    tmp_path = STATE_PATH + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=2, sort_keys=True)
    os.replace(tmp_path, STATE_PATH)


def parse_uid0_and_priv_groups(passwd_text: str, group_text: str) -> dict:
    """Extract sorted UID-0 accounts and privileged group members (sudo/wheel/docker)."""
    uid0: list[str] = []
    for line in passwd_text.splitlines():
        parts = line.split(":")
        if len(parts) >= 3 and parts[2].strip() == "0":
            uid0.append(parts[0].strip())

    priv_groups: dict[str, list[str]] = {}
    for line in group_text.splitlines():
        parts = line.split(":")
        if len(parts) >= 4 and parts[0].strip() in {"sudo", "wheel", "docker", "root"}:
            members = sorted(m.strip() for m in parts[3].split(",") if m.strip())
            priv_groups[parts[0].strip()] = members

    return {"uid0": sorted(set(uid0)), "priv_groups": priv_groups}


# ---------------------------------------------------------------------------
# Layer 1A: Local Host Privilege & Persistence Collector
# ---------------------------------------------------------------------------
def collect_local_snapshot() -> dict:
    """Collect read-only auth/persistence hashes, privileged accounts, and SSH anomalies on Local."""
    auth_files: dict[str, str] = {}
    for path in (
        "/etc/passwd",
        "/etc/group",
        "/etc/sudoers",
        "/var/lib/honksec/.ssh/authorized_keys",
        "/root/.ssh/authorized_keys",
    ):
        digest = sha256_file(path)
        if digest is None:
            # Root-only files (sudoers, root authorized_keys) need read-only sudo.
            digest = sha256_file_sudo(path)
        if digest is not None:
            auth_files[path] = digest

    # Hash any readable files in /etc/sudoers.d
    sudoers_d = "/etc/sudoers.d"
    if os.path.isdir(sudoers_d):
        names: list[str] = []
        try:
            names = sorted(os.listdir(sudoers_d))
        except OSError:
            # Directory is root-only; list it with read-only sudo instead.
            try:
                lp = subprocess.run(["sudo", "-n", "ls", "-1", sudoers_d], capture_output=True, text=True, timeout=10)
                if lp.returncode == 0:
                    names = sorted(x for x in lp.stdout.splitlines() if x.strip())
            except Exception:
                names = []
        for name in names:
            full = os.path.join(sudoers_d, name)
            d = sha256_file(full)
            if d is None:
                d = sha256_file_sudo(full)
            if d is not None:
                auth_files[full] = d

    # Hash systemd unit file contents (catches edited ExecStart persistence).
    persistence_hashes_pre = sha256_tree_sudo("/etc/systemd/system")

    persistence_hashes: dict[str, str] = {}
    maintenance_content: dict[str, str] = {}
    rc, cron_out, _ = run_cmd(["crontab", "-l"], timeout=10)
    if rc == 0:
        persistence_hashes["crontab:local"] = sha256_bytes(cron_out.encode("utf-8"))
        # Kept in memory only, for the maintenance content review below.
        maintenance_content["crontab:local"] = cron_out

    rc, unit_out, _ = run_cmd(
        ["systemctl", "list-unit-files", "--state=enabled", "--no-legend", "--no-pager"],
        timeout=15,
    )
    if rc == 0:
        persistence_hashes["systemd:system-enabled"] = sha256_bytes(unit_out.encode("utf-8"))

    # Enabled user units are read from their on-disk enablement symlinks
    # (*.target.wants / *.target.requires) rather than "systemctl --user",
    # which fails when no user bus is available (e.g. under cron) and would
    # otherwise make the hash appear and disappear between run contexts.
    user_enabled: list[str] = []
    user_roots = [
        os.path.expanduser("~/.config/systemd/user"),
        os.path.expanduser("~/.local/share/systemd/user"),
        "/etc/systemd/user",
        "/usr/lib/systemd/user",
    ]
    for root in user_roots:
        try:
            entries = sorted(os.listdir(root))
        except OSError:
            continue
        for entry in entries:
            if not (entry.endswith(".wants") or entry.endswith(".requires")):
                continue
            sub = os.path.join(root, entry)
            try:
                for link in sorted(os.listdir(sub)):
                    full = os.path.join(sub, link)
                    target = os.readlink(full) if os.path.islink(full) else ""
                    user_enabled.append(f"{root}/{entry}/{link}->{target}")
            except OSError:
                continue
    persistence_hashes["systemd:user-enabled"] = sha256_bytes(
        "\n".join(sorted(set(user_enabled))).encode("utf-8")
    )
    if persistence_hashes_pre is not None:
        persistence_hashes["systemd:system-unit-contents"] = persistence_hashes_pre

    passwd_text = open("/etc/passwd", "r", encoding="utf-8", errors="ignore").read() if os.path.exists("/etc/passwd") else ""
    group_text = open("/etc/group", "r", encoding="utf-8", errors="ignore").read() if os.path.exists("/etc/group") else ""
    priv_info = parse_uid0_and_priv_groups(passwd_text, group_text)

    # Check recent SSH auth anomalies (last 10 minutes) from journalctl
    ssh_anomalies: list[dict] = []
    rc, j_out, _ = run_cmd(
        ["journalctl", "-u", "ssh", "--since", "10 minutes ago", "--no-pager", "-q"],
        timeout=15,
    )
    if rc == 0 and j_out.strip():
        failed_by_ip: dict[str, int] = {}
        accepted_untrusted: dict[str, int] = {}
        for line in j_out.splitlines():
            ips = IP_RE.findall(line)
            src_ip = ips[0] if ips else ""
            if "Failed password" in line or "Invalid user" in line or "Connection closed by authenticating user" in line:
                if src_ip and src_ip not in TRUSTED_MGMT_IPS:
                    failed_by_ip[src_ip] = failed_by_ip.get(src_ip, 0) + 1
            elif "Accepted " in line:
                if src_ip and src_ip not in TRUSTED_MGMT_IPS:
                    accepted_untrusted[src_ip] = accepted_untrusted.get(src_ip, 0) + 1
        for ip, cnt in failed_by_ip.items():
            if cnt >= 3 or ip in accepted_untrusted:
                ssh_anomalies.append({
                    "host": "local",
                    "src_ip": ip,
                    "failed": cnt,
                    "accepted": accepted_untrusted.get(ip, 0),
                })
        for ip, cnt in accepted_untrusted.items():
            if ip not in failed_by_ip:
                ssh_anomalies.append({
                    "host": "local",
                    "src_ip": ip,
                    "failed": 0,
                    "accepted": cnt,
                })

    return {
        "auth_files": auth_files,
        "persistence_hashes": persistence_hashes,
        "priv_info": priv_info,
        "ssh_anomalies": ssh_anomalies,
        "maintenance_content": maintenance_content,
    }


# ---------------------------------------------------------------------------
# Layer 1B & Layer 2: Server Host Privilege/Persistence + Live Docker Inspect
# ---------------------------------------------------------------------------
# Extra server persistence files and a directory of scheduled *.cron files to
# hash (comma-separated paths / one directory). Defaults: empty, meaning no
# extra files are configured. The standard root crontab is always hashed. When
# no extra files are configured, the probe reports NOT_CONFIGURED so the gap is
# visible as "not checked" instead of looking fully covered.
SERVER_PERSISTENCE_FILES: tuple[str, ...] = tuple(
    x.strip()
    for x in os.environ.get("GOOSESENTINEL_SERVER_PERSISTENCE_FILES", "").split(",")
    if x.strip()
)
SERVER_CRON_DIR = os.environ.get("GOOSESENTINEL_SERVER_CRON_DIR", "").strip()


def build_server_probe_sh() -> str:
    """SERVER_PROBE_SH with the configured persistence paths inserted, shell-quoted."""
    files = " ".join(shlex.quote(x) for x in SERVER_PERSISTENCE_FILES)
    script = SERVER_PROBE_SH.replace("$PERSIST_FILES", files)
    quoted_cron = shlex.quote(SERVER_CRON_DIR) if SERVER_CRON_DIR else "''"
    script = script.replace("\"$PERSIST_CRON_DIR\"", quoted_cron)
    if not SERVER_PERSISTENCE_FILES and not SERVER_CRON_DIR:
        script = script.replace('echo "===PERSIST_HASHES==="', 'echo "===PERSIST_HASHES==="\necho "NOT_CONFIGURED extra-persistence"', 1)
    return script


SERVER_PROBE_SH = """
set -u
echo "===AUTH_HASHES==="
for p in /etc/passwd /etc/group /etc/sudoers /root/.ssh/authorized_keys /etc/sudoers.d/*; do
  if [ -f "$p" ]; then
    sha256sum "$p" 2>/dev/null || true
  fi
done
echo "===PERSIST_HASHES==="
for p in $PERSIST_FILES /var/spool/cron/crontabs/root; do
  if [ -f "$p" ]; then
    sha256sum "$p" 2>/dev/null || true
  fi
done
if [ -n "$PERSIST_CRON_DIR" ] && [ -d "$PERSIST_CRON_DIR" ]; then
  h=$(for f in "$PERSIST_CRON_DIR"/*.cron; do [ -f "$f" ] && sha256sum "$f"; done | LC_ALL=C sort | sha256sum | awk '{print $1}')
  echo "$h  scheduled:crons"
fi
echo "===MAINT_CONTENT==="
for p in $PERSIST_FILES /var/spool/cron/crontabs/root; do
  if [ -f "$p" ]; then
    echo "$p $(base64 -w0 "$p" 2>/dev/null || true)"
  fi
done
echo "===PASSWD==="
cat /etc/passwd 2>/dev/null || true
echo "===GROUP==="
cat /etc/group 2>/dev/null || true
echo "===SSH_TAIL==="
if [ -f /var/log/syslog ]; then
  tail -n 400 /var/log/syslog 2>/dev/null | grep -E "sshd.*(Failed password|Invalid user|Accepted )" | tail -n 50 || true
fi
echo "===DOCKER_INSPECT==="
ids=$(docker ps -q 2>/dev/null || true)
if [ -n "$ids" ]; then
  docker inspect $ids 2>/dev/null || echo "[]"
else
  echo "[]"
fi
echo "===END==="
"""


def collect_server_snapshot() -> dict | None:
    """
    Collect read-only host auth/persistence hashes, privileged accounts,
    live Docker container privilege attributes, and recent SSH log lines
    from Server using pure POSIX shell (no Python required on Server).
    """
    rc, out, err = ssh_server("bash -s", stdin_text=build_server_probe_sh(), timeout=45)
    if rc != 0 or "===END===" not in out:
        print(f"[goosesentinel] warn: server probe failed rc={rc} err={err.strip()[:160]}", file=sys.stderr)
        return None

    sections: dict[str, list[str]] = {}
    cur: str | None = None
    for line in out.splitlines():
        if line.startswith("===") and line.endswith("==="):
            cur = line.strip("=")
            sections[cur] = []
        elif cur is not None:
            sections[cur].append(line)

    auth_files: dict[str, str] = {}
    for line in sections.get("AUTH_HASHES", []):
        parts = line.split(None, 1)
        if len(parts) == 2:
            auth_files[parts[1].strip()] = parts[0].strip()

    persistence_hashes: dict[str, str] = {}
    extra_persistence_not_configured = False
    for line in sections.get("PERSIST_HASHES", []):
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[0].strip() == "NOT_CONFIGURED":
            # Extra persistence files/cron dir were not configured: record the
            # gap instead of treating the standard crontab hash as full coverage.
            extra_persistence_not_configured = True
            continue
        if len(parts) == 2:
            persistence_hashes[parts[1].strip()] = parts[0].strip()

    # Maintenance-key contents (base64) for the content review; held in memory only.
    maintenance_content: dict[str, str] = {}
    for line in sections.get("MAINT_CONTENT", []):
        parts = line.split(None, 1)
        if len(parts) == 2:
            try:
                maintenance_content[parts[0].strip()] = base64.b64decode(parts[1].strip()).decode(
                    "utf-8", errors="replace"
                )
            except Exception:
                continue

    passwd_text = "\n".join(sections.get("PASSWD", []))
    group_text = "\n".join(sections.get("GROUP", []))
    priv_info = parse_uid0_and_priv_groups(passwd_text, group_text)

    # Parse Docker inspect JSON collected from Server
    containers: dict[str, dict] = {}
    docker_raw = "\n".join(sections.get("DOCKER_INSPECT", [])).strip()
    if docker_raw:
        try:
            objs = json.loads(docker_raw)
            if isinstance(objs, list):
                for obj in objs:
                    name = str(obj.get("Name") or "").lstrip("/")
                    if not name:
                        continue
                    hc = obj.get("HostConfig") or {}
                    cfg = obj.get("Config") or {}
                    caps = sorted({str(c).upper().removeprefix("CAP_") for c in (hc.get("CapAdd") or [])})
                    rw_mounts = []
                    sock_mount = False
                    for m in (obj.get("Mounts") or []):
                        src_p = str(m.get("Source") or "")
                        dst_p = str(m.get("Destination") or "")
                        # docker.sock is dangerous even when mounted read-only.
                        if src_p in ("/var/run/docker.sock", "/run/docker.sock") or dst_p.endswith("docker.sock"):
                            sock_mount = True
                            rw_mounts.append("/var/run/docker.sock")
                            continue
                        if m.get("RW") and src_p in SENSITIVE_RW_SOURCES:
                            rw_mounts.append(src_p)
                    containers[name] = {
                        "container_id": str(obj.get("Id") or "").lower(),
                        "image": str(cfg.get("Image") or ""),
                        "privileged": bool(hc.get("Privileged")),
                        "caps": caps,
                        "sensitive_rw_mounts": sorted(set(rw_mounts)),
                        "pid_host": str(hc.get("PidMode") or "") == "host",
                        "net_host": str(hc.get("NetworkMode") or "") == "host",
                        "docker_sock": sock_mount,
                    }
        except json.JSONDecodeError as exc:
            print(f"[goosesentinel] warn: docker inspect JSON parse failed: {exc}", file=sys.stderr)

    # Parse Server SSH lines for untrusted IPs
    failed_by_ip: dict[str, int] = {}
    accepted_untrusted: dict[str, int] = {}
    for line in sections.get("SSH_TAIL", []):
        ips = IP_RE.findall(line)
        src_ip = ips[0] if ips else ""
        if not src_ip or src_ip in TRUSTED_MGMT_IPS:
            continue
        if "Failed password" in line or "Invalid user" in line:
            failed_by_ip[src_ip] = failed_by_ip.get(src_ip, 0) + 1
        elif "Accepted " in line:
            accepted_untrusted[src_ip] = accepted_untrusted.get(src_ip, 0) + 1

    ssh_anomalies: list[dict] = []
    for ip, cnt in failed_by_ip.items():
        if cnt >= 3 or ip in accepted_untrusted:
            ssh_anomalies.append({
                "host": "server",
                "src_ip": ip,
                "failed": cnt,
                "accepted": accepted_untrusted.get(ip, 0),
            })
    for ip, cnt in accepted_untrusted.items():
        if ip not in failed_by_ip:
            ssh_anomalies.append({
                "host": "server",
                "src_ip": ip,
                "failed": 0,
                "accepted": cnt,
            })

    return {
        "auth_files": auth_files,
        "persistence_hashes": persistence_hashes,
        "extra_persistence_not_configured": extra_persistence_not_configured,
        "priv_info": priv_info,
        "containers": containers,
        "ssh_anomalies": ssh_anomalies,
        "maintenance_content": maintenance_content,
    }


# ---------------------------------------------------------------------------
# Layer 3: UniFi Gateway Admin & Policy Audit Collector
# ---------------------------------------------------------------------------
def render_unifi_message(raw_msg: str, params: dict) -> str:
    """Interpolate UniFi {PARAM} placeholders into a human-readable string."""
    if not raw_msg:
        return ""

    def repl(m: re.Match[str]) -> str:
        p = params.get(m.group(1))
        if isinstance(p, dict):
            return str(p.get("name") or p.get("id") or p.get("value") or m.group(0))
        if p is not None:
            return str(p)
        return m.group(0)

    return PARAM_RE.sub(repl, raw_msg)


def collect_unifi_audit(since_ms: int, now_ms: int, max_items: int = 25) -> tuple[list[dict], int]:
    """
    Query UniFi v2 system-log/all for AUDIT events newer than since_ms.
    Returns (audit_items, newest_ts_ms). Never prints or logs the API key.
    """
    if not os.path.exists(UNIFI_KEY_PATH):
        return [], since_ms
    try:
        with open(UNIFI_KEY_PATH, "r", encoding="utf-8") as fh:
            api_key = fh.read().strip()
    except OSError:
        return [], since_ms
    if not api_key:
        return [], since_ms

    url = UNIFI_BASE.rstrip("/") + "/v2/api/site/default/system-log/all"
    payload = json.dumps({
        "timestampFrom": max(0, since_ms),
        "timestampTo": now_ms + 60000,
        "pageNumber": 0,
        "pageSize": max_items,
        "next_ai_query": True,
        "categories": ["AUDIT"],
    }).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"X-API-KEY": api_key, "Content-Type": "application/json"},
        method="POST",
    )
    ctx = ssl._create_unverified_context()
    try:
        with unifi_urlopen(req, context=ctx, timeout=15) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        print(f"[goosesentinel] warn: UniFi AUDIT query failed: {exc}", file=sys.stderr)
        return [], since_ms

    items = body.get("data") or []
    newest_ts = since_ms
    filtered: list[dict] = []
    for it in items:
        ts = int(it.get("timestamp") or 0)
        if ts > since_ms:
            # Watermark advances even for filtered entries so they are not re-read.
            if ts > newest_ts:
                newest_ts = ts
            if is_crowdsec_blocklist_update(it):
                continue
            filtered.append(it)
    return filtered, newest_ts


def is_crowdsec_blocklist_update(item: dict) -> bool:
    """
    Return True for UniFi audit entries that only describe the CrowdSec UniFi
    bouncer updating its own firewall groups (automatic blocklist sync).
    """
    if not CROWDSEC_GROUP_PREFIX:
        return False
    params = item.get("parameters") or {}
    rendered = render_unifi_message(str(item.get("message_raw") or ""), params)
    blob = " ".join([
        str(item.get("key") or ""),
        str(item.get("title_raw") or ""),
        rendered,
    ]).lower()
    return CROWDSEC_GROUP_PREFIX in blob and "firewall_group" in blob


# ---------------------------------------------------------------------------
# Rattle Classifier Bridge (Server /usr/local/bin/goosesentinel-audit)
# ---------------------------------------------------------------------------
def classify_via_rattle(candidates: list[dict]) -> dict[str, tuple[int, str, int, str, int, int]]:
    """
    Pipe 11-column TSV rows into Server's formally verified Rattle binary
    (/usr/local/bin/goosesentinel-audit --classify) and return verdicts keyed by id.
    """
    if not candidates:
        return {}

    tsv_lines: list[str] = []
    for c in candidates:
        tsv_lines.append("\t".join([
            c["id"],
            str(int(c["auth_file_drift"])),
            str(int(c["persistence_drift"])),
            str(int(c["priv_escalation"])),
            str(int(c["container_priv_drift"])),
            str(int(c["unexpected_container"])),
            str(int(c["unifi_admin_audit"])),
            str(int(c["ssh_auth_anomaly"])),
            str(int(c["known_maintenance"])),
            str(int(c["changed_items"])),
            str(int(c["event_count"])),
        ]))

    rc, out, err = ssh_server(
        f"{RATTLE_BIN} --classify",
        stdin_text="\n".join(tsv_lines) + "\n",
        timeout=30,
    )
    if rc != 0:
        raise RuntimeError(f"goosesentinel-audit failed rc={rc}: {err.strip()[:200]}")

    verdicts: dict[str, tuple[int, str, int, str, int, int]] = {}
    for line in out.splitlines():
        cols = line.split("\t")
        if len(cols) != 7:
            continue
        verdicts[cols[0]] = (
            int(cols[1]),
            cols[2],
            int(cols[3]),
            cols[4],
            int(cols[5]),
            int(cols[6]),
        )
    return verdicts


# ---------------------------------------------------------------------------
# GooseWatch Commander Ingest
# ---------------------------------------------------------------------------
def push_to_goosewatch(events: list[dict], metadata: dict) -> dict:
    """POST heartbeat + classified sentinel events to GooseWatch Commander (/api/ingest)."""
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
# Diff & Candidate Evaluation
# ---------------------------------------------------------------------------
def review_maintenance_content(keys: list[str], contents: dict) -> str:
    """
    Review the NEW content of changed maintenance persistence keys.

    Returns "clean" only when every changed key's content was readable and none
    of it matches SUSPICIOUS_PERSISTENCE_RE. Otherwise returns "unexpected"
    (unreadable content is treated as unexpected so it stays CRITICAL).
    The content itself is never logged, stored in events, or sent anywhere.
    """
    for k in keys:
        text = contents.get(k)
        if text is None:
            return "unexpected"
        for line in str(text).splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue  # comments are not executed
            if SUSPICIOUS_PERSISTENCE_RE.search(stripped):
                return "unexpected"
    return "clean"


def diff_host_layer(
    host_label: str,
    host_ip: str,
    prev: dict,
    curr: dict,
    now_ms: int,
    bucket: int,
    candidates: list[dict],
) -> None:
    """Compare previous vs current host auth/persistence/privilege snapshot and emit candidates."""
    prev_auth = prev.get("auth_files") or {}
    curr_auth = curr.get("auth_files") or {}
    auth_changed = sorted(
        p for p in set(prev_auth) | set(curr_auth) if prev_auth.get(p) != curr_auth.get(p)
    )

    prev_pers = prev.get("persistence_hashes") or {}
    curr_pers = curr.get("persistence_hashes") or {}
    pers_changed = sorted(
        p for p in set(prev_pers) | set(curr_pers) if prev_pers.get(p) != curr_pers.get(p)
    )

    prev_priv = prev.get("priv_info") or {}
    curr_priv = curr.get("priv_info") or {}
    new_uid0 = sorted(set(curr_priv.get("uid0") or []) - set(prev_priv.get("uid0") or []))
    new_group_members: list[str] = []
    for grp, members in (curr_priv.get("priv_groups") or {}).items():
        old_m = set((prev_priv.get("priv_groups") or {}).get(grp) or [])
        added = sorted(set(members) - old_m)
        if added:
            new_group_members.append(f"{grp}:+{','.join(added)}")

    has_auth = bool(auth_changed)
    has_pers = bool(pers_changed)
    has_priv = bool(new_uid0 or new_group_members)

    if has_auth or has_pers or has_priv:
        details: list[str] = []
        if auth_changed:
            details.append(f"auth files changed: {', '.join(auth_changed)}")
        if pers_changed:
            details.append(f"persistence changed: {', '.join(pers_changed)}")
        if new_uid0:
            details.append(f"new UID 0 accounts: {', '.join(new_uid0)}")
        if new_group_members:
            details.append(f"privileged groups added: {', '.join(new_group_members)}")

        changed_cnt = len(auth_changed) + len(pers_changed) + len(new_uid0) + len(new_group_members)
        # Unexpected change to auth/persistence surfaces is a persistence
        # tampering signal and is escalated to CRITICAL after classification.
        sensitive_change = bool(auth_changed or pers_changed or new_uid0 or new_group_members)
        # a change limited to configured
        # maintenance persistence keys (e.g. planned cron or boot-script edits)
        # with no auth-file or privilege change is known maintenance, unless the
        # new content contains unexpected patterns. The message records
        # content_review=clean|unexpected so PelicanBrief can grade it.
        content_review = ""
        known_maintenance = False
        if (
            MAINTENANCE_PERSISTENCE_KEYS
            and pers_changed
            and not auth_changed
            and not new_uid0
            and not new_group_members
            and all(k in MAINTENANCE_PERSISTENCE_KEYS for k in pers_changed)
        ):
            content_review = review_maintenance_content(
                pers_changed, curr.get("maintenance_content") or {}
            )
            known_maintenance = content_review == "clean"
            details.append(f"content_review={content_review}")
        if known_maintenance:
            sensitive_change = False
        candidates.append({
            "id": f"goosesentinel:host:{host_label}:{bucket}",
            "ts_ms": now_ms,
            "kind": "sentinel",
            "event_key": (
                "GOOSESENTINEL_MAINTENANCE_DRIFT" if known_maintenance
                else (
                    "GOOSESENTINEL_PERSISTENCE_TAMPER" if sensitive_change
                    else f"GOOSESENTINEL_HOST_DRIFT_{host_label.upper()}"
                )
            ),
            "force_critical": sensitive_change,
            "content_review": content_review,
            "title": f"Host Privilege/Persistence Drift ({host_label})",
            "message": f"{host_label} ({host_ip}): " + "; ".join(details),
            "src_ip": host_ip,
            "src_name": host_label,
            "dst_ip": host_ip,
            "auth_file_drift": has_auth,
            "persistence_drift": has_pers,
            "priv_escalation": has_priv,
            "container_priv_drift": False,
            "unexpected_container": False,
            "unifi_admin_audit": False,
            "ssh_auth_anomaly": False,
            "known_maintenance": known_maintenance,
            "changed_items": changed_cnt,
            "event_count": changed_cnt,
        })

    # SSH anomalies on this host
    for anom in curr.get("ssh_anomalies") or []:
        src_ip = anom["src_ip"]
        failed = int(anom.get("failed") or 0)
        accepted = int(anom.get("accepted") or 0)
        brute_then_ok = failed >= 3 and accepted > 0
        candidates.append({
            "id": f"goosesentinel:ssh:{host_label}:{src_ip}:{bucket}",
            "ts_ms": now_ms,
            "kind": "sentinel",
            "event_key": "GOOSESENTINEL_SSH_AUTH_ANOMALY",
            "title": f"SSH Auth Anomaly on {host_label} from {src_ip}",
            "message": (
                f"Host {host_label} ({host_ip}) observed SSH auth activity from {src_ip}: "
                f"failed={failed}, accepted={accepted}"
            ),
            "src_ip": src_ip,
            "src_name": src_ip,
            "dst_ip": host_ip,
            "auth_file_drift": False,
            "persistence_drift": False,
            "priv_escalation": brute_then_ok,
            "container_priv_drift": False,
            "unexpected_container": False,
            "unifi_admin_audit": False,
            "ssh_auth_anomaly": True,
            "known_maintenance": False,
            "changed_items": 1,
            "event_count": failed + accepted,
        })


def diff_docker_layer(
    prev_containers: dict,
    curr_containers: dict,
    now_ms: int,
    bucket: int,
    candidates: list[dict],
) -> None:
    """Compare live Server running containers against baseline for privilege drift or unexpected starts."""
    for cname, cinfo in sorted(curr_containers.items()):
        # Ignore ephemeral local Rattle build containers if one happens to be running
        if cname.startswith("rattle-"):
            continue
        # Operator-declared optional/user-started containers are expected to come and go.
        if cname not in prev_containers and cname in OPTIONAL_CONTAINERS:
            continue
        curr_priv = bool(cinfo.get("privileged"))
        curr_caps = set(cinfo.get("caps") or []) & DANGEROUS_CAPS
        curr_mounts = set(cinfo.get("sensitive_rw_mounts") or []) & SENSITIVE_RW_SOURCES

        if cname not in prev_containers:
            # High-risk namespace/mount flags that make a brand-new container
            # a host-takeover risk.
            host_risk = (
                curr_priv
                or bool(cinfo.get("pid_host"))
                or bool(cinfo.get("net_host"))
                or bool(cinfo.get("docker_sock"))
            )
            has_priv_flags = curr_priv or bool(curr_caps) or bool(curr_mounts) or host_risk
            if host_risk:
                risk_parts = [f"image={cinfo.get('image', '')}"]
                if curr_priv:
                    risk_parts.append("privileged=true")
                if cinfo.get("pid_host"):
                    risk_parts.append("pid=host")
                if cinfo.get("net_host"):
                    risk_parts.append("net=host")
                if cinfo.get("docker_sock"):
                    risk_parts.append("mounts docker.sock")
                candidates.append({
                    "id": f"goosesentinel:docker:newpriv:{cname}:{bucket}",
                    "ts_ms": now_ms,
                    "kind": "sentinel",
                    "event_key": "GOOSESENTINEL_NEW_PRIVILEGED_CONTAINER",
                    "title": f"NEW high-privilege container outside baseline: {cname}",
                    "message": (
                        f"New container '{cname}' not in the known baseline runs with host-level "
                        f"privileges ({'; '.join(risk_parts)})"
                    ),
                    "src_ip": SERVER_IP,
                    "src_name": cname,
                    "dst_ip": SERVER_IP,
                    "auth_file_drift": False,
                    "persistence_drift": False,
                    "priv_escalation": True,
                    "container_priv_drift": True,
                    "unexpected_container": True,
                    "unifi_admin_audit": False,
                    "ssh_auth_anomaly": False,
                    "known_maintenance": False,
                    "changed_items": 3,
                    "event_count": 1,
                    "force_critical": True,
                })
                continue
            # Single-owner dedup (Phase 1): GooseSupply owns plain new-container reporting
            # (with image/digest/registry checks). GooseSentinel retains high-privilege
            # new containers above and only alerts here if privilege flags are present.
            if not has_priv_flags:
                continue
            parts = [f"image={cinfo.get('image', '')}"]
            if curr_priv:
                parts.append("privileged=true")
            if curr_caps:
                parts.append(f"caps={','.join(sorted(curr_caps))}")
            if curr_mounts:
                parts.append(f"rw_mounts={','.join(sorted(curr_mounts))}")
            candidates.append({
                "id": f"goosesentinel:docker:new:{cname}:{bucket}",
                "ts_ms": now_ms,
                "kind": "sentinel",
                "event_key": "GOOSESENTINEL_CONTAINER_PRIV_DRIFT",
                "title": f"New Container with Privilege Flags: {cname}",
                "message": f"New running container '{cname}' has privilege flags ({'; '.join(parts)})",
                "src_ip": SERVER_IP,
                "src_name": cname,
                "dst_ip": SERVER_IP,
                "auth_file_drift": False,
                "persistence_drift": False,
                "priv_escalation": False,
                "container_priv_drift": True,
                "unexpected_container": True,
                "unifi_admin_audit": False,
                "ssh_auth_anomaly": False,
                "known_maintenance": False,
                "changed_items": 1 + int(curr_priv) + len(curr_caps) + len(curr_mounts),
                "event_count": 1,
            })
        else:
            pinfo = prev_containers[cname]
            # Baseline entries recorded before v1.1.0 never tracked read-only
            # docker.sock mounts, pid=host, or net=host. Adopt the current
            # values for those legacy entries instead of reporting drift.
            legacy_entry = "docker_sock" not in pinfo
            if legacy_entry:
                pinfo = dict(pinfo)
                if cinfo.get("docker_sock"):
                    pinfo["sensitive_rw_mounts"] = sorted(
                        set(pinfo.get("sensitive_rw_mounts") or []) | {"/var/run/docker.sock"}
                    )
            prev_priv = bool(pinfo.get("privileged"))
            prev_caps = set(pinfo.get("caps") or []) & DANGEROUS_CAPS
            prev_mounts = set(pinfo.get("sensitive_rw_mounts") or []) & SENSITIVE_RW_SOURCES

            gained_priv = curr_priv and not prev_priv
            gained_caps = sorted(curr_caps - prev_caps)
            gained_mounts = sorted(curr_mounts - prev_mounts)
            if gained_priv or gained_caps or gained_mounts:
                parts = []
                if gained_priv:
                    parts.append("gained --privileged")
                if gained_caps:
                    parts.append(f"gained caps: {','.join(gained_caps)}")
                if gained_mounts:
                    parts.append(f"gained sensitive RW mounts: {','.join(gained_mounts)}")
                candidates.append({
                    "id": f"goosesentinel:docker:priv:{cname}:{bucket}",
                    "ts_ms": now_ms,
                    "kind": "sentinel",
                    "event_key": "GOOSESENTINEL_CONTAINER_PRIV_DRIFT",
                    "title": f"Container Privilege Drift: {cname}",
                    "message": f"Running container '{cname}' escalated privileges: {'; '.join(parts)}",
                    "src_ip": SERVER_IP,
                    "src_name": cname,
                    "dst_ip": SERVER_IP,
                    "auth_file_drift": False,
                    "persistence_drift": False,
                    "priv_escalation": False,
                    "container_priv_drift": True,
                    "unexpected_container": False,
                    "unifi_admin_audit": False,
                    "ssh_auth_anomaly": False,
                    "known_maintenance": False,
                    "changed_items": int(gained_priv) + len(gained_caps) + len(gained_mounts),
                    "event_count": 1,
                })


def skip_flightschool_containers(containers: dict) -> int:
    """
    Take registered FlightSchool test containers out of a fresh snapshot, so they
    neither alert nor enter the baseline, and return how many there were.
    They are recognized by the container ID in the runner's record, never by name
    or label. A container with host-level access stays in even if it is registered:
    FlightSchool never asks for that, so it is worth an alert.
    """
    if _drop_fs_containers is None:
        return 0
    harmless = {
        name: info for name, info in containers.items()
        if not (info.get("privileged") or info.get("pid_host") or info.get("net_host") or info.get("docker_sock"))
    }
    # The time now, not that of the start of this run: a test may have started in between.
    names = _drop_fs_containers(harmless, int(time.time() * 1000))
    for name in names:
        del containers[name]
    return len(names)


def known_container_baseline(state: dict) -> dict:
    """
    Return the union of every Server container ever baselined (known_containers)
    plus the last snapshot. Keeping stopped-then-restarted known containers in
    the baseline prevents Docker restarts/recovery from flagging the normal
    container set as "unexpected".
    """
    known = dict(state.get("known_containers") or {})
    for name, info in ((state.get("server") or {}).get("containers") or {}).items():
        known.setdefault(name, info)
    return known


def build_unifi_audit_candidates(audit_items: list[dict], candidates: list[dict]) -> None:
    """Convert recent UniFi AUDIT entries into GooseSentinel classification candidates."""
    for it in audit_items:
        ev_id = str(it.get("id") or "")
        if not ev_id:
            continue
        ts_ms = int(it.get("timestamp") or int(time.time() * 1000))
        key = str(it.get("key") or "UNIFI_AUDIT").upper()
        title_raw = str(it.get("title_raw") or "Gateway Admin Audit")
        msg_raw = str(it.get("message_raw") or "")
        params = it.get("parameters") or {}
        rendered = render_unifi_message(msg_raw, params) or title_raw

        admin_obj = params.get("ADMIN")
        admin_name = (
            str(admin_obj.get("name") or admin_obj.get("id") or "admin")
            if isinstance(admin_obj, dict)
            else str(admin_obj or "admin")
        )
        # Extract any IP mentioned in params or message
        src_ip = ""
        for k in ("IP", "SRC_IP", "CLIENT_IP"):
            v = params.get(k)
            if isinstance(v, dict) and v.get("id"):
                src_ip = str(v["id"])
                break
            elif isinstance(v, str) and IP_RE.match(v):
                src_ip = v
                break
        if not src_ip:
            m = IP_RE.search(rendered)
            if m:
                src_ip = m.group(0)

        cnt_val = 1
        cnt_obj = params.get("COUNT")
        if isinstance(cnt_obj, dict) and str(cnt_obj.get("id") or "").isdigit():
            cnt_val = int(cnt_obj["id"])
        elif isinstance(cnt_obj, (int, str)) and str(cnt_obj).isdigit():
            cnt_val = int(cnt_obj)

        upper_blob = f"{key} {title_raw} {rendered}".upper()
        is_high_sens = any(kw in upper_blob for kw in HIGH_SENSITIVITY_AUDIT_KEYWORDS)
        is_role_esc = any(kw in upper_blob for kw in ("ADMIN_ADDED", "ROLE_CHANGED", "OWNER_TRANSFERRED"))

        candidates.append({
            "id": f"goosesentinel:unifi:{ev_id}",
            "ts_ms": ts_ms,
            "kind": "sentinel",
            "event_key": f"UNIFI_AUDIT_{key[:48]}",
            "title": f"UniFi Audit: {title_raw}",
            "message": rendered,
            "src_ip": src_ip,
            "src_name": admin_name,
            "dst_ip": "",
            "auth_file_drift": False,
            "persistence_drift": False,
            "priv_escalation": is_role_esc,
            "container_priv_drift": False,
            "unexpected_container": False,
            "unifi_admin_audit": True,
            "ssh_auth_anomaly": False,
            "known_maintenance": False,
            "changed_items": max(cnt_val, 3 if is_high_sens else 1),
            "event_count": max(cnt_val, 1),
        })


# ---------------------------------------------------------------------------
# Main Sensor Entry Point
# ---------------------------------------------------------------------------
def main() -> int:
    now_ms = int(time.time() * 1000)
    bucket = now_ms // (5 * 60 * 1000)
    state = load_state()
    is_first_run = not bool(state.get("initialized_at_ms"))

    local_snap = collect_local_snapshot()
    server_snap = collect_server_snapshot()
    test_containers = skip_flightschool_containers(server_snap["containers"]) if server_snap is not None else 0

    # Query UniFi AUDIT events since last watermark (or last 24h on first run)
    default_since = now_ms - (24 * 3600 * 1000)
    last_unifi_ts = int(state.get("last_unifi_audit_ts_ms") or default_since)
    audit_items, newest_unifi_ts = collect_unifi_audit(last_unifi_ts, now_ms, max_items=25)

    candidates: list[dict] = []

    # v1.1.0 watch-list upgrade: newly watched paths (Local sudoers, sudoers.d,
    # root authorized_keys, systemd unit contents) are adopted into the stored
    # baseline on the first upgraded run instead of alerting as "changed".
    if not is_first_run and int(state.get("watch_version") or 1) < 2:
        for host_key, snap in (("local", local_snap), ("server", server_snap)):
            if snap is None:
                continue
            prev_host = dict(state.get(host_key) or {})
            for sect in ("auth_files", "persistence_hashes"):
                prev_sect = dict(prev_host.get(sect) or {})
                for k, v in (snap.get(sect) or {}).items():
                    if k not in prev_sect:
                        prev_sect[k] = v
                prev_host[sect] = prev_sect
            state[host_key] = prev_host

    # v1.1.0 watch_version 3: the user-unit enablement hash changed method
    # (on-disk symlinks instead of "systemctl --user", which fails under cron).
    # Re-baseline that single key once so the method change is not reported as
    # persistence tampering.
    if not is_first_run and int(state.get("watch_version") or 1) < 3:
        prev_local = dict(state.get("local") or {})
        prev_pers = dict(prev_local.get("persistence_hashes") or {})
        cur_user = (local_snap.get("persistence_hashes") or {}).get("systemd:user-enabled")
        if cur_user is not None:
            prev_pers["systemd:user-enabled"] = cur_user
            prev_local["persistence_hashes"] = prev_pers
            state["local"] = prev_local

    if not is_first_run:
        diff_host_layer("local", LOCAL_IP, state.get("local") or {}, local_snap, now_ms, bucket, candidates)
        if server_snap is not None:
            diff_host_layer("server", SERVER_IP, state.get("server") or {}, server_snap, now_ms, bucket, candidates)
            diff_docker_layer(
                known_container_baseline(state),
                server_snap.get("containers") or {},
                now_ms,
                bucket,
                candidates,
            )

    # UniFi AUDIT events are always evaluated (even on first run for immediate visibility)
    build_unifi_audit_candidates(audit_items, candidates)

    verdicts = classify_via_rattle(candidates) if candidates else {}
    ingest_events: list[dict] = []
    for c in candidates:
        v = verdicts.get(c["id"])
        if not v:
            continue
        risk_code, risk_label, flags_mask, flags_csv, signals, actionable = v
        # v1.1.0: persistence/privilege tampering is always CRITICAL.
        if c.get("force_critical") and risk_code < 4:
            risk_code, risk_label, actionable = 4, "CRITICAL", 1
            flags_csv = (flags_csv + "," if flags_csv and flags_csv != "none" else "") + "persistence_tamper"
        # Planned maintenance with clean content is never CRITICAL.
        maintenance_clean = bool(c.get("known_maintenance")) and c.get("content_review") == "clean"
        if maintenance_clean and risk_code > 2:
            risk_code, risk_label, actionable = 2, "MEDIUM", 0
        ingest_events.append({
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
            # Clean planned-maintenance drift is recorded as known noise.
            "known_noise": 1 if maintenance_clean else 0,
            "noise_reason": "planned-maintenance-persistence" if maintenance_clean else "",
            "details": json.dumps({
                "signals": signals,
                "changed_items": c["changed_items"],
                "event_count": c["event_count"],
                "rattle_core": "goosesentinel-audit",
                "asset_context": (_gs_registry.load_registry().context_summary(ip=c.get("src_ip", ""), mac=c.get("src_mac", "")) if _gs_registry is not None else {}),
            }),
        })

    # Persist updated baseline state
    new_state = {
        "initialized_at_ms": state.get("initialized_at_ms") or now_ms,
        "updated_at_ms": now_ms,
        "last_unifi_audit_ts_ms": newest_unifi_ts,
        "local": {
            "auth_files": local_snap["auth_files"],
            "persistence_hashes": local_snap["persistence_hashes"],
            "priv_info": local_snap["priv_info"],
        },
        "server": (
            {
                "auth_files": server_snap["auth_files"],
                "persistence_hashes": server_snap["persistence_hashes"],
                "priv_info": server_snap["priv_info"],
                "containers": (
                    server_snap["containers"]
                    if server_snap["containers"]
                    else ((state.get("server") or {}).get("containers") or {})
                ),
            }
            if server_snap is not None
            else (state.get("server") or {})
        ),
    }
    # Remember every container ever observed so restarts never re-alert.
    known_union = known_container_baseline(state)
    if server_snap is not None:
        known_union.update(server_snap.get("containers") or {})
    new_state["known_containers"] = known_union
    new_state["watch_version"] = 3
    save_state(new_state)

    server_ctrs = (server_snap or {}).get("containers") or {}
    priv_ctrs = sum(1 for v in server_ctrs.values() if v.get("privileged"))
    metadata = {
        "rattle_core": "goosesentinel-audit",
        "baseline_initialized": is_first_run,
        "local_auth_files_watched": len(local_snap["auth_files"]),
        "local_persistence_watched": len(local_snap["persistence_hashes"]),
        "server_reachable": server_snap is not None,
        "server_auth_files_watched": len((server_snap or {}).get("auth_files") or {}),
        "server_persistence_watched": len((server_snap or {}).get("persistence_hashes") or {}),
        "server_extra_persistence_check": (
            "not_checked"
            if server_snap is not None and server_snap.get("extra_persistence_not_configured")
            else ("configured" if server_snap is not None else "unreachable")
        ),
        "server_containers_watched": len(server_ctrs),
        "flightschool_containers_skipped": test_containers,
        "server_privileged_baseline": priv_ctrs,
        "unifi_audit_fetched": len(audit_items),
        "events_classified": len(ingest_events),
    }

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
        # This sensor reports warnings with print(..., file=sys.stderr); it has no log() helper.
        print(f"[goosesentinel] warn: honksec_dedup skipped: {_dedup_exc}", file=sys.stderr)
    resp = push_to_goosewatch(ingest_events, metadata)
    ts_str = datetime.now(LOCAL_TZ).strftime("%Y-%m-%d %H:%M:%S %Z")
    print(
        f"[{ts_str}] goosesentinel ok: first_run={is_first_run} "
        f"local_files={metadata['local_auth_files_watched']}+{metadata['local_persistence_watched']} "
        f"server_files={metadata['server_auth_files_watched']}+{metadata['server_persistence_watched']} "
        f"server_ctrs={metadata['server_containers_watched']} "
        f"unifi_audit={len(audit_items)} classified={len(ingest_events)} "
        f"ingested={resp.get('ingested', 0)} "
        f"extra_persistence={metadata.get('server_extra_persistence_check', 'unknown')}"
    )
    if metadata.get("server_extra_persistence_check") == "not_checked":
        print(
            "[goosesentinel] not checked: extra server persistence files "
            "(GOOSESENTINEL_SERVER_PERSISTENCE_FILES and GOOSESENTINEL_SERVER_CRON_DIR are empty)"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
