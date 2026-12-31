#!/usr/bin/env python3
"""
================================================================================
File: goosechain.py
Project: GooseChain (HonkSec Plugin #7 — MITRE ATT&CK Kill-Chain Correlator)
Purpose:
  Passive cross-sensor MITRE ATT&CK kill-chain correlator running on the monitoring host.
  Reads the last 24 hours of security events directly from GooseWatch SQLite
  in strictly read-only mode (?mode=ro), fuses signals across all HonkSec
  sensors (UniFi, GooseEye, GooseSentinel, GooseBeacon, GooseSupply, GooseTrap,
  GooseEdge), enriches entities with passive CrowdSec LAPI decisions and
  strictly read-only Greenbone vulnerability snapshots (if available), and
  pipes per-entity aggregated 13-column TSV records through the server's formally
  verified Rattle binary (/usr/local/bin/goosechain-audit --correlate, compiled
  under #![total] + AnTT with zero axioms).

  Correlated multi-stage incidents (MEDIUM, HIGH, CRITICAL) are deduplicated
  against /var/lib/honksec/goosechain/state.json (keyed by entity + phase_mask +
  severity + classification) so unchanged incidents never spam duplicates on
  5-minute cron runs. New or escalated incidents plus a live tool heartbeat
  are posted to GooseWatch Commander (/api/ingest, source_tool="goosechain").

Safety & Operational Guarantees:
  - 100% read-only against SQLite, CrowdSec, Greenbone, and server containers.
  - NEVER starts, stops, restarts, or modifies any Docker container (never
    touches Greenbone power schedules or any stopped containers).
  - Excludes source_tool='goosechain' when reading events.db to guarantee zero
    feedback loops.
  - Noise tuning separates "blocked at the perimeter" from "got inside".
    Blocked perimeter firewall/IPS hits, routine DNS/rDNS heuristics and
    blocked cross-segment attempts from known LAN devices, known
    infrastructure touching its own honeypot, ctime-only canary metadata
    touches, known git 401 handshakes from infrastructure hosts to a
    configured git hosting service, routine client audit entries, CDN DNS
    chatter, and GooseEdge baseline re-discovery after a container restart
    never activate kill-chain phases by themselves. HIGH/CRITICAL escalations therefore require real progression
    (internal / post-auth / persistence / canary / unknown-device honeypot /
    allowed lateral / exposure signals). Genuine high-signal differentiators
    (failure-then-success logins, persistence tampering, new exposure,
    unknown-device honeypot/admin-port probes, east-west admin access, new
    sustained egress) are mapped to their proper phases.
  - Single-instance fcntl.flock lockfile prevents overlapping cron runs.
  - Routine activity does not build a kill chain: a container's own
    configured HEALTHCHECK (exact command, same container, runtime parent) is
    left out, also when its container was recreated or removed, under narrow
    conditions. Backup-health findings are a backup-health modifier only, not
    exfiltration. CRITICAL from the verified core is kept only when the tactics
    are backed by LINKED evidence (same container, process ancestry, or within
    the link window); otherwise it becomes HIGH, which still alerts. Missing
    linkage data keeps CRITICAL. Alert text names the events behind each
    tactic, the routine rows left out, and why a verdict was lowered.
  - Python 3 standard library only (zero third-party dependencies).
================================================================================
"""

from __future__ import annotations

import fcntl
import hashlib
import ipaddress
import json
import os
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

# -----------------------------------------------------------------------------
# Configuration & Constants
# -----------------------------------------------------------------------------
TOOL_ID = "goosechain"
DISPLAY_NAME = "GooseChain"
VERSION = "4.0.0"
DESCRIPTION = (
    "Formally verified MITRE ATT&CK kill-chain correlator fusing UniFi, "
    "Goose* sensors, CrowdSec LAPI, and read-only Greenbone snapshots "
    "(Rattle goosechain-audit)"
)

EVENTS_DB_PATH = Path(
    os.environ.get("GOOSECHAIN_EVENTS_DB", "/var/lib/honksec/honeypot-audit/events.db")
)
STATE_DIR = Path(os.environ.get("GOOSECHAIN_STATE_DIR", "/var/lib/honksec/goosechain"))
STATE_PATH = STATE_DIR / "state.json"
LOCK_PATH = Path(os.environ.get("GOOSECHAIN_LOCK_PATH", "/tmp/goosechain.lock"))

GOOSEWATCH_INGEST_URL = os.environ.get(
    "GOOSECHAIN_INGEST_URL", "http://192.0.2.33:8095/api/ingest"
)
REMOTE_SSH_TARGET = os.environ.get("GOOSECHAIN_REMOTE_SSH", "audit@192.0.2.34")
RATTLE_BIN = os.environ.get("GOOSECHAIN_RATTLE_BIN", "/usr/local/bin/goosechain-audit")
# Optional local binary override for FlightSchool/offline replay (bypasses SSH when set).
LOCAL_RATTLE_BIN = os.environ.get("GOOSECHAIN_LOCAL_RATTLE_BIN", "").strip()
# BirdBrain verdicts published by birdbrain_verdict.py (Phase 2). Missing file = no verdicts.
BIRDBRAIN_VERDICTS_PATH = os.environ.get(
    "GOOSECHAIN_VERDICTS_PATH", "/var/lib/honksec/birdbrain/verdicts.json"
)
CROWDSEC_LAPI_URL = os.environ.get(
    "GOOSECHAIN_CROWDSEC_URL", "http://192.0.2.34:8080/v1/decisions"
)
GREENBONE_SNAPSHOT_PATHS = [
    Path(os.environ.get("GOOSECHAIN_GREENBONE_SNAPSHOT", "/var/lib/honksec/greenbone/latest-vulns.json")),
    Path("/var/lib/honksec/state/greenbone/latest-vulns.json"),
    Path("/var/lib/honksec/goosechain/greenbone-vulns.json"),
]

WINDOW_HOURS = int(os.environ.get("GOOSECHAIN_WINDOW_HOURS", "24"))
SSH_TIMEOUT_SEC = int(os.environ.get("GOOSECHAIN_SSH_TIMEOUT", "25"))

# Map Rattle severity label to GooseWatch numeric risk_code (0..4).
SEV_TO_RISK_CODE = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "SUPPRESSED": 0,
}

# noise_reason honksec_dedup.py puts on events quieted by a BirdBrain NOMINAL
# verdict. Unlike other known noise these are still correlated, so a second
# plugin can corroborate them.
NOMINAL_NOISE_REASON = "birdbrain-nominal"

# Severity labels that warrant emitting a correlated GooseWatch incident.
# LOW and SUPPRESSED are isolated single-tool noise and are intentionally suppressed.
EMIT_SEVERITIES = {"MEDIUM", "HIGH", "CRITICAL"}


# -----------------------------------------------------------------------------
# Helper Utilities
# -----------------------------------------------------------------------------
def log(msg: str) -> None:
    """Write a timestamped diagnostic line to stdout."""
    ts = time.strftime("%Y-%m-%d %H:%M:%S %Z")
    print(f"[{ts}] [goosechain] {msg}", flush=True)


def is_private_ip(addr: str) -> bool:
    """Return True iff addr parses as a private/RFC1918 or link-local IP."""
    try:
        ip = ipaddress.ip_address(addr.strip())
        return ip.is_private or ip.is_link_local
    except ValueError:
        return False


# Known infrastructure / admin hosts (never treated as "unknown" devices).
INFRA_IPS = {"127.0.0.1", "::1", "192.0.2.33", "192.0.2.34", "192.0.2.1", "192.0.2.35"}
# Git hosting service names whose expected git 401 challenges from known
# infrastructure hosts are treated as routine backup handshakes rather than
# credential stuffing (comma-separated, case-insensitive). Safe default: empty,
# so no event is treated as a known handshake and every such event still counts.
GIT_SERVICE_NAMES = tuple(
    n.strip().lower()
    for n in os.environ.get("HONKSEC_GIT_SERVICE_NAMES", "").split(",")
    if n.strip()
)


def _is_git_service_handshake(text: str) -> bool:
    """True when text names one of the configured git hosting services."""
    low = (text or "").lower()
    return any(name in low for name in GIT_SERVICE_NAMES)


HONEYPOT_IPS = {"192.0.2.101", "198.51.100.101"}
# CDN / large-platform base domains whose long hashed labels look like DNS
# tunnels but are routine app traffic from phones/TVs.
# Broad, well-known CDN base domains whose long hashed labels look like DNS
# tunnels but are routine app traffic. Other routine services belong in
# HONKSEC_EXTRA_BENIGN_DOMAINS (default empty); fewer built-in benign domains
# means more alerts, never fewer.
CDN_CHATTER_SUFFIXES = (
    "fbcdn.net", "cdninstagram.com", "akamai.net", "akamaiedge.net",
    "akamaized.net", "cloudfront.net", "cloudflare.com", "azureedge.net", "aaplimg.com",
    "googleusercontent.com", "gstatic.com", "fastly.net", "edgekey.net",
) + tuple(
    x.strip().lower().lstrip(".")
    for x in os.environ.get("HONKSEC_EXTRA_BENIGN_DOMAINS", "").split(",")
    if x.strip()
)

# Event codes emitted by the tuned sensors that represent genuine internal or
# post-auth attacker behaviour (high-signal differentiators).
HIGH_SIGNAL_CODES = {
    "auth_brute_force_succeeded",
    "goosesentinel_persistence_tamper",
    "goosesentinel_new_privileged_container",
    "gooseeye_unknown_device_honeypot",
    "gooseeye_unknown_device_admin_probe",
    "gooseeye_east_west_admin_access",
    "goosebeacon_new_sustained_egress",
    "goosebeacon_new_egress_volume",
    # GooseChain v3 aligned high-signal codes (actually emitted by live sensors)
    "asset_vlan_jump",
    "asset_new_device",
    "asset_vendor_mismatch",
    "ransomware_integrity",
    "backup_integrity",
    "identity_remote_drift",
    "cobrachicken_container_escape",
    "cobrachicken_reverse_shell",
    "cobrachicken_priv_esc",
    "cobrachicken_process_alert",
}


def _is_ctime_only_canary(ev: dict[str, Any]) -> bool:
    """
    Return True for legacy GooseTrap canary alerts caused ONLY by a ctime
    metadata change (size, mtime, atime, and content SHA256 unchanged), such as
    A nightly file mover. Uses the stored prev/curr snapshot in raw_json.
    """
    try:
        raw = json.loads(ev.get("raw_json") or "{}")
    except Exception:
        return False
    prev = raw.get("prev") or {}
    curr = raw.get("curr") or {}
    if not prev or not curr:
        return False
    same = all(prev.get(k) == curr.get(k) for k in ("size", "mtime", "atime", "sha256", "exists"))
    return bool(same and prev.get("ctime") != curr.get("ctime"))


def classify_noise_event(ev: dict[str, Any]) -> str:
    """
    Classify an event as perimeter/routine noise that must NOT advance
    kill-chain stages. Returns a short noise reason, or "" if the event may
    carry a real signal.
    """
    tool = str(ev.get("source_tool") or "unifi").strip().lower()
    kind = str(ev.get("kind") or "").strip().lower()
    code = str(ev.get("event_code") or "").strip().lower()
    title = str(ev.get("title") or "").lower()
    msg = str(ev.get("message") or "").lower()
    src_ip = str(ev.get("src_ip") or "").strip()

    if code in HIGH_SIGNAL_CODES:
        return ""
    if tool in ("pelicanbrief", "flockwatch") or kind == "brief":
        return "report-or-health-summary"
    if tool == "unifi":
        if kind == "honeypot" or "honeypot" in code:
            # Known infrastructure probing the honeypot during setup/scans is
            # not an intrusion; unknown devices are handled as high-signal.
            if src_ip in INFRA_IPS:
                return "infra-honeypot-touch"
            return ""
        if (
            "blocked" in code
            or title.startswith("blocked")
            or "threat detected and blocked" in title
            or "blocked by" in msg
        ):
            return "blocked-at-perimeter"
        return ""
    if tool == "gooseeye":
        if "rdns" in code or "nxdomain" in code:
            if is_private_ip(src_ip):
                return "routine-lan-dns-heuristic"
        if "cross_vlan" in code and is_private_ip(src_ip):
            return "blocked-cross-vlan-attempt"
        return ""
    if tool == "goosetrap":
        if "canary" in code and _is_ctime_only_canary(ev):
            return "ctime-only-canary-metadata"
        if "credential_stuffing" in code and src_ip in INFRA_IPS and _is_git_service_handshake(title + msg):
            return "known-git-backup-handshake"
        return ""
    if tool == "goosesentinel":
        if "unexpected_container" in code:
            return "container-baseline-rediscovery"
        if "container_priv_drift" in code and "socket-proxy" in (msg + str(ev.get("src_name") or "")):
            # One-time v1.1.0 watch upgrade: known socket proxies' existing
            # docker.sock mounts became tracked; not a privilege escalation.
            return "socket-proxy-watch-upgrade"
        if "host_drift" in code and int(ev.get("risk_code") or 0) < 3:
            return "routine-maintenance-drift"
        if "ssh_auth_anomaly" in code and "accepted=" in msg and "failed=0" in msg:
            return "routine-admin-ssh-login"
        if code.startswith("unifi_audit_network_accessed") or "network accessed" in title:
            return "routine-unifi-client-audit"
        if code.startswith("unifi_audit_made_changes") and "crowdsec-block" in msg:
            # CrowdSec's UniFi bouncer routinely updates its own block-list
            # firewall groups; that automated maintenance is not persistence.
            return "crowdsec-bouncer-blocklist-update"
        return ""
    if tool == "gooseedge":
        if "listener" in code and int(ev.get("risk_code") or 0) < 3:
            # Wildcard listeners re-discovered after the Docker recovery are
            # LAN-only exposure drift at MEDIUM; HIGH/CRITICAL listener findings
            # (sensitive ports) still count.
            return "listener-baseline-rediscovery"
        if "tls_cert" in code and "caddy-pki" in code:
            return "internal-pki-cert-rotation"
        if "tailscale" in code and "previous=none" in msg:
            return "tailscale-baseline-rediscovery"
        if "listener" in code and "previous=none" in msg:
            return "listener-baseline-rediscovery"
        if "baseline" in code:
            return "baseline-record"
        return ""
    if tool == "goosebeacon":
        dest = str(ev.get("dst_ip") or "").lower()
        if "dns-tunnel-label" in str(ev.get("flags_csv") or "").lower() and any(
            dest == sfx or dest.endswith("." + sfx) or sfx in msg for sfx in CDN_CHATTER_SUFFIXES
        ):
            return "cdn-dns-chatter"
        return ""
    return ""


def sanitize_tsv_token(value: str) -> str:
    """Strip tabs/newlines from a string before embedding it in TSV."""
    return value.replace("\t", " ").replace("\r", " ").replace("\n", " ").strip()


def load_state() -> dict[str, Any]:
    """Load persisted deduplication state from STATE_PATH, or return empty state."""
    if not STATE_PATH.exists():
        return {"entities": {}, "last_run_ms": 0}
    try:
        with STATE_PATH.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict) and isinstance(data.get("entities"), dict):
            return data
    except Exception as exc:
        log(f"WARN: failed to parse {STATE_PATH} ({exc}); starting fresh state")
    return {"entities": {}, "last_run_ms": 0}


def save_state(state: dict[str, Any]) -> None:
    """Atomically persist deduplication state to STATE_PATH."""
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    tmp_path = STATE_PATH.with_suffix(".json.tmp")
    with tmp_path.open("w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=2, sort_keys=True)
        fh.write("\n")
    os.replace(tmp_path, STATE_PATH)


# -----------------------------------------------------------------------------
# Passive External Context Enrichment (CrowdSec LAPI + Read-Only Greenbone)
# -----------------------------------------------------------------------------
def fetch_crowdsec_banned_ips() -> tuple[set[str], str]:
    """
    Passively collect currently banned source IPs from CrowdSec on the server.
    Tries read-only 'docker exec crowdsec cscli decisions list -o json' over SSH
    (never starts or restarts containers). Returns (set_of_ips, source_label).
    """
    banned: set[str] = set()
    cmd = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=6",
        REMOTE_SSH_TARGET,
        "docker exec crowdsec cscli decisions list -o json 2>/dev/null || echo '[]'",
    ]
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        raw = (proc.stdout or "").strip()
        if proc.returncode == 0 and raw and raw != "null":
            decisions = json.loads(raw)
            if isinstance(decisions, list):
                for entry in decisions:
                    if not isinstance(entry, dict):
                        continue
                    dec_list = (
                        entry.get("decisions")
                        if isinstance(entry.get("decisions"), list)
                        else [entry]
                    )
                    for d in dec_list:
                        if not isinstance(d, dict):
                            continue
                        val = str(d.get("value") or "").strip()
                        if val:
                            banned.add(val.split("/")[0])
            return banned, "remote-cscli"
    except Exception as exc:
        log(f"WARN: passive CrowdSec query skipped ({exc})")

    return banned, "unavailable"


HENHOUSE_STATE_PATH = Path(
    os.environ.get("GOOSECHAIN_HENHOUSE_STATE", "/var/lib/honksec/henhouse/state.json")
)
OUTBOUND_INTEL_PATH = Path(
    os.environ.get("GOOSECHAIN_OUTBOUND_INTEL", "/var/lib/honksec/gooseintel/outbound_intel.json")
)

try:
    import honksec_registry as _gc_registry
except Exception:
    _gc_registry = None  # type: ignore[assignment]


def load_henhouse_backup_health() -> dict[str, Any]:
    """Strictly read-only load of HenHouse backup health from state.json."""
    if not HENHOUSE_STATE_PATH.is_file():
        return {"degraded": False, "degraded_targets": []}
    try:
        data = json.loads(HENHOUSE_STATE_PATH.read_text(encoding="utf-8"))
        bh = data.get("backup_health")
        if isinstance(bh, dict):
            return {
                "degraded": bool(bh.get("degraded", False)),
                "degraded_targets": list(bh.get("degraded_targets") or []),
                "target_severities": dict(bh.get("target_severities") or {}),
            }
    except Exception:
        pass
    return {"degraded": False, "degraded_targets": []}


def load_passive_outbound_intel() -> dict[str, dict[str, Any]]:
    """Strictly read-only load of GooseIntel passive outbound destination scores."""
    if not OUTBOUND_INTEL_PATH.is_file():
        return {}
    try:
        data = json.loads(OUTBOUND_INTEL_PATH.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("by_client_ip"), dict):
            return dict(data["by_client_ip"])
    except Exception:
        pass
    return {}


def _is_high_signal_code(code_lc: str) -> bool:
    """Match exact or prefix-colon high-signal event codes (e.g. ransomware_integrity:share-foo)."""
    if code_lc in HIGH_SIGNAL_CODES:
        return True
    prefix = code_lc.split(":", 1)[0]
    return prefix in HIGH_SIGNAL_CODES


def load_greenbone_high_cves() -> tuple[dict[str, int], str]:
    """
    Strictly read-only lookup of any cached/exported Greenbone vulnerability
    snapshot on disk. NEVER connects to or starts Greenbone containers.
    Expected JSON formats supported:
      - {"hosts": {"192.0.2.33": {"high": 2, "critical": 1}}}
      - {"192.0.2.33": 3}
    Returns (ip_to_high_cve_count, source_label).
    """
    counts: dict[str, int] = {}
    for snap_path in GREENBONE_SNAPSHOT_PATHS:
        if not snap_path.is_file():
            continue
        try:
            with snap_path.open("r", encoding="utf-8") as fh:
                data = json.load(fh)
            hosts = data.get("hosts", data) if isinstance(data, dict) else {}
            if isinstance(hosts, dict):
                for host_key, val in hosts.items():
                    if isinstance(val, int) and val > 0:
                        counts[str(host_key)] = val
                    elif isinstance(val, dict):
                        high = int(val.get("high") or 0)
                        crit = int(val.get("critical") or 0)
                        total = high + crit
                        if total > 0:
                            counts[str(host_key)] = total
            return counts, f"snapshot:{snap_path.name}"
        except Exception as exc:
            log(f"WARN: failed reading Greenbone snapshot {snap_path} ({exc})")

    return counts, "none_cached_readonly"


# -----------------------------------------------------------------------------
# Routine-activity classification and linked-evidence checks
# -----------------------------------------------------------------------------
# Why: a kill-chain verdict can become CRITICAL by adding up a day of unrelated
# routine activity from one host, for example containers running their own
# configured HEALTHCHECK (which can be labelled like a reverse shell) or backup
# health findings. The rules below leave proven-routine rows out of the tactic
# count, and keep a CRITICAL verdict only when its tactics are backed by LINKED
# evidence (close in time, or a shared container or process). Otherwise the
# verdict becomes HIGH, which still alerts.
#
# Data sources (both optional, both read strictly read-only):
#   * The process-monitor database (CobraChicken) carries the container id, pid
#     and ppid of each process row, keyed by the same event id ("cc:<id>").
#     Stored GooseWatch rows do not carry them. If it cannot be read, the
#     container-dependent routine rules do not apply (rows keep counting) and
#     linkage falls back to time only; missing linkage data keeps CRITICAL.
#   * A container snapshot JSON file (for example the output of
#     "docker inspect" on the current containers) lists each container's id and
#     configured HEALTHCHECK. If it is missing or unreadable, no row is treated
#     as a health check.
# Missing data can therefore only keep a verdict, never lower or hide it.

# Process-monitor database. Empty disables reading it.
COBRA_DB_PATH = os.environ.get(
    "GOOSECHAIN_COBRACHICKEN_DB", "/var/lib/honksec/cobrachicken/cobrachicken.db"
).strip()

# Container snapshot JSON. Empty disables the health-check rule.
CONTAINER_SNAPSHOT_PATH = os.environ.get("GOOSECHAIN_CONTAINER_SNAPSHOT", "").strip()

PHASE_BITS = {
    "recon": 1,
    "initial_access": 2,
    "execution_supply": 4,
    "persistence_priv_esc": 8,
    "credential_access": 16,
    "discovery_lateral": 32,
    "c2_beacon": 64,
    "exfiltration": 128,
}
PHASE_ORDER = tuple(PHASE_BITS.keys())
PHASE_SHORT = {
    "recon": "Recon",
    "initial_access": "InitAccess",
    "execution_supply": "Exec",
    "persistence_priv_esc": "Persist/PrivEsc",
    "credential_access": "CredAccess",
    "discovery_lateral": "Lateral",
    "c2_beacon": "C2",
    "exfiltration": "Exfil",
}

# Severity order used to recognise a downgrade in deduplication.
SEVERITY_RANK = {"SUPPRESSED": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _link_window_min() -> int:
    """Link window in minutes from GOOSECHAIN_LINK_WINDOW_MIN (default 30; invalid -> 30)."""
    try:
        val = int(os.environ.get("GOOSECHAIN_LINK_WINDOW_MIN", "30"))
    except ValueError:
        return 30
    return val if val > 0 else 30


# Two tactic events farther apart than this are not linked by time alone.
LINK_WINDOW_MS = _link_window_min() * 60 * 1000

# Container runtime parents that start a container HEALTHCHECK.
RUNTIME_PARENTS = ("containerd-shim", "containerd-shim-runc-v2", "runc")

# Backup-monitor reasons that describe backup health only (not tampering or ransomware).
BACKUP_HEALTH_REASONS = {"SNAPSHOT_COUNT_DROPPED", "BACKUP_STALE"}

_routine_cache: dict[str, Any] = {}
# Sentinel: "no process index supplied" (None means "index unavailable").
_UNSET = object()


def _norm(text: Any) -> str:
    """Collapse whitespace, like the process monitor's own command comparison."""
    return " ".join(str(text or "").split())


def _base(path: Any) -> str:
    """Lower-case basename of a binary or parent path ("" for empty input)."""
    return os.path.basename(str(path or "").strip()).lower()


def load_cobra_process_index(window_start_ms: int = 0) -> dict[str, dict[str, Any]] | None:
    """
    Read the process-monitor table (read-only) into event_id -> record with
    container_id, pid, ppid, binary, arguments and parent_binary.
    Returns None when the database is not configured or cannot be read, so
    callers know the container/process data is missing rather than empty.
    """
    db_path = COBRA_DB_PATH
    if not db_path or not os.path.exists(db_path):
        return None
    key = f"cobra:{db_path}:{window_start_ms}"
    if key in _routine_cache:
        return _routine_cache[key]
    result: dict[str, dict[str, Any]] | None
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
        try:
            rows = conn.execute(
                "SELECT event_id, ts_ms, container_id, pid, ppid, binary, arguments, parent_binary "
                "FROM cobrachicken_events WHERE ts_ms >= ?",
                (max(0, window_start_ms - 3600 * 1000),),
            ).fetchall()
        finally:
            conn.close()
        result = {
            str(r[0]): {
                "ts_ms": int(r[1] or 0),
                "container_id": str(r[2] or "").strip().lower()[:12],
                "pid": int(r[3] or 0),
                "ppid": int(r[4] or 0),
                "binary": str(r[5] or ""),
                "arguments": str(r[6] or ""),
                "parent_binary": str(r[7] or ""),
            }
            for r in rows
        }
    except Exception as exc:
        log(f"WARN: process-monitor db unavailable ({type(exc).__name__}); container-based routine rules off")
        result = None
    _routine_cache[key] = result
    return result


def _healthcheck_forms(test: Any) -> set[str]:
    """
    Exact command lines the container runtime produces for a HEALTHCHECK Test array:
      ["CMD-SHELL", cmd] -> "/bin/sh -c cmd" (also the bare "cmd" the shell
                            exec()s, and "sh -c cmd")
      ["CMD", exe, ...]  -> "exe ..." (also run through "sh exe ...")
    """
    if not isinstance(test, list) or not test:
        return set()
    kind = str(test[0]).upper()
    out: set[str] = set()
    if kind == "CMD-SHELL" and len(test) >= 2:
        cmd = _norm(test[1])
        out |= {f"/bin/sh -c {cmd}", f"sh -c {cmd}", f"/usr/bin/sh -c {cmd}", cmd}
    elif kind == "CMD" and len(test) >= 2:
        cmd = _norm(" ".join(str(x) for x in test[1:]))
        out |= {cmd, f"sh {cmd}", f"/bin/sh {cmd}"}
    return {f for f in out if f}


def load_container_healthchecks() -> tuple[dict[str, str], dict[str, set[str]]]:
    """
    Read the container snapshot JSON and return (12-char container id -> name,
    12-char container id -> exact health-check command forms). The file may be
    a list of "docker inspect" objects, or a list of simplified objects
    {"id": ..., "name": ..., "healthcheck": ["CMD-SHELL", ...]}.
    Fail closed: any problem returns empty maps, so no row is treated as a
    health check.
    """
    if "hc" in _routine_cache:
        return _routine_cache["hc"]
    names: dict[str, str] = {}
    forms: dict[str, set[str]] = {}
    path = CONTAINER_SNAPSHOT_PATH
    if path:
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                data = data.get("containers")
            if isinstance(data, list):
                for obj in data:
                    if not isinstance(obj, dict):
                        continue
                    cid = str(obj.get("Id") or obj.get("id") or "").strip().lower()[:12]
                    if not cid:
                        continue
                    names[cid] = str(obj.get("Name") or obj.get("name") or "").lstrip("/")
                    test = ((obj.get("Config") or {}).get("Healthcheck") or {}).get("Test")
                    if test is None:
                        test = obj.get("healthcheck")
                    f = _healthcheck_forms(test)
                    if f:
                        forms[cid] = f
        except Exception as exc:
            log(f"WARN: container snapshot unavailable ({type(exc).__name__}); health-check rule off")
            names, forms = {}, {}
    _routine_cache["hc"] = (names, forms)
    return names, forms


def _cobra_record(ev: dict[str, Any], index: dict[str, dict[str, Any]] | None) -> dict[str, Any] | None:
    """Process-monitor record for a stored GooseWatch row, or None."""
    if index is None:
        return None
    eid = str(ev.get("event_id") or "")
    if not eid.startswith("cc:"):
        return None
    return index.get(eid[3:])


def _stored_command(ev: dict[str, Any], rec: dict[str, Any] | None) -> tuple[str, str, str]:
    """(binary, arguments, parent) for a process row; prefers the DB record, falls back to raw_json."""
    if rec is not None:
        return str(rec.get("binary") or ""), str(rec.get("arguments") or ""), str(rec.get("parent_binary") or "")
    try:
        raw = json.loads(ev.get("raw_json") or "{}")
    except Exception:
        raw = {}
    if not isinstance(raw, dict):
        raw = {}
    return str(raw.get("binary") or ""), str(raw.get("arguments") or ""), str(raw.get("parent_binary") or "")


def _command_forms(binary: str, args: str) -> set[str]:
    """The command as recorded: the arguments alone and "binary arguments", whitespace-normalised."""
    a = _norm(args)
    b = _norm(f"{binary} {args}")
    return {x for x in (a, b) if x}


def classify_routine_cobra(
    ev: dict[str, Any],
    index: dict[str, dict[str, Any]] | None,
) -> str:
    """
    Classify a stored process-monitor row as routine. Returns:
      "healthcheck"  exact configured HEALTHCHECK of its own container, with a
                     runtime parent (or, if its container id is gone from the
                     snapshot, the HEALTHCHECK of a current container, with a
                     runtime parent and the in_container flag)
      ""             not routine
    A row flagged sensitive_path_read or docker_sock_access is never routine.
    """
    if str(ev.get("source_tool") or "").lower() != "cobrachicken":
        return ""
    rec = _cobra_record(ev, index)
    if rec is None:
        return ""
    binary, args, parent = _stored_command(ev, rec)
    p = _base(parent)
    cid = str(rec.get("container_id") or "")
    if not cid:
        return ""
    flags = str(ev.get("flags_csv") or "").lower()
    if "sensitive_path_read" in flags or "docker_sock" in flags:
        return ""
    names, forms = load_container_healthchecks()
    observed = _command_forms(binary, args)

    # 1. Container HEALTHCHECK: needs the container id, that container's own
    #    configured command exactly, and a runtime parent. An empty parent is
    #    accepted only when the runtime had already exited; the row is still
    #    tied to the container id from the kernel cgroup.
    if cid in forms:
        if observed & forms[cid] and (p in RUNTIME_PARENTS or p == ""):
            return "healthcheck"

    # 2. A container recreated or removed since the row was recorded gets a new
    #    id, so the id in the row is no longer in the snapshot. The row is still
    #    routine only when it ran inside a container (in_container flag), its
    #    parent is the container runtime, and its command is exactly the
    #    configured HEALTHCHECK of a current container. A container still in the
    #    snapshot never reaches this branch, so rule 1 stays exact per container.
    if cid not in names and "in_container" in flags:
        if p in RUNTIME_PARENTS and any(observed & f for f in forms.values()):
            return "healthcheck"
    return ""


def backup_health_only(ev: dict[str, Any]) -> bool:
    """True for a backup-monitor finding whose reasons are only backup-health reasons."""
    reasons: list[str] = []
    try:
        raw = json.loads(ev.get("raw_json") or "{}")
        if isinstance(raw, dict):
            reasons = [str(x) for x in ((raw.get("verdict") or {}).get("reason_codes") or [])]
    except Exception:
        reasons = []
    if not reasons:
        reasons = [x.strip() for x in str(ev.get("flags_csv") or "").split(",") if x.strip()]
    return bool(reasons) and all(r in BACKUP_HEALTH_REASONS for r in reasons)


def _solo_phases(
    ev: dict[str, Any], entity: str, cobra_index: Any = _UNSET, maint_matches: Any = _UNSET
) -> list[str]:
    """Tactics one event maps to on its own (for the same entity), as phase names.
    cobra_index and maint_matches are the data already loaded by the caller."""
    global _in_solo
    if _in_solo:
        return []
    _in_solo = True
    try:
        ents = aggregate_entities([ev], set(), {}, _cobra_index=cobra_index, _maint_matches=maint_matches)
    finally:
        _in_solo = False
    rec = ents.get(entity)
    if not rec:
        return []
    return sorted(p for p in PHASE_ORDER if rec.get(p))


_in_solo = False


def _evidence_label(ev: dict[str, Any], crec: dict[str, Any] | None) -> str:
    """Short label for alert text: process name for process rows, event code otherwise."""
    tool = str(ev.get("source_tool") or "")
    if tool == "cobrachicken":
        binary, _args, _parent = _stored_command(ev, crec)
        return _base(binary) or "process"
    code = str(ev.get("event_code") or "")
    return code.split(":")[0][:28] or tool


def _evidence_stub(ev: dict[str, Any], routine: str, index: Any, names: dict[str, str]) -> dict[str, Any]:
    """Record of a routine row that was left out, so alert text can mention it."""
    crec = _cobra_record(ev, index)
    cid = str((crec or {}).get("container_id") or "")
    return {
        "ts_ms": int(ev.get("ts_ms") or 0),
        "tool": str(ev.get("source_tool") or ""),
        "routine": routine,
        "container": names.get(cid, "") if cid else "",
        "label": _evidence_label(ev, crec),
    }


def _is_strong(item: dict[str, Any]) -> bool:
    """A strong event is HIGH or worse and is not routine activity."""
    return int(item.get("risk") or 0) >= 3 and not item.get("routine")


def link_events(items: list[dict[str, Any]]) -> tuple[list[list[int]], bool]:
    """
    Group tactic-setting events into linked clusters.

    Two events are linked when any of these holds:
      * same non-empty container id,
      * process ancestry: one's pid is the other's pid or ppid,
      * they are at most LINK_WINDOW_MS apart.
    Events are linked transitively (a chain of links joins one cluster).

    Returns (clusters as lists of indexes, linkage_known). linkage_known is
    False when some process-monitor event has no process record, i.e. container
    and ancestry could not be checked. In that case the caller must not lower
    a CRITICAL verdict, because a slow attack inside one container could look
    unlinked only because the container id is missing.
    """
    n = len(items)
    parent = list(range(n))

    def find(i: int) -> int:
        """Union-find root of i, with path compression."""
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def union(i: int, j: int) -> None:
        """Join the clusters of i and j."""
        ri, rj = find(i), find(j)
        if ri != rj:
            parent[rj] = ri

    known = True
    for it in items:
        if it.get("tool") == "cobrachicken" and not it.get("proc_known"):
            known = False
    order = sorted(range(n), key=lambda i: int(items[i].get("ts_ms") or 0))
    for a_pos in range(n):
        for b_pos in range(a_pos + 1, n):
            i, j = order[a_pos], order[b_pos]
            a, b = items[i], items[j]
            dt = int(b.get("ts_ms") or 0) - int(a.get("ts_ms") or 0)
            linked = dt <= LINK_WINDOW_MS
            ca, cb = a.get("container_id") or "", b.get("container_id") or ""
            if ca and ca == cb:
                linked = True
            pa, ppa = int(a.get("pid") or 0), int(a.get("ppid") or 0)
            pb, ppb = int(b.get("pid") or 0), int(b.get("ppid") or 0)
            if pa and pb and (pa == pb or pa == ppb or pb == ppa):
                linked = True
            if linked:
                union(i, j)
    groups: dict[int, list[int]] = {}
    for i in range(n):
        groups.setdefault(find(i), []).append(i)
    return list(groups.values()), known


def _mask_of(items: list[dict[str, Any]]) -> int:
    """Union of the tactic bits carried by the given evidence items."""
    mask = 0
    for it in items:
        for p in it.get("phases") or []:
            mask |= PHASE_BITS.get(p, 0)
    return mask


def _popcount(mask: int) -> int:
    """Number of tactic bits set in the low 8 bits of a phase mask."""
    return bin(mask & 0xFF).count("1")


# Classification codes mirroring goosechain/rattle/core/src/lib.rt (CLASS_*).
CLASS_TO_CODE = {
    "isolated_noise": 0,
    "correlated_warning": 1,
    "high_risk_vuln_target": 2,
    "multi_stage_suspect": 3,
    "kill_chain_active": 4,
}

# Linkage policy codes mirroring goosechain/rattle/core/src/lib.rt (LINKAGE_*).
LINKAGE_CODE_TO_LABEL = {
    0: "not_critical",
    1: "linked",
    2: "unknown_kept_critical",
    3: "non_shape_critical_kept",
    4: "unlinked_downgraded_to_high",
}

# Emission decision codes mirroring goosechain/rattle/core/src/lib.rt (EMIT_*).
EMIT_CODE_TO_LABEL = {
    0: "suppressed",
    1: "unchanged",
    2: "quiet_downgrade",
    3: "emit",
}


def _run_local_policy_rattle(lines: list[str]) -> list[list[str]] | None:
    """
    Invoke a local compiled goosechain-audit binary in --policy mode when
    GOOSECHAIN_LOCAL_RATTLE_BIN is configured. Returns None when unavailable
    or when an older binary without --policy is present, so callers fall back
    cleanly to the exact-parity Python implementation.
    """
    local_bin = os.environ.get("GOOSECHAIN_LOCAL_RATTLE_BIN", LOCAL_RATTLE_BIN).strip()
    if not local_bin or not os.path.isfile(local_bin) or not os.access(local_bin, os.X_OK):
        return None
    try:
        proc = subprocess.run(
            [local_bin, "--policy"],
            input="\n".join(lines) + "\n",
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )
    except Exception:
        return None
    if proc.returncode != 0:
        return None
    rows = [ln.split("\t") for ln in proc.stdout.splitlines() if ln.strip()]
    return rows if len(rows) == len(lines) else None


def _is_critical_tactic_shape_py(mask: int) -> bool:
    """Pure-Python fallback for is_critical_tactic_shape in exact parity with Rattle."""
    m = mask & 0xFF
    phases = _popcount(m)
    cred = bool(m & PHASE_BITS["credential_access"])
    persist = bool(m & PHASE_BITS["persistence_priv_esc"])
    c2 = bool(m & PHASE_BITS["c2_beacon"])
    exfil = bool(m & PHASE_BITS["exfiltration"])
    return phases >= 3 or (cred and phases >= 2) or (persist and (c2 or exfil))


def _cluster_is_critical_py(mask: int, item_count: int, has_strong: bool) -> bool:
    """Pure-Python fallback for cluster_is_critical in exact parity with Rattle."""
    if item_count < 2 or not has_strong:
        return False
    return _is_critical_tactic_shape_py(mask)


def _evaluate_linkage_policy_py(
    severity_code: int,
    linked_critical: bool,
    linkage_known: bool,
    full_mask: int,
    distinct_tools: int,
) -> int:
    """Pure-Python fallback for evaluate_linkage_policy in exact parity with Rattle."""
    if severity_code != 4:
        return 0
    if linked_critical:
        return 1
    if not linkage_known:
        return 2
    shape_critical = distinct_tools >= 2 and _is_critical_tactic_shape_py(full_mask)
    if not shape_critical:
        return 3
    return 4


def _evaluate_emission_decision_py(
    cur_sev: int,
    cur_mask: int,
    cur_class: int,
    has_prev: bool,
    prev_sev: int,
    prev_mask: int,
    prev_class: int,
    prev_has_mask: bool,
    ids_known_and_subset: bool,
) -> int:
    """Pure-Python fallback for evaluate_emission_decision in exact parity with Rattle."""
    if cur_sev < 2:
        return 0
    if not has_prev:
        return 3
    unchanged = (
        prev_has_mask
        and (cur_mask & 0xFF) == (prev_mask & 0xFF)
        and cur_sev == prev_sev
        and cur_class == prev_class
    )
    if unchanged:
        return 1
    no_new_tactics = prev_has_mask and (((cur_mask & 0xFF) & (~(prev_mask & 0xFF) & 0xFF)) == 0)
    if cur_sev <= prev_sev and no_new_tactics and ids_known_and_subset:
        return 2
    return 3


def evaluate_emission_decision(
    v: dict[str, Any],
    prev: Any,
    rec: dict[str, Any] | None,
) -> str:
    """
    Decide emission action ('suppressed' | 'unchanged' | 'quiet_downgrade' | 'emit')
    using the formally verified Rattle core (goosechain-audit --policy) when
    available, with exact-parity Python fallback.
    """
    cur_sev = SEV_TO_RISK_CODE.get(str(v.get("severity") or "").upper(), 0)
    cur_mask = int(v.get("phase_mask") or 0) & 0xFF
    cur_cls = CLASS_TO_CODE.get(str(v.get("classification") or ""), 0)

    has_prev = isinstance(prev, dict)
    prev_sev = SEV_TO_RISK_CODE.get(str(prev.get("severity") or "").upper(), 0) if has_prev else 0
    prev_has_mask = False
    prev_mask = 0
    if has_prev and prev.get("phase_mask") is not None:
        try:
            prev_mask = int(prev["phase_mask"]) & 0xFF
            prev_has_mask = True
        except (TypeError, ValueError):
            prev_has_mask = False
    prev_cls = CLASS_TO_CODE.get(str(prev.get("classification") or ""), 0) if has_prev else 0

    ids_known_and_subset = False
    if has_prev and isinstance(rec, dict):
        stored_ids = prev.get("tactic_event_ids")
        if isinstance(stored_ids, list) and all(isinstance(x, str) for x in stored_ids):
            current_ids = tactic_event_ids(rec)
            if current_ids is not None:
                known = set(stored_ids)
                ids_known_and_subset = all(eid in known for eid in current_ids)

    rattle_rows = _run_local_policy_rattle([
        f"emit\t0\t{cur_sev}\t{cur_mask}\t{cur_cls}\t{1 if has_prev else 0}\t"
        f"{prev_sev}\t{prev_mask}\t{prev_cls}\t{1 if prev_has_mask else 0}\t"
        f"{1 if ids_known_and_subset else 0}"
    ])
    if rattle_rows and len(rattle_rows[0]) == 4:
        return EMIT_CODE_TO_LABEL.get(int(rattle_rows[0][2]), "emit")
    code = _evaluate_emission_decision_py(
        cur_sev, cur_mask, cur_cls, has_prev, prev_sev, prev_mask, prev_cls,
        prev_has_mask, ids_known_and_subset,
    )
    return EMIT_CODE_TO_LABEL[code]


def cluster_is_critical(mask: int, items: list[dict[str, Any]]) -> bool:
    """
    Mirror of the verified core's tactic-shape rules for CRITICAL, applied to
    one linked cluster: 3+ tactics, or credential access plus another tactic,
    or persistence/priv-esc plus C2 or exfiltration. Also needs 2+ events and
    at least one strong (HIGH+) event that is not routine.
    """
    item_count = min(65535, len(items))
    has_strong = any(_is_strong(it) for it in items)
    rattle_rows = _run_local_policy_rattle([
        f"cluster\t0\t{mask & 0xFF}\t{item_count}\t{1 if has_strong else 0}"
    ])
    if rattle_rows and len(rattle_rows[0]) == 3:
        return rattle_rows[0][2] == "1"
    return _cluster_is_critical_py(mask, item_count, has_strong)


def apply_linkage_policy(
    verdicts: list[dict[str, Any]],
    entities: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """
    CRITICAL from the verified core is kept only when the tactics are backed by
    linked evidence. Otherwise CRITICAL becomes HIGH (multi_stage_suspect),
    which still alerts. The Rattle core is unchanged; this only post-processes
    its CRITICAL verdicts and never raises a verdict.

    A CRITICAL verdict is kept when:
      * one linked cluster of non-routine tactic events is itself critical, or
      * linkage data is missing (cannot prove the events are unlinked), or
      * the verdict is CRITICAL for a reason other than tactic shape
        (for example backup_degraded or vulnerability exposure in the core).
    """
    for v in verdicts:
        rec = entities.get(v.get("entity")) or {}
        v["linkage"] = "not_critical"
        rec["linkage_note"] = ""
        if v.get("severity") != "CRITICAL":
            continue
        evidence = [e for e in rec.get("evidence") or [] if e.get("phases") and not e.get("routine")]
        clusters, known = link_events(evidence)
        details = []
        linked_critical = False
        for cl in clusters:
            items = [evidence[i] for i in cl]
            mask = _mask_of(items)
            ok = cluster_is_critical(mask, items)
            linked_critical = linked_critical or ok
            details.append({"events": len(items), "mask": mask, "critical": ok})
        rec["linkage_clusters"] = details
        full_mask = 0
        for p in PHASE_ORDER:
            if rec.get(p):
                full_mask |= PHASE_BITS[p]
        tools = min(255, len(rec.get("tools") or []))
        sev_code = SEV_TO_RISK_CODE.get(str(v.get("severity") or "").upper(), 0)
        rattle_rows = _run_local_policy_rattle([
            f"linkage\t0\t{sev_code}\t{1 if linked_critical else 0}\t{1 if known else 0}\t{full_mask & 0xFF}\t{tools}"
        ])
        if rattle_rows and len(rattle_rows[0]) == 4:
            disp_code = int(rattle_rows[0][2])
        else:
            disp_code = _evaluate_linkage_policy_py(sev_code, linked_critical, known, full_mask, tools)
        v["linkage"] = LINKAGE_CODE_TO_LABEL.get(disp_code, "not_critical")
        if disp_code == 2:
            rec["linkage_note"] = "Linkage data missing; CRITICAL kept"
        elif disp_code == 4:
            v["severity"] = "HIGH"
            v["classification"] = "multi_stage_suspect"
            rec["linkage_note"] = "Lowered from CRITICAL: tactics not linked (>%d min apart, no shared container/process)" % (
                LINK_WINDOW_MS // 60000
            )
            v["recommended_action"] = "investigate_unlinked_multi_tactic_activity"
    return verdicts


def tactic_event_ids(rec: dict[str, Any] | None) -> list[str] | None:
    """
    Sorted event ids of the tactic-setting, non-routine evidence rows of one
    entity, or None when that evidence is missing or a row has no event id.
    Stored in state so a later run can tell whether any tactic-setting row is
    new, regardless of when the row says it happened.
    """
    if not isinstance(rec, dict):
        return None
    evidence = rec.get("evidence")
    if not isinstance(evidence, list):
        return None
    ids: set[str] = set()
    for item in evidence:
        if not isinstance(item, dict):
            return None
        if item.get("routine") or not item.get("phases"):
            continue
        eid = str(item.get("event_id") or "")
        if not eid:
            return None
        ids.add(eid)
    return sorted(ids)


def downgrade_can_stay_quiet(
    prev: Any,
    v: dict[str, Any],
    rec: dict[str, Any] | None,
) -> bool:
    """
    Decide whether a changed verdict that is not HIGHER than the stored one may be
    recorded without an alert.

    The change is quiet only when all of these hold:
      * the new tactic mask is a subset of the stored tactic mask, and
      * every tactic-setting, non-routine event now behind the verdict is in
        the stored tactic_event_ids.
    If any of that data is missing or unreadable, the answer is False (alert),
    so a silent drop can never hide new activity.
    """
    if not isinstance(prev, dict) or not isinstance(rec, dict):
        return False
    try:
        if prev.get("phase_mask") is None or v.get("phase_mask") is None:
            return False
        stored_mask = int(prev["phase_mask"])
        new_mask = int(v["phase_mask"])
    except (TypeError, ValueError):
        return False
    if new_mask & ~stored_mask:
        return False
    stored_ids = prev.get("tactic_event_ids")
    if not isinstance(stored_ids, list) or not all(isinstance(x, str) for x in stored_ids):
        return False
    current_ids = tactic_event_ids(rec)
    if current_ids is None:
        return False
    known = set(stored_ids)
    if any(eid not in known for eid in current_ids):
        return False
    return True


def _hhmm(ts_ms: int) -> str:
    """Local time of day HH:MM for alert text."""
    import datetime as _dt
    try:
        return _dt.datetime.fromtimestamp(int(ts_ms) / 1000).strftime("%H:%M")
    except Exception:
        return "??:??"


def build_tactic_sources_text(rec: dict[str, Any], budget: int = 330) -> str:
    """
    Alert detail, kept short for a phone notification. For each tactic, the
    first event that set it is shown with time, process/code, container and
    tool, plus how many more events set the same tactic. Then the event count
    per tool, how many routine health checks were left out, and why a CRITICAL
    verdict was lowered or kept.
    """
    evidence = list(rec.get("evidence") or [])
    parts: list[str] = []
    for phase in PHASE_ORDER:
        if not rec.get(phase):
            continue
        setters = [e for e in evidence if phase in (e.get("phases") or [])]
        name = PHASE_SHORT[phase]
        if not setters:
            parts.append(f"{name}: (source not recorded)")
            continue
        first = setters[0]
        where = first.get("container") or ("host" if first.get("tool") == "cobrachicken" else "")
        label = str(first.get("label") or "")
        if first.get("routine"):
            label += "[routine]"
        loc = f"{label}@{where}" if where else label
        more = f" +{len(setters) - 1}" if len(setters) > 1 else ""
        parts.append(f"{name}: {_hhmm(first['ts_ms'])} {loc}({first.get('tool')}){more}")
    text = "Tactic sources: " + ("; ".join(parts) if parts else "n/a")
    if len(text) > budget:
        text = text[: budget - 3] + "..."

    by_tool = dict(rec.get("count_by_tool") or {})
    setter_tools: dict[str, int] = {}
    for e in evidence:
        if e.get("phases"):
            setter_tools[e["tool"]] = setter_tools.get(e["tool"], 0) + 1
    chunks = []
    for tool in sorted(by_tool, key=lambda t: (-by_tool[t], t)):
        n = by_tool[tool]
        quiet = n - setter_tools.get(tool, 0)
        chunks.append(f"{tool} {n}" + (f" ({quiet} set no tactic)" if quiet > 0 else ""))
    routine = rec.get("routine_events") or []
    count_txt = "Count by tool: " + (", ".join(chunks) if chunks else "n/a")
    if routine:
        count_txt += f"; {len(routine)} container health check(s) left out"
    planned = rec.get("maintenance_labeled") or []
    if planned:
        count_txt += f"; {len(planned)} planned change(s) left out"
    link = str(rec.get("linkage_note") or "")
    out = text + " | " + count_txt
    if link:
        out += " | " + link
    return out


# -----------------------------------------------------------------------------
# SQLite 24h Event Reader & MITRE ATT&CK Phase Aggregator
# -----------------------------------------------------------------------------
def read_24h_events(window_hours: int) -> list[dict[str, Any]]:
    """
    Read the last window_hours of non-goosechain events from GooseWatch SQLite
    using strictly read-only URI mode (?mode=ro). Known noise is left out, except
    events quieted only because BirdBrain finds the device nominal.
    """
    if not EVENTS_DB_PATH.exists():
        raise FileNotFoundError(f"GooseWatch SQLite DB not found: {EVENTS_DB_PATH}")

    cutoff_ms = int((time.time() - window_hours * 3600) * 1000)
    uri = f"file:{EVENTS_DB_PATH}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            """
            SELECT
                event_id, ts_ms, source_tool, kind, event_code, severity,
                title, message, src_ip, src_mac, src_name, src_hostname,
                src_vendor, src_vlan, src_network, dst_ip, dst_port, direction,
                wan_inbound, unknown_device, port_sweep, ips_high_sev,
                crowdsec_blocked, risk_code, risk_label, flags_csv, actionable,
                raw_json
            FROM events
            WHERE ts_ms >= ?
              AND (known_noise = 0 OR noise_reason = ?)
              AND source_tool != ?
            ORDER BY ts_ms ASC
            """,
            (cutoff_ms, NOMINAL_NOISE_REASON, TOOL_ID),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def match_planned_maintenance(events: list[dict[str, Any]]) -> dict[int, dict[str, Any]]:
    """
    Match GooseSentinel and GooseSupply events to maintenance receipts, oldest
    first, so each receipt explains only the first change to a file or container.
    Returns id(event) -> match. Any problem is logged and gives no match, so the
    events keep counting.
    """
    todo = [
        ev for ev in events
        if str(ev.get("source_tool") or "").strip().lower() in ("goosesentinel", "goosesupply")
        and int(ev.get("risk_code") or 0) >= 2
    ]
    if not todo:
        return {}
    matches: dict[int, dict[str, Any]] = {}
    try:
        here = str(Path(__file__).resolve().parent)
        if here not in sys.path:
            sys.path.insert(0, here)
        import honksec_maint

        receipts, ignored = honksec_maint.load_receipts()
        if ignored:
            log(f"WARN: ignored {ignored} unusable maintenance receipt line(s)")
        used: set[tuple[int, str, str]] = set()
        for ev in sorted(todo, key=lambda e: int(e.get("ts_ms") or 0)):
            match = honksec_maint.match_maintenance_evidence(ev, receipts, used)
            if match is not None:
                matches[id(ev)] = match
    except Exception as exc:
        log(f"WARN: maintenance receipts not used ({type(exc).__name__}: {exc}); every change counts")
        return {}
    if matches:
        log(f"{len(matches)} planned change(s) matched a maintenance receipt")
    return matches


def aggregate_entities(
    events: list[dict[str, Any]],
    crowdsec_banned: set[str],
    greenbone_cves: dict[str, int],
    registry: Any = None,
    backup_health: dict[str, Any] | None = None,
    outbound_intel: dict[str, dict[str, Any]] | None = None,
    _cobra_index: Any = _UNSET,
    _maint_matches: Any = _UNSET,
) -> dict[str, dict[str, Any]]:
    """
    Aggregate 24h GooseWatch events per entity (src_ip, falling back to dst_ip
    or src_hostname) into the 8 MITRE ATT&CK kill-chain phases plus context
    modifiers (crowdsec_banned, greenbone_high_cves, distinct_tools, max_sev).
    """
    entities: dict[str, dict[str, Any]] = {}
    # Process data (container id, pid, ppid) for stored process-monitor rows.
    # _solo_phases passes the index the outer call already loaded.
    if _cobra_index is _UNSET:
        _ts_all = [int(e.get("ts_ms") or 0) for e in events if str(e.get("source_tool") or "") == "cobrachicken"]
        cobra_index = load_cobra_process_index(min(_ts_all) if _ts_all else 0)
    else:
        cobra_index = _cobra_index
    cobra_names, _cobra_forms = load_container_healthchecks()
    maint_matches = match_planned_maintenance(events) if _maint_matches is _UNSET else _maint_matches

    for ev in events:
        risk_code = int(ev.get("risk_code") or 0)
        tool = str(ev.get("source_tool") or "unifi").strip().lower()
        kind = str(ev.get("kind") or "").strip().lower()
        flags_raw = str(ev.get("flags_csv") or "").lower()
        flags = {f.strip() for f in flags_raw.split(",") if f.strip() and f.strip() != "none"}
        title_lc = str(ev.get("title") or "").lower()
        code_lc = str(ev.get("event_code") or "").lower()

        # Skip pure informational baseline records (risk_code == 0 and no security flags)
        # so clean baseline inventory never pollutes kill-chain correlation.
        if risk_code <= 0 and not flags:
            continue

        src_ip = str(ev.get("src_ip") or "").strip()
        dst_ip = str(ev.get("dst_ip") or "").strip()
        src_host = str(ev.get("src_hostname") or "").strip()

        # Multi-entity resolution (v3):
        # 1. Container/share/identity entities when present in raw_json or src_name
        # 2. Canonical MAC merging across DHCP IP changes for known LAN assets
        # 3. Fallback to src_ip -> dst_ip -> src_hostname
        raw_obj: dict[str, Any] = {}
        try:
            raw_obj = json.loads(ev.get("raw_json") or "{}")
            if not isinstance(raw_obj, dict):
                raw_obj = {}
        except Exception:
            raw_obj = {}

        src_mac = str(ev.get("src_mac") or "").strip().lower()
        asset_ctx = (
            registry.context_summary(ip=src_ip, mac=src_mac, hostname=src_host)
            if registry is not None
            else {"known": False, "role": "unknown", "criticality": "low", "criticality_level": 0, "mac": src_mac}
        )
        canonical_mac = str(asset_ctx.get("mac") or src_mac or "").strip().lower()

        entity_type = "ip"
        if tool == "gooseverify":
            ident = str(raw_obj.get("identity") or ev.get("src_name") or src_ip or "identity").strip()
            entity = ident if ident.startswith("identity:") else f"identity:{ident}"
            entity_type = "identity"
        elif tool == "henhouse" and raw_obj.get("share_name"):
            entity = src_ip or f"share:{raw_obj['share_name']}"
            entity_type = "host" if src_ip else "share"
        elif is_private_ip(src_ip) and canonical_mac and canonical_mac != "00:00:00:00:00:00":
            # Canonical LAN host key: use current IP from registry (or src_ip) but merge by MAC
            entity = str(asset_ctx.get("ip") or src_ip)
            entity_type = "host"
        else:
            entity = src_ip or dst_ip or src_host or str(ev.get("src_name") or "").strip()
            if not entity:
                continue

        rec = entities.get(entity)
        if rec is None:
            rec = {
                "entity": entity,
                "recon": False,
                "initial_access": False,
                "execution_supply": False,
                "persistence_priv_esc": False,
                "credential_access": False,
                "discovery_lateral": False,
                "c2_beacon": False,
                "exfiltration": False,
                "crowdsec_banned": entity in crowdsec_banned,
                "greenbone_high_cves": int(greenbone_cves.get(entity, 0)),
                "tools": set(),
                "max_event_sev": 0,
                "event_count": 0,
                "latest_ts_ms": 0,
                "src_mac": "",
                "src_name": "",
                "src_hostname": "",
                "src_vendor": "",
                "src_vlan": 0,
                "src_network": "",
                "sample_titles": [],
                "source_event_ids": [],
                "noise_events": 0,
                "noise_reasons": {},
                "high_signal": False,
                "contributing_codes": set(),
                "entity_type": entity_type,
                "asset_context": asset_ctx,
                "asset_criticality": int(asset_ctx.get("criticality_level") or 0),
                "backup_degraded": bool(
                    (backup_health or {}).get("degraded", False)
                    and entity in ("192.0.2.34", "192.0.2.33")
                ),
                "outbound_intel_risk": int(((outbound_intel or {}).get(entity) or {}).get("max_outbound_risk") or 0),
                "honeypot_hit": False,
                "persistence_signal": False,
            }
            entities[entity] = rec

        # Track device metadata from the richest available event for this entity.
        if not rec["src_mac"] and ev.get("src_mac"):
            rec["src_mac"] = str(ev["src_mac"])
        if not rec["src_name"] and ev.get("src_name"):
            rec["src_name"] = str(ev["src_name"])
        if not rec["src_hostname"] and ev.get("src_hostname"):
            rec["src_hostname"] = str(ev["src_hostname"])
        if not rec["src_vendor"] and ev.get("src_vendor"):
            rec["src_vendor"] = str(ev["src_vendor"])
        if not rec["src_vlan"] and ev.get("src_vlan"):
            rec["src_vlan"] = int(ev["src_vlan"])
        if not rec["src_network"] and ev.get("src_network"):
            rec["src_network"] = str(ev["src_network"])

        # Track CrowdSec block flag from UniFi events too.
        if int(ev.get("crowdsec_blocked") or 0) == 1:
            rec["crowdsec_banned"] = True

        # Determine which MITRE ATT&CK kill-chain phases this event activates.
        matched_any_phase = False

        # Routine activity: a container's own configured HEALTHCHECK is not
        # attack evidence at all.
        routine = classify_routine_cobra(ev, cobra_index) if tool == "cobrachicken" else ""
        if routine == "healthcheck":
            rec["noise_events"] = int(rec.get("noise_events", 0)) + 1
            reasons = rec.setdefault("noise_reasons", {})
            reasons["container-healthcheck"] = int(reasons.get("container-healthcheck", 0)) + 1
            rec.setdefault("routine_events", []).append(_evidence_stub(ev, "healthcheck", cobra_index, cobra_names))
            continue

        # Perimeter / routine noise never advances kill-chain stages. It is
        # tallied separately so incidents can explain what was ignored.
        noise_reason = classify_noise_event(ev)
        if noise_reason:
            rec["noise_events"] = int(rec.get("noise_events", 0)) + 1
            reasons = rec.setdefault("noise_reasons", {})
            reasons[noise_reason] = int(reasons.get(noise_reason, 0)) + 1
            continue

        # Phase 1: Evidence-backed planned maintenance check.
        # Requires a receipt for the same host, a tight time window and every
        # changed file/container, so an attacker cannot hide by acting during a
        # maintenance hour. Checked before the high-signal codes, because every
        # GooseSentinel persistence change carries one of them.
        # Underlying GooseSentinel CRITICAL events stay untouched in events.db.
        maint_match = maint_matches.get(id(ev))
        if maint_match is not None:
            rec.setdefault("maintenance_labeled", []).append(maint_match)

        # High-signal differentiators emitted by the tuned sensors.
        if maint_match is None and _is_high_signal_code(code_lc):
            rec["high_signal"] = True
            rec["contributing_codes"].add(code_lc)
            if code_lc == "auth_brute_force_succeeded":
                rec["credential_access"] = True
                rec["initial_access"] = True
            elif code_lc in ("goosesentinel_persistence_tamper", "goosesentinel_new_privileged_container"):
                rec["persistence_priv_esc"] = True
            elif code_lc in ("gooseeye_unknown_device_honeypot", "gooseeye_unknown_device_admin_probe"):
                rec["recon"] = True
                rec["discovery_lateral"] = True
            elif code_lc == "gooseeye_east_west_admin_access":
                rec["discovery_lateral"] = True
            elif code_lc in ("goosebeacon_new_sustained_egress", "goosebeacon_new_egress_volume"):
                rec["exfiltration"] = True
            matched_any_phase = True

        # GooseChain v3 sensor mappings: GooseEggs, HenHouse, GooseVerify, CobraChicken
        if tool == "gooseeggs" and risk_code >= 2:
            # Map GooseEggs accurately by reason code: VLAN jump -> Discovery/Lateral only!
            if "vlan_jump" in code_lc or "vlan_jump" in flags_raw:
                rec["discovery_lateral"] = True
            elif "new_device" in code_lc or "rogue" in flags_raw:
                rec["recon"] = True
            else:
                rec["discovery_lateral"] = True
            matched_any_phase = True
        elif tool == "henhouse" and risk_code >= 2:
            rec["backup_degraded"] = True
            # Backup-health findings (snapshot count dropped, backup stale) are a
            # "backup degraded" modifier only. Reasons that indicate ransomware,
            # canary tampering or missing backups still map to exfiltration.
            if not backup_health_only(ev):
                rec["exfiltration"] = True
            matched_any_phase = True
        elif tool == "gooseverify" and risk_code >= 2:
            rec["persistence_priv_esc"] = True
            if "funnel" in flags_raw or "new_admin" in flags_raw:
                rec["initial_access"] = True
            matched_any_phase = True
        elif tool == "cobrachicken" and risk_code >= 2:
            rec["execution_supply"] = True
            if "docker_sock_access" in flags or "priv_esc_signal" in flags or code_lc in ("cobrachicken_container_escape", "cobrachicken_priv_esc"):
                rec["persistence_priv_esc"] = True
                rec["persistence_signal"] = True
            if "sensitive_path_read" in flags:
                rec["credential_access"] = True
            if "unexpected_outbound_port" in flags or code_lc == "cobrachicken_reverse_shell":
                rec["c2_beacon"] = True
            matched_any_phase = True

        # Passive outbound GooseIntel enrichment activates C2 phase when risk >= 60
        if rec.get("outbound_intel_risk", 0) >= 60:
            rec["c2_beacon"] = True
            matched_any_phase = True

        # Bit 0: RECON (TA0043) — UniFi honeypot/port scans, GooseEye recon/ARP/NXDOMAIN
        if (
            (tool == "gooseeye" and risk_code >= 2)
            or (
                tool == "unifi"
                and (
                    kind == "honeypot"
                    or "honeypot_hit" in flags
                    or "port_sweep" in flags
                    or int(ev.get("port_sweep") or 0) == 1
                )
            )
        ):
            rec["recon"] = True
            if (
                kind == "honeypot"
                or "honeypot_hit" in flags
                or "honeypot" in code_lc
                or "honeypot" in flags_raw
            ):
                rec["honeypot_hit"] = True
            matched_any_phase = True

        # Bit 1: INITIAL_ACCESS (TA0001) — GooseEdge perimeter drift, CrowdSec attack,
        # high-sev WAN inbound attack, or GooseTrap auth brute force
        edge_exposure_flags = {
            "wan_port_forward",
            "tailscale_funnel_new",
            "upnp_lease",
            "caddy_route_drift",
            "host_listener_new",
            "tailscale_serve_drift",
            "tls_cert_expiring",
        }
        if (
            (tool == "gooseedge" and risk_code >= 2 and (bool(flags & edge_exposure_flags) or risk_code >= 3))
            or rec["crowdsec_banned"]
            or (tool == "unifi" and int(ev.get("wan_inbound") or 0) == 1 and risk_code >= 3)
            or (tool == "goosetrap" and risk_code >= 2 and ("auth" in title_lc or "brute" in title_lc or "auth" in flags_raw))
        ):
            rec["initial_access"] = True
            matched_any_phase = True

        if maint_match is None:
            # Bit 2: EXECUTION_SUPPLY (TA0002) — GooseSupply image/digest/config/env-key drift
            if tool == "goosesupply" and risk_code >= 2:
                rec["execution_supply"] = True
                matched_any_phase = True

            # Bit 3: PERSISTENCE_PRIV_ESC (TA0003/TA0004) — GooseSentinel host/container drift
            if tool == "goosesentinel" and risk_code >= 2:
                rec["persistence_priv_esc"] = True
                rec["persistence_signal"] = True
                matched_any_phase = True

        # Bit 4: CREDENTIAL_ACCESS (TA0006) — GooseTrap canary honey-file or high-sev cred burst
        if tool == "goosetrap" and (
            "canary" in title_lc
            or "canary" in code_lc
            or "canary" in flags_raw
            or "honey" in title_lc
            or "cred" in title_lc
            or risk_code >= 3
        ):
            rec["credential_access"] = True
            matched_any_phase = True

        # Bit 5: DISCOVERY_LATERAL (TA0007/TA0008) — lateral port, cross-VLAN recon,
        # or internal RFC1918 host hitting a honeypot
        if (
            ("lateral_port" in flags and risk_code >= 2)
            or ("cross_vlan_recon" in flags and risk_code >= 2)
            or (tool == "unifi" and kind == "honeypot" and is_private_ip(entity))
        ):
            rec["discovery_lateral"] = True
            matched_any_phase = True

        # Bit 6: C2_BEACON (TA0011) — GooseBeacon periodic beacon, DNS tunnel, or DGA.
        # A lone MEDIUM periodic DNS check-in (servarr/ring/instagram polling) is
        # routine; require HIGH+ or a tunnel/DGA flag.
        lone_medium_periodic = (
            risk_code < 3
            and "periodic-beacon" in flags
            and not any(k in flags_raw for k in ("dns-tunnel", "dga", "exfil", "rare-external"))
        )
        if tool == "goosebeacon" and risk_code >= 2 and not lone_medium_periodic and (
            "periodic-beacon" in flags
            or "dns-tunnel-label" in flags
            or "dga" in flags_raw
            or "c2" in flags_raw
        ):
            rec["c2_beacon"] = True
            matched_any_phase = True

        # Bit 7: EXFILTRATION (TA0010) — GooseBeacon high-entropy DNS exfil or anomalous IoT/WAN egress.
        # MEDIUM IoT raw-IP egress alone (Echo/Roku cloud chatter) is not exfiltration.
        if tool == "goosebeacon" and risk_code >= 3 and (
            "iot-raw-ip-egress" in flags
            or "rare-external-dest" in flags
            or "exfil" in flags_raw
            or "high-entropy" in flags_raw
        ):
            rec["exfiltration"] = True
            matched_any_phase = True

        # Only count tools and event severity for events that actually contributed a signal
        # (or had risk_code >= 2). A planned change counts only when the host has
        # another reason to be suspected (CrowdSec ban, bad outbound reputation).
        if matched_any_phase or (risk_code >= 2 and maint_match is None):
            rec["tools"].add(tool)
            if risk_code > rec["max_event_sev"]:
                rec["max_event_sev"] = min(risk_code, 4)
            rec["event_count"] += 1
            ts_ms = int(ev.get("ts_ms") or 0)
            if ts_ms > rec["latest_ts_ms"]:
                rec["latest_ts_ms"] = ts_ms
            title_str = str(ev.get("title") or "").strip()
            if title_str and title_str not in rec["sample_titles"] and len(rec["sample_titles"]) < 5:
                rec["sample_titles"].append(title_str)
            ev_id = str(ev.get("event_id") or "")
            if ev_id and len(rec["source_event_ids"]) < 10:
                rec["source_event_ids"].append(ev_id)
            # Remember which tactics this event maps to, for linkage and alert
            # text. Mapping the event on its own gives the tactics it carries,
            # even when an earlier event already set the same tactic.
            crec = _cobra_record(ev, cobra_index) if tool == "cobrachicken" else None
            solo = _solo_phases(ev, entity, cobra_index, maint_matches)
            cid = str((crec or {}).get("container_id") or "")
            rec.setdefault("evidence", []).append({
                "event_id": ev_id,
                "ts_ms": int(ev.get("ts_ms") or 0),
                "tool": tool,
                "risk": risk_code,
                "phases": solo,
                "routine": routine,
                "container_id": cid,
                "container": (cobra_names.get(cid) or "container") if cid else "",
                "pid": int((crec or {}).get("pid") or 0),
                "ppid": int((crec or {}).get("ppid") or 0),
                "proc_known": crec is not None,
                "label": _evidence_label(ev, crec),
            })
            by_tool = rec.setdefault("count_by_tool", {})
            by_tool[tool] = int(by_tool.get(tool, 0)) + 1

    # Filter out entities that had zero active kill-chain phases.
    return {
        ent: rec
        for ent, rec in entities.items()
        if any(
            (
                rec["recon"],
                rec["initial_access"],
                rec["execution_supply"],
                rec["persistence_priv_esc"],
                rec["credential_access"],
                rec["discovery_lateral"],
                rec["c2_beacon"],
                rec["exfiltration"],
            )
        )
    }


# -----------------------------------------------------------------------------
# Formally Verified Rattle Core Execution (remote SSH)
# -----------------------------------------------------------------------------
def _load_birdbrain_verdicts(
    verdicts_path: str = BIRDBRAIN_VERDICTS_PATH,
    events_db: str | None = None,
    now_ms: int | None = None,
) -> Any:
    """
    Fail-safe loader for BirdBrain's Phase 2 read-only verdict snapshot.
    Returns a VerdictStore (or None on error), guaranteeing GooseChain never
    quiets anything when BirdBrain verdicts are missing, corrupt, or stale.
    """
    try:
        # Public repo layout: birdbrain_verdict.py lives in birdbrain/sensor.
        # A flat install directory already contains it next to this file.
        _here = Path(__file__).resolve().parent
        for _cand in (_here, _here.parent.parent / "birdbrain" / "sensor"):
            if (_cand / "birdbrain_verdict.py").is_file() and str(_cand) not in sys.path:
                sys.path.insert(0, str(_cand))
        import birdbrain_verdict  # type: ignore

        return birdbrain_verdict.load_verdict_store(
            verdicts_path=verdicts_path,
            db_path=events_db,
            now_ms=now_ms,
        )
    except Exception as exc:
        log(f"WARN: BirdBrain verdict store unavailable (fail-safe to Phase 1): {exc}")
        return None


def run_rattle_correlator(
    entities: dict[str, dict[str, Any]],
    verdict_store: Any = None,
) -> list[dict[str, Any]]:
    """
    Serialize aggregated per-entity records to 23-column Phase 2 TSV and pipe
    them through the server's formally verified Rattle binary (goosechain-audit v4).
    Returns parsed list of 9-column verdict dictionaries (backwards-compatible
    with 8-column v3 output).
    """
    if not entities:
        return []

    lines: list[str] = []
    for ent in sorted(entities.keys()):
        r = entities[ent]
        bb_verdict_code = 0
        bb_frozen = 0
        bb_conf = 0
        bb_stale = 1
        if verdict_store is not None:
            try:
                dv = verdict_store.lookup(ip=ent, mac=r.get("src_mac", ""), entity=ent)
                bb_verdict_code = int(dv.verdict_code)
                bb_frozen = 1 if dv.baseline_frozen else 0
                bb_conf = max(0, min(100, int(dv.confidence)))
                bb_stale = 1 if dv.stale else 0
                r["birdbrain_verdict"] = dv.to_dict()
            except Exception:
                r["birdbrain_verdict"] = {"verdict": "unknown", "baseline_frozen": False, "stale": True}
        else:
            r["birdbrain_verdict"] = {"verdict": "unknown", "baseline_frozen": False, "stale": True}

        cols = [
            sanitize_tsv_token(ent),
            "1" if r["recon"] else "0",
            "1" if r["initial_access"] else "0",
            "1" if r["execution_supply"] else "0",
            "1" if r["persistence_priv_esc"] else "0",
            "1" if r["credential_access"] else "0",
            "1" if r["discovery_lateral"] else "0",
            "1" if r["c2_beacon"] else "0",
            "1" if r["exfiltration"] else "0",
            "1" if r["crowdsec_banned"] else "0",
            str(max(0, int(r["greenbone_high_cves"]))),
            # Column 11 (distinct_tools): tools whose non-noise events contributed a
            # signal to this entity. goosechain-audit 4.1.0 quiets a frozen-NOMINAL
            # MEDIUM incident only when this is exactly 1, so an incident that two or
            # more tools corroborate stays visible. Noise events (e.g. UniFi blocked
            # flows) are skipped before counting, GooseChain's own output is excluded
            # by the event query, and BirdBrain's NOMINAL verdict is not an event, so
            # none of them count; a BirdBrain anomaly/drift event does count. A count
            # of 0 (unknown) is never quieted; a malformed count makes the binary skip
            # the row, and the partial-output guard then skips the run.
            str(len(r["tools"])),
            str(max(0, min(4, int(r["max_event_sev"])))),
            str(max(0, min(65535, int(r.get("event_count") or len(r["tools"]))))),
            str(max(0, min(2, int(r.get("asset_criticality") or 0)))),
            "1" if r.get("backup_degraded") else "0",
            str(max(0, min(100, int(r.get("outbound_intel_risk") or 0)))),
            str(bb_verdict_code),
            str(bb_frozen),
            str(bb_conf),
            "1" if r.get("honeypot_hit") else "0",
            "1" if (r.get("persistence_signal") or r.get("persistence_priv_esc")) else "0",
            str(bb_stale),
        ]
        lines.append("\t".join(cols))

    tsv_input = "\n".join(lines) + "\n"
    if LOCAL_RATTLE_BIN and os.path.exists(LOCAL_RATTLE_BIN):
        cmd = [LOCAL_RATTLE_BIN, "--correlate"]
    else:
        cmd = [
            "ssh",
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=10",
            REMOTE_SSH_TARGET,
            f"{RATTLE_BIN} --correlate",
        ]
    proc = subprocess.run(
        cmd,
        input=tsv_input,
        capture_output=True,
        text=True,
        timeout=SSH_TIMEOUT_SEC,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"goosechain-audit failed (rc={proc.returncode}): {proc.stderr.strip()}"
        )

    verdicts: list[dict[str, Any]] = []
    for raw_line in proc.stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) not in (8, 9):
            log(f"WARN: unexpected Rattle output column count ({len(parts)}): {line}")
            continue
        verdicts.append(
            {
                "entity": parts[0],
                "phase_mask": int(parts[1]),
                "phase_count": int(parts[2]),
                "mitre_tactics": parts[3],
                "severity": parts[4],
                "classification": parts[5],
                "confidence_score": int(parts[6]),
                "recommended_action": parts[7],
                "phase2_disposition": parts[8] if len(parts) >= 9 else "normal",
            }
        )
    return verdicts


# -----------------------------------------------------------------------------
# GooseWatch Commander Ingest
# -----------------------------------------------------------------------------
def build_incident_event(
    verdict: dict[str, Any],
    rec: dict[str, Any],
    now_ms: int,
) -> dict[str, Any]:
    """Build a GooseWatch /api/ingest event object for a correlated kill-chain incident."""
    ent = verdict["entity"]
    mask = verdict["phase_mask"]
    sev = verdict["severity"]
    cls = verdict["classification"]
    conf = verdict["confidence_score"]
    tactics = verdict["mitre_tactics"]
    action = verdict["recommended_action"]
    tools_sorted = sorted(rec["tools"])

    # Deterministic event_id keyed on entity + phase_mask + severity + classification
    # so re-emitting the same state is idempotent even at the SQLite layer.
    sig_str = f"{ent}|{mask}|{sev}|{cls}"
    ev_hash = hashlib.sha256(sig_str.encode("utf-8")).hexdigest()[:16]
    event_id = f"goosechain-{ev_hash}"

    risk_code = SEV_TO_RISK_CODE.get(sev, 0)
    actionable = 1 if risk_code >= 3 else 0

    flags_parts = [cls, f"phases:{verdict['phase_count']}", f"conf:{conf}"]
    if rec["crowdsec_banned"]:
        flags_parts.append("crowdsec_banned")
    if rec["greenbone_high_cves"] > 0:
        flags_parts.append(f"greenbone_cves:{rec['greenbone_high_cves']}")

    title = (
        f"GooseChain {sev}: {cls.replace('_', ' ').title()} on {ent} "
        f"({verdict['phase_count']} phases, {conf}% conf)"
    )
    samples_txt = build_tactic_sources_text(rec)
    message = (
        f"Correlated MITRE ATT&CK kill-chain verdict for {ent}: "
        f"tactics=[{tactics}], tools=[{','.join(tools_sorted)}] "
        f"({rec['event_count']} events in {WINDOW_HOURS}h), "
        f"crowdsec_banned={int(rec['crowdsec_banned'])}, "
        f"greenbone_high_cves={rec['greenbone_high_cves']}, "
        f"recommended_action={action}. "
        f"{samples_txt}"
    )

    return {
        "id": event_id,
        "ts_ms": now_ms,
        "kind": "chain",
        "source_api": "goosechain",
        "event_key": f"GOOSECHAIN_{cls.upper()}",
        "severity": sev,
        "title": title,
        "message": message,
        "signature": tactics,
        "policy_name": action,
        "src_ip": ent if (":" in ent or ent.replace(".", "").isdigit()) else "",
        "src_mac": rec["src_mac"],
        "src_name": rec["src_name"] or ent,
        "src_hostname": rec["src_hostname"] or ent,
        "src_vendor": rec["src_vendor"],
        "src_vlan": rec["src_vlan"],
        "src_network": rec["src_network"],
        "crowdsec_blocked": 1 if rec["crowdsec_banned"] else 0,
        "risk_code": risk_code,
        "risk_label": sev if sev != "SUPPRESSED" else "INFO",
        "flags_mask": mask,
        "flags_csv": ",".join(flags_parts),
        "actionable": actionable,
        "raw_json": json.dumps({
            "verdict": verdict,
            "phase2_disposition": verdict.get("phase2_disposition", "normal"),
            "birdbrain_verdict": rec.get("birdbrain_verdict") or {},
            "high_signal": bool(rec.get("high_signal", False)),
            "contributing_event_codes": sorted(rec.get("contributing_codes") or []),
            "entity_type": rec.get("entity_type", "ip"),
            "asset_context": rec.get("asset_context") or {},
            "backup_degraded": bool(rec.get("backup_degraded", False)),
            "outbound_intel_risk": int(rec.get("outbound_intel_risk") or 0),
            "tools": tools_sorted,
            "event_count_24h": rec["event_count"],
            "crowdsec_banned": rec["crowdsec_banned"],
            "greenbone_high_cves": rec["greenbone_high_cves"],
            "source_event_ids": rec["source_event_ids"],
            "maintenance_labeled": rec.get("maintenance_labeled") or [],
            "suggested_cage_action": (
                {
                    "target_type": "unifi_mac" if rec["src_mac"] else ("crowdsec_ip" if not is_private_ip(ent) else "review_only"),
                    "target": rec["src_mac"] or ent,
                    "target_ip": ent,
                    "recommended_action": action,
                    "asset_role": (rec.get("asset_context") or {}).get("role", "unknown"),
                    "backup_degraded": bool(rec.get("backup_degraded", False)),
                    "requires_human_confirmation": True,
                }
                if actionable
                else None
            ),
        }),
    }


def post_to_goosewatch(events: list[dict[str, Any]], metadata: dict[str, Any]) -> dict[str, Any]:
    """Post heartbeat and newly correlated/escalated incidents to GooseWatch /api/ingest."""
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


# -----------------------------------------------------------------------------
# Main Entrypoint
# -----------------------------------------------------------------------------
def main() -> int:
    """Acquire single-instance lock, correlate 24h HonkSec signals, and ingest verdicts."""
    LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    lock_fh = LOCK_PATH.open("w", encoding="utf-8")
    try:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log("Another goosechain.py instance is already running; exiting cleanly.")
        return 0

    try:
        t0 = time.monotonic()
        now_ms = int(time.time() * 1000)

        # 1. Read 24h events from GooseWatch SQLite (read-only) + passive enrichers.
        events = read_24h_events(WINDOW_HOURS)
        crowdsec_banned, cs_src = fetch_crowdsec_banned_ips()
        greenbone_cves, gb_src = load_greenbone_high_cves()

        # 2. Aggregate per-entity kill-chain phases.
        entities = aggregate_entities(events, crowdsec_banned, greenbone_cves)

        # 3. Load read-only BirdBrain Phase 2 verdicts and correlate via Rattle v4.
        verdict_store = _load_birdbrain_verdicts(events_db=str(EVENTS_DB_PATH), now_ms=now_ms)
        verdicts = run_rattle_correlator(entities, verdict_store=verdict_store)
        # CRITICAL needs linked evidence; unlinked multi-tactic activity becomes
        # HIGH (still alerts). Never raises a verdict.
        verdicts = apply_linkage_policy(verdicts, entities)

        # 4. Deduplicate against state.json so unchanged incidents never re-emit.
        state = load_state()
        prev_entities: dict[str, Any] = state.get("entities", {})
        next_entities: dict[str, Any] = {}

        to_ingest: list[dict[str, Any]] = []
        counts_by_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "SUPPRESSED": 0}
        suppressed_noise = 0
        dedup_skipped = 0
        quieted_nominal = 0
        boosted_drift = 0

        for v in verdicts:
            ent = v["entity"]
            sev = v["severity"]
            counts_by_sev[sev] = counts_by_sev.get(sev, 0) + 1
            disp = v.get("phase2_disposition", "normal")
            if disp == "quieted_nominal":
                quieted_nominal += 1
            elif disp == "boosted_drift":
                boosted_drift += 1

            prev = prev_entities.get(ent)
            emit_action = evaluate_emission_decision(v, prev, entities.get(ent))
            if emit_action == "suppressed":
                suppressed_noise += 1
                continue

            sig = {
                "phase_mask": v["phase_mask"],
                "severity": sev,
                "classification": v["classification"],
            }
            unchanged = emit_action == "unchanged"
            downgraded = emit_action == "quiet_downgrade"
            cur_ids = tactic_event_ids(entities.get(ent))
            if unchanged:
                dedup_skipped += 1
                # Older state has no tactic_event_ids; remember the current ids
                # without alerting, so a later drop can be judged.
                if "tactic_event_ids" not in prev and cur_ids is not None:
                    prev = {**prev, "tactic_event_ids": cur_ids}
                next_entities[ent] = prev
            elif downgraded:
                dedup_skipped += 1
                next_entities[ent] = {
                    **sig,
                    "confidence_score": v["confidence_score"],
                    "mitre_tactics": v["mitre_tactics"],
                    "last_ingested_ms": prev.get("last_ingested_ms", now_ms),
                    "event_id": prev.get("event_id", ""),
                    "downgraded_from": prev.get("severity"),
                }
                if cur_ids is not None:
                    next_entities[ent]["tactic_event_ids"] = cur_ids
            else:
                ev_obj = build_incident_event(v, entities[ent], now_ms)
                to_ingest.append(ev_obj)
                next_entities[ent] = {
                    **sig,
                    "confidence_score": v["confidence_score"],
                    "mitre_tactics": v["mitre_tactics"],
                    "last_ingested_ms": now_ms,
                    "event_id": ev_obj["id"],
                }
                if cur_ids is not None:
                    next_entities[ent]["tactic_event_ids"] = cur_ids

        duration_ms = int((time.monotonic() - t0) * 1000)
        metadata = {
            "rattle_core": "goosechain-audit",
            "window_hours": WINDOW_HOURS,
            "raw_events_scanned": len(events),
            "entities_evaluated": len(entities),
            "crowdsec_source": cs_src,
            "crowdsec_banned_count": len(crowdsec_banned),
            "greenbone_source": gb_src,
            "greenbone_vuln_hosts": len(greenbone_cves),
            "verdicts_critical": counts_by_sev["CRITICAL"],
            "verdicts_high": counts_by_sev["HIGH"],
            "verdicts_medium": counts_by_sev["MEDIUM"],
            "verdicts_suppressed": suppressed_noise,
            "verdicts_quieted_nominal": quieted_nominal,
            "verdicts_boosted_drift": boosted_drift,
            "birdbrain_verdict_source": getattr(verdict_store, "source", "none"),
            "dedup_skipped": dedup_skipped,
            "incidents_emitted": len(to_ingest),
            "duration_ms": duration_ms,
        }

        # 5. Post heartbeat + new/escalated incidents to GooseWatch Commander.
        resp = post_to_goosewatch(to_ingest, metadata)

        # 6. Persist updated deduplication state only after successful ingest.
        state["entities"] = next_entities
        state["last_run_ms"] = now_ms
        save_state(state)

        log(
            f"OK: events={len(events)} entities={len(entities)} "
            f"crit={counts_by_sev['CRITICAL']} high={counts_by_sev['HIGH']} "
            f"med={counts_by_sev['MEDIUM']} suppressed={suppressed_noise} "
            f"emitted={len(to_ingest)} dedup_skipped={dedup_skipped} "
            f"ingest_resp={resp} ({duration_ms}ms)"
        )
        return 0
    finally:
        try:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
        finally:
            lock_fh.close()


if __name__ == "__main__":
    sys.exit(main())
