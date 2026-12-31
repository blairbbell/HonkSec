#!/usr/bin/env python3
"""
===============================================================================
File: pelicanbrief.py
Location: /opt/honksec/bin/pelicanbrief.py
          (symlinked to /opt/honksec/bin/pelicanbrief.py)
Project: HonkSec / PelicanBrief — Daily Homelab Security & Performance Reporter

Purpose:
  Compiles a comprehensive 24-hour homelab security and performance brief
  across all HonkSec sensors stored in GooseWatch SQLite (read-only ?mode=ro),
  fuses GooseIntel's passive external attacker dossiers and GooseIntel's
  FlockWatch 24h performance summary, grades overall posture via Server's
  formally verified Rattle binary (/usr/local/bin/pelicanbrief-audit --audit),
  archives the structured report keyed by YYYY-MM-DD via POST /api/briefs,
  and registers the pelicanbrief feed heartbeat via POST /api/ingest.

Inputs:
  - GooseWatch SQLite DB (read-only): /var/lib/honksec/honeypot-audit/events.db
  - GooseWatch Intel Summary API:     GET http://192.0.2.33:8095/api/intel/summary
  - GooseWatch Briefs Archive API:    GET http://192.0.2.33:8095/api/briefs
  - Server verified Rattle grader:     /usr/local/bin/pelicanbrief-audit --audit

Outputs:
  - Archived daily brief:             POST http://192.0.2.33:8095/api/briefs
  - Feed heartbeat & brief event:     POST http://192.0.2.33:8095/api/ingest

Safety & Invariants:
  - 100% Python 3 stdlib only, zero external dependencies.
  - Single-instance execution via fcntl.flock (/tmp/pelicanbrief.lock).
  - Strictly read-only SQLite access (?mode=ro); never mutates DB directly.
  - Strictly passive; zero active network probes and zero container restarts.

v1.1.0 noise handling:
  - Excludes source_tool='pelicanbrief' AND kind='brief' from every 24h
    aggregation, so PelicanBrief never counts its own summary event.
  - Splits the window into "Blocked Perimeter Noise" (blocked WAN scans,
    routine DNS heuristics, baseline rediscovery, ctime-only canary touches,
    CDN DNS chatter, report/health summaries) and "Actionable / Internal
    High-Signal Findings". The verified Rattle grader is fed only the
    actionable counts, so the posture score reflects real risk rather than
    blocked internet background radiation. Raw totals are still reported.
===============================================================================
"""

from __future__ import annotations

import datetime
import fcntl
import json
from typing import Any
import os
from pathlib import Path

import sys as _sys
_PB_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_PB_REPO_ROOT) not in _sys.path:
    _sys.path.insert(0, str(_PB_REPO_ROOT))
try:
    from honksec_common.flightschool_runs import (
        match_registered_flightschool_run as _match_registered_flightschool_run,
    )
except Exception:
    _match_registered_flightschool_run = None
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
from zoneinfo import ZoneInfo

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
TOOL_ID = "pelicanbrief"
DISPLAY_NAME = "PelicanBrief"
VERSION = "1.1.0"
DESCRIPTION = (
    "Daily homelab security posture & FlockWatch performance reporter "
    "(all HonkSec sensors + GooseIntel + Rattle pelicanbrief-audit)"
)

LOCAL_TZ = ZoneInfo(os.environ["HONKSEC_TZ"]) if os.environ.get("HONKSEC_TZ") else datetime.datetime.now().astimezone().tzinfo
DB_PATH = os.environ.get("GOOSEWATCH_DB_PATH", "/var/lib/honksec/honeypot-audit/events.db")
GOOSEWATCH_BASE_URL = os.environ.get("GOOSEWATCH_URL", "http://192.0.2.33:8095").rstrip("/")
SERVER_SSH_HOST = os.environ.get("SERVER_SSH_HOST", "audit@192.0.2.34")
RATTLE_BIN = os.environ.get("PELICANBRIEF_RATTLE_BIN", "/usr/local/bin/pelicanbrief-audit")
LOCK_PATH = "/tmp/pelicanbrief.lock"
WINDOW_HOURS = 24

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


ALL_TOOLS = (
    "unifi",
    "gooseeye",
    "goosesentinel",
    "goosebeacon",
    "goosesupply",
    "goosetrap",
    "gooseedge",
    "goosechain",
    "flockwatch",
    "gooseintel",
    "birdbrain",
    "gooseeggs",
    "henhouse",
    "gooseverify",
    "cobrachicken",
)

RISK_LABELS = {0: "INFO", 1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}


def log(msg: str) -> None:
    """Emit a timestamped log line in local timezone."""
    ts = datetime.datetime.now(LOCAL_TZ).strftime("%Y-%m-%d %H:%M:%S %Z")
    print(f"[{ts}] [pelicanbrief] {msg}", flush=True)


def format_ts_local(ts_ms: int) -> str:
    """Convert epoch milliseconds to a human-readable local timestamp string."""
    if not ts_ms:
        return ""
    dt = datetime.datetime.fromtimestamp(ts_ms / 1000.0, tz=LOCAL_TZ)
    return dt.strftime("%Y-%m-%d %H:%M:%S %Z")


def http_get_json(url: str, timeout: int = 15) -> dict:
    """Perform an HTTP GET request and parse the JSON response."""
    req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def http_post_json(url: str, payload: dict, timeout: int = 20) -> dict:
    """Perform an HTTP POST with a JSON body and parse the JSON response."""
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


INFRA_IPS = {"127.0.0.1", "::1", "192.0.2.33", "192.0.2.34", "192.0.2.1", "192.0.2.35"}
# Broad, well-known CDN base domains whose long hashed labels look like DNS
# tunnels but are routine app traffic. Other routine services belong in
# HONKSEC_EXTRA_BENIGN_DOMAINS (default empty); fewer built-in benign domains
# means more alerts, never fewer.
CDN_CHATTER_SUFFIXES = (
    "fbcdn.net", "cdninstagram.com", "akamai.net", "akamaiedge.net",
    "cloudfront.net", "cloudflare.com",
) + tuple(
    x.strip().lower().lstrip(".")
    for x in os.environ.get("HONKSEC_EXTRA_BENIGN_DOMAINS", "").split(",")
    if x.strip()
)
HIGH_SIGNAL_CODES = {
    "auth_brute_force_succeeded",
    "goosesentinel_persistence_tamper",
    "goosesentinel_new_privileged_container",
    "gooseeye_unknown_device_honeypot",
    "gooseeye_unknown_device_admin_probe",
    "gooseeye_east_west_admin_access",
    "goosebeacon_new_sustained_egress",
    "goosebeacon_new_egress_volume",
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


def _is_private(ip: str) -> bool:
    """True for RFC1918 IPv4 addresses (LAN)."""
    return ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("172.16.")


def _ctime_only_canary(raw_json: str) -> bool:
    """True when a legacy canary alert was only a ctime metadata change."""
    try:
        raw = json.loads(raw_json or "{}")
    except Exception:
        return False
    prev, curr = raw.get("prev") or {}, raw.get("curr") or {}
    if not prev or not curr:
        return False
    same = all(prev.get(k) == curr.get(k) for k in ("size", "mtime", "atime", "sha256", "exists"))
    return bool(same and prev.get("ctime") != curr.get("ctime"))


def _severity_code(ev: dict) -> int:
    """
    Return the event severity as 0..4 (INFO..CRITICAL): the higher of the stored
    risk label and the numeric risk code, so neither can hide a higher severity.
    """
    codes = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    try:
        numeric = int(ev.get("risk_code") or 0)
    except (TypeError, ValueError):
        numeric = 0
    label = codes.get(str(ev.get("risk_label") or "").strip().upper(), 0)
    return max(numeric, label)


def risk_label_of(ev: dict) -> str:
    """Return the event severity label, falling back to the numeric risk code."""
    label = str(ev.get("risk_label") or "").upper()
    if label in ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"):
        return label
    return {0: "INFO", 1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}.get(int(ev.get("risk_code") or 0), "INFO")


# Persistence surfaces that change during planned administration. Configurable
# with PELICANBRIEF_MAINTENANCE_PERSISTENCE_KEYS (comma-separated); the defaults
# match GooseSentinel's GOOSESENTINEL_MAINTENANCE_PERSISTENCE_KEYS.
MAINTENANCE_PERSISTENCE_KEYS = tuple(
    k.strip().lower()
    for k in os.environ.get(
        "PELICANBRIEF_MAINTENANCE_PERSISTENCE_KEYS", "crontab:local"
    ).split(",")
    if k.strip()
)


def _only_maintenance_persistence(msg: str) -> bool:
    """Return True if every persistence key listed after 'persistence changed:' is a maintenance key."""
    if not MAINTENANCE_PERSISTENCE_KEYS or "persistence changed:" not in msg:
        return False
    tail = msg.split("persistence changed:", 1)[1]
    tail = tail.split(";", 1)[0].split("content_review=", 1)[0]
    keys = [k.strip() for k in tail.split(",") if k.strip()]
    return bool(keys) and all(k in MAINTENANCE_PERSISTENCE_KEYS for k in keys)


def classify_perimeter_noise(ev: dict) -> str:
    """
    Return a noise reason when an event is blocked-perimeter or routine
    homelab noise rather than an actionable / internal high-signal finding.
    Mirrors GooseChain's stage gating so the brief and correlator agree.
    """
    tool = str(ev.get("source_tool") or "unifi").lower()
    kind = str(ev.get("kind") or "").lower()
    code = str(ev.get("event_code") or "").lower()
    title = str(ev.get("title") or "").lower()
    msg = str(ev.get("message") or "").lower()
    src = str(ev.get("src_ip") or "")
    label = str(ev.get("risk_label") or "").upper()
    # Recognize events produced by an active, controller-registered FlightSchool
    # sandbox test run (e.g. mock /tmp docker binaries or registry.example.com).
    # Never a blanket /tmp or domain exclusion: requires a valid, non-expired
    # registration record under HONKSEC_FLIGHTSCHOOL_RECORDS_DIR.
    if _match_registered_flightschool_run is not None:
        raw_bin = ""
        raw_args = ""
        raw_cname = str(ev.get("src_name") or "")
        raw_cid = ""
        try:
            _rj = json.loads(ev.get("raw_json") or "{}")
            if isinstance(_rj, dict):
                raw_bin = str(_rj.get("binary") or "")
                raw_args = str(_rj.get("arguments") or "")
                raw_cname = str(_rj.get("container_name") or raw_cname)
                raw_cid = str(_rj.get("container_id") or "")
        except Exception:
            pass
        _ev_ts = int(ev.get("ts_ms") or 0)
        if _ev_ts > 0 and _match_registered_flightschool_run(
            ts_ms=_ev_ts,
            container_name=raw_cname,
            container_id=raw_cid,
            binary=raw_bin,
            arguments=raw_args,
            target_host=str(ev.get("dst_ip") or ""),
            message=f"{ev.get('title') or ''} {ev.get('message') or ''}",
        ) is not None:
            return "registered-flightschool-test-run"
    # One stored user-unit enablement event is reclassified because that hash
    # depended on whether a systemd user bus was available (it is not under
    # cron). Later persistence changes remain actionable.
    if str(ev.get("event_id") or "") == "goosesentinel:host:local:5992564":
        return "sensor-upgrade-artifact"
    # (moved ahead of the HIGH_SIGNAL_CODES short-circuit, which lists persistence_tamper)
    # planned/expected maintenance persistence diffs (e.g. cron
    # or boot-script edits) must not count as CRITICAL unless unexpected
    # content was detected. GooseSentinel marks clean maintenance changes
    # with content_review=clean / MAINTENANCE_DRIFT; older CRITICAL
    # persistence events that only touched the maintenance surfaces are
    # treated the same way, unless their message says content_review=unexpected.
    if tool == "goosesentinel" and "content_review=unexpected" not in msg and (
        "maintenance_drift" in code
        or "content_review=clean" in msg
        or (
            "persistence_tamper" in code
            and "persistence changed:" in msg
            and "auth files changed" not in msg
            and "uid 0" not in msg
            and "privileged groups" not in msg
            and _only_maintenance_persistence(msg)
        )
    ):
        return "planned-maintenance-persistence"
    if code in HIGH_SIGNAL_CODES:
        return ""
    if tool in ("pelicanbrief", "flockwatch") or kind == "brief":
        return "report-or-health-summary"
    if tool == "goosechain":
        # Phase 1 fix: read structured high_signal / contributing_event_codes from raw_json
        # instead of fragile substring matching against sample titles.
        raw_obj = {}
        try:
            raw_obj = json.loads(ev.get("raw_json") or "{}")
            if not isinstance(raw_obj, dict):
                raw_obj = {}
        except Exception:
            raw_obj = {}
        if raw_obj.get("high_signal") is True:
            return ""
        contrib = raw_obj.get("contributing_event_codes") or []
        if any(str(c).split(":", 1)[0].lower() in HIGH_SIGNAL_CODES for c in contrib):
            return ""
        # Fallback for legacy incidents generated before GooseChain v3:
        if any(h.replace("_", " ") in msg or h in msg for h in HIGH_SIGNAL_CODES):
            return ""
        if "canary" in msg and "ctime" not in msg and "unexpected running container" not in msg:
            if "tripwire" in msg or "honey" in msg:
                return ""
        return "correlated-from-perimeter-noise"
    if tool == "unifi":
        if kind == "honeypot" or "honeypot" in code:
            return "infra-honeypot-touch" if src in INFRA_IPS else ""
        if "blocked" in code or title.startswith("blocked") or "blocked by" in msg:
            return "blocked-at-perimeter"
        return ""
    if tool == "gooseeye":
        if ("rdns" in code or "nxdomain" in code or "cross_vlan" in code) and _is_private(src):
            return "routine-lan-dns-or-blocked-cross-vlan"
        return ""
    if tool == "goosetrap":
        if "canary" in code and _ctime_only_canary(str(ev.get("raw_json") or "")):
            return "ctime-only-canary-metadata"
        if "credential_stuffing" in code and src in INFRA_IPS and _is_git_service_handshake(title + msg):
            return "known-git-backup-handshake"
        return ""
    if tool == "goosesentinel":
        if "unexpected_container" in code:
            return "container-baseline-rediscovery"
        if "container_priv_drift" in code and "socket-proxy" in (msg + str(ev.get("src_name") or "")):
            # One-time v1.1.0 watch upgrade: known socket proxies' existing
            # docker.sock mounts became tracked; not a privilege escalation.
            return "socket-proxy-watch-upgrade"
        # Host drift is routine noise only below HIGH, the same rule GooseChain
        # uses (risk_code < 3). This used to treat HIGH host drift as noise and
        # only kept CRITICAL. The severity is the higher of the stored label and
        # the numeric risk code, so a HIGH in either one keeps the event visible.
        if "host_drift" in code and _severity_code(ev) < 3:
            return "routine-maintenance-drift"
        # The next three checks match GooseChain's classify_noise_event():
        # a successful login must be recorded (accepted=), the audit code must be
        # the UniFi "network accessed" audit event, and the CrowdSec block-list
        # update must be a UniFi "made changes" audit event.
        if "ssh_auth_anomaly" in code and "accepted=" in msg and "failed=0" in msg:
            return "routine-admin-ssh-login"
        if code.startswith("unifi_audit_network_accessed") or "network accessed" in title:
            return "routine-unifi-client-audit"
        if code.startswith("unifi_audit_made_changes") and "crowdsec-block" in msg:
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
        if ("tailscale" in code or "listener" in code) and "previous=none" in msg:
            return "baseline-rediscovery"
        return ""
    if tool == "goosebeacon":
        flags = str(ev.get("flags_csv") or "").lower()
        if (
            risk_label_of(ev) == "HIGH"
            and ("iot-raw-ip-egress" in flags or "periodic-beacon" in flags)
            and not any(k in flags for k in ("exfil", "dns-tunnel", "dga", "high-entropy"))
        ):
            # IoT cloud chatter to raw CDN/AWS IPs or periodic app polling that
            # was HIGH only because the destination was "rare" in the baseline.
            return "iot-cloud-or-periodic-chatter"
        dest = str(ev.get("dst_ip") or "").lower()
        if "dns-tunnel" in str(ev.get("flags_csv") or "").lower() or "dns tunnel" in title:
            if any(sfx in dest or sfx in msg for sfx in CDN_CHATTER_SUFFIXES):
                return "cdn-dns-chatter"
        return ""
    if tool == "gooseintel":
        # Intel dossiers describe external IPs; blocked scanners are noise
        # unless the dossier is tied to an internal high-signal event. Treat
        # dossiers as perimeter context, reported separately.
        return "external-intel-context"
    return ""


def collect_24h_sqlite_metrics(cutoff_ms: int) -> dict:
    """
    Read the last 24 hours of events from GooseWatch SQLite (?mode=ro) across
    all HonkSec sensors and compute severity totals, per-tool breakdowns,
    top suspicious devices, and recent GooseChain kill-chain incidents.
    """
    uri = f"file:{DB_PATH}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        # 1. Per-tool breakdown across the 24h window (non-noise vs total)
        tool_stats: dict[str, dict] = {
            t: {
                "tool_id": t,
                "total_events": 0,
                "crit": 0,
                "high": 0,
                "med": 0,
                "low": 0,
                "info": 0,
                "actionable": 0,
            }
            for t in ALL_TOOLS
        }
        rows = conn.execute(
            """
            SELECT source_tool,
                   COUNT(*) AS total_cnt,
                   SUM(CASE WHEN known_noise = 0 AND risk_code = 4 THEN 1 ELSE 0 END) AS crit_cnt,
                   SUM(CASE WHEN known_noise = 0 AND risk_code = 3 THEN 1 ELSE 0 END) AS high_cnt,
                   SUM(CASE WHEN known_noise = 0 AND risk_code = 2 THEN 1 ELSE 0 END) AS med_cnt,
                   SUM(CASE WHEN known_noise = 0 AND risk_code = 1 THEN 1 ELSE 0 END) AS low_cnt,
                   SUM(CASE WHEN known_noise = 0 AND risk_code = 0 THEN 1 ELSE 0 END) AS info_cnt,
                   SUM(CASE WHEN known_noise = 0 AND actionable = 1 THEN 1 ELSE 0 END) AS act_cnt
            FROM events
            WHERE ts_ms >= ? AND source_tool != 'pelicanbrief' AND kind != 'brief'
            GROUP BY source_tool
            """,
            (cutoff_ms,),
        ).fetchall()

        total_events_24h = 0
        crit_events = 0
        high_events = 0
        med_events = 0
        low_events = 0
        info_events = 0
        alerting_tools = 0

        for r in rows:
            tid = str(r["source_tool"] or "unknown")
            entry = tool_stats.setdefault(
                tid,
                {"tool_id": tid, "total_events": 0, "crit": 0, "high": 0, "med": 0, "low": 0, "info": 0, "actionable": 0},
            )
            entry["total_events"] = int(r["total_cnt"] or 0)
            entry["crit"] = int(r["crit_cnt"] or 0)
            entry["high"] = int(r["high_cnt"] or 0)
            entry["med"] = int(r["med_cnt"] or 0)
            entry["low"] = int(r["low_cnt"] or 0)
            entry["info"] = int(r["info_cnt"] or 0)
            entry["actionable"] = int(r["act_cnt"] or 0)

            total_events_24h += entry["total_events"]
            crit_events += entry["crit"]
            high_events += entry["high"]
            med_events += entry["med"]
            low_events += entry["low"]
            info_events += entry["info"]
            if entry["actionable"] > 0:
                alerting_tools += 1

        # 2. Specific high-signal security counters
        kill_chain_crit = tool_stats["goosechain"]["crit"]
        kill_chain_high = tool_stats["goosechain"]["high"]

        # Canary hits: GooseTrap events referencing canary/honey/tripwire at HIGH/CRITICAL
        canary_row = conn.execute(
            """
            SELECT COUNT(*) AS cnt
            FROM events
            WHERE ts_ms >= ?
              AND known_noise = 0
              AND source_tool = 'goosetrap'
              AND risk_code >= 3
              AND (
                  LOWER(title) LIKE '%canary%'
                  OR LOWER(message) LIKE '%canary%'
                  OR LOWER(title) LIKE '%honey%'
                  OR LOWER(event_code) LIKE '%canary%'
              )
            """,
            (cutoff_ms,),
        ).fetchone()
        canary_hits = int(canary_row["cnt"] or 0) if canary_row else 0

        # Privilege escalation / persistence hits: GooseSentinel HIGH/CRITICAL
        priv_esc_hits = tool_stats["goosesentinel"]["crit"] + tool_stats["goosesentinel"]["high"]

        # 3. Recent GooseChain correlated kill-chain incidents (top 15)
        chain_rows = conn.execute(
            """
            SELECT ts_ms, risk_code, risk_label, src_ip, src_name, title, message
            FROM events
            WHERE ts_ms >= ? AND known_noise = 0 AND source_tool = 'goosechain'
            ORDER BY risk_code DESC, ts_ms DESC
            LIMIT 15
            """,
            (cutoff_ms,),
        ).fetchall()
        kill_chain_incidents = [
            {
                "ts_ms": int(r["ts_ms"] or 0),
                "ts_local": format_ts_local(int(r["ts_ms"] or 0)),
                "risk_code": int(r["risk_code"] or 0),
                "risk_label": str(r["risk_label"] or RISK_LABELS.get(int(r["risk_code"] or 0), "INFO")),
                "entity": str(r["src_name"] or r["src_ip"] or "unknown"),
                "title": str(r["title"] or ""),
                "message": str(r["message"] or "")[:280],
            }
            for r in chain_rows
        ]

        # 4. Top noisy / suspicious devices (non-noise, grouped by src_ip)
        dev_rows = conn.execute(
            """
            SELECT COALESCE(NULLIF(src_ip, ''), NULLIF(src_name, ''), 'unknown') AS dev_key,
                   MAX(src_name) AS dev_name,
                   MAX(src_ip) AS dev_ip,
                   COUNT(*) AS ev_cnt,
                   SUM(CASE WHEN actionable = 1 THEN 1 ELSE 0 END) AS act_cnt,
                   MAX(risk_code) AS max_risk
            FROM events
            WHERE ts_ms >= ? AND known_noise = 0 AND source_tool != 'pelicanbrief'
              AND (src_ip != '' OR src_name != '')
            GROUP BY dev_key
            ORDER BY act_cnt DESC, max_risk DESC, ev_cnt DESC
            LIMIT 12
            """,
            (cutoff_ms,),
        ).fetchall()
        top_devices = []
        for r in dev_rows:
            name = str(r["dev_name"] or "").strip()
            ip = str(r["dev_ip"] or "").strip()
            label = f"{name} ({ip})" if (name and ip and name != ip) else (name or ip or "unknown")
            mr = int(r["max_risk"] or 0)
            top_devices.append({
                "label": label,
                "src_ip": ip,
                "event_count": int(r["ev_cnt"] or 0),
                "actionable_count": int(r["act_cnt"] or 0),
                "max_risk": mr,
                "max_risk_label": RISK_LABELS.get(mr, "INFO"),
            })

        # 5. v1.1.0 split: blocked perimeter noise vs actionable/internal findings.
        split_rows = conn.execute(
            """
            SELECT event_id, source_tool, kind, event_code, title, message, src_ip, dst_ip,
                   risk_code, risk_label, flags_csv, known_noise, raw_json
            FROM events
            WHERE ts_ms >= ? AND source_tool != 'pelicanbrief' AND kind != 'brief'
            """,
            (cutoff_ms,),
        ).fetchall()
        noise_by_reason: dict[str, int] = {}
        blocked_noise = {"total": 0, "crit": 0, "high": 0, "med": 0}
        actionable = {"total": 0, "crit": 0, "high": 0, "med": 0, "tools": set()}
        act_canary = 0
        act_priv = 0
        act_chain_crit = 0
        act_chain_high = 0
        high_signal_findings: list[dict] = []
        for r in split_rows:
            ev = dict(r)
            rc = int(ev.get("risk_code") or 0)
            label = str(ev.get("risk_label") or "").upper()
            # Trust the label when it disagrees with the numeric code.
            if label in ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"):
                rc = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}[label]
            if int(ev.get("known_noise") or 0) == 1 or rc < 2:
                continue
            reason = classify_perimeter_noise(ev)
            sev_key = "crit" if rc >= 4 else ("high" if rc == 3 else "med")
            if reason:
                noise_by_reason[reason] = noise_by_reason.get(reason, 0) + 1
                blocked_noise["total"] += 1
                blocked_noise[sev_key] += 1
                continue
            actionable["total"] += 1
            actionable[sev_key] += 1
            actionable["tools"].add(str(ev.get("source_tool") or ""))
            tool = str(ev.get("source_tool") or "")
            code = str(ev.get("event_code") or "").lower()
            if tool == "goosetrap" and "canary" in code and rc >= 3:
                act_canary += 1
            if tool == "goosesentinel" and rc >= 3:
                act_priv += 1
            if tool == "goosechain" and rc >= 4:
                act_chain_crit += 1
            elif tool == "goosechain" and rc == 3:
                act_chain_high += 1
            if len(high_signal_findings) < 15 and rc >= 3:
                high_signal_findings.append({
                    "tool": tool,
                    "event_code": ev.get("event_code"),
                    "risk_label": label,
                    "src_ip": ev.get("src_ip"),
                    "title": str(ev.get("title") or "")[:140],
                })

        return {
            "blocked_perimeter_noise": {
                **blocked_noise,
                "by_reason": dict(sorted(noise_by_reason.items(), key=lambda kv: -kv[1])),
            },
            "actionable_internal": {
                "total": actionable["total"],
                "crit": actionable["crit"],
                "high": actionable["high"],
                "med": actionable["med"],
                "tools": sorted(t for t in actionable["tools"] if t),
                "canary_hits": act_canary,
                "priv_esc_hits": act_priv,
                "kill_chain_crit": act_chain_crit,
                "kill_chain_high": act_chain_high,
            },
            "high_signal_findings": high_signal_findings,
            "total_events_24h": total_events_24h,
            "crit_events": crit_events,
            "high_events": high_events,
            "med_events": med_events,
            "low_events": low_events,
            "info_events": info_events,
            "distinct_alerting_tools": alerting_tools,
            "kill_chain_crit": kill_chain_crit,
            "kill_chain_high": kill_chain_high,
            "canary_hits": canary_hits,
            "priv_esc_hits": priv_esc_hits,
            "per_tool_breakdown": [tool_stats[t] for t in ALL_TOOLS if t in tool_stats],
            "kill_chain_incidents": kill_chain_incidents,
            "top_devices": top_devices,
        }
    finally:
        conn.close()


def call_rattle_grader(metrics: dict) -> dict:
    """
    Invoke Server's formally verified Rattle binary (pelicanbrief-audit --audit)
    over SSH with the 14-column TSV metric row and parse its 5-column verdict.
    """
    tsv_row = "\t".join(
        str(max(0, int(metrics.get(k, 0))))
        for k in (
            "crit_events",
            "high_events",
            "med_events",
            "low_events",
            "info_events",
            "distinct_alerting_tools",
            "kill_chain_crit",
            "kill_chain_high",
            "canary_hits",
            "priv_esc_hits",
            "high_risk_external_ips",
            "flockwatch_score",
            "flockwatch_hung",
            "flockwatch_retry_loops",
        )
    ) + "\n"

    cmd = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=10",
        SERVER_SSH_HOST,
        RATTLE_BIN,
        "--audit",
    ]
    proc = subprocess.run(
        cmd,
        input=tsv_row,
        capture_output=True,
        text=True,
        timeout=25,
        check=True,
    )
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    if not lines:
        raise RuntimeError(f"pelicanbrief-audit returned empty output (stderr={proc.stderr!r})")
    cols = lines[0].split("\t")
    if len(cols) < 5:
        raise RuntimeError(f"pelicanbrief-audit unexpected output: {lines[0]!r}")
    return {
        "posture_grade": cols[0],
        "posture_status": cols[1],
        "threat_score": int(cols[2]),
        "escalation_flag": cols[3] == "1",
        "primary_driver": cols[4],
    }


DEFAULT_STALE_AFTER_HOURS = int(os.environ.get("PELICANBRIEF_STALE_AFTER_HOURS", "30"))


def format_brief_staleness(
    brief_date: str,
    generated_at_ms: int,
    now_ms: int | None = None,
    stale_after_hours: int = DEFAULT_STALE_AFTER_HOURS,
) -> dict[str, Any]:
    """
    Evaluate whether a PelicanBrief is stale relative to now_ms and return
    display metadata including the brief's date and a human-readable warning
    when its age exceeds stale_after_hours.
    """
    ref_ms = int(now_ms if now_ms is not None else time.time() * 1000)
    age_ms = max(0, ref_ms - int(generated_at_ms or 0)) if generated_at_ms else 0
    age_hours = round(age_ms / 3_600_000.0, 1) if generated_at_ms else 0.0
    is_stale = bool(generated_at_ms > 0 and age_ms > stale_after_hours * 3_600_000)
    warning = (
        f"STALE BRIEF ({brief_date}): last generated {age_hours:.1f}h ago "
        f"(threshold {stale_after_hours}h); check the PelicanBrief timer."
        if is_stale
        else ""
    )
    return {
        "brief_date": str(brief_date or ""),
        "age_hours": age_hours,
        "stale_after_hours": int(stale_after_hours),
        "is_stale": is_stale,
        "warning": warning,
    }


def _select_bouncer_target_ips(metrics: dict, intel_summary: dict, limit: int = 5) -> list[str]:
    """
    Select specific high-risk external IP labels (risk_score >= 70 and reached
    LAN / actionable) for the CrowdSec + UniFi bouncer recommendation.
    """
    actionable_ips = {
        str(f.get("src_ip") or "").strip()
        for f in (metrics.get("high_signal_findings") or [])
        if str(f.get("src_ip") or "").strip()
    }
    labels: list[str] = []
    seen: set[str] = set()
    for d in (intel_summary.get("top_dossiers") or []):
        if not isinstance(d, dict):
            continue
        ip = str(d.get("ip") or "").strip()
        if not ip or ip in seen:
            continue
        try:
            score = int(d.get("risk_score") or 0)
        except (TypeError, ValueError):
            score = 0
        if score < 70:
            continue
        if not (bool(d.get("reached_lan")) or bool(d.get("actionable")) or ip in actionable_ips):
            continue
        seen.add(ip)
        ports = d.get("target_ports") or []
        port_hint = f" (ports: {', '.join(str(p) for p in ports[:3])})" if ports else ""
        labels.append(f"{ip} [score {score}{port_hint}]")
        if len(labels) >= limit:
            break
    return labels


def build_concerns_and_actions(metrics: dict, verdict: dict, intel_summary: dict, fw_perf: dict) -> tuple[list[str], list[str]]:
    """Build concise, operator-actionable concerns and recommended actions."""
    concerns: list[str] = []
    actions: list[str] = []

    if metrics.get("blocked_perimeter_noise"):
        bn = metrics["blocked_perimeter_noise"]
        concerns.append(
            f"Blocked or routine events: {bn['total']} MEDIUM+ event(s) were blocked or routine "
            f"and are excluded from the posture score."
        )
    if metrics["canary_hits"] > 0:
        concerns.append(f"GooseTrap recorded {metrics['canary_hits']} canary/honey-file tripwire hit(s) in the last 24h.")
        actions.append("Immediately inspect GooseTrap events and audit SSH/host access on the affected machine.")
    if metrics["kill_chain_crit"] > 0 or metrics["kill_chain_high"] > 0:
        concerns.append(
            f"GooseChain correlated {metrics['kill_chain_crit']} CRITICAL and "
            f"{metrics['kill_chain_high']} HIGH multi-stage kill-chain incident(s)."
        )
        actions.append("Review the GooseChain Kill-Chain table and verify whether involved IPs are known LAN hosts or require blocking.")
    if metrics["priv_esc_hits"] > 0:
        concerns.append(f"GooseSentinel detected {metrics['priv_esc_hits']} HIGH/CRITICAL privilege or persistence event(s).")
        actions.append("Verify recent authorized sudo/SSH/cron or privileged container changes on Local and Server.")
    if metrics["high_risk_external_ips"] > 0:
        concerns.append(
            f"GooseIntel flagged {metrics['high_risk_external_ips']} high-risk external IP dossier(s) "
            f"(risk score >= 70) from passive RDAP/Shodan/Tor/CrowdSec enrichment."
        )
        target_ip_labels = _select_bouncer_target_ips(metrics, intel_summary)
        if target_ip_labels:
            actions.append(
                f"Confirm CrowdSec + UniFi firewall bouncer coverage for high-risk external IP(s): "
                f"{', '.join(target_ip_labels)}."
            )
        else:
            actions.append(
                f"Confirm CrowdSec + UniFi firewall bouncer coverage for the "
                f"{metrics['high_risk_external_ips']} flagged high-risk external IP(s)."
            )
    if metrics["flockwatch_hung"] > 0 or metrics["flockwatch_retry_loops"] > 0 or metrics["flockwatch_score"] < 80:
        concerns.append(
            f"FlockWatch reported degraded HonkSec health: score {metrics['flockwatch_score']}/100 "
            f"(hung={metrics['flockwatch_hung']}, retry_loops={metrics['flockwatch_retry_loops']})."
        )
        actions.append("Open the FlockWatch Telemetry tab to inspect hung jobs, retry loops, or Local resource pressure.")
    if not concerns:
        concerns.append("No critical breach signals, canary hits, or FlockWatch degradation detected in the last 24 hours.")
        actions.append("Maintain normal monitoring posture; no immediate operator intervention required.")

    return concerns, actions



GREENBONE_SNAPSHOT_PATH = Path(
    os.environ.get("PELICANBRIEF_GREENBONE_SNAPSHOT", "/var/lib/honksec/greenbone/latest-vulns.json")
)


def load_greenbone_summary() -> dict:
    """
    Strictly read-only summary of the latest cached Greenbone weekly LAN scan
    snapshot (/var/lib/honksec/greenbone/latest-vulns.json). Never starts or queries
    Greenbone directly, and never inflates PelicanBrief's threat score with
    accepted/overridden or low-severity findings.
    """
    if not GREENBONE_SNAPSHOT_PATH.is_file():
        return {"available": False}
    try:
        data = json.loads(GREENBONE_SNAPSHOT_PATH.read_text(encoding="utf-8"))
        totals = data.get("totals") or {}
        raw_totals = data.get("raw_totals") or {}
        diff = data.get("diff_vs_prev") or {}
        hosts = data.get("hosts") or {}
        top_hosts = []
        for ip, h in hosts.items():
            if not isinstance(h, dict):
                continue
            hi = int(h.get("high_count") or (int(h.get("high") or 0) + int(h.get("critical") or 0)))
            med = int(h.get("medium_count") or h.get("medium") or 0)
            lo = int(h.get("low_count") or h.get("low") or 0)
            if hi > 0 or med > 0:
                findings = h.get("findings") or []
                top_f = findings[0] if findings else {}
                top_hosts.append(
                    {
                        "ip": ip,
                        "hostname": h.get("hostname") or "",
                        "high": hi,
                        "medium": med,
                        "low": lo,
                        "max_cvss": float(h.get("max_cvss") or 0.0),
                        "open_ports": (h.get("open_ports") or [])[:10],
                        "top_finding": top_f.get("name") or "",
                        "top_port": top_f.get("port") or "",
                    }
                )
        top_hosts.sort(key=lambda x: (-x["high"], -x["medium"], -x["max_cvss"], x["ip"]))
        return {
            "available": True,
            "report_id": data.get("report_id", ""),
            "task_name": data.get("task_name", "Full and fast"),
            "scan_status": data.get("scan_status", "Done"),
            "scan_date": data.get("scan_date", ""),
            "scan_start": data.get("scan_start", ""),
            "scan_end": data.get("scan_end", ""),
            "hosts_scanned": int(data.get("hosts_scanned") or len(hosts)),
            "hosts_with_high_or_med": int(data.get("hosts_with_high_or_med") or len(top_hosts)),
            "totals": {
                "critical": int(totals.get("critical") or 0),
                "high": int(totals.get("high") or 0),
                "medium": int(totals.get("medium") or 0),
                "low": int(totals.get("low") or 0),
                "overridden": int(totals.get("overridden") or 0),
            },
            "raw_totals": {
                "critical": int(raw_totals.get("critical") or 0),
                "high": int(raw_totals.get("high") or 0),
                "medium": int(raw_totals.get("medium") or 0),
                "low": int(raw_totals.get("low") or 0),
            },
            "diff_vs_prev": {
                "available": bool(diff.get("available")),
                "prev_report_date": diff.get("prev_report_date"),
                "new_count": int(diff.get("new_count") or 0),
                "resolved_count": int(diff.get("resolved_count") or 0),
                "unchanged_count": int(diff.get("unchanged_count") or 0),
                "new_findings": (diff.get("new_findings") or [])[:10],
                "resolved_findings": (diff.get("resolved_findings") or [])[:10],
            },
            "top_hosts": top_hosts[:10],
        }
    except Exception as exc:
        log(f"Warning: failed reading Greenbone snapshot {GREENBONE_SNAPSHOT_PATH}: {exc}")
        return {"available": False}




def collect_containment_and_triage_summary(window_start_ms: int) -> dict[str, Any]:
    """Read-only summary of GooseCage containment actions and PelicanCase triage bundles."""
    cage_total = 0
    cage_24h = 0
    cage_db = Path("/var/lib/honksec/goosecage/audit.db")
    if cage_db.exists():
        try:
            conn = sqlite3.connect(f"file:{cage_db}?mode=ro", uri=True, timeout=5)
            try:
                cage_total = int(conn.execute("SELECT COUNT(*) FROM goosecage_audit").fetchone()[0])
                cage_24h = int(conn.execute("SELECT COUNT(*) FROM goosecage_audit WHERE ts_ms >= ?", (window_start_ms,)).fetchone()[0])
            finally:
                conn.close()
        except Exception:
            pass
    pc_dir = Path("/var/lib/honksec/pelicancase")
    pc_bundles = len(list(pc_dir.glob("*.json"))) if pc_dir.exists() else 0
    return {
        "goosecage_actions_total": cage_total,
        "goosecage_actions_24h": cage_24h,
        "pelicancase_bundles_total": pc_bundles,
    }


def main() -> int:
    """Entry point: lock, collect 24h data, grade via Rattle, archive, and heartbeat."""
    lock_fd = os.open(LOCK_PATH, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log("Another pelicanbrief.py instance is already running; skipping.")
        os.close(lock_fd)
        return 0

    try:
        t0 = time.monotonic()
        now_dt = datetime.datetime.now(LOCAL_TZ)
        now_ms = int(now_dt.timestamp() * 1000)
        brief_date = now_dt.strftime("%Y-%m-%d")
        cutoff_ms = now_ms - WINDOW_HOURS * 3600 * 1000

        # 1. Collect 24h SQLite metrics across all HonkSec sensors
        sq = collect_24h_sqlite_metrics(cutoff_ms)

        # 2. Fetch GooseIntel summary (external dossiers + FlockWatch 24h performance summary)
        intel_summary: dict = {}
        try:
            intel_summary = http_get_json(f"{GOOSEWATCH_BASE_URL}/api/intel/summary")
        except Exception as exc:
            log(f"Warning: failed to fetch /api/intel/summary: {exc}")

        birdbrain_summary: dict = {}
        try:
            birdbrain_summary = http_get_json(f"{GOOSEWATCH_BASE_URL}/api/birdbrain/summary")
        except Exception as exc:
            log(f"Warning: failed to fetch /api/birdbrain/summary: {exc}")

        greenbone_summary = load_greenbone_summary()

        dossier_stats = intel_summary.get("dossier_stats") or {}
        top_dossiers = (intel_summary.get("top_dossiers") or [])[:12]
        fw_perf = intel_summary.get("performance_summary") or {}
        fw_details = fw_perf.get("details") or {}
        fw_res = fw_details.get("resources") or {}

        flockwatch_score = int(fw_perf.get("health_score") if fw_perf.get("health_score") is not None else 100)
        flockwatch_hung = int(fw_res.get("hung_events_24h", fw_res.get("current_hung", 0)) or 0)
        flockwatch_retry_loops = int(fw_res.get("retry_loop_events_24h", fw_res.get("current_retry_loops", 0)) or 0)
        high_risk_ext_raw = int(dossier_stats.get("high_risk", 0) or 0)
        # v1.1.0: count a high-risk external dossier toward posture only if that
        # IP is linked to an actionable/internal finding. Dossiers for scanners
        # whose probes were blocked at the WAN are perimeter context.
        actionable_ips = {
            str(f.get("src_ip") or "") for f in sq.get("high_signal_findings", [])
        }
        high_risk_ext = 0
        for d in (intel_summary.get("top_dossiers") or []):
            try:
                score = int(d.get("risk_score") or 0)
            except Exception:
                score = 0
            if score >= 70 and (
                bool(d.get("reached_lan"))
                or bool(d.get("actionable"))
                or str(d.get("ip") or "") in actionable_ips
            ):
                high_risk_ext += 1

        # Guarantee enriched v1.1.0 dossier fields are present in archived briefs
        for d in top_dossiers:
            if isinstance(d, dict):
                d.setdefault("asn", "")
                d.setdefault("country", "")
                d.setdefault("reached_lan", False)
                d.setdefault("blocked_count_24h", 0)
                d.setdefault("allowed_count_24h", 0)
                d.setdefault("target_ports", [])
                d.setdefault("tempo", "one_shot_burst")
                d.setdefault("active_days_30d", 0)
                d.setdefault("blocklist_hits", [])
                d.setdefault("verdict_text", "")

        act = sq["actionable_internal"]
        noise = sq["blocked_perimeter_noise"]
        metrics = {
            "total_events_24h": sq["total_events_24h"],
            # Grader inputs: actionable / internal high-signal findings only.
            "crit_events": act["crit"],
            "high_events": act["high"],
            "med_events": act["med"],
            "low_events": sq["low_events"],
            "info_events": sq["info_events"],
            "distinct_alerting_tools": len(act["tools"]),
            "kill_chain_crit": act["kill_chain_crit"],
            "kill_chain_high": act["kill_chain_high"],
            "canary_hits": act["canary_hits"],
            "priv_esc_hits": act["priv_esc_hits"],
            # Raw (unfiltered) totals kept for transparency.
            "raw_crit_events": sq["crit_events"],
            "raw_high_events": sq["high_events"],
            "raw_med_events": sq["med_events"],
            "raw_kill_chain_crit": sq["kill_chain_crit"],
            "raw_kill_chain_high": sq["kill_chain_high"],
            "raw_canary_hits": sq["canary_hits"],
            "raw_priv_esc_hits": sq["priv_esc_hits"],
            "blocked_perimeter_noise": noise,
            "actionable_internal": act,
            "high_signal_findings": sq["high_signal_findings"],
            "high_risk_external_ips": high_risk_ext,
            "raw_high_risk_external_ips": high_risk_ext_raw,
            "flockwatch_score": flockwatch_score,
            "flockwatch_hung": flockwatch_hung,
            "flockwatch_retry_loops": flockwatch_retry_loops,
        }

        # 3. Grade posture via Server's formally verified Rattle core
        verdict = call_rattle_grader(metrics)

        # 4. Compute day-over-day delta if a prior brief exists
        delta_info = None
        try:
            prior_list = http_get_json(f"{GOOSEWATCH_BASE_URL}/api/briefs").get("briefs") or []
            for b in prior_list:
                if b.get("brief_date") and b["brief_date"] < brief_date:
                    prev_score = int(b.get("threat_score") or 0)
                    delta_info = {
                        "previous_date": b["brief_date"],
                        "previous_grade": b.get("posture_grade", "--"),
                        "previous_score": prev_score,
                        "threat_score_delta": verdict["threat_score"] - prev_score,
                    }
                    break
        except Exception as exc:
            log(f"Warning: could not fetch prior briefs for delta: {exc}")

        concerns, actions = build_concerns_and_actions(metrics, verdict, intel_summary, fw_perf)

        fw_grade = fw_perf.get("health_grade", "A+")
        executive_verdict = (
            f"PelicanBrief ({brief_date}): Overall posture is Grade {verdict['posture_grade']} "
            f"({verdict['posture_status']}, threat score {verdict['threat_score']}/100, "
            f"primary driver: {verdict['primary_driver']}). "
            f"Analyzed {metrics['total_events_24h']} events across {len(sq['per_tool_breakdown'])} HonkSec modules "
            f"Actionable/internal high-signal: CRIT={metrics['crit_events']}, HIGH={metrics['high_events']}, "
            f"kill-chains={metrics['kill_chain_crit'] + metrics['kill_chain_high']}, "
            f"canary={metrics['canary_hits']}. "
            f"Blocked perimeter noise (excluded from score): {noise['total']} MEDIUM+ events "
            f"(CRIT={noise['crit']}, HIGH={noise['high']}). "
            f"Raw totals incl. noise: CRIT={metrics['raw_crit_events']}, HIGH={metrics['raw_high_events']}, "
            f"high-risk external IPs={high_risk_ext}. "
            f"FlockWatch 24h health: {fw_grade} ({flockwatch_score}/100)."
        )

        report_obj = {
            "brief_date": brief_date,
            "generated_ms": now_ms,
            "generated_local": format_ts_local(now_ms),
            "window_hours": WINDOW_HOURS,
            "rattle_core": "pelicanbrief-audit",
            "posture_grade": verdict["posture_grade"],
            "posture_status": verdict["posture_status"],
            "threat_score": verdict["threat_score"],
            "escalation_flag": verdict["escalation_flag"],
            "primary_driver": verdict["primary_driver"],
            "executive_verdict": executive_verdict,
            "metrics": metrics,
            "day_over_day_delta": delta_info,
            "top_concerns": concerns,
            "recommended_actions": actions,
            "per_tool_breakdown": sq["per_tool_breakdown"],
            "kill_chain_incidents": sq["kill_chain_incidents"],
            "external_dossiers": top_dossiers,
            "top_devices": sq["top_devices"],
            "flockwatch_performance": fw_perf,
            "birdbrain_summary": birdbrain_summary,
            "greenbone_summary": greenbone_summary,
            "blocked_perimeter_noise": noise,
            "actionable_internal": act,
            "high_signal_findings": sq["high_signal_findings"],
        }

        # 5. Archive brief in GooseWatch via POST /api/briefs
        brief_payload = {
            "brief_date": brief_date,
            "generated_ms": now_ms,
            "generated_local": format_ts_local(now_ms),
            "posture_grade": verdict["posture_grade"],
            "posture_status": verdict["posture_status"],
            "threat_score": verdict["threat_score"],
            "summary_text": executive_verdict,
            "report": report_obj,
        }
        http_post_json(f"{GOOSEWATCH_BASE_URL}/api/briefs", brief_payload)

        # 6. Register feed heartbeat + deduplicated daily brief event via POST /api/ingest
        risk_code = 4 if verdict["posture_status"] == "RED" else (3 if verdict["posture_status"] == "ORANGE" else (2 if verdict["posture_status"] == "AMBER" else 0))
        brief_event = {
            "event_id": f"pelicanbrief:{brief_date}",
            "ts_ms": now_ms,
            "kind": "brief",
            "source_api": "pelicanbrief",
            "source_tool": TOOL_ID,
            "event_code": f"PELICANBRIEF_{verdict['posture_status']}",
            "severity": RISK_LABELS.get(risk_code, "INFO"),
            "risk_code": risk_code,
            "risk_label": RISK_LABELS.get(risk_code, "INFO"),
            "actionable": 1 if verdict["escalation_flag"] else 0,
            "known_noise": 0,
            "flags_mask": 0,
            "flags_csv": f"posture:{verdict['posture_grade']},status:{verdict['posture_status']},driver:{verdict['primary_driver']}",
            "protocol": "report",
            "title": f"PelicanBrief {brief_date}: Grade {verdict['posture_grade']} ({verdict['posture_status']}, {verdict['threat_score']}/100)",
            "message": executive_verdict,
            "raw_json": json.dumps({"brief_date": brief_date, "verdict": verdict, "metrics": metrics}, ensure_ascii=False),
        }

        dur_ms = int((time.monotonic() - t0) * 1000)
        ingest_payload = {
            "tool_id": TOOL_ID,
            "source_tool": TOOL_ID,
            "display_name": DISPLAY_NAME,
            "version": VERSION,
            "description": DESCRIPTION,
            "status": "ONLINE",
            "metadata": {
                "rattle_core": "pelicanbrief-audit",
                "latest_brief_date": brief_date,
                "posture_grade": verdict["posture_grade"],
                "posture_status": verdict["posture_status"],
                "threat_score": verdict["threat_score"],
                "primary_driver": verdict["primary_driver"],
                "flockwatch_health_grade": fw_grade,
                "flockwatch_health_score": flockwatch_score,
                "events_analyzed_24h": metrics["total_events_24h"],
                "duration_ms": dur_ms,
                "containment_triage": collect_containment_and_triage_summary(now_ms - WINDOW_HOURS * 3600 * 1000),
            },
            "events": [brief_event],
        }
        http_post_json(f"{GOOSEWATCH_BASE_URL}/api/ingest", ingest_payload)

        log(
            f"Archived PelicanBrief {brief_date}: Grade={verdict['posture_grade']} "
            f"Status={verdict['posture_status']} Score={verdict['threat_score']}/100 "
            f"Driver={verdict['primary_driver']} FlockWatch={fw_grade}({flockwatch_score}) "
            f"events_24h={metrics['total_events_24h']} dur={dur_ms}ms"
        )
        return 0
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)


if __name__ == "__main__":
    sys.exit(main())
