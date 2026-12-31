#!/usr/bin/env python3
"""
===============================================================================
File: honeypot-web.py
Location: /opt/honksec/bin/honeypot-web.py
          (symlinked to /opt/honksec/bin/honeypot-web.py)
Project: GooseWatch - Rattle UniFi Honeypot & Security Analyzer

Purpose:
  LAN-only, zero-dependency Python web server & JSON API serving the
  cyberpunk/retrowave UniFi Honeypot & Security Analyzer UI backed by the
  SQLite + FTS5 archive at /var/lib/honksec/honeypot-audit/events.db.

Inputs:
  - SQLite WAL database: /var/lib/honksec/honeypot-audit/events.db
  - Optional env vars:
      HONEYPOT_WEB_HOST (default: 192.0.2.33)
      HONEYPOT_WEB_PORT (default: 8095)

Outputs:
  - HTTP server listening strictly on LAN IP (192.0.2.33:8095):
      GET  /                       Self-contained cyberpunk/retrowave SPA
      GET  /api/summary            KPI counts, sync status, Greenbone/CrowdSec pills
      GET  /api/feeds              Plugins: last heartbeat, health, latest run, settings, 7-day activity
      GET  /api/attention          Open HIGH/CRITICAL alerts by device, compared with its normal
      GET  /api/telemetry          Compact 24h/7d counts, busiest sources & ports, last collector poll
      GET  /api/events             FTS5 full-text search & multi-filter event query
      GET  /api/events/export      The same events as a CSV or JSON download, at most 1,000
      GET  /api/incidents          Matching events grouped into bursts per source, highest priority first
      GET  /api/event?id=          One event, explained, with its source's history and rules
      GET  /api/event/context?id=  Related events, repeats, cached facts and GooseChain links of one event
      GET  /api/scanners           Top scanning devices & top probed ports
      GET  /api/suppressions       List user-defined noise suppression rules
      POST /api/suppressions       Create suppression rule & re-score via Rattle
      DELETE /api/suppressions/:id Delete suppression rule & re-score via Rattle

Security & Safety Invariants:
  - Binds strictly to LAN IP (192.0.2.33), never WAN-exposed.
  - Zero external CDN, font, or script fetches (100% offline LAN-safe).
  - Parameterized SQL queries throughout (zero SQL injection surface).
  - Safe FTS5 query sanitization so punctuation never causes syntax errors.
  - Every risk re-classification on rule add/delete calls Server's formally
    verified Rattle binary (/usr/local/bin/honeypot-audit --classify).
===============================================================================
"""

from __future__ import annotations

import bisect
import csv
import datetime
import functools
import hmac
import io
import ipaddress
import json
from typing import Any
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import time
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from zoneinfo import ZoneInfo

# The plain-English layer lives in two files next to this one: goosewatch_explain.py asks the
# verified scorer, goosewatch_plain_english.py holds the wording. Without them the dashboard
# still works and shows the raw fields.
sys.path.append(str(Path(__file__).resolve().parent))
try:
    import goosewatch_explain
    import goosewatch_plain_english
except ImportError as _exc:
    goosewatch_explain = goosewatch_plain_english = None  # type: ignore[assignment]
    print(f"[goosewatch] plain-English explanations are off: {_exc}", file=sys.stderr, flush=True)
# goosewatch_context.py adds related events, trends and links between tools. It is optional too.
try:
    import goosewatch_context
except ImportError as _exc:
    goosewatch_context = None  # type: ignore[assignment]
    print(f"[goosewatch] related events and trends are off: {_exc}", file=sys.stderr, flush=True)

# Also optional: says whether each plugin's last run worked. Without it, the plugin cards only
# know how recent the heartbeat is.
try:
    import goosewatch_plugin_health
except ImportError as _exc:
    goosewatch_plugin_health = None  # type: ignore[assignment]
    print(f"[goosewatch] plugin health details are off: {_exc}", file=sys.stderr, flush=True)

# Checks what plugins send and reads their own explanations. The honksec_common folder is next to
# this file, or one or two folders up, as in the repository. Without it plugins work as before.
sys.path.extend(str(p) for p in list(Path(__file__).resolve().parents)[1:3] if (p / "honksec_common").is_dir())
try:
    from honksec_common import plugin_contract
except ImportError as _exc:
    plugin_contract = None  # type: ignore[assignment]
    print(f"[goosewatch] plugin payload checks and plugin explanations are off: {_exc}", file=sys.stderr, flush=True)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
BIND_HOST = os.environ.get("HONEYPOT_WEB_HOST", "192.0.2.33")
BIND_PORT = int(os.environ.get("HONEYPOT_WEB_PORT", "8095"))
DB_PATH = os.environ.get("GOOSEWATCH_DB_PATH", "/var/lib/honksec/honeypot-audit/events.db")
SERVER_HOST = "audit@192.0.2.34"
RATTLE_BIN = "/usr/local/bin/honeypot-audit"
LOCAL_TZ = datetime.datetime.now().astimezone().tzinfo
INGEST_ALLOWED_IPS = {
    ip.strip()
    for ip in os.environ.get("INGEST_ALLOWED_IPS", "127.0.0.1,::1,192.0.2.33").split(",")
    if ip.strip()
}
FEED_ONLINE_WINDOW_MS = 15 * 60 * 1000  # 15 minutes heartbeat freshness window
DAILY_FEED_ONLINE_WINDOW_MS = 26 * 3600 * 1000  # 26 hours freshness window for daily-scheduled feeds
DAILY_SCHEDULE_TOOLS = {"pelicanbrief"}
HALF_HOUR_FEED_ONLINE_WINDOW_MS = 45 * 60 * 1000  # 45 minutes freshness window for 30-min scheduled feeds
HALF_HOUR_SCHEDULE_TOOLS = {"birdbrain"}
FIFTEEN_MIN_FEED_ONLINE_WINDOW_MS = 20 * 60 * 1000  # 20 minutes freshness window for 15-min sensors
FIFTEEN_MIN_SCHEDULE_TOOLS = {"gooseeggs", "henhouse", "gooseverify", "goosesupply", "gooseedge"}
# The same windows by tool id. Every other plugin gets FEED_ONLINE_WINDOW_MS.
FEED_WINDOWS_MS = {
    **dict.fromkeys(DAILY_SCHEDULE_TOOLS, DAILY_FEED_ONLINE_WINDOW_MS),
    **dict.fromkeys(HALF_HOUR_SCHEDULE_TOOLS, HALF_HOUR_FEED_ONLINE_WINDOW_MS),
    **dict.fromkeys(FIFTEEN_MIN_SCHEDULE_TOOLS, FIFTEEN_MIN_FEED_ONLINE_WINDOW_MS),
}
TOOL_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")


def review_plugin_payload(body: Any) -> tuple[Any, Any]:
    """
    Check a payload for POST /api/ingest: (payload to store, plugin_contract.Report or None).
    A missing helper, or a fault in it, must never cost an alert: the payload is then used as sent.
    """
    if plugin_contract is None:
        return body, None
    try:
        fixed, review = plugin_contract.review_ingest(body)
    except Exception as exc:
        print(f"[goosewatch] plugin payload check failed: {type(exc).__name__}", file=sys.stderr, flush=True)
        return body, None
    if review.contract_version is not None and review.error_count:
        # Plugins rarely read the reply, so leave a trace here. Paths only, no values.
        paths = ", ".join(issue["path"] for issue in review.errors[:5])
        print(f"[goosewatch] ingest from {fixed.get('tool_id')!r}: {review.error_count} error(s), "
              f"{review.rejected} event(s) not stored ({paths})", file=sys.stderr, flush=True)
    return fixed, review


def ensure_commander_schema(conn: sqlite3.Connection) -> None:
    '''
    Idempotently migrate the GooseWatch SQLite database to support the HonkSec
    Commander plugin bus (events.source_tool column + tool_feeds table).
    Preserves all existing archived events untouched.
    '''
    cols = {row[1] for row in conn.execute("PRAGMA table_info(events)").fetchall()}
    if "source_tool" not in cols:
        conn.execute("ALTER TABLE events ADD COLUMN source_tool TEXT NOT NULL DEFAULT 'unifi'")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_events_source_tool ON events(source_tool, ts_ms DESC)")
    # Covering indexes for fast Local dashboard APIs (/api/summary, /api/feeds, /api/scanners)
    # avoiding repeated full scans of the multi-dozen-MB events table (raw_json blobs).
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_events_summary_cover "
        "ON events(source_tool, known_noise, actionable, kind, crowdsec_blocked, noise_reason)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_events_feeds_cover "
        "ON events(source_tool, ts_ms DESC, actionable, known_noise)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_events_vlan_net "
        "ON events(src_vlan, src_network)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_events_port_scan "
        "ON events(known_noise, ts_ms DESC, dst_port, src_mac, src_ip)"
    )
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
    conn.execute(
        '''
        CREATE TABLE IF NOT EXISTS flockwatch_samples (
            id                INTEGER PRIMARY KEY AUTOINCREMENT,
            ts_ms             INTEGER NOT NULL,
            health_score      INTEGER NOT NULL DEFAULT 100,
            health_grade      TEXT NOT NULL DEFAULT 'A+',
            local_load_1m        REAL NOT NULL DEFAULT 0.0,
            local_load_5m        REAL NOT NULL DEFAULT 0.0,
            local_load_15m       REAL NOT NULL DEFAULT 0.0,
            local_mem_used_mb    INTEGER NOT NULL DEFAULT 0,
            local_mem_avail_mb   INTEGER NOT NULL DEFAULT 0,
            local_mem_total_mb   INTEGER NOT NULL DEFAULT 0,
            local_temp_c         REAL NOT NULL DEFAULT 0.0,
            local_disk_pct       REAL NOT NULL DEFAULT 0.0,
            local_disk_free_gb   REAL NOT NULL DEFAULT 0.0,
            db_size_mb        REAL NOT NULL DEFAULT 0.0,
            wal_size_mb       REAL NOT NULL DEFAULT 0.0,
            gw_rss_mb         REAL NOT NULL DEFAULT 0.0,
            gw_cpu_pct        REAL NOT NULL DEFAULT 0.0,
            gw_restarts_1h    INTEGER NOT NULL DEFAULT 0,
            hung_count        INTEGER NOT NULL DEFAULT 0,
            retry_loop_count  INTEGER NOT NULL DEFAULT 0,
            stale_count       INTEGER NOT NULL DEFAULT 0,
            resources_json    TEXT NOT NULL DEFAULT '[]'
        )
        '''
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_fw_samples_ts ON flockwatch_samples(ts_ms DESC)")
    conn.execute(
        '''
        CREATE TABLE IF NOT EXISTS flockwatch_heals (
            id                INTEGER PRIMARY KEY AUTOINCREMENT,
            ts_ms             INTEGER NOT NULL,
            resource          TEXT NOT NULL,
            action            TEXT NOT NULL,
            outcome           TEXT NOT NULL DEFAULT 'ok',
            detail            TEXT NOT NULL DEFAULT ''
        )
        '''
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_fw_heals_ts ON flockwatch_heals(ts_ms DESC)")
    conn.execute(
        '''
        CREATE TABLE IF NOT EXISTS intel_dossiers (
            ip                      TEXT PRIMARY KEY,
            first_seen_ms           INTEGER NOT NULL,
            last_enriched_ms        INTEGER NOT NULL,
            category                TEXT NOT NULL DEFAULT 'external_unknown',
            severity                TEXT NOT NULL DEFAULT 'INFO',
            risk_score              INTEGER NOT NULL DEFAULT 0,
            actionable              INTEGER NOT NULL DEFAULT 0,
            attribution_note        TEXT NOT NULL DEFAULT '',
            asn                     TEXT NOT NULL DEFAULT '',
            org                     TEXT NOT NULL DEFAULT '',
            country                 TEXT NOT NULL DEFAULT '',
            network_cidr            TEXT NOT NULL DEFAULT '',
            ptr_host                TEXT NOT NULL DEFAULT '',
            is_tor                  INTEGER NOT NULL DEFAULT 0,
            crowdsec_banned         INTEGER NOT NULL DEFAULT 0,
            shodan_vuln_count       INTEGER NOT NULL DEFAULT 0,
            shodan_open_ports       INTEGER NOT NULL DEFAULT 0,
            is_scanner_tag          INTEGER NOT NULL DEFAULT 0,
            is_cloud_vps            INTEGER NOT NULL DEFAULT 0,
            is_bulletproof_or_proxy INTEGER NOT NULL DEFAULT 0,
            event_count_24h         INTEGER NOT NULL DEFAULT 0,
            max_event_sev           INTEGER NOT NULL DEFAULT 0,
            in_kill_chain           INTEGER NOT NULL DEFAULT 0,
            shodan_tags_json        TEXT NOT NULL DEFAULT '[]',
            shodan_ports_json       TEXT NOT NULL DEFAULT '[]',
            shodan_vulns_json       TEXT NOT NULL DEFAULT '[]',
            raw_intel_json          TEXT NOT NULL DEFAULT '{}'
        )
        '''
    )
    # Idempotently migrate events table with src_device column (container/share/identity)
    ev_cols = {row[1] for row in conn.execute("PRAGMA table_info(events)").fetchall()}
    if "src_device" not in ev_cols:
        conn.execute("ALTER TABLE events ADD COLUMN src_device TEXT DEFAULT ''")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_src_device ON events(src_device)")

    # Idempotently migrate intel_dossiers with v1.1.0 local attack profile,
    # passive blocklist, Shodan CPE/hostname, and plain-English verdict columns.
    intel_cols = {row[1] for row in conn.execute("PRAGMA table_info(intel_dossiers)").fetchall()}
    intel_migrations = [
        ("blocked_count_24h", "INTEGER NOT NULL DEFAULT 0"),
        ("allowed_count_24h", "INTEGER NOT NULL DEFAULT 0"),
        ("reached_lan", "INTEGER NOT NULL DEFAULT 0"),
        ("target_ports_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("sensors_seen_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("tempo", "TEXT NOT NULL DEFAULT 'one_shot_burst'"),
        ("first_seen_ever_ms", "INTEGER NOT NULL DEFAULT 0"),
        ("last_seen_ms", "INTEGER NOT NULL DEFAULT 0"),
        ("active_days_30d", "INTEGER NOT NULL DEFAULT 0"),
        ("total_events_30d", "INTEGER NOT NULL DEFAULT 0"),
        ("subnet_24_peers_24h", "INTEGER NOT NULL DEFAULT 0"),
        ("asn_peers_24h", "INTEGER NOT NULL DEFAULT 0"),
        ("blocklist_hits_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("blocklist_count", "INTEGER NOT NULL DEFAULT 0"),
        ("shodan_hostnames_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("shodan_cpes_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("verdict_text", "TEXT NOT NULL DEFAULT ''"),
    ]
    for col_name, col_def in intel_migrations:
        if col_name not in intel_cols:
            conn.execute(f"ALTER TABLE intel_dossiers ADD COLUMN {col_name} {col_def}")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_intel_dossiers_risk ON intel_dossiers(risk_score DESC, last_enriched_ms DESC)")
    conn.execute(
        '''
        CREATE TABLE IF NOT EXISTS intel_perf_summaries (
            id               INTEGER PRIMARY KEY AUTOINCREMENT,
            ts_ms            INTEGER NOT NULL,
            window_hours     INTEGER NOT NULL DEFAULT 24,
            health_score     INTEGER NOT NULL DEFAULT 100,
            health_grade     TEXT NOT NULL DEFAULT 'A+',
            status           TEXT NOT NULL DEFAULT 'HEALTHY',
            summary_text     TEXT NOT NULL DEFAULT '',
            summary_json     TEXT NOT NULL DEFAULT '{}'
        )
        '''
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_intel_perf_ts ON intel_perf_summaries(ts_ms DESC)")
    conn.execute(
        '''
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
        '''
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_bb_profiles_score ON birdbrain_profiles(live_deviation_score DESC, updated_ms DESC)")
    conn.execute(
        '''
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
        '''
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_bb_drift_status ON birdbrain_drift_candidates(status, last_seen_ms DESC)")

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS pelican_briefs (
            brief_date       TEXT PRIMARY KEY,
            generated_ms     INTEGER NOT NULL,
            generated_local  TEXT NOT NULL DEFAULT '',
            posture_grade    TEXT NOT NULL DEFAULT 'A+',
            posture_status   TEXT NOT NULL DEFAULT 'GREEN',
            threat_score     INTEGER NOT NULL DEFAULT 0,
            summary_text     TEXT NOT NULL DEFAULT '',
            report_json      TEXT NOT NULL DEFAULT '{}'
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_pelican_briefs_date ON pelican_briefs(brief_date DESC)")
    conn.commit()

LATERAL_PORTS = {21, 22, 23, 135, 139, 445, 1433, 2375, 3306, 3389, 5432, 5900, 6379, 8080, 8443}
PORT_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 123: "NTP", 135: "MSRPC", 137: "NetBIOS-NS", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 514: "Syslog", 1433: "MSSQL",
    1883: "MQTT", 1900: "SSDP", 2375: "Docker", 3306: "MySQL", 3389: "RDP",
    5353: "mDNS", 5432: "Postgres", 5900: "VNC", 6379: "Redis", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 8883: "MQTTS",
    138: "NetBIOS-DGM", 853: "DNS over TLS", 873: "rsync", 1521: "Oracle DB", 2049: "NFS",
    2376: "Docker TLS", 5060: "SIP", 5683: "CoAP", 5985: "WinRM", 5986: "WinRM TLS",
    6443: "Kubernetes API", 8000: "HTTP-Alt", 8888: "HTTP-Alt", 9200: "Elasticsearch",
    10250: "Kubelet", 27017: "MongoDB",
}


GREENBONE_SNAPSHOT_PATH = Path(
    os.environ.get("GOOSEWATCH_GREENBONE_SNAPSHOT", "/var/lib/honksec/greenbone/latest-vulns.json")
)
_GREENBONE_CACHE: dict[str, Any] = {"mtime": -1.0, "data": None}


def read_greenbone_snapshot() -> dict[str, Any]:
    """
    Strictly read-only reader for the cached Greenbone weekly LAN vulnerability
    snapshot on disk. Uses file mtime caching so repeated API requests add near-zero
    CPU/IO overhead on the Local. Never starts or connects to Greenbone.
    """
    if not GREENBONE_SNAPSHOT_PATH.is_file():
        return {"available": False}
    try:
        mtime = GREENBONE_SNAPSHOT_PATH.stat().st_mtime
        if _GREENBONE_CACHE["data"] is not None and _GREENBONE_CACHE["mtime"] == mtime:
            return _GREENBONE_CACHE["data"]
        raw = json.loads(GREENBONE_SNAPSHOT_PATH.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            raw["available"] = True
            _GREENBONE_CACHE["mtime"] = mtime
            _GREENBONE_CACHE["data"] = raw
            return raw
    except Exception:
        pass
    return {"available": False}


def get_db() -> sqlite3.Connection:
    """Open a short-lived SQLite connection with WAL-tuned pragmas and busy timeout."""
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 15000;")
    # synchronous=NORMAL is SQLite's recommended WAL setting: crash-safe with far less SD card fsync wear.
    conn.execute("PRAGMA synchronous = NORMAL;")
    conn.execute("PRAGMA temp_store = MEMORY;")
    return conn


def incident_fold_filter(
    conn: sqlite3.Connection, join_sql: str, where_sql: str, params: list[object]
) -> tuple[str, list[object]]:
    """
    Build the SQL that folds alerts into the GooseChain incidents that list them.

    An alert is folded only under an incident that matches the same event filters, is not
    known noise, and is at least as severe, so folding never leaves an alert unrepresented.
    Returns ("", []) when there is nothing to fold.
    """
    ids_by_risk: dict[int, list[str]] = {}
    for row in conn.execute(
        f"""
        SELECT e.risk_code, e.raw_json
        FROM events e
        {join_sql}
        WHERE {where_sql} AND e.source_tool = 'goosechain' AND e.risk_code >= 2 AND e.known_noise = 0
        ORDER BY e.ts_ms DESC
        LIMIT 40
        """,
        params,
    ):
        try:
            ids = json.loads(row["raw_json"] or "{}").get("source_event_ids")
        except (ValueError, AttributeError):
            continue
        if isinstance(ids, list):
            ids_by_risk.setdefault(int(row["risk_code"]), []).extend(str(i) for i in ids)

    sql = ""
    fold_params: list[object] = []
    for risk, ids in ids_by_risk.items():
        sql += (
            " AND NOT (e.source_tool <> 'goosechain' AND e.risk_code <= ?"
            " AND e.event_id IN (SELECT value FROM json_each(?)))"
        )
        fold_params += [risk, json.dumps(ids)]
    return sql, fold_params


def sanitize_fts_query(raw: str) -> str:
    """
    Convert arbitrary user search text into a safe FTS5 MATCH query.
    Splits on whitespace, strips FTS operators/quotes, and wraps each token
    as a prefix term so IPs (192.0.2.34), MACs, and partial words work cleanly.
    """
    tokens = re.findall(r"[A-Za-z0-9._:/-]+", raw.strip())
    if not tokens:
        return ""
    cleaned = []
    for tok in tokens[:10]:
        safe = tok.replace('"', "")
        if safe:
            cleaned.append(f'"{safe}"*')
    return " AND ".join(cleaned)


# One-click filters of the event stream (GET /api/events?only=a,b). They read the columns that
# the verified scorer reads, not flags_mask: plugins store their own scorer's bits there.
EVENT_CHIP_SQL = {
    "actionable": "e.actionable = 1 AND e.known_noise = 0",
    "honeypot": "e.kind = 'honeypot'",
    "cross_vlan": "e.src_vlan > 0 AND e.dst_vlan > 0 AND e.src_vlan <> e.dst_vlan",
    "lateral_port": f"e.dst_port IN ({','.join(str(p) for p in sorted(LATERAL_PORTS))})",
    "unknown_device": "e.unknown_device = 1",
    "wan_inbound": "e.wan_inbound = 1",
    "port_sweep": "e.port_sweep = 1",
    "suppressed": "e.known_noise = 1",
}


# SQL for each kind of incident_group() key, so that opening an incident lists exactly its events.
INCIDENT_GROUP_SQL = {
    "src_mac": "e.src_mac = ? AND NOT (e.wan_inbound = 1 AND e.src_ip <> '')",
    "src_ip": "e.src_ip = ? AND (e.src_mac = '' OR e.wan_inbound = 1)",
    "src_device": "e.src_mac = '' AND e.src_ip = '' AND e.src_device = ?",
    "source_tool": "e.src_mac = '' AND e.src_ip = '' AND COALESCE(e.src_device, '') = '' AND e.source_tool = ?",
}


def event_filters(qs: dict[str, list[str]]) -> tuple[str, str, list[object]]:
    """
    Turn the event stream's query parameters into SQL.
    Returns (join_sql, where_sql, params) for a query on "events e".
    """
    def arg(name: str, default: str) -> str:
        return (qs.get(name) or [default])[0].strip()

    where = ["1=1"]
    params: list[object] = []
    cutoff = range_to_cutoff_ms(arg("range", "7d"))
    if cutoff > 0:
        where.append("e.ts_ms >= ?")
        params.append(cutoff)
    source_tool = arg("source_tool", "all").lower()
    if source_tool != "all":
        where.append("e.source_tool = ?")
        params.append(source_tool)
    kind = arg("kind", "all").lower()
    if kind != "all":
        where.append("e.kind = ?")
        params.append(kind)
    for name, column in (("risk", "e.risk_code"), ("vlan", "e.src_vlan"), ("port", "e.dst_port")):
        value = arg(name, "")
        if value.isdigit():
            where.append(f"{column} = ?")
            params.append(int(value))
    # Exact source (MAC or IP), target address, and target VLAN, set by the detail drawer.
    src = arg("src", "")
    if src:
        is_mac = src.count(":") == 5
        where.append("e.src_mac = ?" if is_mac else "e.src_ip = ?")
        params.append(src.lower() if is_mac else src)
    if arg("dst", ""):
        where.append("e.dst_ip = ?")
        params.append(arg("dst", ""))
    if arg("dst_vlan", "").isdigit():
        where.append("e.dst_vlan = ?")
        params.append(int(arg("dst_vlan", "")))
    # One incident's events: its source group and the times of its first and last event.
    column, _, value = arg("group", "").partition("=")
    if column in INCIDENT_GROUP_SQL:
        where.append(INCIDENT_GROUP_SQL[column])
        params.append(value)
    for name, op in (("since", ">="), ("until", "<=")):
        if arg(name, "").isdigit():
            where.append(f"e.ts_ms {op} ?")
            params.append(int(arg(name, "")))
    # Every selected chip must match. Unknown names are ignored.
    chips = [c for c in EVENT_CHIP_SQL if c in arg("only", "").lower().split(",")]
    where += [EVENT_CHIP_SQL[c] for c in chips]
    if arg("hide_noise", "1") == "1" and "suppressed" not in chips:
        where.append("e.known_noise = 0")
    if arg("crowdsec_only", "0") == "1":
        where.append("e.crowdsec_blocked = 1")

    join_sql = ""
    fts_q = sanitize_fts_query(arg("q", ""))
    if fts_q:
        join_sql = "JOIN events_fts f ON f.event_id = e.event_id"
        where.append("events_fts MATCH ?")
        params.append(fts_q)
    return join_sql, " AND ".join(where), params


# ---------------------------------------------------------------------------
# Sorting and export of the event stream
# ---------------------------------------------------------------------------
class SortError(ValueError):
    """The request asked for an unknown sort field or direction. Answered with HTTP 400."""


# Sort fields of GET /api/events. Only these fixed expressions reach SQL, never request text.
# Each is NULL when the event has no value, so that such events can go last.
EVENT_SORT_SQL = {
    "time": "e.ts_ms",
    "risk": "e.risk_code",
    "tool": "NULLIF(e.source_tool, '')",
    # The name the Source column shows, so that the order matches what is on screen.
    "source": "gw_sort_key(COALESCE(NULLIF(e.src_name, ''), NULLIF(e.src_hostname, ''), NULLIF(e.src_ip, '')))",
    "target": "gw_sort_key(NULLIF(e.dst_ip, ''))",
    "port": "NULLIF(e.dst_port, 0)",
}

# Sort fields of GET /api/incidents, as functions of a group from collect_incidents().
INCIDENT_SORT_KEYS = {
    "priority": lambda g: g["priority"],
    "last_seen": lambda g: g["last_ms"],
    "hits": lambda g: g["hits"],
    "ports": lambda g: len(g["ports"]),
    "targets": lambda g: len(g["targets"]),
    "duration": lambda g: g["last_ms"] - g["first_ms"],
}


@functools.lru_cache(maxsize=65536)
def sort_key(text: str | None) -> str | None:
    """
    Order text the way people read it: IP addresses by number, so 192.0.2.9 comes before
    192.0.2.10, then names without regard to case. Cached, since addresses repeat a lot.
    """
    if text is None:
        return None
    try:
        ip = ipaddress.ip_address(text)
        return f"{ip.version}{int(ip):032x}"
    except ValueError:
        return "9" + str(text).casefold()


def parse_sort(qs: dict[str, list[str]], allowed: Any, default: str) -> tuple[str, bool] | None:
    """
    Read sort= and dir= as (field, descending), or None when neither is given.
    The direction is descending unless dir=asc. Raises SortError on anything unknown.
    """
    field, direction = ((qs.get(name) or [""])[0].strip().lower() for name in ("sort", "dir"))
    if not field and not direction:
        return None
    if field and field not in allowed:
        raise SortError("unknown sort field; use one of: " + ", ".join(allowed))
    if direction not in ("", "asc", "desc"):
        raise SortError("unknown sort direction; use asc or desc")
    return field or default, direction != "asc"


def event_order(qs: dict[str, list[str]]) -> str:
    """
    Return the ORDER BY terms for the event stream. Events without a value go last in both
    directions. Equal values are ordered newest first, then by the unique event ID, so that
    no event appears on two pages or on none.
    """
    sort = parse_sort(qs, EVENT_SORT_SQL, "time")
    if sort is None:
        return "e.ts_ms DESC"
    field, descending = sort
    direction = "DESC" if descending else "ASC"
    if field == "time":
        return f"e.ts_ms {direction}, e.event_id"
    return f"{EVENT_SORT_SQL[field]} {direction} NULLS LAST, e.ts_ms DESC, e.event_id"


def select_events(
    conn: sqlite3.Connection, qs: dict[str, list[str]], limit: int, offset: int, columns: str = "e.*"
) -> tuple[int, int, list[sqlite3.Row]]:
    """
    Run the event stream's query: filters, "Fold alerts", sorting, then one page of rows.
    Returns (events that match, events folded away, rows).
    """
    order_sql = event_order(qs)
    join_sql, where_sql, params = event_filters(qs)
    conn.create_function("gw_sort_key", 1, sort_key, deterministic=True)

    def count() -> int:
        return conn.execute(f"SELECT COUNT(*) FROM events e {join_sql} WHERE {where_sql}", params).fetchone()[0]

    total, folded = count(), 0
    if (qs.get("rollup") or ["0"])[0] == "1":
        # The events of one opened incident fold exactly as they did in the incident list.
        outer = {k: v for k, v in qs.items() if k not in ("group", "since", "until")}
        fold_sql, fold_params = incident_fold_filter(conn, *event_filters(outer))
        if fold_sql:
            matched = total
            where_sql += fold_sql
            params += fold_params
            total = count()
            folded = matched - total
    rows = conn.execute(
        f"SELECT {columns} FROM events e {join_sql} WHERE {where_sql} ORDER BY {order_sql} LIMIT ? OFFSET ?",
        params + [limit, offset],
    ).fetchall()
    return total, folded, rows


EXPORT_MAX_EVENTS = 1000
# Columns of GET /api/events/export. raw_json is left out: it is large and can hold anything.
EXPORT_COLUMNS = (
    "event_id", "ts_ms", "source_tool", "kind", "risk_code", "risk_label", "actionable", "title", "message",
    "signature", "policy_name", "src_name", "src_hostname", "src_ip", "src_mac", "src_vendor", "src_vlan",
    "src_device", "dst_name", "dst_ip", "dst_vlan", "dst_port", "protocol", "wan_inbound", "flags_csv",
    "known_noise", "noise_reason", "crowdsec_blocked", "crowdsec_reason", "ingested_at",
)


def csv_cell(value: Any) -> Any:
    """
    Make one CSV value safe to open in a spreadsheet. Event text can come from an attacker, and
    a cell that starts with = + - or @ would run as a formula, so it gets a leading apostrophe.
    """
    if value is None or isinstance(value, (int, float)):
        return value
    text = str(value)
    # Spreadsheets may skip leading spaces and control characters, and accept full-width signs.
    if text[:1] in ("\t", "\r", "\n") or text.lstrip("\x00 \t\r\n\xa0")[:1] in tuple("=+-@\uff1d\uff0b\uff0d\uff20"):
        return "'" + text
    return text


def events_to_csv(events: list[dict[str, Any]]) -> str:
    """Write exported events as CSV with a header row. Every cell is quoted, so text cannot open a new one."""
    out = io.StringIO()
    writer = csv.writer(out, quoting=csv.QUOTE_ALL)
    header = list(events[0]) if events else ["event_id", "time_local", *EXPORT_COLUMNS[1:]]
    writer.writerow(header)
    writer.writerows([csv_cell(ev[name]) for name in header] for ev in events)
    return out.getvalue()


def range_to_cutoff_ms(rng: str) -> int:
    """Convert a UI time-range selector (24h, 7d, 30d, all) into an epoch-ms floor."""
    now_ms = int(time.time() * 1000)
    mapping = {
        "24h": 86400 * 1000,
        "7d": 7 * 86400 * 1000,
        "30d": 30 * 86400 * 1000,
    }
    delta = mapping.get(rng.lower())
    return (now_ms - delta) if delta else 0


def format_ts_local(ts_ms: int) -> str:
    """Format an epoch-ms timestamp in local time."""
    if not ts_ms:
        return "-"
    return datetime.datetime.fromtimestamp(ts_ms / 1000.0, tz=LOCAL_TZ).strftime("%Y-%m-%d %H:%M:%S %Z")


def ingested_local(value: Any) -> str:
    """
    Format events.ingested_at in local time, or "" when it is missing or unusable. The collector
    and /api/ingest store seconds; a value too large for that is read as milliseconds.
    """
    try:
        number = int(value or 0)
        return format_ts_local(number if number > 10**11 else number * 1000) if number > 0 else ""
    except (TypeError, ValueError, OverflowError, OSError):
        return ""


DAY_MS = 86400 * 1000
BIRDBRAIN_LEARNING_DAYS = 7
BIRDBRAIN_STALE_MS = 6 * 3600 * 1000  # same limit as birdbrain_verdict.py
ATTENTION_MAX_DEVICES = 24
# These tools rewrite one event row in place, so the archive cannot say when a signal began.
NO_HISTORY_TOOLS = {"goosechain", "flockwatch", "goosedown"}
# Except for these event codes, which those tools do store as a new row each time.
HISTORY_CODES = {"goosedown_recovered"}


def _is_external(ip: str, wan_inbound: bool) -> bool:
    """True for a source outside the LAN, which can never have a BirdBrain baseline."""
    if wan_inbound:
        return True
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _source_key(r: sqlite3.Row) -> tuple[str, str]:
    """Identify an event's source by the first identity it carries."""
    col = next(
        (c for c in ("src_ip", "src_mac", "src_device", "src_name", "src_hostname") if r[c]),
        "source_tool",
    )
    return col, r[col]


def _baseline_note(profile: dict[str, Any] | None, now_ms: int) -> tuple[bool, str]:
    """Describe a LAN device's BirdBrain state as (notable, text)."""
    if profile is None:
        return False, "BirdBrain has no baseline for this device, so its normal behavior is unknown"
    if not int(profile.get("baseline_frozen") or 0):
        day = min(max(1, int(profile.get("days_observed") or 1)), BIRDBRAIN_LEARNING_DAYS)
        return False, (
            f"BirdBrain is still learning what is normal here (day {day} of {BIRDBRAIN_LEARNING_DAYS})"
        )
    if now_ms - int(profile.get("last_evaluated_ms") or 0) > BIRDBRAIN_STALE_MS:
        return False, "BirdBrain has not checked this device recently"
    cls = str(profile.get("live_classification") or "").upper()
    score = int(profile.get("live_deviation_score") or 0)
    if cls in ("BEHAVIORAL_ANOMALY", "SEVERE_DEVIATION"):
        return True, f"Behaving differently from its learned baseline (score {score}/100)"
    if cls == "MINOR_DRIFT":
        return False, f"Slightly off its learned baseline (score {score}/100)"
    if cls == "NOMINAL":
        return False, "Its overall behavior matches its learned baseline"
    return False, "BirdBrain has no current verdict for this device"


def _agreement_note(chain_json: str | None, tools: set[str]) -> str:
    """Say which tools back each other up, preferring GooseChain's own correlation."""
    try:
        chain = json.loads(chain_json or "{}")
        verdict = chain.get("verdict") or {}
        chain_tools = sorted({str(t) for t in chain.get("tools") or []} - {"goosechain"})
        phases = int(verdict.get("phase_count") or 0)
    except (ValueError, TypeError, AttributeError):
        chain_tools, phases = [], 0
    if len(chain_tools) >= 2:
        stage = f" across {phases} attack stages" if phases >= 2 else ""
        return f"{len(chain_tools)} tools linked by GooseChain{stage}: {', '.join(chain_tools)}"
    others = sorted(tools - {"goosechain"})
    if len(others) >= 2:
        return f"Flagged separately by {len(others)} tools: {', '.join(others)}"
    return ""


def build_attention(conn: sqlite3.Connection, cutoff_ms: int, source_tool: str = "all") -> dict[str, Any]:
    """
    Group open (actionable, un-suppressed) HIGH/CRITICAL events by device and say how
    each compares with normal: BirdBrain's baseline when there is one, plus whether the
    device already had the same kind of HIGH/CRITICAL alert in the last 7 days.
    Read-only: scoring and suppression are untouched.
    """
    now_ms = int(time.time() * 1000)
    scope = "ts_ms >= ?"
    params: list[Any] = [cutoff_ms]
    if source_tool and source_tool != "all":
        scope += " AND source_tool = ?"
        params.append(source_tool)
    # The unary + keeps SQLite on idx_events_risk: HIGH/CRITICAL rows are few, while the
    # time and actionable indexes would walk most of a large archive.
    open_sql = "risk_code >= 3 AND +actionable = 1 AND +known_noise = 0 AND +ts_ms >= ?"
    if len(params) > 1:
        open_sql += " AND +source_tool = ?"
    total = conn.execute(f"SELECT COUNT(*) FROM events WHERE {scope}", params).fetchone()[0]
    counts = conn.execute(
        f"SELECT COALESCE(SUM(risk_code >= 4), 0), COALESCE(SUM(risk_code = 3), 0) FROM events WHERE {open_sql}",
        params,
    ).fetchone()
    critical, high = int(counts[0]), int(counts[1])

    # Read row by row in index order: only the per-device summaries stay in memory.
    rows = conn.execute(
        f"""
        SELECT event_id, ts_ms, source_tool, event_code, title, risk_code, src_ip, src_mac, src_name,
               src_hostname, src_network, src_device, wan_inbound, crowdsec_blocked,
               CASE WHEN source_tool = 'goosechain' THEN raw_json END AS chain_json
        FROM events WHERE {open_sql}
        ORDER BY risk_code DESC, ts_ms DESC
        """,
        params,
    )

    devices: dict[tuple[str, str], dict[str, Any]] = {}
    for r in rows:
        risk = min(4, int(r["risk_code"]))
        dev = devices.setdefault(_source_key(r), {
            "name": r["src_name"] or r["src_hostname"] or r["src_device"] or r["src_ip"] or r["src_mac"] or r["source_tool"],
            "src_ip": r["src_ip"] or "",
            "network": r["src_network"] or "",
            # src_device is not in the FTS index, so fall back to the signal code.
            "search": r["src_ip"] or r["src_mac"] or r["src_name"] or r["src_hostname"] or r["event_code"] or "",
            "risk_code": risk,
            "risk_label": "CRITICAL" if risk == 4 else "HIGH",
            "last_ms": 0,
            "external": _is_external(r["src_ip"] or "", bool(r["wan_inbound"])),
            "all_blocked": True,
            "chain_json": None,
            "signals": {},
        })
        dev["last_ms"] = max(dev["last_ms"], int(r["ts_ms"]))
        dev["all_blocked"] = dev["all_blocked"] and bool(r["crowdsec_blocked"])
        dev["chain_json"] = dev["chain_json"] or r["chain_json"]
        code = r["event_code"] or ""
        sig = dev["signals"].setdefault((r["source_tool"], code or r["title"]), {
            "event_id": r["event_id"],  # the newest event of the highest risk, for the drawer
            "source_tool": r["source_tool"],
            "event_code": code,
            "title": r["title"] or code or "Alert",
            "risk_label": "CRITICAL" if risk == 4 else "HIGH",
            "count": 0,
            "history": "",
        })
        sig["count"] += 1

    profiles: dict[str, dict[str, Any]] = {}
    for p in conn.execute(
        "SELECT host_ip, days_observed, baseline_frozen, last_evaluated_ms, live_classification, live_deviation_score "
        "FROM birdbrain_profiles"
    ):
        profiles[p["host_ip"]] = dict(p)
    oldest = conn.execute("SELECT MIN(ts_ms) FROM events").fetchone()[0] or now_ms
    archive_days = max(0, (now_ms - int(oldest)) // DAY_MS)

    # Outside addresses are mostly blocked perimeter traffic and can number in the hundreds.
    # Rank them after LAN devices of the same severity so they cannot push one off the list.
    ranked = sorted(
        devices.items(),
        key=lambda kv: (-kv[1]["risk_code"], kv[1]["external"], -kv[1]["last_ms"]),
    )[:ATTENTION_MAX_DEVICES]

    # One bounded pass for every device: which kinds of alert it had, and on which days.
    week_ago = now_ms - 7 * DAY_MS
    history: dict[tuple[Any, ...], set[int]] = {}
    for h in conn.execute(
        """
        SELECT DISTINCT src_ip, src_mac, src_device, src_name, src_hostname, source_tool, event_code,
               (? - ts_ms) / ? AS days_ago
        FROM events WHERE risk_code >= 3 AND +ts_ms > ?
        """,
        (now_ms, DAY_MS, week_ago),
    ):
        history.setdefault((*_source_key(h), h["source_tool"], h["event_code"] or ""), set()).add(h["days_ago"])

    out = []
    for (col, value), dev in ranked:
        why = []
        agreement = _agreement_note(dev.pop("chain_json"), {s["source_tool"] for s in dev["signals"].values()})
        if agreement:
            why.append({"notable": True, "text": agreement})
        external = dev["external"]
        if external:
            why.append({"notable": False, "text": "Outside address, so there is no baseline to compare with"})
        elif col == "src_ip":
            notable, text = _baseline_note(profiles.get(value), now_ms)
            why.append({"notable": notable, "text": text})
            drift = [d[0] for d in conn.execute(
                "SELECT detail FROM birdbrain_drift_candidates WHERE host_ip = ? AND status = 'pending' "
                "AND detail != '' ORDER BY last_seen_ms DESC LIMIT 2",
                (value,),
            ).fetchall()]
            why.extend({"notable": True, "text": f"Unreviewed change: {t}"} for t in drift)

        new_titles = []
        for sig in dev["signals"].values():
            days = history.get((col, value, sig["source_tool"], sig["event_code"]))
            if not days or not sig["event_code"] or (
                    sig["source_tool"] in NO_HISTORY_TOOLS and sig["event_code"] not in HISTORY_CODES):
                continue
            if max(days) > 0:
                sig["history"] = f"seen on {len(days)} of the last 7 days"
            else:
                sig["history"] = "only in the last 24h"
                if archive_days >= 7 and not external:
                    new_titles.append(sig["title"])
        if new_titles:
            extra = f" (and {len(new_titles) - 1} more)" if len(new_titles) > 1 else ""
            why.append({"notable": True, "text": f"New for this device: {new_titles[0]}{extra}"})
        if dev.pop("all_blocked"):
            why.append({"notable": False, "text": "CrowdSec already blocks this source"})
        dev["why"] = why
        dev["signals"] = list(dev["signals"].values())
        out.append(dev)
    # Within one severity, corroborated or out-of-character sources come first, then LAN before outside.
    out.sort(key=lambda d: (-d["risk_code"], not any(w["notable"] for w in d["why"]), d["external"], -d["last_ms"]))
    return {
        "now_ms": now_ms,
        "critical": critical,
        "high": high,
        "other_events": max(0, int(total) - critical - high),
        "device_count": len(devices),
        "devices": out,
    }


def event_source_key(ev: Any) -> tuple[str, str]:
    """
    Return (column, value) naming an event's source: its MAC, else its IP, else ("", "").
    Internet sources go by IP, because a MAC seen on that side belongs to network gear.
    """
    if ev["src_mac"] and not (ev["wan_inbound"] and ev["src_ip"]):
        return "src_mac", ev["src_mac"]
    return ("src_ip", ev["src_ip"]) if ev["src_ip"] else ("", "")


def source_activity(conn: sqlite3.Connection, events: list[dict[str, Any]]) -> dict[str, tuple[int, int]]:
    """
    For each event, count its source's events and distinct ports in the 24 hours up to it.
    Returns {event_id: (events, distinct ports)}.

    Overlapping 24-hour windows are merged, and each merged window is read once from the
    covering idx_events_port_scan index, so a page costs a few range scans, not one per row.
    """
    windows: list[tuple[int, int, list[dict[str, Any]]]] = []  # (start, end, events), newest first
    for ev in sorted(events, key=lambda e: -int(e["ts_ms"])):
        ts = int(ev["ts_ms"])
        if windows and ts >= windows[-1][0]:
            windows[-1] = (ts - DAY_MS, windows[-1][1], windows[-1][2] + [ev])
        else:
            windows.append((ts - DAY_MS, ts, [ev]))

    out: dict[str, tuple[int, int]] = {}
    for start, end, members in windows:
        keys = sorted({event_source_key(ev)[1] for ev in members} - {""})
        history: dict[str, list[tuple[int, int]]] = {key: [] for key in keys}
        for ts, port, mac, ip in conn.execute(
            """
            SELECT ts_ms, dst_port, src_mac, src_ip FROM events
            WHERE known_noise IN (0, 1) AND ts_ms > ? AND ts_ms <= ?
              AND (src_mac IN (SELECT value FROM json_each(?)) OR src_ip IN (SELECT value FROM json_each(?)))
            ORDER BY ts_ms
            """,
            (start, end, json.dumps(keys), json.dumps(keys)),
        ):
            for key in {mac, ip}:
                if key in history:
                    history[key].append((ts, port))
        for ev in members:
            seen = history.get(event_source_key(ev)[1], [])
            ts = int(ev["ts_ms"])
            recent = seen[bisect.bisect_right(seen, (ts - DAY_MS, 1 << 32)):bisect.bisect_right(seen, (ts, 1 << 32))]
            out[ev["event_id"]] = (len(recent), len({port for _, port in recent if port}))
    return out


def explain_rows(conn: sqlite3.Connection, events: list[dict[str, Any]]) -> str:
    """
    Add ev["explain"] (text for the page, or None) to each event with one scorer call.
    Only GooseWatch's own ("unifi") events are explained: in plugin events, flags_mask
    holds the bits of that plugin's scorer. Returns the engine that answered, or "".
    """
    for ev in events:
        ev["explain"] = None
    native = [ev for ev in events if ev["source_tool"] == "unifi"]
    if goosewatch_explain is None or not native:
        return ""
    activity = source_activity(conn, native)
    batch = goosewatch_explain.explain_events([
        {
            "event_id": ev["event_id"],
            "kind": ev["kind"],
            "src_vlan": int(ev["src_vlan"] or 0),
            "dst_vlan": int(ev["dst_vlan"] or 0),
            "dst_port": int(ev["dst_port"] or 0),
            "flags_mask": int(ev["flags_mask"] or 0),
            "risk_code": int(ev["risk_code"] or 0),
            "repeat_count_24h": activity[ev["event_id"]][0],
            "distinct_ports_24h": activity[ev["event_id"]][1],
        }
        for ev in native
    ])
    for ev, result in zip(native, batch.results):
        if result is not None:
            ev["explain"] = goosewatch_plain_english.describe(ev, result, PORT_NAMES)
    return batch.engine


def source_context(conn: sqlite3.Connection, ev: dict[str, Any]) -> dict[str, Any] | None:
    """Summarize what the archive knows about an event's source, or None if it has no address."""
    column, value = event_source_key(ev)
    if not value:
        return None
    now_ms = int(time.time() * 1000)
    ports = conn.execute(
        f"""
        SELECT dst_port, COUNT(*) AS hits, MIN(ts_ms) AS first_ms, MAX(ts_ms) AS last_ms,
               SUM(ts_ms > ?) AS hits_24h, SUM(ts_ms > ?) AS hits_7d
        FROM events WHERE {column} = ? GROUP BY dst_port ORDER BY hits DESC, dst_port
        """,
        (now_ms - DAY_MS, now_ms - 7 * DAY_MS, value),
    ).fetchall()
    rules = []
    for row in conn.execute("SELECT * FROM suppression_rules ORDER BY id"):
        rule = dict(row)
        matches = rule_matches_event(rule, ev)
        same_source = (rule["src_mac"] or "").lower() == ev["src_mac"] != "" or rule["src_ip"] == ev["src_ip"] != ""
        if matches or same_source:
            rules.append({**rule, "matches_event": matches})
    return {
        "key": value,
        "first_seen_ms": min((r["first_ms"] for r in ports), default=0),
        "last_seen_ms": max((r["last_ms"] for r in ports), default=0),
        "hits_24h": sum(r["hits_24h"] for r in ports),
        "hits_7d": sum(r["hits_7d"] for r in ports),
        "hits_total": sum(r["hits"] for r in ports),
        "top_ports": [
            {"dst_port": r["dst_port"], "service": PORT_NAMES.get(r["dst_port"], ""), "hits": r["hits"]}
            for r in ports if r["dst_port"]
        ][:5],
        "rules": rules,
    }


INCIDENT_GAP_MS = 30 * 60 * 1000  # a source quiet for longer than this starts a new incident
INCIDENT_MAX_EVENTS = 50000       # newest matching events read per request; the reply says when it stops here


def incident_group(ev: Any) -> tuple[str, str]:
    """Return the (column, value) an event is grouped by: its address, else its container or tool."""
    column, value = event_source_key(ev)
    if value:
        return column, value
    return ("src_device", ev["src_device"]) if ev["src_device"] else ("source_tool", ev["source_tool"])


def collect_incidents(rows: Any) -> list[dict[str, Any]]:
    """
    Group events, given newest first, into bursts: same source, with no gap over
    INCIDENT_GAP_MS. Rows are read one by one, so only the groups stay in memory.
    """
    groups: list[dict[str, Any]] = []
    current: dict[tuple[str, str], dict[str, Any]] = {}
    for r in rows:
        ts, risk = int(r["ts_ms"]), int(r["risk_code"])
        key = incident_group(r)
        g = current.get(key)
        if g is None or g["first_ms"] - ts > INCIDENT_GAP_MS:
            g = current[key] = {
                "group": "=".join(key), "first_ms": ts, "last_ms": ts, "hits": 0, "max_risk": -1, "flags": 0,
                "title": "", "name": "", "src_ip": "", "src_vlan": 0, "wan": False,
                "ports": set(), "targets": set(), "tools": set(),
            }
            groups.append(g)
        g["first_ms"] = ts
        g["hits"] += 1
        g["tools"].add(r["source_tool"])
        if risk > g["max_risk"]:
            g["max_risk"], g["title"] = risk, r["title"] or ""
        # Plugins store their own scorer's bits in flags_mask, so only GooseWatch's own events count.
        if r["source_tool"] == "unifi":
            g["flags"] |= int(r["flags_mask"])
        g["wan"] = g["wan"] or bool(r["wan_inbound"])
        g["name"] = g["name"] or r["src_name"] or r["src_hostname"] or r["src_device"] or ""
        g["src_ip"] = g["src_ip"] or r["src_ip"]
        g["src_vlan"] = g["src_vlan"] or int(r["src_vlan"] or 0)
        if r["dst_port"]:
            g["ports"].add(int(r["dst_port"]))
        if r["dst_ip"]:
            g["targets"].add(r["dst_ip"])
    return groups


def rate_incidents(groups: list[dict[str, Any]]) -> str:
    """
    Add priority, pattern, and needs_attention to each group with one scorer call.
    Without the scorer files, a group keeps its highest event risk and no pattern.
    Returns the engine that answered, or "".
    """
    for g in groups:
        g.update(priority=g["max_risk"], pattern="", needs_attention=g["max_risk"] >= 3)
    if goosewatch_explain is None or not groups:
        return ""
    batch = goosewatch_explain.rollup_groups([
        {
            "group_id": str(i),
            "hit_count": g["hits"],
            "distinct_ports": len(g["ports"]),
            "distinct_targets": len(g["targets"]),
            "max_risk_code": g["max_risk"],
            "any_cross_vlan": int(bool(g["flags"] & 2)),
            "any_lateral_port": int(bool(g["flags"] & 4)),
            "any_unknown_device": int(bool(g["flags"] & 16)),
            "span_minutes": (g["last_ms"] - g["first_ms"]) // 60000,
            "any_wan_inbound": int(bool(g["flags"] & 8)),
        }
        for i, g in enumerate(groups)
    ])
    for g, result in zip(groups, batch.results):
        if result is not None:
            g.update(priority=result["incident_priority"], pattern=result["pattern"],
                     needs_attention=bool(result["needs_attention"]))
    return batch.engine


def build_incidents(conn: sqlite3.Connection, qs: dict[str, list[str]], limit: int, offset: int) -> dict[str, Any]:
    """
    Group the events that match the event stream's filters. Highest priority first, then newest,
    unless the request has sort= and dir=.
    """
    sort = parse_sort(qs, INCIDENT_SORT_KEYS, "priority")
    join_sql, where_sql, params = event_filters(qs)
    if (qs.get("rollup") or ["0"])[0] == "1":
        fold_sql, fold_params = incident_fold_filter(conn, join_sql, where_sql, params)
        where_sql += fold_sql
        params += fold_params
    groups = collect_incidents(conn.execute(
        f"""
        SELECT e.ts_ms, e.source_tool, e.title, e.src_mac, e.src_ip, e.src_name, e.src_hostname, e.src_device,
               e.src_vlan, e.wan_inbound, e.dst_ip, e.dst_port, e.risk_code, e.flags_mask
        FROM events e {join_sql} WHERE {where_sql}
        ORDER BY e.ts_ms DESC LIMIT ?
        """,
        params + [INCIDENT_MAX_EVENTS],
    ))
    covered = sum(g["hits"] for g in groups)
    matching = covered
    if covered >= INCIDENT_MAX_EVENTS:
        matching = conn.execute(f"SELECT COUNT(*) FROM events e {join_sql} WHERE {where_sql}", params).fetchone()[0]
    engine = rate_incidents(groups)
    groups.sort(key=lambda g: (-g["priority"], -g["last_ms"], g["group"]))
    if sort is not None:
        # Python's sort keeps the order of equal groups, so the order above breaks ties.
        field, descending = sort
        groups.sort(key=INCIDENT_SORT_KEYS[field], reverse=descending)

    labels = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
    incidents = []
    for g in groups[offset:offset + limit]:
        ports = sorted(g["ports"])
        pattern_label, pattern_text = (
            goosewatch_plain_english.PATTERN_TEXT[g["pattern"]] if g["pattern"] else ("", ""))
        incidents.append({
            "group": g["group"],
            "source": g["name"] or g["src_ip"] or g["group"].partition("=")[2],
            "src_ip": g["src_ip"],
            "src_vlan": g["src_vlan"],
            "wan_inbound": g["wan"],
            "first_ms": g["first_ms"],
            "last_ms": g["last_ms"],
            "last_local": format_ts_local(g["last_ms"]),
            "hits": g["hits"],
            "distinct_ports": len(ports),
            "ports": [{"dst_port": p, "service": PORT_NAMES.get(p, "")} for p in ports[:3]],
            "port_min": ports[0] if ports else 0,
            "port_max": ports[-1] if ports else 0,
            "distinct_targets": len(g["targets"]),
            "target": next(iter(g["targets"])) if len(g["targets"]) == 1 else "",
            "tools": sorted(g["tools"]),
            "title": g["title"],
            "max_risk": g["max_risk"],
            "max_risk_label": labels[g["max_risk"]],
            "priority": g["priority"],
            "priority_label": labels[g["priority"]],
            "pattern": g["pattern"],
            "pattern_label": pattern_label,
            "pattern_text": pattern_text,
            "needs_attention": g["needs_attention"],
        })
    if (qs.get("trend") or ["0"])[0] == "1":
        # Every event of the source counts, not only those that match the filters.
        add_trends(conn, incidents, [(None, tuple(i["group"].split("=", 1))) for i in incidents])
    return {
        "total": len(groups),
        "needs_attention": sum(g["needs_attention"] for g in groups),
        "events_covered": covered,
        "events_matching": matching,
        "oldest_ms": min((g["first_ms"] for g in groups), default=0),
        "gap_minutes": INCIDENT_GAP_MS // 60000,
        "engine": engine,
        "incidents": incidents,
    }


def host_exposure(ip: str, gb_host: dict[str, Any]) -> dict[str, Any] | None:
    """Exposure tier of a scanned LAN host from greenbone_exposure.py, or None if it is not installed."""
    HoneypotWebHandler._ensure_bin_on_syspath(None)  # type: ignore[arg-type]
    try:
        import greenbone_exposure
    except ImportError:
        return None
    return greenbone_exposure.get_host_exposure(ip, gb_host)


def context_rules() -> Any:
    """This file's grouping rules, in the form that goosewatch_context.py takes them."""
    return goosewatch_context.Rules(
        source_key=event_source_key, group_key=incident_group, group_sql=INCIDENT_GROUP_SQL,
        gap_ms=INCIDENT_GAP_MS, in_place_tools=frozenset(NO_HISTORY_TOOLS), history_codes=frozenset(HISTORY_CODES),
        format_ts=format_ts_local,
        explain=goosewatch_explain, greenbone=read_greenbone_snapshot, host_exposure=host_exposure)


def add_trends(conn: sqlite3.Connection, rows: list[dict[str, Any]], items: list[Any]) -> None:
    """
    Add row["trend"] to a page of rows in one batch: 7 daily counts, their total and the
    direction. It stays None for rows without a source, or without goosewatch_context.py.
    """
    found: list[Any] = [None] * len(rows)
    if goosewatch_context is not None:
        try:
            found = goosewatch_context.activity(conn, items, context_rules(), int(time.time() * 1000), recent_only=True)
        except sqlite3.Error as exc:  # the list matters more than its trend column
            print(f"[goosewatch] trends skipped: {exc}", file=sys.stderr, flush=True)
    for row, tally in zip(rows, found):
        row["trend"] = tally and {
            "days": tally["days"], "hits_7d": sum(tally["days"]),
            "direction": tally["trend"], "in_place": tally["in_place"]}


_ENGINE_CACHE: dict[str, Any] = {"checked": 0.0, "status": None}


def explain_engine_status() -> dict[str, Any]:
    """Say which engine explains events. Checked at most once a minute, since it runs the scorer."""
    if goosewatch_explain is None:
        return {"engine": "off", "verified": False, "detail": "goosewatch_explain.py is not installed next to the web server"}
    if _ENGINE_CACHE["status"] is None or time.monotonic() - _ENGINE_CACHE["checked"] > 60:
        _ENGINE_CACHE["status"] = goosewatch_explain.engine_status()
        _ENGINE_CACHE["checked"] = time.monotonic()
    return _ENGINE_CACHE["status"]


TELEMETRY_BUCKET_MS = 6 * 3600 * 1000
TELEMETRY_BUCKETS = 28  # 28 x 6 hours = 7 days; the newest 4 are the last 24 hours


def feed_activity(conn: sqlite3.Connection, now_ms: int) -> dict[str, list[int]]:
    """Events per tool in each 6-hour step of the last 7 days, oldest first. One query on a covering index."""
    activity: dict[str, list[int]] = {}
    for tool, age, hits in conn.execute(
        """
        SELECT source_tool, MAX(0, ? - ts_ms) / ? AS age, COUNT(*)
        FROM events WHERE +ts_ms > ? GROUP BY source_tool, age
        """,
        (now_ms, TELEMETRY_BUCKET_MS, now_ms - TELEMETRY_BUCKETS * TELEMETRY_BUCKET_MS),
    ):
        steps = activity.setdefault(tool, [0] * TELEMETRY_BUCKETS)
        steps[TELEMETRY_BUCKETS - 1 - int(age)] = int(hits)
    return activity


def build_telemetry(conn: sqlite3.Connection, source_tool: str = "all") -> dict[str, Any]:
    """
    Numbers for the strip above the event stream: total and actionable events for 24h and
    7d, a 7-day trend, the 3 busiest un-suppressed sources and ports of the last 24h, and
    the age of the last collector poll. Without a tool filter, the counts are read from
    covering indexes only (never the large raw_json rows).
    """
    now_ms = int(time.time() * 1000)
    tool_sql = ""
    tool_params: list[Any] = []
    if source_tool and source_tool != "all":
        tool_sql = " AND source_tool = ?"
        tool_params = [source_tool]

    # Without a tool, the unary + keeps SQLite off the plain time index, which would read
    # every row of the week; the covering index already holds all four columns.
    totals = [0] * TELEMETRY_BUCKETS
    actionable = [0] * TELEMETRY_BUCKETS
    for age, total, act in conn.execute(
        f"""
        SELECT MAX(0, ? - ts_ms) / ? AS age, COUNT(*), SUM(actionable = 1 AND known_noise = 0)
        FROM events WHERE {'+' if not tool_sql else ''}ts_ms > ?{tool_sql}
        GROUP BY age
        """,
        [now_ms, TELEMETRY_BUCKET_MS, now_ms - TELEMETRY_BUCKETS * TELEMETRY_BUCKET_MS] + tool_params,
    ):
        slot = TELEMETRY_BUCKETS - 1 - int(age)  # oldest first
        totals[slot] = int(total)
        actionable[slot] = int(act or 0)

    recent = f"known_noise = 0 AND ts_ms > ?{tool_sql}"
    recent_params = [now_ms - DAY_MS] + tool_params
    sources = []
    for r in conn.execute(
        f"""
        SELECT COALESCE(NULLIF(src_mac, ''), src_ip) AS src_key, MAX(src_ip) AS src_ip, COUNT(*) AS hits
        FROM events WHERE {recent} AND COALESCE(NULLIF(src_mac, ''), src_ip, '') <> ''
        GROUP BY src_key ORDER BY hits DESC, src_key LIMIT 3
        """,
        recent_params,
    ).fetchall():
        name = conn.execute(
            "SELECT COALESCE(NULLIF(src_name, ''), src_hostname) FROM events "
            f"WHERE {'src_ip' if r['src_key'] == r['src_ip'] else 'src_mac'} = ? LIMIT 1",
            (r["src_key"],),
        ).fetchone()
        sources.append({
            "label": (name[0] if name else "") or r["src_ip"] or r["src_key"],
            "search": r["src_ip"] or r["src_key"],
            "hits": int(r["hits"]),
        })
    ports = [
        {"dst_port": int(r[0]), "service": PORT_NAMES.get(int(r[0]), ""),
         "is_lateral": int(r[0]) in LATERAL_PORTS, "hits": int(r[1])}
        for r in conn.execute(
            f"SELECT dst_port, COUNT(*) AS hits FROM events WHERE {recent} AND dst_port > 0 "
            "GROUP BY dst_port ORDER BY hits DESC, dst_port LIMIT 3",
            recent_params,
        )
    ]
    poll = conn.execute("SELECT value FROM sync_state WHERE key = 'last_sync_epoch'").fetchone()
    last_poll_ms = int(poll[0]) * 1000 if poll and str(poll[0]).isdigit() else 0
    day = DAY_MS // TELEMETRY_BUCKET_MS
    return {
        "now_ms": now_ms,
        "total_24h": sum(totals[-day:]),
        "actionable_24h": sum(actionable[-day:]),
        "total_7d": sum(totals),
        "actionable_7d": sum(actionable),
        "bucket_hours": TELEMETRY_BUCKET_MS // 3600000,
        "actionable_trend": actionable,
        "top_sources": sources,
        "top_ports": ports,
        "last_poll_ms": last_poll_ms,
        "poll_stale": now_ms - last_poll_ms > FEED_ONLINE_WINDOW_MS,
        "engine": explain_engine_status(),
    }


def reclassify_rows_with_rattle(conn: sqlite3.Connection, rows: list[sqlite3.Row]) -> int:
    """
    Re-score a set of SQLite event rows through Server's formally verified
    Rattle binary (/usr/local/bin/honeypot-audit --classify) and update SQLite.
    """
    if not rows:
        return 0
    lines = []
    for r in rows:
        lines.append("\t".join([
            str(r["event_id"]),
            str(r["kind"]),
            str(int(r["src_vlan"] or 0)),
            str(int(r["dst_vlan"] or 0)),
            str(int(r["dst_port"] or 0)),
            "1" if r["wan_inbound"] else "0",
            "1" if r["unknown_device"] else "0",
            "1" if r["port_sweep"] else "0",
            "1" if r["ips_high_sev"] else "0",
            "1" if r["known_noise"] else "0",
        ]))
    proc = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", SERVER_HOST, f"{RATTLE_BIN} --classify"],
        input="\n".join(lines) + "\n",
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Rattle reclassify failed: {proc.stderr.strip()}")

    updated = 0
    with conn:
        for line in proc.stdout.splitlines():
            cols = line.split("\t")
            if len(cols) < 6:
                continue
            eid, rcode, rlabel, fmask, fcsv, act = cols[0], int(cols[1]), cols[2], int(cols[3]), cols[4], int(cols[5])
            conn.execute(
                """
                UPDATE events
                SET risk_code = ?, risk_label = ?, flags_mask = ?, flags_csv = ?, actionable = ?
                WHERE event_id = ?
                """,
                (rcode, rlabel, fmask, fcsv, act, eid),
            )
            updated += 1
    return updated


def try_reclassify(conn: sqlite3.Connection, rows: list[Any]) -> tuple[int, str]:
    """
    Best-effort re-score after a suppression rule change that is already saved.

    Only GooseWatch's own ("unifi") events go to honeypot-audit. Plugin events were
    scored by their plugin's own Rattle core, so they keep that score.
    Returns (events re-scored, warning text or "").
    """
    native = [r for r in rows if r["source_tool"] == "unifi"]
    try:
        return reclassify_rows_with_rattle(conn, native), ""
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError, sqlite3.Error) as exc:
        print(f"suppression re-score skipped: {exc}", file=sys.stderr, flush=True)
        return 0, "The rule change was saved, but re-scoring failed; existing risk scores were kept."


# ---------------------------------------------------------------------------
# User suppression rules
# ---------------------------------------------------------------------------
def suppression_reason(rule: dict[str, Any]) -> str:
    """Return the noise_reason tag for a rule: "rule:<id>" or "rule:<id> (<note>)", as the collector writes it."""
    return f"rule:{rule['id']}" + (f" ({rule['note']})" if rule.get("note") else "")


def rule_matches_event(rule: dict[str, Any], ev: Any) -> bool:
    """
    Check a stored event against a rule, matching policy_name the way the
    writer of that event matched it.

    The MAC, IP, kind, and port fields match the same way everywhere. For the
    policy field:
      - Plugin events (any source_tool other than "unifi") arrive through
        POST /api/ingest, which compares policy_name with the event key exactly
        and case-sensitively. Ingest is the source of truth for them.
      - GooseWatch's own collector events (source_tool "unifi") are matched by
        the collector with a case-insensitive substring on policy_name, so the
        dashboard uses that rule for them.

    This used to use the substring rule for every event, so the event detail
    view could say a rule "covers this event" when ingest had not suppressed
    that plugin event, and deleting one rule could keep a plugin event hidden
    under another rule that ingest would never have matched.
    """
    if rule.get("src_mac") and rule["src_mac"].lower() != (ev["src_mac"] or "").lower():
        return False
    if rule.get("src_ip") and rule["src_ip"] != (ev["src_ip"] or ""):
        return False
    if rule.get("kind") and rule["kind"].lower() != (ev["kind"] or "").lower():
        return False
    if rule.get("dst_port") is not None and int(rule["dst_port"]) != int(ev["dst_port"] or 0):
        return False
    if rule.get("policy_name"):
        if (ev["source_tool"] or "unifi") == "unifi":
            # Collector events: same case-insensitive substring as matches_suppression().
            if rule["policy_name"].lower() not in (ev["policy_name"] or "").lower():
                return False
        # Plugin events: same comparison as handle_ingest, exact and case-sensitive.
        elif rule["policy_name"] != (ev["policy_name"] or ""):
            return False
    return True


# ---------------------------------------------------------------------------
# Self-Contained Cyberpunk / Retrowave HTML + CSS + SVG + JS Application
# ---------------------------------------------------------------------------
# Static HonkSec icons (cyberpunk rounded-square PNGs, read-only allowlist):
# 19 component logos plus the official HonkSec master logo (honksec) and FlightSchool (flightschool).
# ---------------------------------------------------------------------------
def _resolve_static_icons_dir() -> Path:
    """Locate the normalized HonkSec PNG icon directory (env override, local static, or repo assets)."""
    env_dir = os.environ.get("GOOSEWATCH_ICONS_DIR")
    if env_dir:
        return Path(env_dir)
    here = Path(__file__).resolve().parent
    for candidate in (
        here / "static" / "icons",
        here / "goosewatch-icons",
        here.parent.parent / "assets" / "icons",
    ):
        if candidate.is_dir():
            return candidate
    return here / "static" / "icons"


STATIC_ICONS_DIR = _resolve_static_icons_dir()
ALLOWED_ICON_SLUGS: frozenset[str] = frozenset({
    "birdbrain",
    "cobrachicken",
    "flockwatch",
    "goosebeacon",
    "goosecage",
    "goosechain",
    "gooseedge",
    "gooseeggs",
    "gooseeye",
    "gooseintel",
    "goosesentinel",
    "goosesupply",
    "goosetrap",
    "gooseverify",
    "goosewatch",
    "henhouse",
    "honeypot-audit",
    "honksec",
    "honksec-master",
    "flightschool",
    "pelicanbrief",
    "pelicancase",
})

# ---------------------------------------------------------------------------
INDEX_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GooseWatch // KAIJU GRID - Rattle UniFi Security Analyzer</title>
<link rel="icon" type="image/png" href="/static/icons/honksec.png">
<link rel="apple-touch-icon" href="/static/icons/honksec.png">
<style>
  /* =========================================================================
     Cyberpunk / Retrowave Theme (Godzilla + Cyber-Goose + Cyber-Pelican)
     100% self-contained local CSS - zero external CDN or font requests.
     ========================================================================= */
  :root {
    color-scheme: dark;  /* else WebKit draws white selects under the light text */
    --bg-deep: #090514;
    --bg-panel: #120924;
    --bg-panel-2: #190d32;
    --bg-hover: #231347;
    --border-neon: rgba(157, 78, 221, 0.38);
    --border-cyan: rgba(0, 240, 255, 0.45);
    --magenta: #ff2a85;
    --cyan: #00f0ff;
    --purple: #9d4edd;
    --violet-soft: #b9a4e8;
    --kaiju-green: #39ff14;
    --amber: #ffb703;
    --high-orange: #ff6b35;
    --text-main: #f4eeff;
    --text-dim: #a996cf;
    --mono: ui-monospace, "Cascadia Code", "JetBrains Mono", "Fira Code", Menlo, Consolas, monospace;
    --sans: system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  }

  * { box-sizing: border-box; }

  body {
    margin: 0;
    min-height: 100vh;
    background-color: var(--bg-deep);
    background-image:
      radial-gradient(ellipse at 50% 0%, rgba(157, 78, 221, 0.24) 0%, transparent 58%),
      radial-gradient(ellipse at 85% 20%, rgba(255, 42, 133, 0.14) 0%, transparent 45%),
      radial-gradient(ellipse at 15% 25%, rgba(0, 240, 255, 0.12) 0%, transparent 45%),
      linear-gradient(180deg, #090514 0%, #0d061f 60%, #120829 100%);
    color: var(--text-main);
    font-family: var(--sans);
    line-height: 1.45;
    overflow-x: hidden;
  }

  /* Subtle synthwave scanline overlay */
  body::after {
    content: "";
    position: fixed;
    inset: 0;
    pointer-events: none;
    z-index: 999;
    background: repeating-linear-gradient(
      to bottom,
      rgba(255, 255, 255, 0.015) 0px,
      rgba(255, 255, 255, 0.015) 1px,
      transparent 1px,
      transparent 3px
    );
  }

  .wrap {
    max-width: 1440px;
    margin: 0 auto;
    padding: 16px 18px 48px;
  }

  /* Hero Banner with Inline Retrowave Godzilla + Cyber-Goose + Cyber-Pelican SVG */
  .hero {
    position: relative;
    border: 1px solid var(--border-cyan);
    border-radius: 14px;
    background: linear-gradient(135deg, rgba(18, 9, 36, 0.96) 0%, rgba(27, 11, 56, 0.92) 55%, rgba(18, 9, 36, 0.98) 100%);
    box-shadow: 0 0 28px rgba(0, 240, 255, 0.12), 0 0 42px rgba(255, 42, 133, 0.10);
    overflow: hidden;
    margin-bottom: 16px;
  }

  .hero-grid {
    display: grid;
    grid-template-columns: 1.25fr 1fr;
    gap: 12px;
    align-items: center;
    padding: 16px 20px;
  }

  @media (max-width: 900px) {
    .hero-grid { grid-template-columns: 1fr; }
  }

  .hero-kicker {
    font-family: var(--mono);
    font-size: 11px;
    letter-spacing: 0.2em;
    text-transform: uppercase;
    color: var(--cyan);
    text-shadow: 0 0 10px rgba(0, 240, 255, 0.65);
    margin-bottom: 4px;
  }

  .hero-title {
    margin: 0;
    font-family: var(--mono);
    font-size: clamp(22px, 3vw, 31px);
    font-weight: 800;
    letter-spacing: 0.06em;
    background: linear-gradient(90deg, var(--cyan) 0%, #f4eeff 48%, var(--magenta) 100%);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    text-shadow: 0 0 22px rgba(255, 42, 133, 0.25);
  }

  .hero-sub {
    margin: 6px 0 12px;
    color: var(--text-dim);
    font-size: 13px;
  }

  .status-pills {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }

  .pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 10px;
    border-radius: 999px;
    font-family: var(--mono);
    font-size: 11px;
    background: rgba(9, 5, 20, 0.78);
    border: 1px solid var(--border-neon);
    color: var(--text-main);
  }

  .pill.cyan { border-color: rgba(0, 240, 255, 0.55); color: var(--cyan); }
  .pill.green { border-color: rgba(57, 255, 20, 0.55); color: var(--kaiju-green); }
  .pill.magenta { border-color: rgba(255, 42, 133, 0.55); color: #ff7ab6; }
  .pill.purple { border-color: rgba(157, 78, 221, 0.65); color: #d6a4ff; }

  .hero-art {
    width: 100%;
    max-height: 158px;
    display: block;
    border-radius: 10px;
    border: 1px solid rgba(255, 42, 133, 0.35);
    background: #080312;
  }

  /* KPI Summary Cards */
  .kpi-row {
    display: grid;
    grid-template-columns: repeat(5, 1fr);
    gap: 12px;
    margin-bottom: 16px;
  }

  @media (max-width: 1000px) { .kpi-row { grid-template-columns: repeat(2, 1fr); } }

  .kpi {
    background: var(--bg-panel);
    border: 1px solid var(--border-neon);
    border-radius: 12px;
    padding: 13px 15px;
    position: relative;
    overflow: hidden;
  }

  .kpi::before {
    content: "";
    position: absolute;
    top: 0; left: 0; right: 0;
    height: 2px;
    background: linear-gradient(90deg, var(--cyan), var(--magenta));
    opacity: 0.75;
  }

  .kpi-label {
    font-family: var(--mono);
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.1em;
    color: var(--text-dim);
  }

  .kpi-val {
    font-family: var(--mono);
    font-size: 26px;
    font-weight: 800;
    margin-top: 4px;
    color: var(--text-main);
  }

  .kpi-val.crit { color: var(--magenta); text-shadow: 0 0 12px rgba(255, 42, 133, 0.5); }
  .kpi-val.cyan { color: var(--cyan); text-shadow: 0 0 10px rgba(0, 240, 255, 0.4); }
  .kpi-val.green { color: var(--kaiju-green); text-shadow: 0 0 10px rgba(57, 255, 20, 0.35); }
  .kpi-sub { font-size: 11px; color: var(--text-dim); margin-top: 2px; }

  /* Panels */
  .panel {
    background: var(--bg-panel);
    border: 1px solid var(--border-neon);
    border-radius: 12px;
    padding: 14px 16px;
    margin-bottom: 16px;
    box-shadow: 0 8px 24px rgba(0, 0, 0, 0.35);
  }

  .panel-hdr {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 10px;
    margin-bottom: 10px;
    flex-wrap: wrap;
  }

  .panel-title {
    font-family: var(--mono);
    font-size: 13px;
    font-weight: 700;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--cyan);
  }

  /* Filter Toolbar */
  .filters {
    display: grid;
    grid-template-columns: 2fr repeat(5, 1fr);
    gap: 8px;
    align-items: center;
  }

  @media (max-width: 1050px) { .filters { grid-template-columns: repeat(2, 1fr); } }

  input, select, button {
    font-family: var(--mono);
    font-size: 12px;
    border-radius: 8px;
    border: 1px solid var(--border-neon);
    background: #0b0618;
    color: var(--text-main);
    padding: 8px 10px;
    outline: none;
  }

  input:focus, select:focus {
    border-color: var(--cyan);
    box-shadow: 0 0 0 2px rgba(0, 240, 255, 0.18);
  }

  button {
    cursor: pointer;
    background: linear-gradient(135deg, rgba(157, 78, 221, 0.32), rgba(255, 42, 133, 0.28));
    border-color: rgba(255, 42, 133, 0.55);
    color: #fff;
    font-weight: 600;
    transition: transform 0.1s, box-shadow 0.15s;
  }

  button:hover {
    box-shadow: 0 0 14px rgba(255, 42, 133, 0.45);
    transform: translateY(-1px);
  }

  button.secondary {
    background: rgba(0, 240, 255, 0.1);
    border-color: rgba(0, 240, 255, 0.45);
    color: var(--cyan);
  }

  button.danger {
    background: rgba(255, 42, 133, 0.18);
    border-color: rgba(255, 42, 133, 0.65);
    color: #ff8bc0;
  }

  .filter-toggles {
    display: flex;
    flex-wrap: wrap;
    gap: 14px;
    margin-top: 10px;
    align-items: center;
    font-size: 12px;
    color: var(--text-dim);
  }

  .toggle-lbl {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    cursor: pointer;
    user-select: none;
  }

  .toggle-lbl input { width: auto; accent-color: var(--magenta); }

  /* Split Breakdown Grid */
  .split {
    display: grid;
    grid-template-columns: 1.35fr 1fr;
    gap: 14px;
    margin-bottom: 16px;
  }

  @media (max-width: 980px) { .split { grid-template-columns: 1fr; } }

  /* Tables */
  .tbl-wrap { overflow-x: auto; }

  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 12px;
  }

  th {
    text-align: left;
    font-family: var(--mono);
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--text-dim);
    border-bottom: 1px solid var(--border-neon);
    padding: 8px 8px;
    white-space: nowrap;
  }

  td {
    padding: 8px 8px;
    border-bottom: 1px solid rgba(157, 78, 221, 0.15);
    vertical-align: middle;
  }

  tr.clickable { cursor: pointer; transition: background 0.12s; }
  tr.clickable:hover { background: var(--bg-hover); }

  .mono { font-family: var(--mono); }
  .dim { color: var(--text-dim); font-size: 11px; }

  /* Risk & Context Badges */
  .badge {
    display: inline-block;
    padding: 2px 7px;
    border-radius: 6px;
    font-family: var(--mono);
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.05em;
    text-transform: uppercase;
    white-space: nowrap;
  }

  .b-CRITICAL, .b-CRIT { background: rgba(255, 42, 133, 0.22); color: #ff69ad; border: 1px solid var(--magenta); box-shadow: 0 0 10px rgba(255, 42, 133, 0.45); }
  .b-HIGH     { background: rgba(255, 107, 53, 0.22); color: #ff9d73; border: 1px solid var(--high-orange); }
  .b-MEDIUM, .b-MED { background: rgba(255, 183, 3, 0.18);  color: #ffd166; border: 1px solid var(--amber); }
  .b-LOW      { background: rgba(0, 240, 255, 0.14);  color: var(--cyan); border: 1px solid rgba(0, 240, 255, 0.5); }
  .b-INFO     { background: rgba(157, 78, 221, 0.14); color: var(--violet-soft); border: 1px solid rgba(157, 78, 221, 0.35); }
  .b-CS       { background: rgba(57, 255, 20, 0.16);  color: var(--kaiju-green); border: 1px solid var(--kaiju-green); box-shadow: 0 0 8px rgba(57, 255, 20, 0.3); }
  .b-GB       { background: rgba(157, 78, 221, 0.22); color: #e0b3ff; border: 1px solid var(--purple); }
  .b-KIND     { background: rgba(255, 255, 255, 0.06); color: #e5dcff; border: 1px solid rgba(255, 255, 255, 0.18); }

  /* Event stream: serious un-suppressed alerts stand out, routine rows recede */
  tr.ev-alert-4 td { background: rgba(255, 42, 133, 0.11); }
  tr.ev-alert-3 td { background: rgba(255, 107, 53, 0.08); }
  tr.ev-alert-4 td:first-child { box-shadow: inset 4px 0 0 var(--magenta); }
  tr.ev-alert-3 td:first-child { box-shadow: inset 4px 0 0 var(--high-orange); }
  tr.ev-quiet td { opacity: 0.85; }  /* lower than this and dim text drops under 4.5:1 */
  tr.ev-quiet:hover td { opacity: 1; }

  /* Telemetry strip, one-click filters, and row density of the event stream */
  .tel-strip {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px 18px;
    padding: 7px 12px;
    margin-bottom: 10px;
    border: 1px solid var(--border-cyan);
    border-radius: 10px;
    background: var(--bg-panel-2);
    font-size: 12px;
  }
  .tel-item { display: inline-flex; align-items: center; gap: 6px; flex-wrap: wrap; min-width: 0; }
  .tel-item b { font-family: var(--mono); font-size: 14px; color: #ff7ab6; }
  .tel-poll { margin-left: auto; }
  .tel-poll.stale { color: #ffd166; }
  .chip-row { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin-bottom: 10px; }
  .chip {
    padding: 3px 10px;
    border-radius: 999px;
    font-size: 11px;
    background: rgba(157, 78, 221, 0.12);
    border-color: var(--border-neon);
    color: var(--text-main);
    max-width: 240px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .chip[aria-pressed="true"] { background: rgba(0, 240, 255, 0.2); border-color: var(--cyan); color: var(--cyan); }
  .chip-gap { flex: 1; }
  .chip-row[hidden], .stream-menu[hidden] { display: none; }
  .stream-menu { border: 1px solid var(--border-neon); border-radius: 8px; padding: 10px 12px; margin-bottom: 10px; font-size: 12px; }
  .stream-menu form { display: flex; flex-wrap: wrap; gap: 6px; }
  .stream-menu .chip { max-width: none; }
  .menu-row { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; padding: 4px 0; }
  .menu-name { flex: 1 1 180px; min-width: 0; overflow-wrap: anywhere; }
  #columns-panel .menu-row { max-width: 380px; }
  .stream-menu .chip:disabled { opacity: 0.35; cursor: default; }
  .view-notice:empty { display: none; }
  .view-notice { color: #ffd166; font-size: 12px; margin-bottom: 10px; }
  .th-sort { background: none; border: 0; padding: 0; color: inherit; font: inherit; letter-spacing: inherit; text-transform: inherit; }
  .th-sort:hover { transform: none; box-shadow: none; color: var(--cyan); }
  .th-sort:focus-visible { outline: 1px solid var(--cyan); outline-offset: 3px; }
  .th-sort + .th-sort { margin-left: 10px; }
  .th-sort.on { color: var(--cyan); }
  .kbd-hint kbd {
    font-family: var(--mono);
    font-size: 10px;
    padding: 0 5px;
    border: 1px solid var(--border-neon);
    border-radius: 4px;
    color: var(--text-main);
  }
  @media (hover: none) { .kbd-hint { display: none; } }
  @media (max-width: 720px) { .chip { padding: 8px 12px; } .tel-poll { margin-left: 0; } }
  .view-toggle { display: inline-flex; margin-right: 6px; }
  .view-toggle .chip:first-child { border-radius: 999px 0 0 999px; }
  .view-toggle .chip:last-child { border-radius: 0 999px 999px 0; border-left: 0; }
  #events-table[hidden], #incidents-table[hidden] { display: none; }
  .inc-events > td { padding: 0 0 8px 18px; background: #0d0620; }
  .inc-events .c-source { display: none; }  /* the source is the same on every row */
  .inc-num { font-family: var(--mono); white-space: nowrap; }
  #event-stream-panel tr.ev-sel > td { background: var(--bg-hover); opacity: 1; }
  #event-stream-panel tr.ev-sel { outline: 1px solid var(--cyan); outline-offset: -1px; }
  /* Compact: one line per event. Details stay one click (or Enter) away. */
  .ev-compact tr.clickable td {
    padding: 3px 8px;
    white-space: nowrap;
    max-width: 260px;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  /* The same choice on the BirdBrain, FlockWatch and PelicanBrief tables. Nothing is hidden there. */
  .gw-compact .dense th { padding: 4px 8px; }
  .gw-compact .dense td { padding: 2px 8px; }
  .gw-compact .dense td > div { display: inline; }
  .gw-compact .dense td > div + div { margin-left: 8px; }
  .gw-compact .dense td button { padding-top: 2px; padding-bottom: 2px; min-height: 0; }
  .ev-compact tr.clickable td > div { display: inline; }
  .ev-compact tr.clickable td > div.dim { display: none; }

  /* Needs Attention panel */
  .att-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 400px), 1fr)); gap: 12px; align-items: start; }
  .att-card {
    background: var(--bg-panel-2);
    border: 1px solid var(--border-neon);
    border-left: 4px solid var(--high-orange);
    border-radius: 10px;
    padding: 12px 14px;
    min-width: 0;
    overflow-wrap: anywhere;
  }
  .att-card.att-4 { border-left-color: var(--magenta); }
  .att-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .att-name { font-size: 15px; font-weight: 700; }
  .att-when { margin-left: auto; white-space: nowrap; }
  .att-title { margin-top: 8px; font-size: 13px; font-weight: 600; }
  .att-why { list-style: none; margin: 8px 0 0; padding: 0; font-size: 12px; }
  .att-why li { padding: 2px 0 2px 16px; position: relative; color: var(--text-dim); }
  .att-why li::before { content: "\2022"; position: absolute; left: 4px; }
  .att-why li.notable { color: #ffd166; }
  .att-why li.notable::before { content: "!"; font-weight: 800; }
  .att-sigs { margin-top: 8px; border-top: 1px solid rgba(157, 78, 221, 0.25); padding-top: 6px; }
  .att-sig { display: flex; gap: 8px; align-items: baseline; font-size: 12px; padding: 3px 0; }
  .att-sig-txt { flex: 1; min-width: 0; }
  .att-foot { margin-top: 8px; }
  .att-stale { margin-bottom: 10px; font-size: 12px; color: #ffd166; }
  .att-clear { font-size: 13px; }
  .att-clear strong { color: var(--kaiju-green); }

  /* Event detail drawer: slides over the right side; the table stays usable */
  .ev-drawer {
    position: fixed;
    inset: 0 0 0 auto;
    z-index: 70;
    width: min(480px, 100vw);
    display: flex;
    flex-direction: column;
    background: #0d0620;
    border-left: 1px solid var(--border-cyan);
    box-shadow: -14px 0 40px rgba(0, 0, 0, 0.6);
    transform: translateX(105%);
    visibility: hidden;
    transition: transform 0.16s ease-out, visibility 0.16s;
  }
  .ev-drawer.open { transform: none; visibility: visible; transition: transform 0.16s ease-out; }
  @media (prefers-reduced-motion: reduce) { .ev-drawer, .ev-drawer.open { transition: none; } }
  .ev-drawer-head { display: flex; align-items: center; gap: 8px; padding: 12px 16px; border-bottom: 1px solid var(--border-neon); }
  .ev-drawer-head h2 { margin: 0; font-size: 14px; outline: none; }
  .ev-drawer-head button { margin-left: auto; min-width: 36px; min-height: 36px; font-size: 16px; }
  .ev-drawer-body { overflow-y: auto; padding: 14px 16px 28px; font-size: 13px; overflow-wrap: anywhere; }
  .ev-drawer-body h3 { margin: 18px 0 6px; font-family: var(--mono); font-size: 11px; letter-spacing: 0.08em; text-transform: uppercase; color: var(--cyan); }
  .ev-drawer-body ul { margin: 0; padding-left: 18px; }
  .ev-drawer-body li { margin: 4px 0; }
  .ev-story { font-size: 15px; line-height: 1.5; margin: 10px 0 0; }
  .ev-reasons { list-style: none; padding: 0 !important; }
  .ev-check { padding: 10px 14px; border: 1px solid var(--border-cyan); border-left-width: 4px; border-radius: 8px; background: rgba(0, 240, 255, 0.07); }
  .ev-check strong { display: block; margin-bottom: 4px; }
  .ev-actions { display: flex; flex-wrap: wrap; gap: 8px; }
  .ev-facts { display: grid; grid-template-columns: auto 1fr; gap: 3px 14px; margin: 0; }
  .ev-facts dt { color: var(--text-dim); }
  .ev-facts dd { margin: 0; }
  .ev-rule-form { margin-top: 10px; padding: 10px 12px; border: 1px solid var(--border-neon); border-radius: 8px; }
  .ev-rule-form label { display: flex; gap: 8px; align-items: center; margin: 5px 0; }
  .ev-rule-form input[type="text"] { flex: 1; min-width: 0; }
  .ev-drawer-body details { margin-top: 18px; }
  .ev-drawer-body summary { cursor: pointer; color: var(--cyan); font-family: var(--mono); font-size: 12px; }
  /* Text that opens something: looks like text, works with the keyboard */
  button.linkish {
    padding: 0; border: 0; background: none; color: inherit; font: inherit; text-align: left; letter-spacing: 0;
    text-transform: none; text-decoration: underline; text-decoration-color: rgba(0, 240, 255, 0.5);
    text-underline-offset: 3px; cursor: pointer; box-shadow: none; overflow-wrap: anywhere;
  }
  button.linkish:hover { color: var(--cyan); background: none; box-shadow: none; }
  #filter-row .chip { max-width: 100%; }
  #ev-context > .gw-state { margin-top: 18px; }
  .ev-timeline { list-style: none; padding: 0 !important; }
  .ev-timeline li { padding: 6px 0 6px 10px; margin: 0; border-left: 2px solid rgba(157, 78, 221, 0.45); }
  .ev-timeline li.now { border-left-color: var(--cyan); background: rgba(0, 240, 255, 0.07); }
  .ev-timeline li.quiet { opacity: 0.75; }
  .ev-known { width: 100%; font-size: 12px; table-layout: fixed; }
  .ev-known tr > :first-child { width: 86px; }
  .ev-known td, .ev-known th { padding: 5px 6px; vertical-align: top; overflow-wrap: anywhere; white-space: normal; }
  .ev-known .warn { color: #ffd166; }
  .ev-spark { display: inline-block; width: 95px; vertical-align: middle; }
  .ev-spark svg { height: 16px; }
  .ev-trend { white-space: nowrap; }
  .flag { cursor: help; margin: 1px 0; }
  .t-danger { background: rgba(255, 42, 133, 0.16); color: #ff8bc0; border: 1px solid rgba(255, 42, 133, 0.6); }
  .t-warn { background: rgba(255, 183, 3, 0.14); color: #ffd166; border: 1px solid rgba(255, 183, 3, 0.55); }
  .t-info { background: rgba(0, 240, 255, 0.1); color: #8ff3ff; border: 1px solid rgba(0, 240, 255, 0.4); }
  .t-ok { background: rgba(57, 255, 20, 0.1); color: #9dff8a; border: 1px solid rgba(57, 255, 20, 0.4); }
  .ev-say { max-width: 46ch; line-height: 1.4; }
  .ev-compact tr.clickable td > div.ev-say { display: none; }
  .ev-compact tr.clickable td > div.ev-raw { display: inline; color: inherit; font-size: inherit; }

  .kv { font-size: 12px; }
  .kv strong { color: var(--cyan); font-family: var(--mono); font-size: 11px; display: block; text-transform: uppercase; }

  pre.raw-json {
    background: #070311;
    border: 1px solid rgba(157, 78, 221, 0.3);
    border-radius: 8px;
    padding: 10px;
    font-family: var(--mono);
    font-size: 11px;
    color: #d6ccff;
    max-height: 220px;
    overflow: auto;
    margin: 8px 0 0;
  }

  .pager {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-top: 12px;
    font-family: var(--mono);
    font-size: 12px;
    color: var(--text-dim);
  }
  /* HonkSec Commander Module Feeds strip */
  .feeds-panel { margin-bottom: 14px; }
  .feeds-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 10px;
  }
  .feed-card {
    position: relative;
    background: linear-gradient(145deg, rgba(22, 10, 44, 0.92), rgba(11, 5, 24, 0.96));
    border: 1px solid rgba(0, 240, 255, 0.28);
    border-radius: 10px;
    padding: 11px 13px;
    cursor: pointer;
    transition: transform 0.14s ease, border-color 0.14s ease, box-shadow 0.14s ease;
  }
  .feed-card:hover {
    transform: translateY(-1px);
    border-color: rgba(0, 240, 255, 0.72);
    box-shadow: 0 0 18px rgba(0, 240, 255, 0.18);
  }
  .feed-card.active {
    border-color: #39ff14;
    box-shadow: 0 0 22px rgba(57, 255, 20, 0.26), inset 0 0 14px rgba(57, 255, 20, 0.08);
  }
  .feed-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap; /* a long name puts the state on its own line */
    gap: 8px;
    margin-bottom: 5px;
  }
  /* HonkSec component logo icons (served from /static/icons/<slug>.png) */
  .feed-title-wrap {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }
  .feed-icon {
    width: 28px;
    height: 28px;
    border-radius: 7px;
    flex-shrink: 0;
    object-fit: contain;
    box-shadow: 0 1px 6px rgba(0, 240, 255, 0.22);
  }
  .gw-hero-brand {
    display: flex;
    align-items: center;
    gap: 14px;
  }
  .gw-hero-logo {
    /* Official HonkSec master logo (cyberpunk tactical goose + Godzilla), shown prominently. */
    width: 84px;
    height: 84px;
    border-radius: 18px;
    flex-shrink: 0;
    box-shadow: 0 0 20px rgba(0, 240, 255, 0.35);
  }
  .gw-nav-icon {
    width: 18px;
    height: 18px;
    border-radius: 4px;
    vertical-align: -3px;
    margin-right: 6px;
  }
  .gw-panel-icon {
    width: 22px;
    height: 22px;
    border-radius: 5px;
    vertical-align: -5px;
    margin-right: 6px;
  }
  .gw-mini-icon {
    width: 15px;
    height: 15px;
    border-radius: 3px;
    vertical-align: -3px;
    margin-right: 4px;
  }
  .feed-name {
    font-weight: 700;
    font-size: 0.86rem;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    color: #e8f7ff;
  }
  .feed-status {
    flex-shrink: 0;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 0.68rem;
    font-weight: 700;
    letter-spacing: 0.08em;
    text-transform: uppercase;
  }
  .feed-dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; }
  .feed-dot.online { background: #39ff14; box-shadow: 0 0 8px #39ff14; }
  .feed-dot.stale  { background: #ffb800; box-shadow: 0 0 8px #ffb800; }
  .feed-dot.degraded { background: #ff8a3d; box-shadow: 0 0 8px #ff8a3d; }
  .feed-dot.error  { background: #ff3b5c; box-shadow: 0 0 8px #ff3b5c; }
  .feed-dot.unknown { background: transparent; border: 2px solid #9ba8d6; }
  .feed-stats {
    display: flex;
    align-items: baseline;
    gap: 10px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 0.82rem;
    color: #00f0ff;
    margin-bottom: 4px;
  }
  .feed-desc { font-size: 0.72rem; color: #9ba8d6; line-height: 1.3; margin-bottom: 4px; }
  .feed-why  { font-size: 0.72rem; color: #ffd27a; line-height: 1.3; margin-bottom: 4px; }
  .feed-details-btn { margin-top: 6px; padding: 3px 10px; font-size: 0.7rem; }
  /* Details of one plugin, below the cards */
  .feed-details { margin-top: 12px; padding: 12px 14px; border: 1px solid rgba(0, 240, 255, 0.35); border-radius: 10px; background: rgba(10, 8, 30, 0.6); overflow-wrap: anywhere; }
  .feed-details-head { display: flex; justify-content: space-between; align-items: center; gap: 10px; }
  .feed-details h3 { margin: 14px 0 6px; }
  .feed-details h2:focus { outline: none; }
  .feed-details h2 { scroll-margin-top: 110px; } /* room for the sticky tabs */
  .feed-spark { max-width: 260px; }
  .feed-set-wrap { overflow-x: auto; }
  .feed-set-wrap input, .feed-set-wrap select { width: 120px; }
  .feed-set-bad { color: #ff8a9b; font-size: 0.75rem; }
  .feed-lines { width: 100%; min-height: 64px; margin-top: 6px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: #e8f7ff; background: rgba(10, 8, 30, 0.8); border: 1px solid rgba(0, 240, 255, 0.35); border-radius: 8px; }
  @media (max-width: 700px) {
    /* One block per setting instead of a table that needs sideways scrolling. */
    .feed-set-wrap table, .feed-set-wrap tbody, .feed-set-wrap tr, .feed-set-wrap td { display: block; }
    .feed-set-wrap thead { display: none; }
    .feed-set-wrap tr { padding: 8px 0; border-bottom: 1px solid rgba(0, 240, 255, 0.2); }
    .feed-set-wrap td { padding: 2px 0; border: 0; }
    .feed-set-wrap td[data-label]::before { content: attr(data-label) ": "; color: #9ba8d6; font-family: inherit; }
  }
  .feed-hb   { font-size: 0.68rem; color: #7d89b8; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .b-TOOL-unifi {
    background: rgba(255, 42, 133, 0.16);
    color: #ff69b4;
    border: 1px solid rgba(255, 42, 133, 0.55);
  }
  .b-TOOL-gooseeye {
    background: rgba(0, 240, 255, 0.15);
    color: #39ff14;
    border: 1px solid rgba(57, 255, 20, 0.58);
    text-shadow: 0 0 6px rgba(57, 255, 20, 0.4);
  }
  .b-TOOL-goosesentinel {
    background: rgba(255, 196, 0, 0.15);
    color: #ffd166;
    border: 1px solid rgba(255, 209, 102, 0.58);
    text-shadow: 0 0 6px rgba(255, 209, 102, 0.35);
  }
  .b-TOOL-goosebeacon {
    background: rgba(0, 229, 255, 0.15);
    color: #00e5ff;
    border: 1px solid rgba(0, 229, 255, 0.62);
    text-shadow: 0 0 6px rgba(0, 229, 255, 0.45);
  }
  .b-TOOL-goosesupply {
    background: rgba(217, 70, 239, 0.16);
    color: #f0abfc;
    border: 1px solid rgba(217, 70, 239, 0.62);
    text-shadow: 0 0 6px rgba(217, 70, 239, 0.45);
  }
  .b-TOOL-goosetrap {
    background: rgba(255, 45, 85, 0.16);
    color: #ff4d6d;
    border: 1px solid rgba(255, 45, 85, 0.65);
    text-shadow: 0 0 6px rgba(255, 45, 85, 0.45);
  }
  .b-TOOL-gooseedge {
    background: rgba(16, 185, 129, 0.16);
    color: #2dd4bf;
    border: 1px solid rgba(20, 184, 166, 0.65);
    text-shadow: 0 0 6px rgba(45, 212, 191, 0.45);
  }
  .b-TOOL-goosechain {
    background: rgba(251, 191, 36, 0.16);
    color: #fbbf24;
    border: 1px solid rgba(245, 158, 11, 0.72);
    text-shadow: 0 0 8px rgba(251, 191, 36, 0.55);
  }
  .chain-callout {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    margin: 0 0 14px 0;
    padding: 10px 14px;
    border-radius: 10px;
    background: linear-gradient(90deg, rgba(245, 158, 11, 0.14), rgba(234, 88, 12, 0.08));
    border: 1px solid rgba(251, 191, 36, 0.48);
    box-shadow: 0 0 16px rgba(245, 158, 11, 0.12);
  }
  .chain-callout-title {
    font-weight: 700;
    color: #fbbf24;
    letter-spacing: 0.03em;
    font-size: 0.92rem;
  }
  .chain-callout-sub {
    color: #fde68a;
    opacity: 0.85;
    font-size: 0.82rem;
  }
  .b-TOOL-flockwatch {
    background: rgba(163, 230, 53, 0.16);
    color: #a3e635;
    border: 1px solid rgba(132, 204, 22, 0.72);
    text-shadow: 0 0 8px rgba(163, 230, 53, 0.55);
  }
  .b-TOOL-birdbrain {
    background: rgba(20, 184, 166, 0.18);
    color: #2dd4bf;
    border: 1px solid rgba(45, 212, 191, 0.72);
    text-shadow: 0 0 8px rgba(45, 212, 191, 0.55);
  }
  .bb-banner {
    background: linear-gradient(135deg, rgba(20, 184, 166, 0.14), rgba(56, 189, 248, 0.08));
    border: 1px solid rgba(45, 212, 191, 0.45);
    border-radius: 12px;
    padding: 12px 16px;
    margin-bottom: 14px;
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
    justify-content: space-between;
  }
  .bb-banner-title {
    font-weight: 700;
    color: #2dd4bf;
    letter-spacing: 0.04em;
    font-size: 0.9rem;
  }
  .bb-banner-text {
    color: #cbd5e1;
    font-size: 0.82rem;
    line-height: 1.45;
  }
  .bb-filter-row {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    align-items: center;
  }
  .bb-pill-btn {
    background: rgba(15, 23, 42, 0.75);
    color: #cbd5e1;
    border: 1px solid rgba(148, 163, 184, 0.3);
    border-radius: 999px;
    padding: 4px 11px;
    font-size: 0.76rem;
    cursor: pointer;
  }
  .bb-pill-btn.active {
    background: rgba(45, 212, 191, 0.22);
    color: #2dd4bf;
    border-color: rgba(45, 212, 191, 0.75);
  }
  .bb-spark {
    display: inline-flex;
    align-items: flex-end;
    gap: 2px;
    height: 18px;
    padding: 2px 4px;
    background: rgba(2, 6, 23, 0.55);
    border: 1px solid rgba(148, 163, 184, 0.2);
    border-radius: 5px;
    vertical-align: middle;
  }
  .bb-spark-bar {
    width: 3px;
    border-radius: 1px;
    background: rgba(148, 163, 184, 0.18);
    height: 4px;
  }
  .bb-spark-bar.base { background: rgba(56, 189, 248, 0.55); height: 10px; }
  .bb-spark-bar.live { background: #2dd4bf; height: 14px; }
  .bb-spark-bar.drift { background: #f43f5e; height: 16px; }
  .bb-badge-learn {
    background: rgba(56, 189, 248, 0.16);
    color: #38bdf8;
    border: 1px solid rgba(56, 189, 248, 0.5);
    border-radius: 999px;
    padding: 2px 8px;
    font-size: 0.72rem;
    white-space: nowrap;
  }
  .bb-badge-frozen {
    background: rgba(34, 197, 94, 0.16);
    color: #4ade80;
    border: 1px solid rgba(34, 197, 94, 0.55);
    border-radius: 999px;
    padding: 2px 8px;
    font-size: 0.72rem;
    white-space: nowrap;
  }
  .bb-btn-sm {
    border-radius: 6px;
    padding: 4px 9px;
    font-size: 0.74rem;
    cursor: pointer;
    border: 1px solid transparent;
    white-space: nowrap;
  }
  .bb-btn-approve {
    background: rgba(34, 197, 94, 0.2);
    color: #4ade80;
    border-color: rgba(34, 197, 94, 0.6);
  }
  .bb-btn-dismiss {
    background: rgba(148, 163, 184, 0.14);
    color: #cbd5e1;
    border-color: rgba(148, 163, 184, 0.35);
  }
  .bb-btn-freeze {
    background: rgba(251, 191, 36, 0.16);
    color: #fbbf24;
    border-color: rgba(251, 191, 36, 0.5);
  }
  .bb-search {
    background: rgba(2, 6, 23, 0.75);
    color: #e2e8f0;
    border: 1px solid rgba(148, 163, 184, 0.3);
    border-radius: 8px;
    padding: 6px 10px;
    font-size: 0.82rem;
    min-width: 180px;
    max-width: 100%;
  }
  @media (max-width: 640px) {
    .gw-topnav { gap: 4px; padding: 6px; flex-wrap: wrap; }
    .gw-nav-btn { font-size: 0.76rem; padding: 6px 9px; flex: 1 1 auto; text-align: center; }
    .bb-search { width: 100%; min-width: 0; }
  }
  .b-TOOL-gooseeggs {
    background: rgba(52, 211, 153, 0.16);
    color: #34d399;
    border: 1px solid rgba(52, 211, 153, 0.65);
  }
  .b-TOOL-henhouse {
    background: rgba(251, 146, 60, 0.16);
    color: #fb923c;
    border: 1px solid rgba(251, 146, 60, 0.65);
  }
  .b-TOOL-gooseverify {
    background: rgba(167, 139, 250, 0.16);
    color: #a78bfa;
    border: 1px solid rgba(167, 139, 250, 0.65);
  }
  .b-TOOL-cobrachicken {
    background: rgba(244, 63, 94, 0.18);
    color: #fb7185;
    border: 1px solid rgba(244, 63, 94, 0.72);
    text-shadow: 0 0 8px rgba(244, 63, 94, 0.5);
  }
  .b-TOOL-gooseintel {
    background: rgba(99, 102, 241, 0.18);
    color: #38bdf8;
    border: 1px solid rgba(99, 102, 241, 0.72);
    text-shadow: 0 0 8px rgba(56, 189, 248, 0.55);
  }
  .fw-strip {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    margin: 0 0 14px 0;
    padding: 9px 14px;
    border-radius: 10px;
    background: linear-gradient(90deg, rgba(163, 230, 53, 0.10), rgba(0, 240, 255, 0.06));
    border: 1px solid rgba(163, 230, 53, 0.42);
    box-shadow: 0 0 14px rgba(163, 230, 53, 0.09);
  }
  .fw-strip-left {
    display: flex;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
    font-size: 0.84rem;
  }
  .fw-grade {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 38px;
    padding: 3px 9px;
    border-radius: 6px;
    font-weight: 800;
    font-family: monospace;
    font-size: 0.95rem;
    letter-spacing: 0.04em;
    background: rgba(163, 230, 53, 0.2);
    color: #a3e635;
    border: 1px solid rgba(163, 230, 53, 0.7);
  }
  .fw-grade.warn { background: rgba(251, 191, 36, 0.2); color: #fbbf24; border-color: rgba(251, 191, 36, 0.7); }
  .fw-grade.crit { background: rgba(244, 63, 94, 0.22); color: #fb7185; border-color: rgba(244, 63, 94, 0.75); }
  .fw-pill {
    padding: 2px 8px;
    border-radius: 999px;
    font-family: monospace;
    font-size: 0.78rem;
    border: 1px solid rgba(148, 163, 184, 0.28);
    background: rgba(15, 23, 42, 0.55);
    color: #cbd5e1;
  }
  .fw-pill.ok { color: #a3e635; border-color: rgba(163, 230, 53, 0.5); }
  .fw-pill.alert { color: #fb7185; border-color: rgba(244, 63, 94, 0.65); background: rgba(244, 63, 94, 0.14); }
  .view-tabs {
    display: flex;
    gap: 6px;
    align-items: center;
  }
  .view-tab {
    padding: 5px 11px;
    border-radius: 7px;
    font-size: 0.8rem;
    font-weight: 700;
    cursor: pointer;
    border: 1px solid rgba(0, 240, 255, 0.32);
    background: rgba(15, 23, 42, 0.65);
    color: #94a3b8;
  }
  .view-tab.active {
    background: rgba(163, 230, 53, 0.2);
    border-color: rgba(163, 230, 53, 0.75);
    color: #d9f99d;
  }
  .fw-spark-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
    gap: 12px;
    margin: 0 0 14px 0;
  }
  .fw-spark-card {
    padding: 12px 14px;
    border-radius: 10px;
    background: rgba(15, 23, 42, 0.72);
    border: 1px solid rgba(163, 230, 53, 0.28);
  }
  .fw-spark-hdr {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    margin-bottom: 6px;
    font-size: 0.82rem;
    color: #cbd5e1;
  }
  .b-TOOL-other {
    background: rgba(168, 85, 247, 0.18);
    color: #d8b4fe;
    border: 1px solid rgba(168, 85, 247, 0.55);
  }

  /* PelicanBrief Archive UI */
  .pb-toolbar { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:12px; padding:14px 18px; margin-bottom:14px; background:linear-gradient(135deg, rgba(22,12,48,0.92), rgba(10,24,46,0.92)); border:1px solid rgba(0,240,255,0.28); border-radius:12px; box-shadow:0 0 24px rgba(0,240,255,0.08); }
  .pb-title-wrap { display:flex; align-items:center; gap:12px; }
  .pb-icon { width:40px; height:40px; border-radius:10px; display:flex; align-items:center; justify-content:center; background:linear-gradient(135deg, #ff2a85, #00f0ff); color:#090b14; font-weight:900; font-size:1.1rem; box-shadow:0 0 14px rgba(255,42,133,0.45); }
  .pb-controls { display:flex; align-items:center; gap:10px; flex-wrap:wrap; }
  .pb-controls select { min-width:240px; background:#0d1324; color:#e6f4ff; border:1px solid rgba(0,240,255,0.4); border-radius:8px; padding:8px 12px; font-family:inherit; font-size:0.88rem; }
  .pb-hero { display:grid; grid-template-columns:180px 1fr; gap:16px; padding:16px 18px; margin-bottom:14px; background:rgba(14,19,36,0.92); border:1px solid rgba(255,42,133,0.3); border-radius:12px; }
  @media (max-width: 720px) { .pb-hero { grid-template-columns:1fr; } }
  .pb-grade-box { display:flex; flex-direction:column; align-items:center; justify-content:center; padding:14px; border-radius:10px; background:rgba(8,12,24,0.85); border:1px solid rgba(0,240,255,0.25); text-align:center; }
  .pb-grade-val { font-size:2.6rem; font-weight:900; line-height:1; letter-spacing:0.04em; }
  .pb-grade-UNKNOWN { color: var(--text-dim); }
  .pb-grade-GREEN { color:#39ff14; text-shadow:0 0 16px rgba(57,255,20,0.5); }
  .pb-grade-AMBER { color:#ffd166; text-shadow:0 0 16px rgba(255,209,102,0.5); }
  .pb-grade-ORANGE { color:#ff8c42; text-shadow:0 0 16px rgba(255,140,66,0.55); }
  .pb-grade-RED { color:#ff2a85; text-shadow:0 0 18px rgba(255,42,133,0.65); }
  .pb-meta-pills { display:flex; flex-wrap:wrap; gap:8px; margin-top:10px; }
  .pb-grid-2 { display:grid; grid-template-columns:1fr 1fr; gap:14px; margin-bottom:14px; }
  @media (max-width: 960px) { .pb-grid-2 { grid-template-columns:1fr; } }
  .pb-list { margin:0; padding-left:18px; line-height:1.55; font-size:0.86rem; }
  .pb-list li { margin-bottom:6px; }
  /* ---- GooseWatch top navigation (sticky, mobile friendly) ---- */
  .gw-topnav {
    position: sticky;
    top: 0;
    z-index: 60;
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 8px;
    padding: 8px;
    margin: 0 0 14px 0;
    border-radius: 12px;
    background: rgba(9, 6, 22, 0.94);
    border: 1px solid rgba(0, 240, 255, 0.35);
    box-shadow: 0 4px 18px rgba(0, 0, 0, 0.45);
    backdrop-filter: blur(6px);
  }
  .gw-topnav.two-up { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .gw-nav-btn {
    min-height: 46px;
    padding: 8px 6px;
    border-radius: 9px;
    font-size: 0.86rem;
    font-weight: 800;
    letter-spacing: 0.03em;
    cursor: pointer;
    border: 1px solid rgba(0, 240, 255, 0.35);
    background: rgba(15, 23, 42, 0.7);
    color: #cbd5e1;
    touch-action: manipulation;
    -webkit-tap-highlight-color: rgba(255, 42, 133, 0.35);
  }
  .gw-nav-btn.active {
    background: linear-gradient(135deg, rgba(255, 42, 133, 0.32), rgba(0, 240, 255, 0.22));
    border-color: rgba(255, 42, 133, 0.8);
    color: #fff;
    box-shadow: 0 0 14px rgba(255, 42, 133, 0.35);
  }
  .view-tab { min-height: 40px; touch-action: manipulation; }
  /* The older tab row sits directly above the view panels, so after scrolling a
     panel under the sticky top nav it ends up hidden beneath it. The top nav
     replaces it, so hide the duplicate row. */
  .fw-strip .view-tabs, .wrap > .view-tabs { display: none; }
  /* Wide tables scroll inside their own wrapper instead of widening the phone viewport. */
  .panel, .tbl-wrap, .split > *, .pb-grid-2 > *, .fw-spark-grid > * { min-width: 0; }
  .panel, section.panel { max-width: 100%; }
  .tbl-wrap, .table-wrap { max-width: 100%; overflow-x: auto; -webkit-overflow-scrolling: touch; }
  /* Without a minimum width, a phone squeezes the columns to one word per line instead of scrolling. */
  @media (max-width: 720px) {
    #events-table, #incidents-table { min-width: 820px; }
    .dense { min-width: 640px; }
  }
  .feed-card.pb-link { border-color: rgba(255, 42, 133, 0.6); }
  .feed-open-hint { font-size: 0.68rem; color: #ff8bc0; margin-top: 3px; font-weight: 700; }
  @media (max-width: 720px) {
    /* Keep the phone layout at device width: form controls must be allowed to
       shrink inside grid tracks, otherwise the layout viewport widens and
       mobile Safari/Chrome zoom the whole page out. */
    .filters > * { min-width: 0; max-width: 100%; }
    .filters input, .filters select { width: 100%; min-width: 0; }
    .pb-controls { width: 100%; }
    .pb-controls select { min-width: 0; width: 100%; flex: 1 1 100%; }
    .gw-nav-btn { font-size: 0.82rem; }
    .gw-topnav { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  }

  /* =========================================================================
     GooseIntel External Attacker Dossier Drawer (v1.1.0, desktop + 390px phone)
     ========================================================================= */
  .dossier-backdrop {
    position: fixed;
    inset: 0;
    background: rgba(5, 6, 15, 0.78);
    backdrop-filter: blur(5px);
    z-index: 9990;
    display: none;
    justify-content: flex-end;
    align-items: stretch;
  }
  .dossier-backdrop.open { display: flex; }
  .dossier-drawer {
    width: min(640px, 100vw);
    max-width: 100vw;
    height: 100%;
    background: linear-gradient(180deg, #100c24 0%, #090818 100%);
    border-left: 1px solid rgba(0, 240, 255, 0.42);
    box-shadow: -12px 0 40px rgba(0, 0, 0, 0.75), -2px 0 24px rgba(0, 240, 255, 0.14);
    display: flex;
    flex-direction: column;
    overflow: hidden;
    box-sizing: border-box;
  }
  .dossier-head {
    padding: 16px 18px;
    border-bottom: 1px solid rgba(157, 78, 221, 0.35);
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 12px;
    background: rgba(18, 13, 40, 0.92);
  }
  .dossier-ip {
    font-family: var(--mono);
    font-size: 1.25rem;
    font-weight: 700;
    color: var(--cyan);
    letter-spacing: 0.03em;
    word-break: break-all;
  }
  .dossier-meta {
    margin-top: 4px;
    font-size: 0.82rem;
    color: var(--text-dim);
    line-height: 1.4;
  }
  .dossier-close {
    min-width: 38px;
    min-height: 38px;
    border-radius: 8px;
    border: 1px solid rgba(255, 42, 133, 0.5);
    background: rgba(255, 42, 133, 0.14);
    color: #fff;
    font-size: 1.1rem;
    cursor: pointer;
    flex-shrink: 0;
  }
  .dossier-close:hover { background: rgba(255, 42, 133, 0.28); }
  .dossier-body {
    flex: 1 1 auto;
    overflow-y: auto;
    padding: 16px 18px 20px;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }
  .dossier-pills {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    align-items: center;
  }
  .dossier-pill {
    display: inline-flex;
    align-items: center;
    padding: 3px 8px;
    border-radius: 999px;
    font-family: var(--mono);
    font-size: 11px;
    font-weight: 600;
    border: 1px solid rgba(0, 240, 255, 0.35);
    background: rgba(0, 240, 255, 0.10);
    color: var(--cyan);
    max-width: 100%;
    word-break: break-word;
  }
  .dossier-pill.warn {
    border-color: rgba(255, 190, 11, 0.55);
    background: rgba(255, 190, 11, 0.15);
    color: #ffd166;
  }
  .dossier-pill.danger {
    border-color: rgba(255, 42, 133, 0.65);
    background: rgba(255, 42, 133, 0.18);
    color: #ff6ea8;
  }
  .dossier-pill.ok {
    border-color: rgba(0, 245, 160, 0.5);
    background: rgba(0, 245, 160, 0.12);
    color: #00f5a0;
  }
  .dossier-pill.muted {
    border-color: rgba(160, 154, 196, 0.35);
    background: rgba(160, 154, 196, 0.10);
    color: var(--text-dim);
  }
  .dossier-verdict {
    padding: 12px 14px;
    border-radius: 10px;
    border: 1px solid rgba(0, 240, 255, 0.4);
    background: rgba(0, 240, 255, 0.08);
    font-size: 0.9rem;
    line-height: 1.48;
    color: var(--text);
  }
  .dossier-verdict.sev-CRITICAL, .dossier-verdict.sev-HIGH {
    border-color: rgba(255, 42, 133, 0.6);
    background: rgba(255, 42, 133, 0.12);
  }
  .dossier-verdict.sev-MEDIUM {
    border-color: rgba(255, 190, 11, 0.55);
    background: rgba(255, 190, 11, 0.10);
  }
  .dossier-verdict-lbl {
    font-family: var(--mono);
    font-size: 10px;
    letter-spacing: 0.12em;
    text-transform: uppercase;
    color: var(--cyan);
    margin-bottom: 5px;
    display: block;
  }
  .dossier-sec {
    border: 1px solid rgba(157, 78, 221, 0.3);
    border-radius: 10px;
    background: rgba(16, 12, 36, 0.72);
    padding: 12px 14px;
  }
  .dossier-sec h3 {
    margin: 0 0 10px;
    font-family: var(--mono);
    font-size: 11px;
    letter-spacing: 0.12em;
    text-transform: uppercase;
    color: var(--magenta);
  }
  .dossier-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 10px;
  }
  .dossier-kv {
    background: rgba(8, 7, 22, 0.65);
    border: 1px solid rgba(157, 78, 221, 0.22);
    border-radius: 8px;
    padding: 8px 10px;
    min-width: 0;
  }
  .dossier-kv .k {
    font-family: var(--mono);
    font-size: 10px;
    color: var(--text-dim);
    text-transform: uppercase;
    letter-spacing: 0.06em;
  }
  .dossier-kv .v {
    margin-top: 3px;
    font-family: var(--mono);
    font-size: 0.92rem;
    color: var(--text);
    word-break: break-word;
  }
  .dossier-foot {
    padding: 12px 18px;
    border-top: 1px solid rgba(157, 78, 221, 0.35);
    background: rgba(14, 10, 32, 0.95);
    display: flex;
    gap: 10px;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
  }
  .dossier-btn {
    padding: 9px 14px;
    border-radius: 8px;
    font-family: var(--mono);
    font-size: 0.82rem;
    font-weight: 600;
    cursor: pointer;
    border: 1px solid rgba(0, 240, 255, 0.55);
    background: rgba(0, 240, 255, 0.14);
    color: var(--cyan);
  }
  .dossier-btn:hover { background: rgba(0, 240, 255, 0.26); }
  .dossier-btn.secondary {
    border-color: rgba(160, 154, 196, 0.4);
    background: rgba(160, 154, 196, 0.10);
    color: var(--text);
  }
  .dossier-chip {
    display: inline-block;
    margin-left: 6px;
    padding: 1px 6px;
    border-radius: 4px;
    font-family: var(--mono);
    font-size: 10px;
    font-weight: 700;
    border: 1px solid rgba(0, 240, 255, 0.55);
    background: rgba(0, 240, 255, 0.12);
    color: var(--cyan);
    cursor: pointer;
    vertical-align: middle;
  }
  .dossier-chip:hover { background: rgba(0, 240, 255, 0.28); }
  .pb-verdict-sub {
    font-size: 0.78rem;
    color: var(--text-dim);
    margin-top: 3px;
    line-height: 1.35;
  }
  @media (max-width: 640px) {
    .dossier-drawer { width: 100vw; border-left: none; }
    .dossier-head { padding: 12px 14px; }
    .dossier-body { padding: 12px 14px 18px; }
    .dossier-grid { grid-template-columns: 1fr; }
    .dossier-foot { padding: 10px 14px; }
    .dossier-btn { width: 100%; text-align: center; }
  }

  /* =========================================================================
     Panel states, refresh bar, and accessibility
     ========================================================================= */
  .sr-only {
    position: absolute;
    width: 1px;
    height: 1px;
    margin: -1px;
    overflow: hidden;
    clip-path: inset(50%);
    white-space: nowrap;
  }
  :focus-visible { outline: 2px solid var(--cyan); outline-offset: 2px; }
  tr:focus-visible { outline-offset: -2px; }
  .skip-link { position: fixed; top: -80px; left: 12px; z-index: 10000; padding: 10px 16px; border-radius: 8px; background: var(--cyan); color: #090514; font-weight: 700; }
  .skip-link:focus { top: 12px; }
  #gw-main { scroll-margin-top: 80px; outline: none; }
  #event-stream-panel { outline: none; }

  .gw-state { font-size: 12px; line-height: 1.5; color: var(--text-dim); overflow-wrap: anywhere; }
  .gw-state strong { color: var(--text-main); }
  .kv .gw-state strong { display: inline; font-family: inherit; font-size: inherit; text-transform: none; }
  .gw-state button { margin-left: 6px; padding: 4px 10px; }
  .gw-state-error, .gw-state-stale { padding: 8px 12px; border: 1px solid var(--amber); border-left-width: 4px; border-radius: 8px; background: rgba(255, 183, 3, 0.08); color: var(--text-main); }
  .gw-state-error { border-color: var(--magenta); background: rgba(255, 42, 133, 0.1); }
  .gw-notice { margin-bottom: 10px; }
  .gw-notice:empty { display: none; }
  [aria-busy="true"] { cursor: progress; }

  .gw-toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 10px; margin: 0 0 14px; font-size: 12px; color: var(--text-dim); }
  .gw-toolbar label { display: inline-flex; align-items: center; gap: 6px; }
  .gw-toolbar .push { margin-left: auto; }
  .new-data { position: sticky; top: 70px; z-index: 50; display: flex; flex-wrap: wrap; align-items: center; gap: 10px; margin-bottom: 10px; padding: 8px 12px; border: 1px solid var(--cyan); border-radius: 8px; background: #10213a; font-size: 12px; }
  .new-data[hidden] { display: none; }
  @media (max-width: 720px) { .new-data { top: 126px; } }  /* the navigation has two rows there */

  /* Buttons that read as plain text: they give keyboards and screen readers a real control. */
  .text-btn, .text-btn:hover { padding: 0; border: 0; border-radius: 4px; background: none; box-shadow: none; transform: none; color: inherit; font: inherit; letter-spacing: inherit; text-align: left; text-transform: inherit; white-space: inherit; }

  .gw-tip { position: fixed; z-index: 10001; max-width: min(320px, calc(100vw - 16px)); padding: 8px 10px; border: 1px solid var(--cyan); border-radius: 8px; background: #0b0618; color: var(--text-main); font-size: 12px; line-height: 1.4; pointer-events: none; }
  .gw-help { width: min(520px, calc(100vw - 24px)); padding: 18px 20px; border: 1px solid var(--border-cyan); border-radius: 12px; background: #0d0620; color: var(--text-main); font-size: 13px; }
  .gw-help::backdrop { background: rgba(5, 6, 15, 0.78); }
  .gw-help h2 { margin: 0 0 12px; font-size: 16px; }
  .gw-help dl { display: grid; grid-template-columns: auto 1fr; gap: 6px 16px; margin: 0 0 14px; }
  .gw-help dd { margin: 0; }
  .gw-help kbd { padding: 1px 7px; border: 1px solid var(--border-neon); border-radius: 4px; font-family: var(--mono); font-size: 12px; }
  .gw-help .toggle-lbl { margin-bottom: 14px; }

  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after { transition: none !important; animation: none !important; scroll-behavior: auto !important; }
    button:hover, .feed-card:hover { transform: none; }
  }
</style>
</head>
<body>
<a class="skip-link" href="#gw-main" data-gw-action="skip">Skip to main content</a>
<div class="wrap">
  <!-- Sticky top navigation: Security Ops / PelicanBrief / FlockWatch (always visible, phone friendly) -->
  <nav class="gw-topnav" id="gw-topnav" aria-label="GooseWatch views">
    <button type="button" class="gw-nav-btn active" id="nav-btn-security" onclick="switchView('security')"><img class="gw-nav-icon" src="/static/icons/goosewatch.png" alt="">Security Ops</button>
    <button type="button" class="gw-nav-btn" id="nav-btn-pelicanbrief" onclick="switchView('pelicanbrief')"><img class="gw-nav-icon" src="/static/icons/pelicanbrief.png" alt="">PelicanBrief</button>
    <button type="button" class="gw-nav-btn" id="nav-btn-birdbrain" onclick="switchView('birdbrain')"><img class="gw-nav-icon" src="/static/icons/birdbrain.png" alt="">BirdBrain</button>
    <button type="button" class="gw-nav-btn" id="nav-btn-flockwatch" onclick="switchView('flockwatch')"><img class="gw-nav-icon" src="/static/icons/flockwatch.png" alt="">FlockWatch</button>
  </nav>

  <section class="gw-toolbar" aria-label="Refresh and keyboard settings">
    <label>Auto-refresh
      <select id="auto-secs" onchange="setAutoRefresh(this.value)">
        <option value="0">Off</option>
        <option value="30">Every 30 seconds</option>
        <option value="60">Every minute</option>
        <option value="300">Every 5 minutes</option>
      </select>
    </label>
    <button type="button" class="secondary" id="auto-pause" onclick="toggleAutoPause()" hidden>Pause</button>
    <span id="refresh-info"></span>
    <button type="button" class="secondary push" onclick="openHelp()">Keyboard shortcuts</button>
  </section>

  <!-- HERO BANNER WITH INLINE RETROWAVE GODZILLA + CYBER-GOOSE + CYBER-PELICAN SVG -->
  <header class="hero">
    <div class="hero-grid">
      <div>
        <div class="gw-hero-brand">
          <img class="gw-hero-logo" src="/static/icons/honksec.png" alt="HonkSec official master logo">
          <div>
            <div class="hero-kicker">KAIJU GRID // UNIFI HONEYPOT &amp; SECURITY ANALYZER</div>
            <h1 class="hero-title">GOOSEWATCH</h1>
          </div>
        </div>
        <p class="hero-sub">
          LAN-only UniFi Honeypot, IPS, Firewall &amp; Traffic-Flow Analyzer. Every event is scored by Server's
          <span class="mono" style="color:var(--cyan)">#![total]</span> zero-axiom Rattle classifier with Greenbone scan-window &amp; CrowdSec awareness.
        </p>
        <div class="status-pills" id="status-pills">
          <span class="pill cyan" id="pill-sync">Sync: loading...</span>
          <span class="pill purple" id="pill-gb">Greenbone: --</span>
          <span class="pill green" id="pill-cs">CrowdSec: --</span>
          <span class="pill magenta" id="pill-hp">Honeypots: --</span>
        </div>
      </div>

      <!-- Custom 100% inline SVG: Synthwave Sun + Perspective Grid + Godzilla + Cyber-Goose + Cyber-Pelican -->
      <svg class="hero-art" viewBox="0 0 560 165" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Retrowave Godzilla, Cyber-Goose, and Cyber-Pelican">
        <defs>
          <linearGradient id="skyGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="#090418"/>
            <stop offset="65%" stop-color="#220b47"/>
            <stop offset="100%" stop-color="#3c115e"/>
          </linearGradient>
          <linearGradient id="sunGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="#ffe066"/>
            <stop offset="45%" stop-color="#ff6b35"/>
            <stop offset="100%" stop-color="#ff2a85"/>
          </linearGradient>
          <filter id="glowCyan" x="-30%" y="-30%" width="160%" height="160%">
            <feGaussianBlur stdDeviation="2.5" result="blur"/>
            <feMerge><feMergeNode in="blur"/><feMergeNode in="SourceGraphic"/></feMerge>
          </filter>
          <filter id="glowMag" x="-30%" y="-30%" width="160%" height="160%">
            <feGaussianBlur stdDeviation="2.2" result="blur"/>
            <feMerge><feMergeNode in="blur"/><feMergeNode in="SourceGraphic"/></feMerge>
          </filter>
        </defs>

        <!-- Sky -->
        <rect width="560" height="165" fill="url(#skyGrad)"/>
        <!-- Stars -->
        <g fill="#f4eeff" opacity="0.65">
          <circle cx="38" cy="22" r="1.2"/><circle cx="95" cy="14" r="1"/><circle cx="156" cy="30" r="1.3"/>
          <circle cx="410" cy="18" r="1.2"/><circle cx="468" cy="28" r="1.1"/><circle cx="525" cy="16" r="1.4"/>
          <circle cx="350" cy="12" r="1"/><circle cx="215" cy="16" r="1.1"/>
        </g>

        <!-- Striped Synthwave Sun -->
        <circle cx="280" cy="96" r="56" fill="url(#sunGrad)"/>
        <g fill="#250b49">
          <rect x="218" y="96" width="124" height="3.5"/>
          <rect x="218" y="105" width="124" height="4.5"/>
          <rect x="218" y="115" width="124" height="5.5"/>
          <rect x="218" y="126" width="124" height="7"/>
        </g>

        <!-- Horizon & Perspective Neon Grid -->
        <rect x="0" y="116" width="560" height="49" fill="#0d0420"/>
        <line x1="0" y1="116" x2="560" y2="116" stroke="#ff2a85" stroke-width="2" filter="url(#glowMag)"/>
        <g stroke="#00f0ff" stroke-opacity="0.38" stroke-width="1">
          <line x1="0" y1="126" x2="560" y2="126"/>
          <line x1="0" y1="138" x2="560" y2="138"/>
          <line x1="0" y1="152" x2="560" y2="152"/>
          <line x1="280" y1="116" x2="280" y2="165"/>
          <line x1="240" y1="116" x2="180" y2="165"/>
          <line x1="200" y1="116" x2="80"  y2="165"/>
          <line x1="160" y1="116" x2="-20" y2="165"/>
          <line x1="320" y1="116" x2="380" y2="165"/>
          <line x1="360" y1="116" x2="480" y2="165"/>
          <line x1="400" y1="116" x2="580" y2="165"/>
        </g>

        <!-- GODZILLA (KAIJU) LEFT SILHOUETTE + GLOWING CYAN DORSAL FINS -->
        <g transform="translate(22, 16)">
          <!-- Glowing dorsal plates -->
          <path d="M54 34 L42 26 L49 44 L34 40 L44 58 L28 58 L41 75 L25 79 L40 94 L30 105 L48 106 Z"
                fill="#00f0ff" filter="url(#glowCyan)" opacity="0.95"/>
          <!-- Kaiju body silhouette -->
          <path d="M18 134 C24 114, 38 105, 44 92 C48 80, 50 56, 56 42 C60 32, 70 22, 84 20
                   L102 22 L106 28 L92 31 L104 36 L98 42 L84 41 C86 52, 96 60, 108 66
                   L102 72 L89 68 C94 82, 98 102, 96 134 L76 134 L72 114 L58 114 L54 134 Z"
                fill="#090418" stroke="#00f0ff" stroke-width="1.6"/>
          <!-- Kaiju glowing atomic eye -->
          <polygon points="81,25 89,26 84,30" fill="#39ff14" filter="url(#glowCyan)"/>
          <!-- Atomic breath spark -->
          <line x1="106" y1="33" x2="132" y2="28" stroke="#00f0ff" stroke-width="2" stroke-dasharray="4 3" filter="url(#glowCyan)"/>
        </g>

        <!-- CYBER-GOOSE (CENTER-LEFT) -->
        <g transform="translate(198, 48)">
          <path d="M14 96 C10 80, 22 68, 42 66 L54 66 C56 46, 54 24, 62 14 C68 6, 80 8, 84 16
                   L104 18 L102 24 L82 25 C76 34, 74 52, 76 68 C88 70, 96 78, 92 92
                   C86 100, 60 102, 34 100 L14 96 Z"
                fill="#100626" stroke="#ff2a85" stroke-width="1.8" filter="url(#glowMag)"/>
          <!-- Cyber visor eye -->
          <rect x="69" y="13" width="12" height="4" rx="1.5" fill="#00f0ff" filter="url(#glowCyan)"/>
          <!-- Neon wing circuit line -->
          <path d="M36 82 L64 78 L78 85" fill="none" stroke="#00f0ff" stroke-width="1.4"/>
          <text x="54" y="114" text-anchor="middle" fill="#ff7ab6" font-family="monospace" font-size="9" letter-spacing="1.5">GOOSE</text>
        </g>

        <!-- CYBER-PELICAN (RIGHT) -->
        <g transform="translate(376, 40)">
          <!-- Pelican body + iconic throat pouch -->
          <path d="M98 102 C108 86, 98 70, 78 66 L66 64 C66 44, 68 24, 58 14 C50 6, 36 8, 32 16
                   L4 22 L6 28 C14 42, 26 48, 40 44 C44 54, 42 66, 38 74 C24 78, 18 90, 26 100
                   C38 108, 72 108, 98 102 Z"
                fill="#100626" stroke="#00f0ff" stroke-width="1.8" filter="url(#glowCyan)"/>
          <!-- Glowing magenta pouch accent -->
          <path d="M10 27 C18 39, 28 43, 38 39" fill="none" stroke="#ff2a85" stroke-width="1.8" filter="url(#glowMag)"/>
          <!-- Cyber visor eye -->
          <rect x="38" y="14" width="12" height="4" rx="1.5" fill="#ff2a85" filter="url(#glowMag)"/>
          <!-- Wing circuit -->
          <path d="M54 80 L76 76 L90 86" fill="none" stroke="#39ff14" stroke-width="1.4"/>
          <text x="58" y="122" text-anchor="middle" fill="#00f0ff" font-family="monospace" font-size="9" letter-spacing="1.5">PELICAN</text>
        </g>
      </svg>
    </div>
  </header>

  <main id="gw-main" tabindex="-1">
  <!-- FLOCKWATCH COMPACT HEALTH STRIP & VIEW SWITCHER -->
  <section class="fw-strip" id="fw-health-strip">
    <div class="fw-strip-left">
      <span class="fw-grade" id="fw-strip-grade">--</span>
      <span style="font-weight:700;color:#d9f99d;letter-spacing:0.03em;">FLOCKWATCH</span>
      <span class="fw-pill" id="fw-strip-load">Load: --</span>
      <span class="fw-pill" id="fw-strip-ram">RAM Avail: --</span>
      <span class="fw-pill" id="fw-strip-temp">Temp: --</span>
      <span class="fw-pill" id="fw-strip-db">DB/WAL: --</span>
      <span class="fw-pill" id="fw-strip-flags">Flags: --</span>
    </div>
    <div class="view-tabs">
      <button class="view-tab active" id="tab-btn-security" onclick="switchView('security')">Security Ops</button>
      <button class="view-tab" id="tab-btn-flockwatch" onclick="switchView('flockwatch')">FlockWatch Telemetry</button>
      <button class="view-tab" id="tab-btn-pelicanbrief" onclick="switchView('pelicanbrief')">PelicanBrief Archive</button>
      <button class="view-tab" id="tab-btn-birdbrain" onclick="switchView('birdbrain')">BirdBrain Baselines</button>
    </div>
  </section>

  <!-- DEDICATED FLOCKWATCH TELEMETRY TAB -->
  <div id="view-flockwatch" style="display:none;">
    <section class="kpi-row">
      <div class="kpi">
        <div class="kpi-label">Flock Health</div>
        <div class="kpi-val green" id="fw-kpi-grade">--</div>
        <div class="kpi-sub" id="fw-kpi-score">Score -- / 100</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Local Load (1m / 5m)</div>
        <div class="kpi-val cyan" id="fw-kpi-load">--</div>
        <div class="kpi-sub" id="fw-kpi-temp">CPU Temp: --</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Local RAM Available</div>
        <div class="kpi-val green" id="fw-kpi-ram">--</div>
        <div class="kpi-sub" id="fw-kpi-ram-sub">Used / Total</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">GooseWatch Service</div>
        <div class="kpi-val cyan" id="fw-kpi-gw">--</div>
        <div class="kpi-sub" id="fw-kpi-gw-sub">RSS / Restarts 1h</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">SQLite DB / WAL</div>
        <div class="kpi-val" id="fw-kpi-db">--</div>
        <div class="kpi-sub" id="fw-kpi-disk">SD Disk Free</div>
      </div>
    </section>

    <section class="fw-spark-grid">
      <div class="fw-spark-card">
        <div class="fw-spark-hdr"><span>Local 1m Load Average</span><strong id="fw-sp-load-val" class="mono">--</strong></div>
        <div id="fw-sp-load"></div>
      </div>
      <div class="fw-spark-card">
        <div class="fw-spark-hdr"><span>Local RAM Available (MB)</span><strong id="fw-sp-ram-val" class="mono">--</strong></div>
        <div id="fw-sp-ram"></div>
      </div>
      <div class="fw-spark-card">
        <div class="fw-spark-hdr"><span>SQLite DB + WAL Size (MB)</span><strong id="fw-sp-db-val" class="mono">--</strong></div>
        <div id="fw-sp-db"></div>
      </div>
    </section>

    <section class="panel">
      <div class="panel-hdr">
        <div class="panel-title">HonkSec Resource Telemetry &amp; 24h Rollups (Verified by Rattle flockwatch-audit)</div>
        <div style="display:flex;gap:8px;align-items:center;">
          <span class="dim" id="fw-last-sample">Last sample: --</span>
          <button type="button" class="chip" data-density-toggle title="Smaller rows in every table">Compact</button>
          <button onclick="loadFlockWatch()">Refresh</button>
        </div>
      </div>
      <div class="table-wrap">
        <table class="dense">
          <thead>
            <tr>
              <th scope="col">Resource</th>
              <th scope="col">Kind</th>
              <th scope="col">Classification</th>
              <th scope="col">Severity</th>
              <th scope="col">Avg / p95 ms (24h)</th>
              <th scope="col">RSS MB</th>
              <th scope="col">HB Age</th>
              <th scope="col">Fail / Rst 1h</th>
              <th scope="col">Action</th>
            </tr>
          </thead>
          <tbody id="fw-resources-body">
            <tr><td colspan="9" class="dim">Loading FlockWatch telemetry...</td></tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="panel">
      <div class="panel-hdr">
        <div class="panel-title">Bounded Self-Healing &amp; Circuit-Breaker Audit Log</div>
        <span class="dim" id="fw-heals-sub">Max 2 GooseWatch restarts/hr · Hung sensors &gt; 300s · WAL &gt;= 32 MB</span>
      </div>
      <div class="table-wrap">
        <table class="dense">
          <thead>
            <tr>
              <th scope="col">Timestamp</th>
              <th scope="col">Resource</th>
              <th scope="col">Action</th>
              <th scope="col">Outcome</th>
              <th scope="col">Detail</th>
            </tr>
          </thead>
          <tbody id="fw-heals-body">
            <tr><td colspan="5" class="dim">No self-heal actions recorded.</td></tr>
          </tbody>
        </table>
      </div>
    </section>
  </div>

  <!-- DEDICATED PELICANBRIEF DAILY ARCHIVE TAB -->
  <div id="view-pelicanbrief" style="display:none;">
    <section class="pb-toolbar">
      <div class="pb-title-wrap">
        <div class="pb-icon" title="PelicanBrief">PB</div>
        <div>
          <h2 style="margin:0; font-size:1.1rem; letter-spacing:0.06em;">PELICANBRIEF // DAILY SECURITY REPORT ARCHIVE</h2>
          <div class="dim" style="font-size:0.8rem;" id="pb-subtitle">Formally verified 24-hour homelab posture report (Rattle pelicanbrief-audit + GooseIntel + FlockWatch)</div>
        </div>
      </div>
      <div class="pb-controls">
        <label for="pb-date-select" class="dim" style="font-size:0.82rem;">Brief Date:</label>
        <select id="pb-date-select" onchange="loadPelicanBriefDate(this.value)">
          <option value="">Loading archived briefs...</option>
        </select>
        <button type="button" class="chip" data-density-toggle title="Smaller rows in every table">Compact</button>
        <button id="pb-refresh-btn" class="btn" type="button" style="min-height:40px; min-width:96px;" onclick="refreshPelicanBrief()">Refresh</button>
        <span id="pb-refresh-status" class="dim mono" style="font-size:0.75rem;"></span>
      </div>
    </section>

    <section class="pb-hero">
      <div class="pb-grade-box">
        <div class="dim" style="font-size:0.74rem; text-transform:uppercase; letter-spacing:0.08em;">Posture Grade</div>
        <div class="pb-grade-val pb-grade-UNKNOWN" id="pb-grade">--</div>
        <div class="mono" style="margin-top:6px; font-size:0.85rem;" id="pb-status">STATUS: --</div>
        <div class="dim mono" style="margin-top:4px; font-size:0.78rem;" id="pb-score">Threat Score: -- / 100</div>
      </div>
      <div>
        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">
          <h3 style="margin:0; font-size:1rem;" id="pb-headline">Select a date to view the daily PelicanBrief</h3>
          <span class="dim mono" style="font-size:0.78rem;" id="pb-generated">Generated: --</span>
        </div>
        <p style="margin:10px 0 8px 0; line-height:1.5; font-size:0.9rem;" id="pb-verdict">No brief loaded yet.</p>
        <div class="pb-meta-pills" id="pb-pills"></div>
      </div>
    </section>

    <div class="pb-grid-2">
      <section class="panel">
        <div class="panel-head">
          <h2>TOP CONCERNS &amp; RECOMMENDED ACTIONS</h2>
          <span class="dim" id="pb-driver-label">Primary Driver: --</span>
        </div>
        <div style="padding:12px 16px;">
          <div class="dim" style="font-size:0.76rem; text-transform:uppercase; margin-bottom:6px;">Key Concerns</div>
          <ul class="pb-list" id="pb-concerns"><li class="dim">Loading...</li></ul>
          <div class="dim" style="font-size:0.76rem; text-transform:uppercase; margin:12px 0 6px 0;">Recommended Actions</div>
          <ul class="pb-list" id="pb-actions"><li class="dim">Loading...</li></ul>
        </div>
      </section>

      <section class="panel">
        <div class="panel-head">
          <h2>FLOCKWATCH 24H PERFORMANCE SUMMARY (VIA GOOSEINTEL)</h2>
          <span class="pill green" id="pb-fw-badge">FlockWatch: --</span>
        </div>
        <div style="padding:12px 16px;">
          <p style="margin:0 0 10px 0; line-height:1.5; font-size:0.86rem;" id="pb-fw-summary">No FlockWatch performance summary recorded in this brief.</p>
          <div class="pb-meta-pills" id="pb-fw-pills"></div>
          <ul class="pb-list" style="margin-top:10px;" id="pb-fw-takeaways"></ul>
        </div>
      </section>
    </div>

    <section class="panel" style="margin-bottom:14px;" id="pb-bb-panel">
      <div class="panel-head">
        <h2>BIRDBRAIN BEHAVIORAL BASELINES</h2>
        <span class="pill cyan" id="pb-bb-badge">BirdBrain: --</span>
      </div>
      <div style="padding:12px 14px;">
        <div class="dim" style="font-size:0.84rem; margin-bottom:8px;" id="pb-bb-summary">Per-host behavioral fingerprinting summary (read-only; learning baselines never inflate PelicanBrief grade).</div>
        <div class="bb-filter-row" id="pb-bb-pills"></div>
      </div>
    </section>

    <section class="panel" style="margin-bottom:14px;" id="pb-gb-panel">
      <div class="panel-head">
        <h2>GREENBONE LAN EXPOSURE (WEEKLY SNAPSHOT)</h2>
        <span class="pill cyan" id="pb-gb-badge">Greenbone: --</span>
      </div>
      <div style="padding:12px 14px;">
        <div class="dim" style="font-size:0.84rem; margin-bottom:8px;" id="pb-gb-summary">Read-only weekly LAN vulnerability snapshot exported after Saturday scans (Greenbone stays powered off between scans; accepted/low findings never inflate PelicanBrief grade).</div>
        <div class="bb-filter-row" id="pb-gb-pills" style="margin-bottom:10px;"></div>
        <div class="tbl-wrap" id="pb-gb-table-wrap" style="display:none;">
          <table class="dense">
            <thead>
              <tr>
                <th scope="col">Host</th>
                <th scope="col">Findings</th>
                <th scope="col">Max CVSS</th>
                <th scope="col">Open Ports</th>
                <th scope="col">Top Active Finding</th>
              </tr>
            </thead>
            <tbody id="pb-gb-body"><tr><td colspan="5" class="dim">No High/Medium findings.</td></tr></tbody>
          </table>
        </div>
      </div>
    </section>

    <section class="panel" style="margin-bottom:14px;">
      <div class="panel-head">
        <h2>PER-TOOL 24H BREAKDOWN</h2>
        <span class="dim" id="pb-tools-sub">All HonkSec modules</span>
      </div>
      <div class="tbl-wrap">
        <table class="dense">
          <thead>
            <tr>
              <th scope="col">Module</th>
              <th scope="col">Total 24h</th>
              <th scope="col">Critical</th>
              <th scope="col">High</th>
              <th scope="col">Medium</th>
              <th scope="col">Low / Info</th>
              <th scope="col">Actionable</th>
            </tr>
          </thead>
          <tbody id="pb-tools-body"><tr><td colspan="7" class="dim">Loading...</td></tr></tbody>
        </table>
      </div>
    </section>

    <div class="pb-grid-2">
      <section class="panel">
        <div class="panel-head">
          <h2>GOOSECHAIN KILL-CHAIN INCIDENTS (24H)</h2>
          <span class="dim" id="pb-chains-sub">--</span>
        </div>
        <div class="tbl-wrap">
          <table class="dense">
            <thead>
              <tr><th scope="col">Time</th><th scope="col">Risk</th><th scope="col">Entity</th><th scope="col">Summary</th></tr>
            </thead>
            <tbody id="pb-chains-body"><tr><td colspan="4" class="dim">None in 24h window.</td></tr></tbody>
          </table>
        </div>
      </section>

      <section class="panel">
        <div class="panel-head">
          <h2>GOOSEINTEL EXTERNAL ATTACKER DOSSIERS</h2>
          <span class="dim" id="pb-intel-sub">--</span>
        </div>
        <div class="tbl-wrap">
          <table class="dense">
            <thead>
              <tr><th scope="col">IP &amp; ASN</th><th scope="col">Score</th><th scope="col">Local Impact</th><th scope="col">Attribution &amp; Verdict</th></tr>
            </thead>
            <tbody id="pb-intel-body"><tr><td colspan="4" class="dim">No external dossiers.</td></tr></tbody>
          </table>
        </div>
      </section>
    </div>

    <section class="panel">
      <div class="panel-head">
        <h2>TOP NOISY / SUSPICIOUS DEVICES (24H)</h2>
        <span class="dim">By non-noise event volume &amp; max severity</span>
      </div>
      <div class="tbl-wrap">
        <table class="dense">
          <thead>
            <tr><th scope="col">Device / IP</th><th scope="col">Events (24h)</th><th scope="col">Actionable</th><th scope="col">Max Risk</th></tr>
          </thead>
          <tbody id="pb-devices-body"><tr><td colspan="4" class="dim">None recorded.</td></tr></tbody>
        </table>
      </div>
    </section>
  </div>

  <!-- DEDICATED BIRDBRAIN BEHAVIORAL FINGERPRINTER TAB -->
  <div id="view-birdbrain" style="display:none;">
    <section class="pb-toolbar">
      <div class="pb-title-wrap">
        <div class="pb-icon" style="border-color:rgba(45,212,191,0.7); color:#2dd4bf;" title="BirdBrain">BB</div>
        <div>
          <h2 style="margin:0; font-size:1.1rem; letter-spacing:0.06em;">BIRDBRAIN // PER-HOST BEHAVIORAL FINGERPRINTER</h2>
          <div class="dim" style="font-size:0.8rem;">Formally verified #![total] Rattle drift scorer (birdbrain-audit) with frozen-baseline anti-poisoning guardrails</div>
        </div>
      </div>
      <div class="pb-controls">
        <input type="search" id="bb-search" class="bb-search" aria-label="Filter host profiles" placeholder="Filter host IP, name, VLAN..." oninput="bbRenderProfilesTable()" />
        <button type="button" class="chip" data-density-toggle title="Smaller rows in every table">Compact</button>
        <button class="btn" onclick="loadBirdBrain()">Refresh</button>
      </div>
    </section>

    <div class="bb-banner" id="bb-mode-banner">
      <div>
        <div class="bb-banner-title" id="bb-banner-title">OBSERVATION / 7-DAY LEARNING MODE ACTIVE</div>
        <div class="bb-banner-text" id="bb-banner-text">
          Baselines learn passively for 7 distinct calendar days and then automatically freeze. Auto-suppression stays mathematically locked OFF until a host reaches Day 7+ and is Frozen + Nominal. Novel behavior on frozen hosts appears below as Drift Candidates for your explicit approval.
        </div>
      </div>
      <span class="pill cyan" id="bb-banner-pill">Anti-Poisoning Guard: ON</span>
    </div>

    <section class="kpi-row">
      <div class="kpi">
        <div class="kpi-label">Profiled Hosts</div>
        <div class="kpi-val cyan" id="bb-kpi-total">--</div>
        <div class="kpi-sub" id="bb-kpi-active">Active in 24h</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Learning / Frozen</div>
        <div class="kpi-val green" id="bb-kpi-maturity">--</div>
        <div class="kpi-sub" id="bb-kpi-suppress">-- suppress-eligible</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Pending Drift</div>
        <div class="kpi-val purple" id="bb-kpi-drift">--</div>
        <div class="kpi-sub">Awaiting operator review</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Anomalies (24h)</div>
        <div class="kpi-val magenta" id="bb-kpi-anom">--</div>
        <div class="kpi-sub">Behavioral / Severe</div>
      </div>
    </section>

    <section class="panel" style="margin-bottom:14px;" id="bb-drift-panel">
      <div class="panel-head" style="flex-wrap:wrap; gap:8px;">
        <h2>DRIFT CANDIDATES (ANTI-POISONING REVIEW QUEUE)</h2>
        <div class="bb-filter-row">
          <button type="button" class="bb-pill-btn active" aria-pressed="true" id="bb-df-pending" onclick="setBbDriftFilter('pending')">Pending</button>
          <button type="button" class="bb-pill-btn" aria-pressed="false" id="bb-df-approved" onclick="setBbDriftFilter('approved')">Approved</button>
          <button type="button" class="bb-pill-btn" aria-pressed="false" id="bb-df-dismissed" onclick="setBbDriftFilter('dismissed')">Dismissed</button>
          <button type="button" class="bb-pill-btn" aria-pressed="false" id="bb-df-all" onclick="setBbDriftFilter('all')">All</button>
        </div>
      </div>
      <div class="tbl-wrap">
        <table class="dense">
          <thead>
            <tr>
              <th scope="col">Host</th>
              <th scope="col">Type</th>
              <th scope="col">Observed Value</th>
              <th scope="col">Detail</th>
              <th scope="col">Hits</th>
              <th scope="col">Status</th>
              <th scope="col">Action</th>
            </tr>
          </thead>
          <tbody id="bb-drift-body"><tr><td colspan="7" class="dim">Loading drift candidates...</td></tr></tbody>
        </table>
      </div>
    </section>

    <section class="panel" id="bb-profiles-panel">
      <div class="panel-head">
        <h2>HOST BEHAVIORAL FINGERPRINTS</h2>
        <span class="dim" id="bb-profiles-sub">--</span>
      </div>
      <div class="tbl-wrap">
        <table class="dense">
          <thead>
            <tr>
              <th scope="col">Host / VLAN</th>
              <th scope="col">Maturity</th>
              <th scope="col">24h Schedule (local time)</th>
              <th scope="col">Baseline Footprint</th>
              <th scope="col">24h Vol</th>
              <th scope="col">Score / Class</th>
              <th scope="col">Baseline Lock</th>
            </tr>
          </thead>
          <tbody id="bb-profiles-body"><tr><td colspan="7" class="dim">Loading host fingerprints...</td></tr></tbody>
        </table>
      </div>
    </section>
  </div>

  <div id="view-security">
  <!-- NEEDS ATTENTION: un-suppressed HIGH / CRITICAL alerts grouped by device -->
  <section class="panel" id="attention-panel" aria-labelledby="attention-title">
    <div class="panel-hdr">
      <h2 class="panel-title" id="attention-title" style="margin:0;">Needs Attention</h2>
      <span class="dim" id="attention-sub">Loading...</span>
    </div>
    <div id="attention-body"><div class="dim">Loading critical and high alerts...</div></div>
  </section>

  <!-- HONKSEC // COMMANDER MODULE FEEDS -->
<section class="panel feeds-panel">
  <div class="panel-head">
    <h2>HONKSEC // COMMANDER MODULE FEEDS</h2>
    <span class="dim" id="feeds-subtitle">Click a module card to filter the entire dashboard</span>
  </div>
  <div class="feeds-grid" id="module-feeds-strip">
    <div class="dim">Loading connected HonkSec tool feeds...</div>
  </div>
  <!-- Filled by renderFeedDetails(). Two parts, so that a refresh does not clear the settings preview. -->
  <div class="feed-details" id="feed-details" role="region" aria-labelledby="feed-details-title" hidden>
    <div class="feed-details-head">
      <h2 id="feed-details-title" tabindex="-1">Plugin</h2>
      <button type="button" class="secondary" aria-label="Close plugin details" data-gw-action="feed-close">&times;</button>
    </div>
    <div id="feed-facts"></div>
    <div id="feed-settings"></div>
  </div>
</section>

<!-- GOOSECAGE & PELICANCASE // CONTAINMENT & FORENSIC TRIAGE -->
<section class="panel" id="cage-triage-panel" style="margin-bottom:14px;">
  <div class="panel-head">
    <h2><img class="gw-panel-icon" src="/static/icons/goosecage.png" alt=""><img class="gw-panel-icon" src="/static/icons/pelicancase.png" alt="">GOOSECAGE &amp; PELICANCASE // CONTAINMENT &amp; TRIAGE</h2>
    <div style="display:flex; gap:8px; align-items:center;">
      <span class="dim" id="cage-triage-status">Loading quarantine &amp; triage status...</span>
      <button class="btn-sm" data-gw-action="cage-triage-refresh">Refresh</button>
    </div>
  </div>
  <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(280px, 1fr)); gap:12px;">
    <div class="kv">
      <strong><img class="gw-mini-icon" src="/static/icons/goosecage.png" alt="">GooseCage Quarantine Audit</strong>
      <div id="goosecage-audit-list" class="dim" style="margin-top:6px;">No quarantine actions recorded.</div>
    </div>
    <div class="kv">
      <strong><img class="gw-mini-icon" src="/static/icons/pelicancase.png" alt="">PelicanCase Triage Bundles</strong>
      <div id="pelicancase-bundle-list" class="dim" style="margin-top:6px;">No triage bundles captured yet.</div>
    </div>
  </div>
</section>

<!-- TOP KPI CARDS -->
  <section class="kpi-row">
    <div class="kpi">
      <div class="kpi-label">Archived Events</div>
      <div class="kpi-val cyan" id="kpi-total">--</div>
      <div class="kpi-sub" id="kpi-total-sub">SQLite + FTS5</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Honeypot Hits</div>
      <div class="kpi-val crit" id="kpi-hp">--</div>
      <div class="kpi-sub">honeypot addresses</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Actionable (High/Crit)</div>
      <div class="kpi-val crit" id="kpi-act">--</div>
      <div class="kpi-sub" id="kpi-act-sub">Un-suppressed alerts</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Unique Scanners</div>
      <div class="kpi-val" id="kpi-devs">--</div>
      <div class="kpi-sub" id="kpi-devs-sub">Distinct source MAC/IP</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">CrowdSec / Noise</div>
      <div class="kpi-val green" id="kpi-cs">--</div>
      <div class="kpi-sub" id="kpi-noise-sub">WAN hits blocked / noise</div>
    </div>
  </section>

  <!-- GOOSECHAIN KILL-CHAIN INCIDENTS CALLOUT -->
  <section class="chain-callout" id="chain-callout">
    <div>
      <div class="chain-callout-title">&#9889; MITRE ATT&amp;CK Kill-Chain Incidents (GooseChain)</div>
      <div class="chain-callout-sub" id="chain-callout-sub">Loading correlated multi-stage incidents...</div>
    </div>
    <div style="display:flex;gap:8px;align-items:center;">
      <button onclick="filterKillChainIncidents()" style="background:rgba(245,158,11,0.22);border:1px solid rgba(251,191,36,0.7);color:#fde68a;">View Kill-Chain Incidents</button>
    </div>
  </section>

  <!-- SEARCH & FILTER PANEL -->
  <section class="panel">
    <div class="panel-hdr">
      <div class="panel-title">Search &amp; Signal Triage (FTS5)</div>
      <div style="display:flex;gap:8px;">
        <button class="secondary" onclick="resetFilters()">Reset Filters</button>
        <button onclick="loadAll()">Refresh</button>
      </div>
    </div>
    <div class="filters">
      <input id="f-q" aria-label="Search events" type="text" maxlength="200" placeholder="Search device, IP, MAC, vendor, signature, policy, flag..." oninput="debounceSearch()">
      <select id="f-tool" aria-label="Module" onchange="onToolFilterChange()"><option value="all">All Modules</option></select>
      <select id="f-kind" aria-label="Kind" onchange="loadEvents(0)">
        <option value="all">Kind: All</option>
        <option value="honeypot">Honeypot</option>
        <option value="recon">Recon (GooseEye)</option>
        <option value="sentinel">Privilege / Persistence (GooseSentinel)</option>
        <option value="beacon">Outbound C2 / Exfil (GooseBeacon)</option>
        <option value="supply">Supply Chain (GooseSupply)</option>
        <option value="trap">Canary / Auth Trap (GooseTrap)</option>
        <option value="edge">Perimeter / Attack Surface (GooseEdge)</option>
        <option value="chain">Kill-Chain Incidents (GooseChain)</option>
        <option value="flock">Performance / Self-Heal (FlockWatch)</option>
        <option value="intel">Threat Intel / Dossiers (GooseIntel)</option>
        <option value="brief">Daily Brief (PelicanBrief)</option>
        <option value="ips">IPS Threat</option>
        <option value="firewall">Firewall Block</option>
        <option value="flow">Traffic Flow</option>
      </select>
      <select id="f-risk" aria-label="Risk" onchange="loadEvents(0)">
        <option value="all">Risk: All</option>
        <option value="4">CRITICAL (4)</option>
        <option value="3">HIGH (3)</option>
        <option value="2">MEDIUM (2)</option>
        <option value="1">LOW (1)</option>
        <option value="0">INFO (0)</option>
      </select>
      <select id="f-vlan" aria-label="Source VLAN" onchange="loadEvents(0)">
        <option value="all">VLAN: All</option>
      </select>
      <input id="f-port" aria-label="Target port" type="number" min="0" max="65535" placeholder="Dst Port (e.g. 22)" onchange="loadEvents(0)">
      <select id="f-range" aria-label="Time range" onchange="loadAll()">
        <option value="24h">Last 24h</option>
        <option value="7d" selected>Last 7 days</option>
        <option value="30d">Last 30 days</option>
        <option value="all">All Time</option>
      </select>
    </div>
    <div class="filter-toggles">
      <label class="toggle-lbl">
        <input id="f-hide-noise" type="checkbox" checked onchange="loadAll()">
        Hide suppressed / known noise (Greenbone scan window &amp; routine IoT blocks)
      </label>
      <label class="toggle-lbl">
        <input id="f-cs-only" type="checkbox" onchange="loadEvents(0)">
        CrowdSec-blocked WAN hits only
      </label>
      <label class="toggle-lbl">
        <input id="f-rollup" type="checkbox" onchange="loadEvents(0)">
        Fold alerts covered by GooseChain incidents
      </label>
    </div>
  </section>

  <!-- TOP SCANNERS & TOP PROBED PORTS -->
  <section class="split">
    <div class="panel" style="margin-bottom:0">
      <div class="panel-hdr">
        <div class="panel-title">Top Scanning Devices</div>
        <span class="dim">Click a row to filter events</span>
      </div>
      <div class="tbl-wrap">
        <table>
          <thead>
            <tr>
              <th scope="col">Device / Source</th>
              <th scope="col">VLAN</th>
              <th scope="col">Hits</th>
              <th scope="col">Ports</th>
              <th scope="col">Max Risk</th>
            </tr>
          </thead>
          <tbody id="tbl-scanners">
            <tr><td colspan="5" class="dim">Loading...</td></tr>
          </tbody>
        </table>
      </div>
    </div>

    <div class="panel" style="margin-bottom:0">
      <div class="panel-hdr">
        <div class="panel-title">Top Probed Ports</div>
        <span class="dim">Click a port to filter</span>
      </div>
      <div class="tbl-wrap">
        <table>
          <thead>
            <tr>
              <th scope="col">Port</th>
              <th scope="col">Service</th>
              <th scope="col">Hits</th>
              <th scope="col">Sources</th>
            </tr>
          </thead>
          <tbody id="tbl-ports">
            <tr><td colspan="4" class="dim">Loading...</td></tr>
          </tbody>
        </table>
      </div>
    </div>
  </section>

  <!-- EVENT STREAM TABLE -->
  <section class="panel" id="event-stream-panel">
    <div class="panel-hdr">
      <div class="panel-title">Security Event Stream</div>
      <span class="dim" id="events-count-lbl">--</span>
    </div>
    <div class="tel-strip" id="tel-strip"><span class="dim">Loading...</span></div>
    <div class="chip-row" role="group" aria-label="View and one-click filters">
      <span class="view-toggle">
        <button type="button" class="chip" data-stream-view="events" title="One row per event, newest first">All events</button>
        <button type="button" class="chip" data-stream-view="incidents" title="One row per burst: events from one source with no gap over 30 minutes, highest priority first">Incidents</button>
      </span>
      <button type="button" class="chip" data-chip="actionable" title="HIGH or CRITICAL, and not suppressed">Actionable</button>
      <button type="button" class="chip" data-chip="honeypot" title="Something touched a honeypot address">Honeypot</button>
      <button type="button" class="chip" data-chip="cross_vlan" title="Source and target are on different VLANs">Cross-VLAN</button>
      <button type="button" class="chip" data-chip="lateral_port" title="Target port is used for remote access, file sharing, databases or containers">Lateral Ports</button>
      <button type="button" class="chip" data-chip="unknown_device" title="Source is not in the client list">Unknown Device</button>
      <button type="button" class="chip" data-chip="wan_inbound" title="Came in from the internet">WAN Inbound</button>
      <button type="button" class="chip" data-chip="port_sweep" title="One source tried at least 5 ports within 10 minutes">Port Sweep</button>
      <button type="button" class="chip" data-chip="suppressed" title="Only events hidden as known noise or by a rule">Suppressed</button>
      <span class="chip-gap"></span>
      <span class="dim kbd-hint"><kbd>/</kbd> search <kbd>j</kbd> <kbd>k</kbd> move <kbd>Enter</kbd> open <kbd>Esc</kbd> close</span>
      <button type="button" class="chip" data-density-toggle title="One line per event">Compact</button>
    </div>
    <div class="chip-row" id="filter-row" role="group" aria-label="Active filters" hidden></div>
    <div class="chip-row" role="group" aria-label="Saved views, columns and export">
      <span class="dim">Views</span>
      <span id="view-chips" style="display:contents"></span>
      <button type="button" class="chip" data-gw-action="menu" data-gw-value="views-panel" aria-expanded="false" aria-controls="views-panel">Save or manage views</button>
      <span class="chip-gap"></span>
      <button type="button" class="chip" data-gw-action="menu" data-gw-value="columns-panel" aria-expanded="false" aria-controls="columns-panel">Columns</button>
      <span class="dim">Export events (first 1,000)</span>
      <button type="button" class="chip" data-gw-action="export-events" data-gw-value="csv" title="Download the first 1,000 matching events, in the event list's order">CSV</button>
      <button type="button" class="chip" data-gw-action="export-events" data-gw-value="json" title="Download the first 1,000 matching events, in the event list's order">JSON</button>
    </div>
    <div class="view-notice" id="view-notice" role="status"></div>
    <div class="stream-menu" id="views-panel" hidden>
      <form id="view-save-form">
        <input name="view_name" type="text" maxlength="60" aria-label="Name for a new view" placeholder="Name for a new view">
        <button type="submit">Save what is on screen</button>
      </form>
      <div id="view-list"></div>
      <div class="menu-row">
        <button type="button" class="chip" data-gw-action="view-export">Export my views</button>
        <button type="button" class="chip" data-gw-action="view-import">Import views</button>
        <input type="file" id="view-import-file" accept=".json,application/json" hidden>
        <span class="dim">Kept in this browser only. A view holds filters and display settings, never events.</span>
      </div>
    </div>
    <div class="stream-menu" id="columns-panel" hidden></div>
    <div class="new-data" id="new-data" hidden>
      <span>New data available. The list was left as it is while you read.</span>
      <button type="button" class="secondary" data-gw-action="show-new">Show it</button>
    </div>
    <div class="tbl-wrap">
      <table id="events-table">
        <thead><tr id="events-head"></tr></thead>
        <tbody id="tbl-events">
          <tr><td colspan="7" class="dim">Loading...</td></tr>
        </tbody>
      </table>
      <table id="incidents-table" hidden>
        <thead><tr id="incidents-head"></tr></thead>
        <tbody id="tbl-incidents"></tbody>
      </table>
    </div>
    <div class="pager">
      <span id="pager-info">--</span>
      <div style="display:flex;gap:8px;">
        <button class="secondary" id="btn-prev" onclick="pageStep(-1)">Prev</button>
        <button class="secondary" id="btn-next" onclick="pageStep(1)">Next</button>
      </div>
    </div>
  </section>

  <!-- SUPPRESSION RULES MANAGER -->
  <section class="panel">
    <div class="panel-hdr">
      <div class="panel-title">Noise Suppression Rules</div>
      <span class="dim">Managed in SQLite &amp; re-scored by Rattle honeypot-audit</span>
    </div>
    <div class="tbl-wrap">
      <table>
        <thead>
          <tr>
            <th scope="col">ID</th>
            <th scope="col">Source MAC / IP</th>
            <th scope="col">Kind</th>
            <th scope="col">Port</th>
            <th scope="col">Policy Match</th>
            <th scope="col">Note</th>
            <th scope="col">Action</th>
          </tr>
        </thead>
        <tbody id="tbl-rules">
          <tr><td colspan="7" class="dim">Loading...</td></tr>
        </tbody>
      </table>
    </div>
  </section>

  </div>
  </main>

  <footer style="margin-top:20px;padding-top:12px;border-top:1px solid rgba(157,78,221,0.28);display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px;font-family:var(--mono);font-size:11px;color:var(--text-dim);">
    <span><strong style="color:var(--cyan)">GOOSEWATCH</strong> // KAIJU GRID &middot; Powered by Server Rattle <span style="color:var(--magenta)">#![total]</span> zero-axiom core</span>
    <span>LAN-only SQLite + FTS5 Archive &middot; Greenbone &amp; CrowdSec Aware</span>
  </footer>
</div>


<!-- EVENT DETAIL DRAWER -->
<div class="ev-drawer" id="ev-drawer" role="dialog" aria-labelledby="ev-drawer-title">
  <div class="ev-drawer-head">
    <h2 id="ev-drawer-title" tabindex="-1">Event</h2>
    <button type="button" class="secondary" aria-label="Close details" data-gw-action="close-event">&times;</button>
  </div>
  <div class="ev-drawer-body" id="ev-drawer-body"></div>
</div>

<!-- GOOSEINTEL EXTERNAL ATTACKER DOSSIER DRAWER -->
<div id="dossier-backdrop" class="dossier-backdrop" role="dialog" aria-modal="true" aria-labelledby="dossier-title" onclick="if(event.target===this) closeDossierDrawer()">
  <div class="dossier-drawer">
    <div class="dossier-head">
      <div style="min-width:0;">
        <div id="dossier-title" class="dossier-ip" role="heading" aria-level="2" tabindex="-1">--</div>
        <div id="dossier-meta" class="dossier-meta">Loading passive dossier...</div>
      </div>
      <button type="button" class="dossier-close" aria-label="Close dossier" onclick="closeDossierDrawer()">&times;</button>
    </div>
    <div id="dossier-body" class="dossier-body">
      <div class="dim">Loading strictly passive intelligence...</div>
    </div>
    <div class="dossier-foot">
      <button type="button" id="dossier-view-events-btn" class="dossier-btn" onclick="viewDossierEventsInSecurityOps()">View Events in Security Ops</button>
      <button type="button" class="dossier-btn secondary" onclick="closeDossierDrawer()">Close</button>
    </div>
  </div>
</div>

<!-- KEYBOARD SHORTCUT HELP -->
<dialog class="gw-help" id="gw-help" aria-labelledby="gw-help-title">
  <h2 id="gw-help-title">Keyboard shortcuts</h2>
  <dl>
    <dt><kbd>1</kbd> <kbd>2</kbd> <kbd>3</kbd> <kbd>4</kbd></dt><dd>Security Ops, PelicanBrief, BirdBrain, FlockWatch</dd>
    <dt><kbd>/</kbd></dt><dd>Search (Security Ops and BirdBrain)</dd>
    <dt><kbd>j</kbd> <kbd>k</kbd></dt><dd>Next or previous event or incident</dd>
    <dt><kbd>[</kbd> <kbd>]</kbd></dt><dd>Previous or next page of the event stream</dd>
    <dt><kbd>Enter</kbd></dt><dd>Open or close the selected row</dd>
    <dt><kbd>Esc</kbd></dt><dd>Close the open drawer, then clear the selection</dd>
    <dt><kbd>?</kbd></dt><dd>Show this help</dd>
  </dl>
  <label class="toggle-lbl"><input type="checkbox" id="keys-on" onchange="setKeysOn(this.checked)" checked> Use single-key shortcuts (Enter, Esc and Tab always work)</label>
  <div><button type="button" onclick="document.getElementById('gw-help').close()">Close</button></div>
</dialog>

<!-- Read out by screen readers: refresh results, errors, result counts -->
<div class="sr-only" id="gw-live" role="status" aria-live="polite"></div>
<!-- Tooltip text for keyboard focus and tap. Hidden from screen readers, which read the title itself. -->
<div class="gw-tip" id="gw-tip" aria-hidden="true" hidden></div>

<script>
// ============================================================================
// Client-side SPA controller for GooseWatch (KAIJU GRID)
// Pure vanilla JS - zero external frameworks or network dependencies.
// ============================================================================
let currentOffset = 0;
const PAGE_LIMIT = 60;
let lastTotalMatched = 0;
let expandedEventId = null;
let searchTimer = null;

// HTML-escape text for element content and quoted attribute values.
// also escapes ' and \ . Note that HTML attribute values are
// entity-decoded BEFORE inline handler JavaScript is compiled, so escaping alone cannot make
// data safe inside onclick="fn('...')"; dynamic handlers therefore use data-gw-* attributes
// plus the delegated listener below instead of embedding data in inline JavaScript.
function esc(s) {
  return String(s == null ? "" : s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
    .replace(/\\/g, "&#92;");
}

// ---------------------------------------------------------------------------
// Panel states: loading, no data yet, filtered out, error, stale
//
// Every panel loads through loadPanel(). Until the first answer its bodies say
// "Loading". If a request fails, a notice with a Retry button appears above the
// panel. Data that was already on screen stays there and is marked stale, so a
// failed request never looks like "no events" or "all clear".
// ---------------------------------------------------------------------------
// name: used in messages. bodies: ids of the elements that hold the data.
// at: selector of the element the notice goes above (default: the first body).
// load: repeats this panel's request only.
const GW_PANELS = {
  attention: { name: "Needs Attention", bodies: ["attention-body"], load: () => loadAttention() },
  feeds: { name: "Module feeds", bodies: ["module-feeds-strip"], load: () => loadFeeds() },
  cage: { name: "GooseCage audit", bodies: ["goosecage-audit-list"], load: () => loadCageAudit() },
  cases: { name: "PelicanCase bundles", bodies: ["pelicancase-bundle-list"], load: () => loadTriageBundles() },
  summary: { name: "Summary counts", bodies: [], at: "#view-security > .kpi-row", load: () => loadSummary() },
  telemetry: { name: "Event counts", bodies: ["tel-strip"], load: () => loadTelemetry() },
  scanners: { name: "Top scanners and ports", bodies: ["tbl-scanners", "tbl-ports"], at: "#view-security > .split", load: () => loadScanners() },
  events: { name: "Event stream", bodies: ["tbl-events"], load: () => loadEvents(currentOffset) },
  rules: { name: "Suppression rules", bodies: ["tbl-rules"], load: () => loadRules() },
  flockwatch: { name: "FlockWatch", bodies: ["fw-resources-body", "fw-heals-body"], at: "#fw-health-strip", load: () => loadFlockWatch() },
  birdbrain: { name: "BirdBrain baselines", bodies: ["bb-profiles-body"], at: "#bb-mode-banner", load: () => loadBirdBrainProfiles() },
  drift: { name: "BirdBrain drift queue", bodies: ["bb-drift-body"], load: () => loadBirdBrainDrift() },
  briefs: { name: "PelicanBrief archive", bodies: [], at: "#view-pelicanbrief .pb-hero", load: () => loadPelicanBriefsList() },
  brief: { name: "PelicanBrief", bodies: ["pb-concerns", "pb-actions", "pb-tools-body", "pb-chains-body", "pb-intel-body", "pb-devices-body"],
    at: "#view-pelicanbrief .pb-hero", load: () => loadPelicanBriefDate(pbWantedDate) },
  greenbone: { name: "Greenbone snapshot", bodies: [], at: "#pb-gb-summary", load: () => loadGreenboneSnapshot() },
  // The drawers show their own states, so these entries only serve the Retry button.
  "event-drawer": { name: "Event details", bodies: ["ev-drawer-title"], load: () => openEventDrawer(expandedEventId) },
  "dossier-drawer": { name: "Dossier", bodies: ["dossier-title"], load: () => openDossierDrawer(gwActiveDossierIp) },
  "event-context": { name: "Related events", bodies: ["ev-drawer-title"], load: () => loadEventContext(expandedEventId) },
  "entity-drawer": { name: "Entity view", bodies: ["dossier-title"], load: () => openEntityView(gwActiveDossierIp) },
};
const STATE_LABELS = { loading: "Loading.", empty: "No data yet.", filtered: "Nothing matches.", error: "Error.", stale: "Out of date.", unloaded: "Not loaded." };

/** One shared look for every state. The label is text, so colour is never the only sign. */
function stateHtml(kind, text, retryKey) {
  return '<div class="gw-state gw-state-' + kind + '"><strong>' + STATE_LABELS[kind] + '</strong> ' + esc(text || "")
    + (retryKey ? ' <button type="button" class="secondary" data-gw-action="retry" data-gw-value="' + esc(retryKey) + '">Retry</button>' : '') + '</div>';
}

/** The same state inside a panel body, wrapped to suit a table, a list, or a plain box. */
function stateInside(el, kind, text, retryKey) {
  const html = stateHtml(kind, text, retryKey);
  if (el.tagName === "TBODY") return '<tr><td colspan="' + el.closest("table").querySelectorAll("thead th").length + '">' + html + '</td></tr>';
  return el.tagName === "UL" ? "<li>" + html + "</li>" : html;
}

function showState(id, kind, text) {
  const el = document.getElementById(id);
  setHtml(el, stateInside(el, kind, text));
}

/** Say why a panel has no rows: nothing is stored at all, or the filters leave everything out. */
function showEmpty(id, filteredText) {
  if (gwAnyEvents === false) showState(id, "empty", "No events have been stored. They appear here after the collector or a module reports.");
  else showState(id, "filtered", filteredText);
}

let gwAnyEvents = null;   // whether any event is stored; null until something needed to know

/** Ask once whether any event is stored. Called only when an answer came back empty. */
async function checkAnyEvents() {
  if (gwAnyEvents) return;
  try {
    gwAnyEvents = Number((await apiGet("/api/events?range=all&hide_noise=0&limit=1")).total) > 0;
  } catch (e) { gwAnyEvents = null; }
}

/** Identify a control across a redraw by its tag, id, and data attributes. */
function controlKey(el) {
  return el.tagName + "#" + (el.id || "") + JSON.stringify({ ...el.dataset }) + (el.getAttribute("onclick") || "");
}

/**
 * Set an element's HTML only if it changed, and keep keyboard focus on the same
 * control when it did. Returns whether anything was redrawn.
 */
function setHtml(el, html) {
  if (el._gwHtml === html && el._gwFirst === el.firstChild) return false;
  const active = document.activeElement;
  const inside = active && active !== el && el.contains(active);
  const alike = () => [...el.querySelectorAll(active.tagName)].filter(n => controlKey(n) === key);
  const key = inside ? controlKey(active) : "";
  const at = inside ? alike().indexOf(active) : 0;
  el.innerHTML = html;
  el._gwHtml = html;
  el._gwFirst = el.firstChild;
  if (inside) focusOn(alike()[at] || alike()[0] || el);
  return true;
}

/** Refill a list of options, but not while the operator has it open or focused. */
function setOptions(sel, html) {
  if (document.activeElement === sel && sel._gwHtml !== undefined) return;
  setHtml(sel, html);
}

/** Focus an element without scrolling; plain elements are made focusable first. */
function focusOn(el) {
  if (!el) return;
  if (el.tabIndex < 0) el.tabIndex = -1;
  el.focus({ preventScroll: true });
}

function clockText(ms) {
  return new Date(ms).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

/** Set or clear the notice above a panel. The element is created on first use. */
function setNotice(key, html) {
  const p = GW_PANELS[key];
  if (!p.notice) {
    if (!html) return;
    const body = document.getElementById(p.bodies[0]);
    const at = p.at ? document.querySelector(p.at) : body.closest(".tbl-wrap") || body;
    p.notice = document.createElement("div");
    p.notice.className = "gw-notice";
    at.before(p.notice);
  }
  p.notice._gwHtml = null;   // always redraw: a Retry button may read "Retrying..."
  setHtml(p.notice, html);
}

/**
 * Load one panel. Never rejects, so one failing panel cannot stop the others.
 * @param {string} key  Entry in GW_PANELS.
 * @param {() => Promise<any>} fetchData
 * @param {(data: any) => any} render  Return false when the new data was not put on screen.
 * @param {{view?: string, failed?: () => void}} [opts]  view: what was asked for (filters, a date), so
 *   data kept from another view is labelled. failed: called when nothing was ever loaded.
 * @returns {Promise<boolean>} false if this request failed.
 */
async function loadPanel(key, fetchData, render, opts) {
  const p = GW_PANELS[key], o = opts || {}, view = o.view || "";
  const request = p.request = (p.request || 0) + 1;
  const busy = on => p.bodies.forEach(id => document.getElementById(id).setAttribute("aria-busy", String(on)));
  if (!p.updated) p.bodies.forEach(id => showState(id, "loading"));
  busy(true);
  try {
    const data = await fetchData();
    if (request !== p.request) return true;   // a newer request decides what is shown
    if (render(data) !== false) {
      p.updated = Date.now();
      p.view = view;
    }
    if (p.error) announce(p.name + " loaded again.");
    p.error = "";
    setNotice(key, "");
  } catch (err) {
    if (request !== p.request) return true;
    if (!p.error) announceFailure(p.name);
    p.error = String(err && err.message || err);
    if (p.updated) {
      setNotice(key, stateHtml("stale", p.name + " could not be refreshed. " + p.error + " Showing data from " + clockText(p.updated) + "."
        + (view !== p.view ? " It was loaded before your last change, so it may not match what you selected." : ""), key));
    } else {
      p.bodies.forEach(id => showState(id, "unloaded"));
      setNotice(key, stateHtml("error", p.name + " could not be loaded. " + p.error, key));
      if (o.failed) o.failed();
    }
  }
  busy(false);
  return !p.error;
}

/** Retry button: repeat only this panel's request, and keep the keyboard where it was. */
async function retryPanel(key, btn) {
  const p = GW_PANELS[key];
  if (!p) return;
  btn.textContent = "Retrying...";
  await p.load();
  // The button is gone after a success. Continue from the panel instead of the top of the page.
  if (!document.activeElement || document.activeElement === document.body) {
    focusOn(document.getElementById(p.bodies[0]) || document.querySelector(p.at));
  }
}

// Screen reader messages are collected briefly, so one refresh is read as one message.
const liveTexts = new Set(), liveFailures = new Set();
let liveTimer = null;

function announce(text) {
  if (text) liveTexts.add(text);
  clearTimeout(liveTimer);
  liveTimer = setTimeout(() => {
    const failed = liveFailures.size ? "Could not load: " + [...liveFailures].join(", ") + "." : "";
    document.getElementById("gw-live").textContent = [failed, ...liveTexts].filter(Boolean).join(" ");
    liveTexts.clear();
    liveFailures.clear();
  }, 400);
}

function announceFailure(name) {
  liveFailures.add(name);
  announce("");
}

// ---------------------------------------------------------------------------
// Auto-refresh: off unless the operator turns it on in this browser
// ---------------------------------------------------------------------------
const AUTO_SECONDS = [30, 60, 300];
let autoSeconds = 0;
let autoPaused = false;
let autoTimer = null;
let refreshBroke = false; // the last refresh ended with an error that no panel handled
let autoRunning = false;
let lastRefresh = 0;      // when the last refresh finished

/** Remember a browser preference. Storage may be blocked, and then it lasts until reload. */
function savePreference(name, value) {
  try { localStorage.setItem(name, value); } catch (e) { /* storage may be blocked */ }
}

function readPreference(name) {
  try { return localStorage.getItem(name) || ""; } catch (e) { return ""; }
}

function setAutoRefresh(seconds) {
  autoSeconds = AUTO_SECONDS.includes(Number(seconds)) ? Number(seconds) : 0;
  autoPaused = false;
  savePreference("gw-auto-refresh", String(autoSeconds));
  scheduleAutoRefresh();
}

function toggleAutoPause() {
  autoPaused = !autoPaused;
  scheduleAutoRefresh();
}

/** Start the countdown again, unless auto-refresh is off, paused, running, or the tab is hidden. */
function scheduleAutoRefresh() {
  clearTimeout(autoTimer);
  autoTimer = null;
  showRefreshInfo();
  if (!autoSeconds || autoPaused || autoRunning || document.hidden) return;
  autoTimer = setTimeout(runAutoRefresh, Math.max(0, lastRefresh + autoSeconds * 1000 - Date.now()));
}

async function runAutoRefresh() {
  autoRunning = true;
  try {
    await refreshInPlace();
    refreshBroke = false;
  } catch (err) {
    refreshStopped(err);
  } finally {   // whatever happened, the next refresh must still be planned
    autoRunning = false;
    finishRefresh();
  }
}

/** Report an error that no panel handled, once until a refresh works again. */
function refreshStopped(err) {
  console.error("Refresh stopped:", err);
  if (!refreshBroke) announce("The refresh stopped because of an unexpected error.");
  refreshBroke = true;
}

/** Note the time of a refresh and count down to the next one. */
function finishRefresh() {
  lastRefresh = Date.now();
  scheduleAutoRefresh();
}

function showRefreshInfo() {
  const btn = document.getElementById("auto-pause");
  btn.hidden = !autoSeconds;
  btn.textContent = autoPaused ? "Resume" : "Pause";
  document.getElementById("auto-secs").value = String(autoSeconds);
  const failed = Object.values(GW_PANELS).filter(p => p.error).length;
  document.getElementById("refresh-info").textContent = [
    autoPaused ? "Paused" : "",
    lastRefresh ? (refreshBroke ? "Refresh stopped unexpectedly at " : "Last refresh ") + clockText(lastRefresh) : "",
    failed ? failed + (failed === 1 ? " panel" : " panels") + " could not be loaded" : "",
  ].filter(Boolean).join(" · ");
}

/** Refresh what is on screen. Filters, page, selection, focus, and open drawers stay as they are. */
function refreshInPlace() {
  const jobs = [loadFlockWatch()];   // its strip is above every view
  if (gwCurrentView === "security") {
    jobs.push(loadFeeds(), loadCageAndTriage(), loadSummary(), loadTelemetry(), loadAttention(), loadScanners(), loadEvents(), loadRules());
  } else if (gwCurrentView === "birdbrain") {
    jobs.push(loadBirdBrain());
  } else if (gwCurrentView === "pelicanbrief") {
    jobs.push(loadPelicanBriefsList());
  }
  return Promise.all(jobs);
}

document.addEventListener("visibilitychange", scheduleAutoRefresh);

// ---------------------------------------------------------------------------
// Tooltips on keyboard focus and tap. The mouse keeps the browser's own title tooltip.
// ---------------------------------------------------------------------------
let lastPointer = "";     // "touch", "mouse" or "pen"
let tipFor = null;        // element whose tooltip is shown

function showTip(el) {
  const tip = document.getElementById("gw-tip");
  tipFor = el;
  tip.textContent = el.title;
  tip.hidden = false;
  const r = el.getBoundingClientRect(), t = tip.getBoundingClientRect();
  tip.style.left = Math.max(8, Math.min(r.left, innerWidth - t.width - 8)) + "px";
  tip.style.top = (r.bottom + t.height + 14 < innerHeight ? r.bottom + 6 : Math.max(8, r.top - t.height - 6)) + "px";
}

function hideTip() {
  tipFor = null;
  document.getElementById("gw-tip").hidden = true;
}

document.addEventListener("pointerdown", e => { lastPointer = e.pointerType; hideTip(); }, true);
// Focusing an element can scroll it into view, so its tooltip moves along instead of closing.
document.addEventListener("scroll", () => { if (tipFor && tipFor === document.activeElement) showTip(tipFor); else hideTip(); }, true);
document.addEventListener("focusout", hideTip);
document.addEventListener("focusin", e => {
  if (e.target.title && e.target.matches(":focus-visible")) showTip(e.target);
});
document.addEventListener("click", e => {
  // The tap still does what it does without a tooltip. A drawer that it opens hides the tooltip.
  const el = lastPointer === "touch" && e.target.closest ? e.target.closest("[title]") : null;
  if (el) showTip(el);
}, true);

// ---------------------------------------------------------------------------
// Keyboard help and drawers
// ---------------------------------------------------------------------------
let keysOn = true;        // single-key shortcuts; Enter, Esc and Tab always work

function setKeysOn(on) {
  keysOn = on;
  savePreference("gw-single-keys", on ? "on" : "off");
}

/** The browser's own modal dialog: it holds Tab, closes on Esc, and gives focus back. */
function openHelp() {
  document.getElementById("keys-on").checked = keysOn;
  document.getElementById("gw-help").showModal();
}

/** The drawer on top, or null. A dossier can lie over the event drawer. */
function topDrawer() {
  if (document.getElementById("dossier-backdrop").classList.contains("open")) return document.querySelector(".dossier-drawer");
  return expandedEventId ? document.getElementById("ev-drawer") : null;
}

/** Keep Tab and Shift+Tab inside the open drawer. */
function keepTabInDrawer(e) {
  const box = topDrawer();
  if (!box) return;
  const items = [...box.querySelectorAll('a[href], button, input, select, textarea, summary, [tabindex="0"]')]
    .filter(el => !el.disabled && el.getClientRects().length);
  const at = items.indexOf(document.activeElement);
  const inside = box.contains(document.activeElement);
  // A focused heading is inside but not in the list; the browser moves on from it correctly.
  if (inside && (e.shiftKey ? at > 0 : at < items.length - 1)) return;
  e.preventDefault();
  if (items.length) items[e.shiftKey ? items.length - 1 : 0].focus();
}

/** Give focus back to the control that opened a drawer, also if a refresh has redrawn it. */
function returnFocus(opener) {
  if (!opener || opener === document.body) return false;
  const el = opener.isConnected ? opener
    : [...document.querySelectorAll(opener.tagName)].find(n => controlKey(n) === controlKey(opener));
  if (!el || !el.getClientRects().length) return false;
  el.focus({ preventScroll: true });
  return true;
}

// ---------------------------------------------------------------------------
// View state: one-click filters, row density, and the URL that remembers them
// ---------------------------------------------------------------------------
const activeChips = new Set();
// Exact filters set from the detail drawer: a source (MAC or IP), a target address, a target VLAN,
// and a time window (since, until), which with a group is one incident's burst. "approx" only
// labels the window as a stand-in for events that could not be matched exactly.
const pins = { src: "", dst: "", dst_vlan: "", group: "", since: "", until: "", approx: "" };
const NO_WINDOW = { group: "", since: "", until: "", approx: "" };
const PIN_LABELS = { src: "Source", dst: "Target", dst_vlan: "To VLAN" };
let compactRows = false;
// Sort of each table as "field:direction". The API uses these when it gets no sort.
const DEFAULT_SORT = { events: "time:desc", incidents: "priority:desc" };
const sorts = { ...DEFAULT_SORT };
const visibleColumns = { events: [], incidents: [] };   // column ids in screen order, see COLUMNS
// URL parameters that hold each table's sort and columns.
const TABLE_PARAMS = { events: { sort: "sort", cols: "cols" }, incidents: { sort: "inc_sort", cols: "inc_cols" } };
let incidentView = false;     // events grouped into bursts instead of one row per event
let openIncident = null;      // group and times of the incident whose events are listed
let selectedEventId = null;   // row picked with j/k or a click
let eventsRequest = 0;        // drops answers that arrive after a newer request

// [URL parameter, control id, default]. Only values that differ from the default go in the URL.
const URL_FIELDS = [
  ["q", "f-q", ""], ["kind", "f-kind", "all"], ["risk", "f-risk", "all"],
  ["vlan", "f-vlan", "all"], ["port", "f-port", ""], ["range", "f-range", "7d"],
];
const URL_CHECKS = [["hide_noise", "f-hide-noise", true], ["crowdsec_only", "f-cs-only", false], ["rollup", "f-rollup", false]];

/** Filters, view, sort and columns that differ from the defaults, as URL parameters. */
function currentViewParams() {
  const p = new URLSearchParams();
  if (activeTool !== "all") p.set("source_tool", activeTool);
  for (const [name, id, dflt] of URL_FIELDS) {
    const v = document.getElementById(id).value.trim();
    if (v !== dflt) p.set(name, v);
  }
  for (const [name, id, dflt] of URL_CHECKS) {
    const on = document.getElementById(id).checked;
    if (on !== dflt) p.set(name, on ? "1" : "0");
  }
  if (activeChips.size) p.set("only", [...activeChips].join(","));
  for (const name in pins) if (pins[name]) p.set(name, pins[name]);
  if (incidentView) p.set("view", "incidents");
  for (const table in TABLE_PARAMS) {
    if (sorts[table] !== DEFAULT_SORT[table]) p.set(TABLE_PARAMS[table].sort, sorts[table]);
    const cols = visibleColumns[table].join(",");
    if (cols !== defaultColumns(table).join(",")) p.set(TABLE_PARAMS[table].cols, cols);
  }
  return p;
}

/** Density this browser remembers, or "" when there is none or storage is blocked. */
function storedDensity() {
  try { return localStorage.getItem("gw-density") || ""; } catch (e) { return ""; }
}

/** Write the current view to the address bar, so a reload or a bookmark brings it back. */
function saveViewToUrl() {
  const p = currentViewParams();
  if (compactRows) p.set("density", "compact");
  else if (storedDensity() === "compact") p.set("density", "comfortable");
  // An empty address opens the default saved view, so the plain dashboard has to say what it is.
  if (viewStore.default && !p.toString()) p.set("view", "events");
  if (expandedEventId) p.set("event", expandedEventId);
  const qs = p.toString().replace(/%2C/g, ",").replace(/%3A/g, ":");
  try {
    history.replaceState(null, "", location.pathname + (qs ? "?" + qs : "") + location.hash);
  } catch (e) { /* history may be unavailable in some embedded browsers */ }
}

/** Set the view when the page opens: from the address bar, else from the default saved view. */
function readViewFromUrl() {
  viewStore = readViews();
  const p = new URLSearchParams(location.search);
  const explicit = Object.keys(VIEW_RULES).some(name => p.has(name));
  const start = !explicit && viewStore.default && findView(viewStore.default);
  applyViewParams(start ? new URLSearchParams(start.params) : p, storedDensity());
}

/** Set every filter and display setting from URL parameters. Anything missing or invalid gets its default. */
function applyViewParams(p, density) {
  const tool = (p.get("source_tool") || "").toLowerCase();
  activeTool = /^[a-z0-9][a-z0-9_-]{0,47}$/.test(tool) ? tool : "all";
  document.getElementById("f-tool").value = activeTool;   // loadFeeds() fills this list later
  for (const [name, id, dflt] of URL_FIELDS) {
    const el = document.getElementById(id);
    const v = p.get(name);
    if (v === null) { el.value = dflt; continue; }
    // The VLAN list arrives later, so add the wanted entry now; loadSummary() names it.
    if (name === "vlan" && /^\d{1,4}$/.test(v) && !hasOption(id, v)) el.add(new Option("VLAN " + v, v));
    el.value = v;
    if (el.tagName === "SELECT" && el.selectedIndex < 0) el.value = dflt;
  }
  for (const [name, id, dflt] of URL_CHECKS) {
    document.getElementById(id).checked = p.has(name) ? p.get(name) === "1" : dflt;
  }
  activeChips.clear();
  (p.get("only") || "").split(",").filter(c => chipNames().includes(c)).forEach(c => activeChips.add(c));
  for (const name in pins) pins[name] = (p.get(name) || "").slice(0, 200);
  for (const name of ["since", "until"]) if (!/^\d{1,15}$/.test(pins[name])) pins[name] = "";
  incidentView = p.get("view") === "incidents";
  for (const table in TABLE_PARAMS) {
    const sort = p.get(TABLE_PARAMS[table].sort) || "";
    sorts[table] = isSort(table, sort) ? sort : DEFAULT_SORT[table];
    visibleColumns[table] = parseColumns(table, p.get(TABLE_PARAMS[table].cols));
  }
  compactRows = (p.get("density") || density) === "compact";
  showChipState();
  renderTableHeads();
}

/** Names of the one-click filters on the page. */
function chipNames() {
  return [...document.querySelectorAll("[data-chip]")].map(b => b.dataset.chip);
}

/** True when a select has an entry with this value. */
function hasOption(id, value) {
  return [...document.getElementById(id).options].some(o => o.value === value);
}

function showChipState() {
  document.querySelectorAll("[data-chip]").forEach(b => b.setAttribute("aria-pressed", String(activeChips.has(b.dataset.chip))));
  document.querySelectorAll("[data-density-toggle]").forEach(b => b.setAttribute("aria-pressed", String(compactRows)));
  document.querySelectorAll("[data-stream-view]").forEach(b => b.setAttribute("aria-pressed", String((b.dataset.streamView === "incidents") === incidentView)));
  for (const id of ["events-table", "incidents-table"]) document.getElementById(id).classList.toggle("ev-compact", compactRows);
  document.body.classList.toggle("gw-compact", compactRows);
  // "Suppressed" shows exactly what this checkbox hides.
  document.getElementById("f-hide-noise").disabled = activeChips.has("suppressed");
  renderFilterRow();
}

const FILTER_LABELS = { q: "Search", kind: "Kind", risk: "Risk", vlan: "VLAN", port: "Port", range: "Range" };
const CHECK_LABELS = { hide_noise: "Suppressed events included", crowdsec_only: "CrowdSec-blocked only", rollup: "Alerts folded" };

/** Every filter that is on, as [name, text]. The name is what removeFilter() takes. */
function activeFilters() {
  const found = [];
  if (activeTool !== "all") found.push(["source_tool", "Module: " + activeTool]);
  for (const [name, id, dflt] of URL_FIELDS) {
    const el = document.getElementById(id);
    if (el.value.trim() === dflt) continue;
    const text = el.tagName === "SELECT" && el.selectedIndex >= 0 ? el.options[el.selectedIndex].textContent : el.value.trim();
    found.push([name, FILTER_LABELS[name] + ": " + text]);
  }
  for (const [name, id, dflt] of URL_CHECKS) {
    // The Suppressed filter overrides "Hide suppressed", so do not list both.
    if (name === "hide_noise" && activeChips.has("suppressed")) continue;
    if (document.getElementById(id).checked !== dflt) found.push([name, CHECK_LABELS[name]]);
  }
  for (const c of activeChips) found.push(["only:" + c, document.querySelector('[data-chip="' + c + '"]').textContent]);
  for (const name in PIN_LABELS) if (pins[name]) found.push([name, PIN_LABELS[name] + ": " + pins[name]]);
  if (windowText()) found.push(["window", windowText()]);
  return found;
}

/** List the filters that are on, each with a button that removes it. */
function renderFilterRow() {
  const row = document.getElementById("filter-row");
  const found = activeFilters();
  row.hidden = !found.length;
  setHtml(row, found.length ? '<span class="dim">Filters</span>' + found.map(([name, text]) =>
    '<button type="button" class="chip" aria-pressed="true" title="Remove this filter" data-gw-action="unfilter" data-gw-value="' + esc(name) + '">'
    + esc(text) + ' &times;</button>').join("")
    + '<button type="button" class="chip" data-gw-action="clear-filters">Clear all filters</button>' : "");
}

/** Put one filter back to its default and reload. */
function removeFilter(name) {
  const field = [...URL_FIELDS, ...URL_CHECKS].find(f => f[0] === name);
  if (name === "source_tool") return selectTool("all");
  if (name.startsWith("only:")) return toggleChip(name.slice(5));
  if (name === "window") return pinFilters(NO_WINDOW);
  if (name in pins) return pinFilters({ [name]: "" });
  if (!field) return;
  const el = document.getElementById(field[1]);
  if (typeof field[2] === "boolean") el.checked = field[2];
  else el.value = field[2];
  // The panels above the stream also follow these two.
  if (name === "range" || name === "hide_noise") loadAll();
  else loadEvents(0);
}

/** The time window filter in words, or "" when there is none. */
function windowText() {
  if (!pins.group && !pins.since && !pins.until) return "";
  const time = ms => ms ? new Date(Number(ms)).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "any time";
  return (pins.approx ? "Approximate match: " : pins.group ? "Burst from " + pins.group.slice(pins.group.indexOf("=") + 1) + ": " : "Time: ")
    + time(pins.since) + " to " + time(pins.until);
}

function toggleChip(name) {
  if (!activeChips.delete(name)) {
    activeChips.add(name);
    // Actionable leaves out suppressed events, so the two together would always be empty.
    if (name === "actionable") activeChips.delete("suppressed");
    if (name === "suppressed") activeChips.delete("actionable");
  }
  showChipState();
  loadEvents(0);
}

function clearChips() {
  activeChips.clear();
  for (const name in pins) pins[name] = "";
  showChipState();
}

/** Set exact filters, for example {src: "192.0.2.7"}, and reload the events. */
function pinFilters(values) {
  Object.assign(pins, values);
  showChipState();
  return loadEvents(0);
}

function toggleDensity() {
  compactRows = !compactRows;
  try {
    localStorage.setItem("gw-density", compactRows ? "compact" : "comfortable");
  } catch (e) {
    showNotice("This browser did not store the row density. It stays in the address of this page.");
  }
  showChipState();
  saveViewToUrl();
}

// ---------------------------------------------------------------------------
// Saved views: named sets of URL parameters, kept in this browser
// ---------------------------------------------------------------------------
// A view is { name, params }, where params are the same strings the address bar uses. It holds
// filters and display settings only, never events.
const VIEWS_KEY = "gw-saved-views";
const VIEWS_FILE_TYPE = "goosewatch-saved-views";
const MAX_VIEWS = 50;
const MAX_VIEW_NAME = 60;
const MAX_VIEWS_FILE = 100 * 1024;   // bytes

// Built-in views. They cannot be changed, only copied.
const PRESET_VIEWS = [
  { name: "Actionable, last 24h", params: { range: "24h", only: "actionable" } },
  { name: "Honeypot incidents", params: { only: "honeypot", view: "incidents" } },
  { name: "Widest port sweeps", params: { only: "port_sweep", view: "incidents", inc_sort: "ports:desc" } },
  { name: "Suppressed events", params: { only: "suppressed" } },
];

// Every parameter a view may hold, with the check for its value.
const isFlag = v => v === "0" || v === "1";
const isAddress = v => /^[0-9A-Za-z:._-]{1,64}$/.test(v);
const VIEW_RULES = {
  q: v => v.length <= 200,
  source_tool: v => /^[a-z0-9][a-z0-9_-]{0,47}$/.test(v),
  kind: v => hasOption("f-kind", v),
  risk: v => hasOption("f-risk", v),
  vlan: v => v === "all" || /^\d{1,4}$/.test(v),
  port: v => /^\d{1,5}$/.test(v) && Number(v) <= 65535,
  range: v => hasOption("f-range", v),
  hide_noise: isFlag,
  crowdsec_only: isFlag,
  rollup: isFlag,
  only: v => v.split(",").every(c => chipNames().includes(c)),
  src: isAddress,
  dst: isAddress,
  dst_vlan: v => /^\d{1,4}$/.test(v),
  group: v => /^(src_mac|src_ip|src_device|source_tool)=.{1,190}$/.test(v),
  since: v => /^\d{1,15}$/.test(v),
  until: v => /^\d{1,15}$/.test(v),
  approx: isFlag,
  view: v => v === "events" || v === "incidents",
  density: v => v === "compact" || v === "comfortable",
  sort: v => isSort("events", v),
  inc_sort: v => isSort("incidents", v),
  cols: v => v.length <= 200 && /^[a-z_,]+$/.test(v),
  inc_cols: v => v.length <= 200 && /^[a-z_,]+$/.test(v),
};

let viewStore = { default: "", views: [] };   // default is the name of the view to open with
let viewStorageOff = false;                   // storage failed once: keep views in memory only

/** Show one short message under the view buttons, for example that storage is blocked. */
function showNotice(text) {
  document.getElementById("view-notice").textContent = text;
}

/** Offer a blob to the browser as a file download. */
function saveFile(blob, name) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
}

/** Tidy a view name typed by a person or read from a file. */
function cleanViewName(name) {
  return typeof name === "string" ? name.replace(/\s+/g, " ").trim().slice(0, MAX_VIEW_NAME) : "";
}

/** True for a JSON object, not null or a list. */
function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/**
 * Check one view from storage or a file. Returns { view, ignored, problem }: ignored lists
 * unknown fields that were left out. A known field with a bad value rejects the whole view,
 * because leaving out a filter would show more than the view was made for.
 */
function checkView(raw) {
  const name = isRecord(raw) ? cleanViewName(raw.name) : "";
  if (!name || !isRecord(raw.params)) return { view: null, ignored: [], problem: "no name or filters" };
  const ignored = Object.keys(raw).filter(k => k !== "name" && k !== "params");
  const params = {};
  for (const [key, value] of Object.entries(raw.params)) {
    if (!Object.keys(VIEW_RULES).includes(key)) { ignored.push(key); continue; }
    if (typeof value !== "string" || !VIEW_RULES[key](value)) return { view: null, ignored, problem: "bad value for " + key };
    params[key] = value;
  }
  return { view: { name, params }, ignored, problem: "" };
}

/** Explanations shown when the filters on screen cannot be saved in a view. */
const VIEW_PROBLEMS = {
  q: "the search is longer than 200 characters. Shorten the search and try again.",
  port: "the destination port must be a whole number from 0 to 65535. Correct or clear the port and try again.",
  src: "the selected source is not a valid address or MAC address. Remove that filter and try again.",
  dst: "the selected target is not a valid address. Remove that filter and try again.",
  dst_vlan: "the selected target VLAN is not valid. Remove that filter and try again.",
  vlan: "the selected VLAN is not valid. Choose another VLAN and try again.",
};

/**
 * Validate the filters on screen with the same rules used when stored views are loaded.
 * Returns { params } or { error }; nothing is saved when any filter would be lost on reload.
 */
function checkedScreenParams(name) {
  const checked = checkView({ name, params: screenParams() });
  if (!checked.view) {
    const field = checked.problem.startsWith("bad value for ") ? checked.problem.slice("bad value for ".length) : "";
    const reason = Object.hasOwn(VIEW_PROBLEMS, field) ? VIEW_PROBLEMS[field]
      : field ? "the saved-view setting " + field + " is not valid. Change that setting and try again."
      : checked.problem + ".";
    return { error: "View not saved: " + reason };
  }
  // Never discard an unknown filter silently: the saved view would then show more events.
  if (checked.ignored.length) return { error: "View not saved: it contains unsupported settings." };
  return { params: checked.view.params };
}

/** Find a saved or built-in view by name, in any letter case. */
function findView(name, store = viewStore) {
  const same = v => v.name.toLowerCase() === name.toLowerCase();
  return store.views.find(same) || PRESET_VIEWS.find(same);
}

/** The name itself, or with a number behind it when it is taken. */
function freeViewName(name, store) {
  let free = name;
  for (let n = 2; findView(free, store); n++) free = name.slice(0, MAX_VIEW_NAME - 5).trim() + " (" + n + ")";
  return free;
}

/** Turn stored text into a view store. Throws when it is not one; bad single views are left out. */
function parseViewStore(text) {
  const data = JSON.parse(text);
  if (!isRecord(data) || !Array.isArray(data.views)) throw new Error("not a view list");
  const store = { default: "", views: [] };
  const discarded = [];   // previously stored entries that cannot be opened
  for (const raw of data.views.slice(0, MAX_VIEWS)) {
    const { view } = checkView(raw);
    if (view && !findView(view.name, store)) store.views.push(view);
    else discarded.push(raw);
  }
  discarded.push(...data.views.slice(MAX_VIEWS));
  const start = typeof data.default === "string" && findView(data.default, store);
  if (start) store.default = start.name;
  if (Array.isArray(data.unreadable)) discarded.push(...data.unreadable);

  // Keep older unreadable entries out of the interface, but retain them when writing storage again.
  // A non-enumerable property keeps them out of the normal view list and comparisons.
  const missingDefault = typeof data.default === "string" && data.default && !start
    && discarded.some(raw => isRecord(raw) && typeof raw.name === "string"
      && cleanViewName(raw.name).toLowerCase() === data.default.toLowerCase());
  if (discarded.length) {
    Object.defineProperty(store, "recovery", { value: {
      views: discarded,
      default: missingDefault ? data.default : "",
    }});
  }
  return store;
}

/** Read the saved views. The page goes on without them when storage is blocked or damaged. */
function readViews() {
  if (viewStorageOff) return viewStore;
  let text;
  try {
    text = localStorage.getItem(VIEWS_KEY);
  } catch (e) {
    viewStorageOff = true;
    showNotice("This browser blocks storage, so saved views last only until this page is closed.");
    return viewStore;
  }
  if (!text) return { default: "", views: [] };
  try {
    const store = parseViewStore(text);
    if (store.recovery) {
      showNotice(store.recovery.default
        ? 'The default view "' + store.recovery.default + '" could not be opened because some of its saved settings are invalid. It is still kept in this browser.'
        : "Some saved views could not be opened because their saved settings are invalid. They are still kept in this browser.");
    }
    return store;
  } catch (e) {
    showNotice("The saved views in this browser are damaged and could not be read. Saving a view starts a new list.");
    return { default: "", views: [] };
  }
}

/**
 * Change the saved views: read them again, since another tab may have saved some, let edit()
 * change them, and store the result. edit() returns { ok } or { error }, both messages.
 */
function changeViews(edit) {
  const store = readViews();
  const result = edit(store);
  if (result.error) { showNotice(result.error); return false; }
  viewStore = store;
  let message = result.ok;
  if (!viewStorageOff) {
    try {
      // Carry forward legacy unreadable views rather than deleting them as a side effect.
      const data = { version: 1, ...store };
      if (store.recovery) {
        data.unreadable = store.recovery.views;
        // Keep the old default unless the user explicitly chose a new one.
        if (!store.default && store.recovery.default) data.default = store.recovery.default;
      }
      localStorage.setItem(VIEWS_KEY, JSON.stringify(data));
    } catch (e) {
      viewStorageOff = true;
    }
  }
  if (viewStorageOff) message += " This browser did not store it, so it lasts only until this page is closed.";
  showNotice(message);
  renderViews();
  saveViewToUrl();
  return true;
}

/** What is on screen now, as the params of a view. */
function screenParams() {
  return { ...Object.fromEntries(currentViewParams()), density: compactRows ? "compact" : "comfortable" };
}

/** Compare a view with the screen. Built-in views have no density, so any density matches. */
function isViewOnScreen(view) {
  const text = params => JSON.stringify(Object.entries(params).filter(([k, v]) => k !== "density" && !(k === "view" && v === "events")).sort());
  const now = screenParams();
  return text(view.params) === text(now) && (!view.params.density || view.params.density === now.density);
}

/** Show a view: set its filters, sort, columns and density, then reload everything. */
function applyView(view) {
  openIncident = null;
  applyViewParams(new URLSearchParams(view.params), compactRows ? "compact" : "comfortable");
  renderColumnsPanel();
  renderFeedActiveState();
  return loadAll();
}

/** Add the views of an imported file to the store. Returns { ok } or { error } for changeViews(). */
function importViews(text, store) {
  let data;
  try { data = JSON.parse(text); } catch (e) { return { error: "Nothing was imported: the file is not valid JSON." }; }
  if (!isRecord(data) || data.type !== VIEWS_FILE_TYPE || !Array.isArray(data.views)) return { error: "Nothing was imported: the file does not hold GooseWatch views." };
  if (data.version !== 1) return { error: "Nothing was imported: the file is from another version of GooseWatch." };
  const ignored = new Set(Object.keys(data).filter(k => !["type", "version", "views"].includes(k)));
  const problems = new Set();
  let added = 0;
  for (const raw of data.views) {
    if (store.views.length >= MAX_VIEWS) { problems.add("the limit is " + MAX_VIEWS + " views"); break; }
    const checked = checkView(raw);
    checked.ignored.forEach(k => ignored.add(k));
    if (!checked.view) { problems.add(checked.problem); continue; }
    checked.view.name = freeViewName(checked.view.name, store);
    store.views.push(checked.view);
    added++;
  }
  const skipped = data.views.length - added;
  const message = (skipped ? " Skipped " + skipped + " (" + [...problems].slice(0, 5).join("; ") + ")." : "")
    + (ignored.size ? " Ignored unknown fields: " + [...ignored].slice(0, 5).map(k => k.slice(0, 30)).join(", ") + (ignored.size > 5 ? " and more" : "") + "." : "");
  return added ? { ok: "Imported " + added + (added === 1 ? " view." : " views.") + message } : { error: "Nothing was imported." + message };
}

/** Buttons that open each view with one click. */
function renderViewChips() {
  setHtml(document.getElementById("view-chips"), [...PRESET_VIEWS, ...viewStore.views].map(v =>
    '<button type="button" class="chip" aria-pressed="' + isViewOnScreen(v) + '" data-gw-action="view-apply" data-gw-value="' + esc(v.name) + '" title="' + esc(v.name) + '">' + esc(v.name) + '</button>').join(""));
}

/** Draw the view buttons and the list in the manage panel. */
function renderViews() {
  renderViewChips();
  const button = (action, name, text) => '<button type="button" class="chip" data-gw-action="view-' + action + '" data-gw-value="' + esc(name) + '" aria-label="' + text + ': ' + esc(name) + '">' + text + '</button>';
  const row = (v, own) => '<div class="menu-row"><span class="menu-name">' + esc(v.name)
    + (own ? "" : ' <span class="dim">built in</span>') + (v.name === viewStore.default ? ' <span class="dim">opens by default</span>' : "") + '</span>'
    + button("apply", v.name, "Open")
    + button("default", v.name, v.name === viewStore.default ? "Stop using as default" : "Set as default")
    + button("copy", v.name, "Duplicate")
    + (own ? button("rename", v.name, "Rename") + button("update", v.name, "Replace with screen") + button("delete", v.name, "Delete") : "") + '</div>';
  const list = document.getElementById("view-list");
  list._gwHtml = null;   // draw it even when nothing changed, to drop an open name field or a delete that was asked for
  setHtml(list, viewStore.views.map(v => row(v, true)).join("") + PRESET_VIEWS.map(v => row(v, false)).join(""));
}

/** Save what is on screen as a new view, or explain why its name or filters cannot be saved. */
function saveNewView(rawName) {
  const name = cleanViewName(rawName);
  return changeViews(store => {
    if (!name) return { error: "Type a name for the view first." };
    if (findView(name, store)) return { error: 'There is already a view named "' + name + '". Choose another name, or use Replace with screen.' };
    if (store.views.length >= MAX_VIEWS) return { error: "The limit is " + MAX_VIEWS + " saved views. Delete one first." };
    const checked = checkedScreenParams(name);
    if (checked.error) return { error: checked.error };
    store.views.push({ name, params: checked.params });
    return { ok: 'Saved "' + name + '".' };
  });
}

/** Give a saved view another name. */
function renameView(oldName, rawName) {
  const name = cleanViewName(rawName);
  return changeViews(store => {
    const view = store.views.find(v => v.name === oldName);
    const other = name && findView(name, store);
    if (!view) return { error: "That view no longer exists." };
    if (!name) return { error: "A view needs a name." };
    if (other && other !== view) return { error: 'There is already a view named "' + other.name + '".' };
    if (store.default === oldName) store.default = name;
    view.name = name;
    return { ok: 'Renamed to "' + name + '".' };
  });
}

/** Buttons of the view chips and the manage panel. */
function viewAction(what, name, el) {
  if (what === "export") {
    if (!viewStore.views.length) return showNotice("There are no saved views of your own to export yet.");
    saveFile(new Blob([JSON.stringify({ type: VIEWS_FILE_TYPE, version: 1, views: viewStore.views }, null, 2)], { type: "application/json" }), "goosewatch-views.json");
  } else if (what === "import") {
    document.getElementById("view-import-file").click();
  } else if (what === "apply") {
    const view = findView(name);
    if (view) return applyView(view);
  } else if (what === "rename") {
    const form = document.createElement("form");
    form.innerHTML = '<input type="text" maxlength="' + MAX_VIEW_NAME + '" aria-label="New name"><button type="submit" class="chip">Save name</button>';
    form.dataset.name = name;
    form.firstChild.value = name;
    form.addEventListener("submit", e => {
      e.preventDefault();
      if (renameView(name, form.firstChild.value)) focusRename(cleanViewName(form.firstChild.value));
    });
    el.parentElement.firstChild.replaceChildren(form);
    form.firstChild.focus();
  } else if (what === "delete" && !el.dataset.armed) {
    el.dataset.armed = "1";   // deleting cannot be undone, so it takes a second click
    el.textContent = "Click again to delete";
    el.setAttribute("aria-label", "Click again to delete: " + name);
  } else {
    changeViews(store => {
      const view = findView(name, store);
      if (!view) return { error: "That view no longer exists." };
      if (what === "default") {
        store.default = store.default === view.name ? "" : view.name;
        return { ok: store.default ? '"' + view.name + '" now opens when the address has no filters.' : "The dashboard opens without a saved view again." };
      }
      if (what === "copy") {
        if (store.views.length >= MAX_VIEWS) return { error: "The limit is " + MAX_VIEWS + " saved views. Delete one first." };
        const copy = { name: freeViewName(view.name, store), params: { ...view.params } };
        store.views.push(copy);
        return { ok: 'Copied to "' + copy.name + '".' };
      }
      if (what === "update") {
        // Leave the existing view, including a default view, unchanged when the screen is invalid.
        const checked = checkedScreenParams(view.name);
        if (checked.error) return { error: checked.error };
        view.params = checked.params;
        return { ok: '"' + view.name + '" now matches the screen.' };
      }
      store.views = store.views.filter(v => v !== view);
      if (store.default === view.name) store.default = "";
      return { ok: 'Deleted "' + view.name + '".' };
    });
  }
}

/** Put the focus on a view's Rename button, after its name field is gone. */
function focusRename(name) {
  focusOn([...document.querySelectorAll('#view-list [data-gw-action="view-rename"]')].find(b => b.dataset.gwValue === name));
}

/** Esc inside the views or columns panel: drop an open name field, else close the panel. False when el is not in one. */
function escapeMenu(el) {
  const panel = el.closest(".stream-menu");
  const btn = panel ? document.querySelector('[data-gw-action="menu"][data-gw-value="' + panel.id + '"]')
    : el.closest('[data-gw-action="menu"][aria-expanded="true"]');
  if (!btn) return false;
  const field = el.closest("#view-list form");
  if (field) {
    const name = field.dataset.name;
    renderViews();
    focusRename(name);
  } else {
    toggleMenu(btn);
    focusOn(btn);
  }
  return true;
}

/** Open or close the views or columns panel. One is open at a time. */
function toggleMenu(btn) {
  const open = document.getElementById(btn.dataset.gwValue).hidden;
  document.querySelectorAll('[data-gw-action="menu"]').forEach(b => {
    const on = open && b === btn;
    document.getElementById(b.dataset.gwValue).hidden = !on;
    b.setAttribute("aria-expanded", String(on));
  });
  if (open) { renderViews(); renderColumnsPanel(); }
}

document.getElementById("view-save-form").addEventListener("submit", e => {
  e.preventDefault();
  if (saveNewView(e.target.elements.view_name.value)) e.target.reset();
});
document.getElementById("view-import-file").addEventListener("change", async e => {
  const file = e.target.files[0];
  if (!file) return;
  if (file.size > MAX_VIEWS_FILE) {
    showNotice("Nothing was imported: the file is larger than " + MAX_VIEWS_FILE / 1024 + " KB.");
  } else {
    const text = await file.text();
    changeViews(store => importViews(text, store));
  }
  e.target.value = "";   // so that choosing the same file again works
});
// End of saved views

document.querySelectorAll("[data-chip]").forEach(b => b.addEventListener("click", () => toggleChip(b.dataset.chip)));
document.querySelectorAll("[data-stream-view]").forEach(b => b.addEventListener("click", () => {
  incidentView = b.dataset.streamView === "incidents";
  openIncident = null;
  showChipState();
  renderColumnsPanel();
  loadEvents(0);
}));
document.querySelectorAll("[data-density-toggle]").forEach(b => b.addEventListener("click", toggleDensity));

/** Selectable rows on screen: events, or incidents and the events of the open one. */
function streamRows() {
  return document.querySelectorAll(incidentView ? "#tbl-incidents tr.clickable" : "#tbl-events tr.clickable");
}

/** Highlight one event row; with focus, also bring it on screen for keyboard and screen readers. */
function selectEventRow(eventId, focus) {
  selectedEventId = eventId;
  const rows = [...streamRows()];
  const tabStop = rows.find(r => r.dataset.gwValue === eventId) || rows[0];   // Tab reaches one row; j and k reach the rest
  for (const row of rows) {
    const on = row.dataset.gwValue === eventId;
    row.classList.toggle("ev-sel", on);
    row.tabIndex = row === tabStop ? 0 : -1;
    row.querySelectorAll("span[title], div[title]").forEach(b => { b.tabIndex = on ? 0 : -1; });   // tooltips of the selected row
    if (on && focus) {
      // Keep the row clear of the sticky navigation, whose height depends on the window width.
      row.style.scrollMargin = (document.getElementById("gw-topnav").offsetHeight + 12) + "px 0 24px";
      row.focus({ preventScroll: true });
      row.scrollIntoView({ block: "nearest" });
    }
  }
}

function moveSelection(step) {
  const rows = [...streamRows()];
  if (!rows.length) return;
  const at = rows.findIndex(r => r.dataset.gwValue === selectedEventId);
  const next = at < 0 ? 0 : Math.min(rows.length - 1, Math.max(0, at + step));
  selectEventRow(rows[next].dataset.gwValue, true);
  if (expandedEventId && rows[next].dataset.gwAction === "toggle-drawer") openEventDrawer(selectedEventId);  // an open drawer follows the selection
}

/** Whether a key press belongs to a field instead of a shortcut. */
function isTyping(el) {
  return Boolean(el && el.matches && el.matches("input:not([type=checkbox]), select, textarea, [contenteditable]"));
}

// Shortcuts of all views; openHelp() lists them. Esc, Enter and Tab work even when single keys are off.
document.addEventListener("keydown", function (e) {
  // AltGr counts as Ctrl+Alt, and some keyboard layouts need it to type [ and ].
  if ((e.ctrlKey || e.metaKey || e.altKey) && !(e.getModifierState && e.getModifierState("AltGraph"))) return;
  if (document.getElementById("gw-help").open) return;
  if (e.key === "Tab") { keepTabInDrawer(e); return; }
  const t = e.target;
  const typing = isTyping(t);
  const security = gwCurrentView === "security";
  if (e.key === "Escape") {
    hideTip();
    if (document.getElementById("dossier-backdrop").classList.contains("open")) closeDossierDrawer();
    else if (escapeMenu(t)) return;
    else if (t.closest("#feed-details")) {   // one step back: from a field to the panel, then close it
      if (typing) focusOn(document.getElementById("feed-details-title"));
      else closeFeedDetails();
    }
    else if (typing) t.blur();
    else if (expandedEventId) closeEventDrawer();
    else if (security) { selectEventRow(null); if (document.activeElement) document.activeElement.blur(); }
    return;
  }
  if (typing || document.getElementById("dossier-backdrop").classList.contains("open")) return;
  if (e.key === "Enter") {
    if (!security || t.closest("button, a, summary, input")) return;
    const row = t.closest("#event-stream-panel tr.clickable") || [...streamRows()].find(r => r.dataset.gwValue === selectedEventId);
    if (row) { e.preventDefault(); row.click(); }
    return;
  }
  if (!keysOn) return;
  if (e.key === "?") {
    e.preventDefault();
    openHelp();
  } else if (/^[1-9]$/.test(e.key) && GW_VIEWS[e.key - 1]) {
    switchView(GW_VIEWS[e.key - 1]);
    focusOn(document.getElementById("nav-btn-" + gwCurrentView));
  } else if (e.key === "/" && (security || gwCurrentView === "birdbrain")) {
    e.preventDefault();
    const box = document.getElementById(security ? "f-q" : "bb-search");
    box.focus();
    box.select();
  } else if (security && (e.key === "j" || e.key === "k")) {
    moveSelection(e.key === "j" ? 1 : -1);
  } else if (security && (e.key === "]" || e.key === "[")) {
    pageStep(e.key === "]" ? 1 : -1);
  }
});

/** Strip above the event stream: counts, trend, busiest sources and ports, last poll. */
function loadTelemetry() {
  return loadPanel("telemetry", () => apiGet("/api/telemetry?source_tool=" + encodeURIComponent(activeTool)), renderTelemetry, { view: activeTool });
}

function renderTelemetry(d) {
  const engine = d.engine || {};
  const engineText = engine.engine === "rattle" ? "Verified scorer active" : engine.engine === "python" ? "Python fallback in use" : "Explanations off";
  const num = v => Number(v || 0).toLocaleString();
  const trend = d.actionable_trend || [];
  const top = Math.max(1, ...trend);
  const bars = trend.map((v, i) => {
    const h = v ? Math.max(2, Math.round(v / top * 18)) : 1;
    return '<rect x="' + (i * 4) + '" y="' + (18 - h) + '" width="3" height="' + h + '" fill="' + (v ? "#ff2a85" : "#5b4a85") + '"/>';
  }).join("");
  const label = "Actionable events per " + Number(d.bucket_hours) + " hours over 7 days, oldest first. Highest: " + num(Math.max(0, ...trend));
  const chip = (action, value, title, text) => '<button type="button" class="chip" data-gw-action="' + action + '" data-gw-value="' + esc(value) + '" title="' + esc(title) + '">' + esc(text) + '</button>';
  const sources = (d.top_sources || []).map(s => chip("filter-source", s.search, "Show events from " + s.search, s.label + " ×" + num(s.hits))).join("");
  const ports = (d.top_ports || []).map(p => chip("filter-port", p.dst_port, "Show events for port " + p.dst_port, (p.service ? p.service + " " : "") + p.dst_port + " ×" + num(p.hits))).join("");
  const none = '<span class="dim">none</span>';
  setHtml(document.getElementById("tel-strip"), '<span class="tel-item"><span class="dim">24h</span><b>' + num(d.actionable_24h) + '</b> actionable of ' + num(d.total_24h) + '</span>'
    + '<span class="tel-item"><span class="dim">7d</span><b>' + num(d.actionable_7d) + '</b> actionable of ' + num(d.total_7d)
    + '<svg width="' + trend.length * 4 + '" height="18" role="img" aria-label="' + label + '"><title>' + label + '</title>' + bars + '</svg></span>'
    + '<span class="tel-item"><span class="dim">Busiest sources, 24h</span>' + (sources || none) + '</span>'
    + '<span class="tel-item"><span class="dim">Busiest ports, 24h</span>' + (ports || none) + '</span>'
    + '<span class="tel-item" tabindex="0" title="' + esc(engine.detail || "Explanations come from the formally verified Rattle scorer") + '"><span class="badge ' + (engine.engine === "rattle" ? "t-ok" : "t-warn") + '">' + engineText + '</span></span>'
    + '<span class="tel-item tel-poll dim' + (d.poll_stale ? " stale" : "") + '">'
    + (d.last_poll_ms ? "Last poll " + attAgo(d.last_poll_ms, d.now_ms) + (d.poll_stale ? ", later than expected" : "") : "The collector has not polled yet") + '</span>');
}

// Delegated click handler for dynamically rendered rows/cards/buttons that carry data.
// Reads values from data-gw-* attributes (never from inline JavaScript source).
document.addEventListener("click", function (e) {
  const el = e.target && e.target.closest ? e.target.closest("[data-gw-action]") : null;
  if (!el) return;
  const action = el.dataset.gwAction;
  const d = el.dataset;
  // Safari does not focus a clicked button, and closing a drawer returns the focus to what opened it.
  if (el.tagName === "BUTTON" && document.activeElement !== el) el.focus({ preventScroll: true });
  if (d.gwStop === "1") e.stopPropagation();
  if (action === "feed-card") {
    if (d.gwView) switchView(d.gwView);
    else selectTool(d.toolId || "");
  } else if (action === "feed-details") {
    openFeedDetails(d.gwValue || "");
  } else if (action === "feed-close") {
    closeFeedDetails();
  } else if (action === "feed-events") {
    showFeedEvents(openFeedId, d.gwValue || "");
  } else if (action === "feed-preview") {
    previewSettings();
  } else if (action === "feed-copy") {
    copySettingLines();
  } else if (action === "filter-source") {
    filterBySource(d.gwValue || "");
  } else if (action === "toggle-incident") {
    toggleIncident(el);
  } else if (action === "incident-more") {
    loadIncidentEvents(el);
  } else if (action === "open-event") {
    openEventFrom(d.gwValue || "");
  } else if (action === "copy-event-link") {
    copyEventLink(el);
  } else if (action === "open-burst") {
    showFiltered({ group: d.gwGroup, since: d.gwSince, until: d.gwUntil }, "", d.gwNoise !== "1");
  } else if (action === "approx-events") {
    showApproximate(d.gwValue || "", Number(d.gwUntil || 0));
  } else if (action === "sort") {
    sortBy(d.gwValue);
  } else if (action === "unfilter") {
    removeFilter(d.gwValue);
    (document.querySelector("#filter-row button") || document.querySelector("[data-stream-view]")).focus();
  } else if (action === "clear-filters") {
    resetFilters();
    document.querySelector("[data-stream-view]").focus();
  } else if (action === "menu") {
    toggleMenu(el);
  } else if (action.startsWith("column-")) {
    changeColumns(action.slice(7), d.gwValue);
  } else if (action.startsWith("view-")) {
    viewAction(action.slice(5), d.gwValue || "", el);
  } else if (action === "export-events") {
    exportEvents(d.gwValue);
  } else if (action === "retry") {
    retryPanel(d.gwValue, el);
  } else if (action === "show-new") {
    loadEvents(currentOffset).then(() => focusOn(document.getElementById(incidentView ? "tbl-incidents" : "tbl-events")));
  } else if (action === "skip") {
    e.preventDefault();   // the address hash selects a view, so it must not become #gw-main
    document.getElementById("gw-main").focus();
  } else if (action === "close-event") {
    closeEventDrawer();
  } else if (action === "pivot") {
    pivotFromEvent(d.gwValue);
  } else if (action === "rule-form") {
    showRuleForm();
  } else if (action === "filter-port") {
    filterByPort(Number(d.gwValue || 0));
  } else if (action === "toggle-drawer") {
    toggleDrawer(d.gwValue || "");
  } else if (action === "dossier") {
    openDossierDrawer(d.gwValue || "");
  } else if (action === "entity-view") {
    openEntityView(d.gwValue || "");
  } else if (action === "pelicancase-capture") {
    capturePelicanCase(d.gwIp || "", d.gwMac || "", d.gwEventId || "");
  } else if (action === "goosecage-quarantine") {
    triggerGooseCageQuarantine(d.gwIp || "", d.gwMac || "");
  } else if (action === "greenbone-targeted-scan") {
    triggerGreenboneTargetedScan(d.gwIp || "", d.gwDry === "1");
  } else if (action === "cage-triage-refresh") {
    loadCageAndTriage();
  } else if (action === "attention-events") {
    showAttentionEvents(d.gwValue || "");
  } else if (action === "attention-toggle") {
    attShowAll = !attShowAll;
    renderAttention();
  }
});

async function openEntityView(query) {
  if (!query) return;
  const bodyEl = document.getElementById("dossier-body");
  gwActiveDossierIp = query;
  const request = showDossierPanel("Entity View: " + query, "What every tool has stored about it");
  setHtml(bodyEl, stateHtml("loading", "Fetching the unified entity view."));
  try {
    const res = await apiGet("/api/entity?q=" + encodeURIComponent(query));
    if (request !== dossierRequest) return;  // the drawer has moved on to something else
    if (!res || !res.ok) throw new Error("The entity lookup is unavailable.");
    const ar = res.asset_registry || {};
    const hh = res.henhouse_health || {};
    const cg = res.suggested_cage_action || {};
    const byTool = res.signals_by_tool || {};
    const toolPills = Object.keys(byTool).map(t =>
      '<span class="badge b-TOOL-' + esc(t) + '">' + gwIconTag(t, "gw-mini-icon") + esc(t.toUpperCase()) + ': ' + Number(byTool[t] || 0) + '</span>'
    ).join(" ") || '<span class="dim">No events</span>';
    const cageHtml = cg.target
      ? '<div class="dossier-sec"><h4>' + gwIconTag("goosecage", "gw-mini-icon") + 'Contextual GooseCage Suggestion (Human-Confirmed)</h4>'
        + '<div class="mono" style="font-size:0.82rem;">Target: ' + esc(cg.target) + ' (' + esc(cg.target_type || "") + ') · Role: ' + esc(cg.asset_role || "unknown") + ' · Backups: ' + (cg.backup_degraded ? 'DEGRADED' : hh.known ? 'HEALTHY' : 'UNKNOWN') + '</div>'
        + '<div class="dim" style="margin:4px 0;">' + esc(cg.safety_note || "") + '</div>'
        + (cg.allowed_by_safety_blocklist
            ? '<button type="button" class="dossier-btn" data-gw-action="goosecage-quarantine" data-gw-stop="1" data-gw-ip="' + esc(cg.target_ip || "") + '" data-gw-mac="' + esc(cg.target_mac || "") + '">Review &amp; Quarantine (Confirm)</button>'
            : '<span class="badge b-INFO">PROTECTED INFRA — BLOCKED</span>')
        + '</div>'
      : '';
    const evRows = (res.events || []).slice(0, 15).map(e =>
      '<div class="mono" style="font-size:0.78rem; margin-bottom:4px;">[' + esc(e.ts_local || "") + '] ' + esc((e.source_tool || "").toUpperCase()) + ' ' + esc(e.risk_label || "") + ' — ' + eventLinkHtml(e.event_id, e.title || "Untitled event") + '</div>'
    ).join("") || '<div class="dim">No recent events for this entity.</div>';
    setHtml(bodyEl,
      '<div class="dossier-sec"><h4>Asset Registry Context</h4>'
      + '<div class="mono" style="font-size:0.82rem;">Name: ' + esc(ar.name || query) + ' · Role: ' + esc(ar.role || "unknown") + ' · Criticality: ' + esc(ar.known && ar.criticality || "unknown") + ' · VLAN: ' + Number(ar.vlan_id || 0) + ' · MAC: ' + esc(ar.mac || "-") + '</div>'
      + '<div class="dim" style="margin-top:4px;">' + gwIconTag("henhouse", "gw-mini-icon") + 'HenHouse Backups: ' + (hh.degraded ? 'DEGRADED (' + esc((hh.degraded_targets || []).join(", ")) + ')' : hh.known ? 'HEALTHY' : 'UNKNOWN') + ' · ' + gwIconTag("pelicancase", "gw-mini-icon") + 'PelicanCase Bundles: ' + Number((res.pelicancase_bundles || []).length) + '</div>'
      + '</div>'
      + buildGreenboneEntityCard(res, query)
      + '<div class="dossier-sec"><h4>Signals Across Plugins (' + Number(res.total_events || 0) + ' events)</h4><div>' + toolPills + '</div></div>'
      + cageHtml
      + '<div class="dossier-sec"><h4>Recent Unified Timeline</h4>' + evRows + '</div>');
  } catch (err) {
    if (request === dossierRequest) setHtml(bodyEl, stateHtml("error", "This entity could not be loaded. " + err.message, "entity-drawer"));
  }
}


function buildGreenboneEntityCard(res, query) {
  const gb = res.greenbone_host || null;
  const exp = res.greenbone_exposure || { tier: "NONE", score: 0, reasons: [] };
  const meta = res.greenbone_meta || {};
  const ar = res.asset_registry || {};
  const targetIp = (gb && gb.ip) || ar.ip || (/^\d{1,3}(\.\d{1,3}){3}$/.test(query) ? query : "");
  const tier = String(exp.tier || "NONE");
  const tierClass = tier === "EXPOSED-CRITICAL" ? "b-CRITICAL"
    : tier === "EXPOSED-HIGH" ? "b-HIGH"
    : tier === "INTERNAL-HIGH" ? "b-MEDIUM"
    : "b-INFO";
  let body = "";
  if (gb) {
    const ports = (gb.open_ports || []).slice(0, 14).map(p => '<span class="badge b-INFO" style="margin:2px;">' + esc(p) + '</span>').join("") || '<span class="dim">None</span>';
    const svcs = (gb.services || []).slice(0, 6).map(s => '<div class="mono" style="font-size:0.75rem;">• ' + esc(s) + '</div>').join("");
    const cves = (gb.cves || []).slice(0, 10).map(c => '<span class="badge b-MEDIUM" style="margin:2px;">' + esc(c) + '</span>').join("");
    const diff = gb.diff_vs_prev || {};
    const diffStr = diff.available
      ? ('+' + Number(diff.new_count || 0) + ' new / -' + Number(diff.resolved_count || 0) + ' resolved vs ' + esc(diff.prev_report_date || 'prev'))
      : 'Baseline snapshot';
    const topF = (gb.findings || []).slice(0, 5).map(f =>
      '<div class="mono" style="font-size:0.75rem; margin-top:3px;">[' + esc(f.severity || "") + ' ' + Number(f.cvss || 0).toFixed(1) + '] ' + esc(f.port || "") + ' — ' + esc(f.name || "") + '</div>'
    ).join("");
    const reasons = (exp.reasons || []).length
      ? '<div class="dim" style="font-size:0.78rem; margin-top:4px;">Exposure signals: ' + esc((exp.reasons || []).join(" · ")) + '</div>'
      : '';
    body =
      '<div style="display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin-bottom:6px;">'
      + '<span class="badge ' + tierClass + '">PRIORITY: ' + esc(tier) + ' (' + Number(exp.score || 0) + ')</span>'
      + '<span class="mono" style="font-size:0.8rem;">C:' + Number(gb.critical || 0) + ' · H:' + Number(gb.high || gb.high_count || 0) + ' · M:' + Number(gb.medium || gb.medium_count || 0) + ' · L:' + Number(gb.low || gb.low_count || 0) + ' · Max CVSS: ' + Number(gb.max_cvss || 0).toFixed(1) + '</span>'
      + '</div>'
      + '<div class="mono" style="font-size:0.79rem;">OS: ' + esc(gb.os || "Unknown") + (meta.scan_date ? ' · Last Scan: ' + esc(meta.scan_date) : '') + ' · Delta: ' + diffStr + '</div>'
      + reasons
      + '<div style="margin-top:6px;"><strong style="font-size:0.78rem;">Open Ports (' + Number((gb.open_ports || []).length) + '):</strong> ' + ports + '</div>'
      + (svcs ? '<div style="margin-top:6px;"><strong style="font-size:0.78rem;">Detected Services:</strong>' + svcs + '</div>' : '')
      + (cves ? '<div style="margin-top:6px;"><strong style="font-size:0.78rem;">CVEs:</strong> ' + cves + '</div>' : '')
      + (topF ? '<div style="margin-top:6px;"><strong style="font-size:0.78rem;">Top Active Findings:</strong>' + topF + '</div>' : '');
  } else {
    body = '<div class="dim">No Greenbone findings recorded for this entity in the latest snapshot.</div>';
  }
  const scanControls = targetIp
    ? '<div style="margin-top:8px; display:flex; flex-wrap:wrap; gap:8px; align-items:center;">'
      + '<span id="gb-entity-status-badge" class="badge b-INFO">Greenbone: checking...</span>'
      + '<button type="button" class="dossier-btn" data-gw-action="greenbone-targeted-scan" data-gw-stop="1" data-gw-ip="' + esc(targetIp) + '" data-gw-dry="1">Preview Scan (Dry-Run)</button>'
      + '<button type="button" class="dossier-btn" data-gw-action="greenbone-targeted-scan" data-gw-stop="1" data-gw-ip="' + esc(targetIp) + '" data-gw-dry="0">Scan Host (Greenbone)</button>'
      + '</div>'
    : '';
  if (targetIp) {
    setTimeout(() => refreshEntityGreenboneBadge(), 30);
  }
  return '<div class="dossier-sec"><h4>' + gwIconTag("greenbone", "gw-mini-icon") + 'Greenbone Exposure &amp; Vulnerability Card</h4>' + body + scanControls + '</div>';
}

async function refreshEntityGreenboneBadge() {
  const el = document.getElementById("gb-entity-status-badge");
  if (!el) return;
  try {
    const st = await apiGet("/api/greenbone/status");
    if (st && st.online) {
      el.className = st.scan_running ? "badge b-MEDIUM" : "badge b-LOW";
      el.textContent = st.scan_running ? "Greenbone: BUSY (scan running)" : "Greenbone: ONLINE (ready)";
    } else {
      el.className = "badge b-INFO";
      el.textContent = "Greenbone: OFFLINE (weekly window)";
    }
  } catch (_err) {
    el.className = "badge b-INFO";
    el.textContent = "Greenbone: status unavailable";
  }
}

async function triggerGreenboneTargetedScan(ip, dryRun) {
  if (!ip) return;
  if (dryRun) {
    try {
      const r = await fetch("/api/greenbone/targeted-scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target_ip: ip, dry_run: true, reason: "GooseWatch UI dry-run preview" }),
      });
      const d = await r.json();
      alert((d.ok ? "Greenbone Dry-Run Preview:\n" : "Greenbone Dry-Run Refused:\n") + (d.message || d.error || JSON.stringify(d)));
    } catch (err) {
      alert("Greenbone dry-run error: " + err);
    }
    return;
  }
  const reason = window.prompt(
    "Human-Approved Targeted Greenbone Scan\nTarget IP: " + ip + "\n\nEnter reason (Greenbone must already be online):",
    "GooseWatch targeted vulnerability check"
  );
  if (reason === null) return;
  if (!window.confirm("Confirm launching targeted Greenbone scan against " + ip + "?")) return;
  try {
    const r = await fetch("/api/greenbone/targeted-scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target_ip: ip, confirm: true, dry_run: false, reason }),
    });
    const d = await r.json();
    alert((d.ok ? "Greenbone Scan Launched:\n" : "Greenbone Scan Refused (" + r.status + "):\n") + (d.message || d.error || JSON.stringify(d)));
    refreshEntityGreenboneBadge();
    loadCageAndTriage();
  } catch (err) {
    alert("Greenbone targeted scan error: " + err);
  }
}

let cageCount = "--", caseCount = "--";   // for the line in the panel header

function showCageStatus() {
  document.getElementById("cage-triage-status").textContent = "GooseCage actions: " + cageCount + " · PelicanCase bundles: " + caseCount;
}

/** Turn a 200 answer that reports a failure into an error, so it is not shown as an empty list. */
async function apiGetOk(url) {
  const d = await apiGet(url);
  if (!d.ok) throw new Error(d.error || "GooseWatch could not answer.");
  return d;
}

function loadCageAudit() {
  return loadPanel("cage", () => apiGetOk("/api/goosecage/status"), d => {
    const hist = d.history || [];
    cageCount = hist.length;
    showCageStatus();
    setHtml(document.getElementById("goosecage-audit-list"), hist.length
      ? hist.slice(0, 5).map(h =>
        '<div class="mono" style="font-size:0.78rem; margin-bottom:4px;">[' + esc(h.action || "") + '] ' + esc(h.target || "") + ' &mdash; ' + esc(h.message || "") + (h.dry_run ? ' (DRY-RUN)' : '') + '</div>'
      ).join("")
      : stateHtml("empty", "0 containment actions recorded (safety blocklist active: " + Number(d.protected_infra_count || 0) + " infra IPs, " + Number(d.protected_container_count || 0) + " containers protected)."));
  }, { failed: showCageStatus });
}

function loadTriageBundles() {
  return loadPanel("cases", () => apiGetOk("/api/pelicancase/list"), d => {
    const bundles = d.bundles || [];
    caseCount = bundles.length;
    showCageStatus();
    setHtml(document.getElementById("pelicancase-bundle-list"), bundles.length
      ? bundles.slice(0, 5).map(b =>
        '<div class="mono" style="font-size:0.78rem; margin-bottom:4px;"><a href="/api/pelicancase/download?file=' + encodeURIComponent(b.filename) + '" style="color:#00f0ff;">' + esc(b.filename) + '</a> (' + Number(b.size_bytes || 0).toLocaleString() + ' B)</div>'
      ).join("")
      : stateHtml("empty", 'No triage bundles captured. Click "PelicanCase triage" on any event drawer.'));
  }, { failed: showCageStatus });
}

async function loadCageAndTriage() {
  return (await Promise.all([loadCageAudit(), loadTriageBundles()])).every(Boolean);
}

async function capturePelicanCase(ip, mac, eventId) {
  const statusEl = document.getElementById("cage-triage-status");
  if (statusEl) statusEl.textContent = "Capturing PelicanCase triage bundle...";
  try {
    const r = await fetch("/api/pelicancase/capture", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target_ip: ip, target_mac: mac, alert_id: eventId }),
    });
    const d = await r.json();
    if (!r.ok || !d.ok) {
      alert("PelicanCase capture failed: " + (d.error || r.status));
    } else {
      if (statusEl) statusEl.textContent = "Captured " + (d.filename || "bundle") + " (sha256: " + String(d.sha256 || "").slice(0, 12) + "...)";
      loadCageAndTriage();
    }
  } catch (err) {
    alert("PelicanCase capture error: " + err);
  }
}

async function triggerGooseCageQuarantine(ip, mac) {
  const isMac = Boolean(mac && mac.includes(":"));
  const targetType = isMac ? "unifi_mac" : "crowdsec_ip";
  const target = isMac ? mac : ip;
  if (!target) return;
  const reason = window.prompt("GooseCage Quarantine (" + targetType + ": " + target + ")\nEnter reason (protected infrastructure is always blocked):", "GooseWatch analyst triage");
  if (reason === null) return;
  if (!window.confirm("CONFIRM GOOSECAGE QUARANTINE?\nTarget: " + target + " (" + targetType + ")\nReason: " + reason)) return;
  try {
    const r = await fetch("/api/goosecage/quarantine", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target_type: targetType, target: target, target_ip: ip, reason: reason, confirm: true, dry_run: false }),
    });
    const d = await r.json();
    if (!r.ok || !d.ok) {
      alert("GooseCage rejected: " + (d.error || d.message || r.status));
    } else {
      alert("GooseCage OK: " + (d.message || "quarantined"));
      loadCageAndTriage();
    }
  } catch (err) {
    alert("GooseCage request error: " + err);
  }
}

function debounceSearch() {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => loadEvents(0), 220);
}

let activeTool = "all";

function selectTool(toolId) {
  activeTool = toolId || "all";
  const sel = document.getElementById("f-tool");
  if (sel) sel.value = activeTool;
  renderFeedActiveState();
  loadAll();
}

function onToolFilterChange() {
  const sel = document.getElementById("f-tool");
  activeTool = sel ? (sel.value || "all") : "all";
  renderFeedActiveState();
  loadAll();
}

// Map HonkSec tool_id values to their normalized /static/icons/<slug>.png asset.
const GW_TOOL_ICON_MAP = {
  all: "goosewatch",
  goosewatch: "goosewatch",
  unifi: "honeypot-audit",
  "honeypot-audit": "honeypot-audit",
  birdbrain: "birdbrain",
  cobrachicken: "cobrachicken",
  flockwatch: "flockwatch",
  goosebeacon: "goosebeacon",
  goosecage: "goosecage",
  goosechain: "goosechain",
  gooseedge: "gooseedge",
  gooseeggs: "gooseeggs",
  gooseeye: "gooseeye",
  gooseintel: "gooseintel",
  goosesentinel: "goosesentinel",
  goosesupply: "goosesupply",
  goosetrap: "goosetrap",
  gooseverify: "gooseverify",
  henhouse: "henhouse",
  pelicanbrief: "pelicanbrief",
  pelicancase: "pelicancase"
};
function gwIconTag(toolId, cls) {
  const slug = GW_TOOL_ICON_MAP[String(toolId || "").toLowerCase()];
  if (!slug) return "";
  return '<img class="' + cls + '" src="/static/icons/' + slug + '.png" alt="" loading="lazy">';
}

function renderFeedActiveState() {
  document.querySelectorAll(".feed-card").forEach(el => {
    const tid = el.getAttribute("data-tool-id") || "all";
    el.classList.toggle("active", tid === activeTool);
    const btn = el.querySelector(".feed-name[aria-pressed]");
    if (btn) btn.setAttribute("aria-pressed", String(tid === activeTool));
  });
}

function toolBadgeHtml(toolId) {
  const t = (toolId || "unifi").toLowerCase();
  const known = ["gooseeye","goosesentinel","goosebeacon","goosesupply","goosetrap","gooseedge","goosechain","flockwatch","gooseintel","gooseeggs","henhouse","gooseverify","cobrachicken","unifi"];
  const cls = known.includes(t) ? ("b-TOOL-" + t) : "b-TOOL-other";
  return '<span class="badge ' + cls + '">' + esc(t.toUpperCase()) + '</span>';
}

// ---------------------------------------------------------------------------
// Plugin health: card states, the details panel, and the settings preview
// ---------------------------------------------------------------------------
let feedList = [];            // feeds of the last GET /api/feeds
let feedReply = {};           // fields for all plugins: health_engine, health_db
let openFeedId = "";          // plugin shown in the details panel
let shownSettings = "";       // settings the preview form was built from, as JSON
const FEED_STATES = { ONLINE: "online", DEGRADED: "degraded", ERROR: "error", STALE: "stale", UNKNOWN: "unknown" };
const RUN_STATUS_TEXT = { ok: "Worked", degraded: "Finished, but a part did not work", error: "Failed" };
const RUN_ENGINE_TEXT = { rattle: "Verified Rattle scorer", fallback: "Fallback (the Rattle scorer was not used)", python: "Python (this plugin has no Rattle scorer)" };
const RUN_SOURCE_TEXT = { goosewatch: "sent by the plugin", local: "the health database on this machine" };
const SETTING_SOURCE_TEXT = { default: "default", environment: "environment variable", flag: "command-line flag" };

/** A plugin's state. Without the health helper on the server, only the heartbeat's status is known. */
function feedState(f) {
  const s = f.health_state || f.status;
  return FEED_STATES[s] ? s : "UNKNOWN";
}

/** Write a run's duration, for example "850 ms" or "12.4 s". */
function runTimeText(ms) {
  if (ms == null) return "not reported";
  return ms < 1000 ? ms + " ms" : (ms / 1000).toFixed(1) + " s";
}

function openFeedDetails(toolId) {
  if (openFeedId === toolId) { closeFeedDetails(); return; }
  openFeedId = toolId;
  shownSettings = "";
  renderFeedDetails();
  const title = document.getElementById("feed-details-title");
  title.scrollIntoView({ block: "nearest" });
  title.focus({ preventScroll: true });
}

function closeFeedDetails() {
  const was = openFeedId;
  openFeedId = "";
  renderFeedDetails();
  const btn = feedDetailsButton(was);
  if (btn) btn.focus({ preventScroll: true });
}

/** The details button on a plugin's card. */
function feedDetailsButton(toolId) {
  return [...document.querySelectorAll('[data-gw-action="feed-details"]')].find(b => b.dataset.gwValue === toolId);
}

/** Fill the details panel. Runs after every refresh, so it leaves the settings form alone unless the settings changed. */
function renderFeedDetails() {
  const f = feedList.find(x => x.tool_id === openFeedId);
  const panel = document.getElementById("feed-details");
  document.querySelectorAll('[data-gw-action="feed-details"]').forEach(b => b.setAttribute("aria-expanded", String(!!f && b.dataset.gwValue === openFeedId)));
  panel.hidden = !f;
  if (!f) { shownSettings = ""; return; }
  document.getElementById("feed-details-title").textContent = f.display_name || f.tool_id;
  const panelState = GW_PANELS.feeds;
  setHtml(document.getElementById("feed-facts"), (panelState.error
    ? stateHtml("stale", "The module feeds could not be refreshed. These details are from " + clockText(panelState.updated) + ".", "feeds") : "")
    + feedFactsHtml(f, feedReply));
  const settings = JSON.stringify([f.tool_id, f.plugin_settings || []]);
  if (settings !== shownSettings) {
    shownSettings = settings;
    setHtml(document.getElementById("feed-settings"), feedSettingsHtml(f.plugin_settings || []));
  }
}

/** Health, latest run, activity and links of one plugin. */
function feedFactsHtml(f, reply) {
  const state = feedState(f), run = f.last_run || {};
  const count = v => v == null ? "not reported" : Number(v).toLocaleString();
  let html = '<p><span class="feed-status"><span class="feed-dot ' + FEED_STATES[state] + '"></span><strong>' + state + '</strong></span> ' + esc(f.health_reason || "") + '</p>'
    + (f.health_next_step ? '<div class="ev-check"><strong>What to do</strong><div>' + esc(f.health_next_step) + '</div></div>' : '');
  if (run.error) html += '<h3>' + (run.status === "error" ? "Latest error" : "What did not work") + (run.is_current ? '' : ' (from an older run)') + '</h3><div class="mono">' + esc(run.error) + '</div>';
  const facts = [
    ["Tool ID", f.tool_id], ["Version", f.version || "not reported"], ["Description", f.description || "none"],
    ["Last heartbeat", f.last_heartbeat_ms ? f.last_heartbeat_local : "never"],
    ["Last successful run", run.last_ok_local || "not reported"],
    ["Last event", f.last_event_ms ? f.last_event_local : "none stored"],
    ["Latest run", run.status ? RUN_STATUS_TEXT[run.status] + ", " + run.reported_local : "result not reported"],
    ["Reported by", RUN_SOURCE_TEXT[f.health_source] || (f.last_heartbeat_ms ? "heartbeat only" : "nothing yet")],
    ["Run duration", runTimeText(run.duration_ms)], ["Rows processed", count(run.rows_processed)],
    ["Scoring engine", RUN_ENGINE_TEXT[run.engine] || "not reported"],
    ["Runs every", f.declared_interval_sec ? durationText(f.declared_interval_sec * 1000) + " (declared by the plugin)" : "not declared, so GooseWatch's own limit applies"],
    ["Late after", f.allowed_age_sec ? durationText(f.allowed_age_sec * 1000) + " without a report" : "not known"],
  ];
  html += '<h3>Details</h3><dl class="ev-facts">' + facts.map(x => '<dt>' + x[0] + '</dt><dd>' + esc(x[1]) + '</dd>').join("") + '</dl>';
  if (reply.health_db && reply.health_db.status === "unreadable") html += '<p class="dim">The health database on this machine could not be read: ' + esc(reply.health_db.detail) + '.</p>';
  if (Array.isArray(f.activity_7d)) {
    const total = f.activity_7d.reduce((a, b) => a + b, 0);
    html += '<h3>Events in the last 7 days</h3><div class="feed-spark">' + renderSparklineSvg(f.activity_7d, "#00f0ff", 0) + '</div>'
      + '<div class="dim">' + total.toLocaleString() + ' events, at most ' + Math.max(0, ...f.activity_7d).toLocaleString() + ' in 6 hours. Oldest on the left. Counts events in the live database only.</div>';
  }
  const link = (what, text) => '<button type="button" class="secondary" data-gw-action="feed-events" data-gw-value="' + what + '">' + text + '</button>';
  return html + '<h3>Show in the event stream</h3><div class="ev-actions">' + link("recent", "Recent events") + link("actionable", "Actionable events") + link("incidents", "Current incidents (24h)") + '</div>';
}

/** The read-only settings table with a field per setting to try another value. */
function feedSettingsHtml(settings) {
  let html = '<h3>Settings (read-only)</h3>';
  if (!settings.length) return html + '<div class="dim">This plugin does not report its settings.</div>';
  const show = v => typeof v === "boolean" ? (v ? "on" : "off") : String(v);
  const rows = settings.map((s, i) => {
    const name = '<td><div class="mono">' + esc(s.name) + '</div><div class="dim">' + esc(s.label) + '</div></td>';
    if (s.sensitive) return '<tr>' + name + '<td>' + (s.configured ? "configured" : "not configured") + '</td><td colspan="3" class="dim">The value is private and is never sent here.</td></tr>';
    const label = ' id="feed-set-' + i + '" data-setting="' + i + '" aria-label="Try a value for ' + esc(s.name) + '" aria-describedby="feed-bad-' + i + '"';
    const words = s.kind === "choice" ? s.choices : (s.kind === "bool" ? ["1", "0"] : null);
    const now = settingText(s.value);
    const field = words
      ? '<select' + label + '>' + words.map(w => '<option value="' + esc(w) + '"' + (w === now ? " selected" : "") + '>' + esc(s.kind === "bool" ? show(w === "1") : w) + '</option>').join("") + '</select>'
      : '<input type="text" inputmode="decimal" maxlength="20"' + label + ' value="' + esc(now) + '">';
    const range = [s.minimum != null ? "from " + s.minimum : "", s.maximum != null ? "to " + s.maximum : ""].filter(Boolean).join(" ");
    return '<tr>' + name + '<td class="mono" data-label="In use">' + esc(show(s.value)) + '</td><td class="mono" data-label="Default">' + esc(show(s.default)) + '</td><td data-label="Comes from">' + esc(SETTING_SOURCE_TEXT[s.source] || "not reported") + '</td>'
      + '<td data-label="Try a value">' + field + '<div class="dim">' + esc(range) + '</div><div class="feed-set-bad" id="feed-bad-' + i + '"></div></td></tr>';
  }).join("");
  return html + '<div class="feed-set-wrap"><table><thead><tr><th scope="col">Setting</th><th scope="col">In use</th><th scope="col">Default</th><th scope="col">Comes from</th><th scope="col">Try a value</th></tr></thead><tbody>' + rows + '</tbody></table></div>'
    + (settings.every(s => s.sensitive) ? '' : '<div class="ev-actions" style="margin-top:8px"><button type="button" data-gw-action="feed-preview">Preview changes</button></div>'
    + '<div class="dim">A preview only: it stays in this page and changes nothing. To use new values, add the lines to the environment of the plugin yourself.</div>')
    + '<div id="feed-preview" role="status"></div>';
}

/** Write a setting's value the way it goes in an environment variable. */
function settingText(value) {
  return typeof value === "boolean" ? (value ? "1" : "0") : String(value);
}

/** Check one typed value against its setting. Returns {error} or {text}. */
function checkSetting(s, typed) {
  const text = String(typed).trim();
  if (s.kind === "choice") return s.choices.includes(text) ? { text } : { error: "Choose one of the listed values." };
  if (s.kind === "bool") return text === "1" || text === "0" ? { text } : { error: "Choose on or off." };
  if (!(s.kind === "int" ? /^-?\d{1,15}$/ : /^-?\d{1,15}(\.\d{1,9})?$/).test(text)) return { error: s.kind === "int" ? "Enter a whole number." : "Enter a number." };
  const n = Number(text);
  if (s.minimum != null && n < s.minimum) return { error: "The lowest value is " + s.minimum + "." };
  if (s.maximum != null && n > s.maximum) return { error: "The highest value is " + s.maximum + "." };
  return { text: String(n) };
}

/** Compare typed values, by position, with the settings in use. Returns {errors, changes, lines}. */
function settingChanges(settings, typed) {
  const out = { errors: {}, changes: [], lines: [] };
  settings.forEach((s, i) => {
    if (s.sensitive || typed[i] === undefined) return;
    // Leaving a field alone is always fine, even if the value in use is outside the limits.
    if (String(typed[i]).trim() === settingText(s.value)) return;
    const checked = checkSetting(s, typed[i]);
    if (checked.error) { out.errors[i] = checked.error; return; }
    if (checked.text === settingText(s.value)) return;
    out.changes.push(s.name + ": " + settingText(s.value) + " to " + checked.text + (checked.text === settingText(s.default) ? " (the default)" : ""));
    out.lines.push(s.name + "=" + checked.text);
  });
  return out;
}

/** Show what the typed values would change. Nothing is sent to the server. */
function previewSettings() {
  const settings = JSON.parse(shownSettings || "[0,[]]")[1], typed = {};
  document.querySelectorAll("#feed-settings [data-setting]").forEach(el => { typed[el.dataset.setting] = el.value; });
  const result = settingChanges(settings, typed);
  for (const i in typed) {
    const bad = result.errors[i] || "";
    document.getElementById("feed-bad-" + i).textContent = bad;
    document.getElementById("feed-set-" + i).setAttribute("aria-invalid", String(!!bad));
  }
  const wrong = Object.keys(result.errors).length;
  if (wrong) document.getElementById("feed-set-" + Object.keys(result.errors)[0]).focus();
  document.getElementById("feed-preview").innerHTML = wrong
    ? '<p class="feed-set-bad">' + (wrong === 1 ? "1 value needs" : wrong + " values need") + ' a correction, marked in the table.</p>'
    : (!result.lines.length ? '<p class="dim">No changes: these are the values in use.</p>'
      : '<h3>What would change</h3><ul>' + result.changes.map(c => '<li class="mono">' + esc(c) + '</li>').join("") + '</ul>'
        + '<label for="feed-lines">Environment lines to add yourself</label><textarea class="feed-lines" id="feed-lines" readonly>' + esc(result.lines.join("\n")) + '</textarea>'
        + '<div class="ev-actions"><button type="button" class="secondary" data-gw-action="feed-copy">Copy lines</button> <span class="dim" id="feed-copied"></span></div>');
}

/** Copy the previewed lines. Browsers only offer the clipboard on HTTPS or localhost, so select the text otherwise. */
async function copySettingLines() {
  const box = document.getElementById("feed-lines"), note = document.getElementById("feed-copied");
  let copied = false;
  try {
    await navigator.clipboard.writeText(box.value);
    copied = true;
  } catch (e) {
    box.focus();
    box.select();
    try { copied = document.execCommand("copy"); } catch (e2) { /* the text stays selected */ }
  }
  note.textContent = copied ? "Copied." : "Press Ctrl+C or Cmd+C to copy the selected lines.";
}

/** Show one plugin's events: "recent" (all of 7 days), "actionable", or "incidents" of the last 24 hours. */
function showFeedEvents(toolId, what) {
  activeTool = toolId || "all";
  document.getElementById("f-tool").value = activeTool;
  for (const [, id, dflt] of URL_FIELDS) document.getElementById(id).value = dflt;
  for (const [, id, dflt] of URL_CHECKS) document.getElementById(id).checked = dflt;
  // "Recent" is every event, so that the number matches the sparkline.
  if (what === "recent") document.getElementById("f-hide-noise").checked = false;
  if (what === "incidents") document.getElementById("f-range").value = "24h";
  clearChips();
  if (what === "actionable") activeChips.add("actionable");
  incidentView = what === "incidents";
  openIncident = null;
  showChipState();
  renderFeedActiveState();
  loadAll();
  focusOn(document.getElementById("event-stream-panel"));   // the button that was used is off the screen now
  scrollToStream();
}

async function loadFeeds() {
  const ok = await loadPanel("feeds", () => apiGet("/api/feeds"), renderFeeds, {
    failed: () => { document.getElementById("chain-callout-sub").textContent = "Unavailable: the module feeds could not be loaded."; },
  });
  if (!ok) renderAttention();   // it warns that silent modules cannot be ruled out
  renderFeedDetails();
  return ok;
}

function renderFeeds(d) {
  const feeds = d.feeds || [];
  setPluginContracts(feeds);
  const strip = document.getElementById("module-feeds-strip");
  const sel = document.getElementById("f-tool");
  if (sel) {
    const prev = activeTool;
    setOptions(sel, '<option value="all">All Modules</option>'
      + feeds.map(f => '<option value="' + esc(f.tool_id) + '">' + esc(f.display_name || f.tool_id) + ' (' + Number(f.event_count || 0).toLocaleString() + ')</option>').join(""));
    sel.value = prev;
  }
  const totalEvents = feeds.reduce((acc, f) => acc + Number(f.event_count || 0), 0);
  const totalAct = feeds.reduce((acc, f) => acc + Number(f.actionable_count || 0), 0);
  const onlineCount = feeds.filter(f => feedState(f) === "ONLINE").length;
  feedList = feeds;
  feedReply = d;
  // An unreadable health database also gives UNKNOWN, but such a plugin does report.
  attStaleFeeds = feeds.filter(f => ["STALE", "ERROR"].includes(feedState(f)) || (feedState(f) === "UNKNOWN" && f.status !== "ONLINE")).map(f => f.display_name || f.tool_id);
  renderAttention();
  const chainFeed = feeds.find(f => f.tool_id === "goosechain");
  const chainSub = document.getElementById("chain-callout-sub");
  if (chainSub) {
    if (chainFeed) {
      const m = chainFeed.metadata || {};
      chainSub.textContent = Number(chainFeed.event_count || 0).toLocaleString()
        + " correlated incident(s) · "
        + Number(chainFeed.actionable_count || 0).toLocaleString()
        + " actionable (CRITICAL/HIGH) · "
        + Number(m.entities_evaluated || 0).toLocaleString()
        + " entities evaluated · status: " + feedState(chainFeed);
    } else {
      chainSub.textContent = "GooseChain feed initializing...";
    }
  }
  const sub = document.getElementById("feeds-subtitle");
  if (sub) {
    sub.textContent = onlineCount + "/" + feeds.length + " modules ONLINE · POST /api/ingest ready · Click a card to filter";
  }

  let html = '<div class="feed-card' + (activeTool === "all" ? " active" : "") + '" data-tool-id="all" onclick="selectTool(\'all\')">'
    + '<div class="feed-head">'
    + '<span class="feed-title-wrap">' + gwIconTag("goosewatch", "feed-icon") + '<button type="button" class="feed-name text-btn" aria-pressed="' + (activeTool === "all") + '">ALL MODULES</button></span>'
    + '<span class="feed-status"><span class="feed-dot online"></span>COMMANDER</span>'
    + '</div>'
    + '<div class="feed-stats"><span>' + totalEvents.toLocaleString() + ' events</span><span class="dim">' + totalAct.toLocaleString() + ' actionable</span></div>'
    + '<div class="feed-desc">Unified HonkSec timeline across all connected sensors</div>'
    + '<div class="feed-hb">' + feeds.length + ' registered plugin feed(s)</div>'
    + '</div>';

  for (const f of feeds) {
    const state = feedState(f);
    const isAct = activeTool === f.tool_id;
    // PelicanBrief card opens the PelicanBrief Archive tab; other cards filter the timeline.
    const tidLow = String(f.tool_id || "").toLowerCase();
    const isPb = tidLow === "pelicanbrief";
    const isBb = tidLow === "birdbrain";
    const cardAction = isPb ? ' data-gw-view="pelicanbrief"' : (isBb ? ' data-gw-view="birdbrain"' : '');
    html += '<div class="feed-card' + (isAct ? " active" : "") + (isPb ? " pb-link" : "") + '" data-tool-id="' + esc(f.tool_id) + '" data-gw-action="feed-card"' + cardAction + '>'
      + '<div class="feed-head">'
      + '<span class="feed-title-wrap">' + gwIconTag(tidLow, "feed-icon") + '<button type="button" class="feed-name text-btn"' + (isPb || isBb ? '' : ' aria-pressed="' + isAct + '"') + '>' + esc(f.display_name || f.tool_id) + (f.version ? ' <span class="dim">v' + esc(f.version) + '</span>' : '') + '</button></span>'
      + '<span class="feed-status"><span class="feed-dot ' + FEED_STATES[state] + '"></span>' + state + '</span>'
      + '</div>'
      + '<div class="feed-stats"><span>' + Number(f.event_count || 0).toLocaleString() + ' events</span><span class="dim">' + Number(f.actionable_count || 0).toLocaleString() + ' actionable</span></div>'
      + '<div class="feed-desc">' + esc(f.description || "HonkSec plugin module") + '</div>'
      + (state !== "ONLINE" && f.health_reason ? '<div class="feed-why">' + esc(f.health_reason) + '</div>' : '')
      + '<div class="feed-hb">Heartbeat: ' + esc(f.last_heartbeat_local || "never") + '</div>'
      + (isPb ? '<div class="feed-open-hint">Tap to open the PelicanBrief Archive &rsaquo;</div>' : (isBb ? '<div class="feed-open-hint">Tap to open BirdBrain Baselines &rsaquo;</div>' : ''))
      + '<button type="button" class="secondary feed-details-btn" data-gw-action="feed-details" data-gw-value="' + esc(f.tool_id) + '" aria-expanded="false" aria-controls="feed-details" aria-label="Details of ' + esc(f.display_name || f.tool_id) + '">Details</button>'
      + '</div>';
  }
  setHtml(strip, html + (feeds.length ? "" : stateHtml("empty", "No module has reported. Each one registers itself with its first heartbeat.")));
}

function filterKillChainIncidents() {
  activeTool = "goosechain";
  const fTool = document.getElementById("f-tool");
  const fKind = document.getElementById("f-kind");
  if (fTool) fTool.value = "goosechain";
  if (fKind) fKind.value = "chain";
  clearChips();
  loadEvents(0);
}

function resetFilters() {
  activeTool = "all";
  const tsel = document.getElementById("f-tool");
  if (tsel) tsel.value = "all";
  renderFeedActiveState();
  document.getElementById("f-q").value = "";
  document.getElementById("f-kind").value = "all";
  document.getElementById("f-risk").value = "all";
  document.getElementById("f-vlan").value = "all";
  document.getElementById("f-port").value = "";
  document.getElementById("f-range").value = "7d";
  document.getElementById("f-hide-noise").checked = true;
  document.getElementById("f-cs-only").checked = false;
  document.getElementById("f-rollup").checked = false;
  clearChips();
  loadAll();
}

/** Show one source's events. Exact, so 192.0.2.5 does not also find 192.0.2.52. */
function filterBySource(term) {
  pinFilters({ src: term });
}

function filterByPort(port) {
  document.getElementById("f-port").value = String(port);
  loadEvents(0);
}

const API_TIMEOUT_MS = 30000;

/** GET JSON. Rejects with an Error whose message can be shown to the operator (escape it first). */
async function apiGet(url) {
  const { body } = await apiFetch(url, r => r.text());
  let data;
  try { data = JSON.parse(body); } catch (e) { data = null; }
  if (data === null) throw new Error("GooseWatch sent an answer that could not be read (invalid JSON).");
  return data;
}

/** GET a URL with the time limit and error messages of every panel. read() takes the body of a good answer. */
async function apiFetch(url, read) {
  const stop = new AbortController();
  const timer = setTimeout(() => stop.abort(), API_TIMEOUT_MS);
  let r, body;
  try {
    r = await fetch(url, { cache: "no-store", signal: stop.signal });
    body = await (r.ok ? read(r) : r.text());   // the time limit covers the body too
  } catch (err) {
    throw new Error(stop.signal.aborted
      ? "GooseWatch did not answer within " + API_TIMEOUT_MS / 1000 + " seconds."
      : "GooseWatch could not be reached. Check the network and that the service is running.");
  } finally {
    clearTimeout(timer);
  }
  if (r.ok) return { r, body };
  let why = "";
  try { why = JSON.parse(body).error; } catch (e) { /* not from the API */ }
  throw new Error((r.status === 403 ? "This address is not allowed to read it" : "GooseWatch answered with an error")
    + " (HTTP " + r.status + (typeof why === "string" && why ? ": " + why : "") + ").");
}

function loadSummary() {
  return loadPanel("summary", () => apiGet("/api/summary?source_tool=" + encodeURIComponent(activeTool)), renderSummary, {
    view: activeTool,
    failed: () => { document.getElementById("pill-sync").textContent = "Sync: unknown"; },
  });
}

function renderSummary(d) {
  document.getElementById("kpi-total").textContent = Number(d.total_events || 0).toLocaleString();
  document.getElementById("kpi-hp").textContent = Number(d.honeypot_hits || 0).toLocaleString();
  document.getElementById("kpi-act").textContent = Number(d.actionable_events || 0).toLocaleString();
  document.getElementById("kpi-devs").textContent = Number(d.unique_scanners || 0).toLocaleString();
  document.getElementById("kpi-cs").textContent = Number(d.crowdsec_blocked_hits || 0).toLocaleString();
  document.getElementById("kpi-noise-sub").textContent =
    "CrowdSec WAN / " + Number(d.known_noise_events || 0).toLocaleString() + " suppressed";

  document.getElementById("pill-sync").textContent = "Sync: " + (d.last_sync_display || "never");
  document.getElementById("pill-gb").textContent =
    "Greenbone: " + (d.greenbone_running ? "SCANNING NOW" : "Idle") + " (" + Number(d.greenbone_suppressed || 0) + " tagged)";
  document.getElementById("pill-cs").textContent =
    "CrowdSec: " + Number(d.crowdsec_active_count || 0) + " active bans";
  document.getElementById("pill-hp").textContent =
    "Honeypots: " + (d.honeypot_ips || "192.0.2.101, 198.51.100.101");

  // Populate VLAN dropdown once
  const vlanSel = document.getElementById("f-vlan");
  if (!vlanSel.dataset.filled && Array.isArray(d.vlans) && d.vlans.length) {
    const wanted = vlanSel.value;
    vlanSel.dataset.filled = "1";
    vlanSel.length = 1;
    if (wanted !== "all" && !d.vlans.some(v => String(v.vlan_id) === wanted)) vlanSel.add(new Option("VLAN " + wanted, wanted));
    for (const v of d.vlans) {
      const opt = document.createElement("option");
      opt.value = String(v.vlan_id);
      opt.textContent = v.vlan_id === 0 ? "WAN / External (0)" : ("VLAN " + v.vlan_id + (v.name ? " (" + v.name + ")" : ""));
      vlanSel.appendChild(opt);
    }
    vlanSel.value = wanted;
  }
}

let attData = null;       // last /api/attention response
let attShowAll = false;
let attStaleFeeds = [];   // modules not reporting, filled by loadFeeds()
const ATT_COLLAPSED = 6;

function attAgo(ms, nowMs) {
  const min = Math.max(0, Math.round((nowMs - ms) / 60000));
  if (min < 60) return min + "m ago";
  if (min < 48 * 60) return Math.round(min / 60) + "h ago";
  return Math.round(min / 1440) + "d ago";
}

async function loadAttention() {
  const query = "range=" + encodeURIComponent(document.getElementById("f-range").value) + "&source_tool=" + encodeURIComponent(activeTool);
  return loadPanel("attention", async () => {
    const d = await apiGet("/api/attention?" + query);
    if (!(d.devices || []).length) await checkAnyEvents();
    return d;
  }, d => { attData = d; renderAttention(); }, {
    view: query,
    failed: () => { document.getElementById("attention-sub").textContent = "Unavailable"; },
  });
}

function renderAttention() {
  const body = document.getElementById("attention-body");
  const sub = document.getElementById("attention-sub");
  if (!attData) return;
  const d = attData;
  const devs = d.devices || [];
  const rangeSel = document.getElementById("f-range");
  const rangeTxt = rangeSel.options[rangeSel.selectedIndex].text.toLowerCase();
  sub.textContent = rangeTxt + " · " + Number(d.critical || 0).toLocaleString() + " critical, "
    + Number(d.high || 0).toLocaleString() + " high · " + Number(d.other_events || 0).toLocaleString() + " other events";
  // A silent module can hide an alert, so say it before the cards.
  const stale = GW_PANELS.feeds.error
    ? '<div class="att-stale"><strong>Module status is unknown</strong>, so this list may be incomplete.</div>'
    : attStaleFeeds.length
    ? '<div class="att-stale"><strong>Not reporting</strong>, so this list may be incomplete: ' + esc(attStaleFeeds.join(", ")) + '</div>'
    : '';
  if (!devs.length) {
    setHtml(body, stale + (gwAnyEvents === false
      ? stateHtml("empty", "No events have been stored, so there is nothing to judge.")
      : '<div class="att-clear"><strong>No open critical or high alerts</strong> in this window.</div>'));
    return;
  }
  const shown = attShowAll ? devs : devs.slice(0, ATT_COLLAPSED);
  const total = Number(d.device_count || devs.length);
  let more = "";
  if (devs.length > ATT_COLLAPSED) {
    more = '<button type="button" class="secondary" data-gw-action="attention-toggle">'
      + (attShowAll ? "Show fewer" : "Show " + (devs.length - ATT_COLLAPSED) + " more") + '</button> ';
  }
  if (total > devs.length) more += '<span class="dim">' + (total - devs.length) + ' more sources are only in the event stream.</span>';
  setHtml(body, stale + '<div class="att-grid">' + shown.map(a => {
    const sigs = a.signals.slice(0, 4).map(g =>
      '<div class="att-sig"><span class="badge b-' + esc(g.risk_label) + '">' + esc(g.risk_label) + '</span>'
      + '<span class="att-sig-txt">' + eventLinkHtml(g.event_id, g.title) + ' <span class="dim">' + esc(g.source_tool)
      + (g.history ? ' · ' + esc(g.history) : '') + '</span></span>'
      + '<span class="mono dim">&times;' + Number(g.count).toLocaleString() + '</span></div>').join("");
    const rest = a.signals.length > 4 ? '<div class="dim">+' + (a.signals.length - 4) + ' more kinds of alert</div>' : '';
    return '<article class="att-card att-' + Number(a.risk_code) + '">'
      + '<div class="att-head"><span class="badge b-' + esc(a.risk_label) + '">' + esc(a.risk_label) + '</span>'
      + '<span class="att-name">' + esc(a.name) + '</span>'
      + '<span class="dim mono">' + esc([a.src_ip !== a.name ? a.src_ip : "", a.network].filter(Boolean).join(" · ")) + '</span>'
      + '<span class="dim att-when">' + esc(attAgo(a.last_ms, d.now_ms)) + '</span></div>'
      + '<ul class="att-why">' + a.why.map(w => '<li class="' + (w.notable ? 'notable' : '') + '">' + esc(w.text) + '</li>').join("") + '</ul>'
      + '<div class="att-sigs">' + sigs + rest + '</div>'
      + '<div class="att-foot"><button type="button" class="secondary" data-gw-action="attention-events" data-gw-value="' + esc(a.search) + '">Show events</button></div>'
      + '</article>';
  }).join("") + '</div>' + (more ? '<div style="margin-top:10px;">' + more + '</div>' : ''));
}

/** Filter the event stream to one source and bring it on screen. */
async function showAttentionEvents(term) {
  for (const id of ["f-kind", "f-risk", "f-vlan"]) document.getElementById(id).value = "all";
  document.getElementById("f-port").value = "";
  document.getElementById("f-cs-only").checked = false;
  document.getElementById("f-rollup").checked = false;
  clearChips();
  document.getElementById("f-q").value = term;
  await loadEvents(0);
  scrollToStream();
}

/** Bring the event stream on screen, below the sticky navigation. */
function scrollToStream() {
  const nav = document.getElementById("gw-topnav");
  const y = document.getElementById("event-stream-panel").getBoundingClientRect().top + window.scrollY;
  window.scrollTo({ top: Math.max(0, y - (nav ? nav.getBoundingClientRect().height + 12 : 0)), behavior: "auto" });
  focusOn(document.getElementById("event-stream-panel"));   // the keyboard continues where the page went
}

function loadScanners() {
  const rng = document.getElementById("f-range").value;
  const hideNoise = document.getElementById("f-hide-noise").checked ? "1" : "0";
  const query = "range=" + encodeURIComponent(rng) + "&hide_noise=" + hideNoise + "&source_tool=" + encodeURIComponent(activeTool);
  return loadPanel("scanners", async () => {
    const d = await apiGet("/api/scanners?" + query);
    if (!(d.scanners || []).length || !(d.ports || []).length) await checkAnyEvents();
    return d;
  }, renderScanners, { view: query });
}

function renderScanners(d) {
  const sBody = document.getElementById("tbl-scanners");
  if (!d.scanners || d.scanners.length === 0) {
    showEmpty("tbl-scanners", "No scanning devices in this window. Try a longer time range.");
  } else {
    setHtml(sBody, d.scanners.map(s => {
      const label = s.src_name || s.src_hostname || s.src_ip || s.src_mac || "unknown";
      const sub = [s.src_ip, s.src_vendor].filter(Boolean).join(" · ");
      const csBadge = s.crowdsec_hits > 0 ? ' <span class="badge b-CS">CrowdSec</span>' : "";
      const vlanTxt = s.src_vlan ? ("VLAN " + s.src_vlan) : (s.wan_inbound ? "WAN" : "-");
      return '<tr class="clickable" data-gw-action="filter-source" data-gw-value="' + esc(s.src_ip || s.src_mac) + '">'
        + '<td><div class="mono"><button type="button" class="text-btn" aria-label="Show events from ' + esc(label) + '">' + esc(label) + '</button>' + csBadge + '</div><div class="dim">' + esc(sub) + '</div></td>'
        + '<td class="mono">' + esc(vlanTxt) + '</td>'
        + '<td class="mono">' + Number(s.hits).toLocaleString() + '</td>'
        + '<td class="mono">' + Number(s.distinct_ports) + '</td>'
        + '<td><span class="badge b-' + esc(s.max_risk_label) + '">' + esc(s.max_risk_label) + '</span></td>'
        + '</tr>';
    }).join(""));
  }

  const pBody = document.getElementById("tbl-ports");
  if (!d.ports || d.ports.length === 0) {
    showEmpty("tbl-ports", "No destination ports recorded in this window. Try a longer time range.");
  } else {
    setHtml(pBody, d.ports.map(p => {
      const lat = p.is_lateral ? ' <span class="badge b-HIGH">LATERAL</span>' : "";
      return '<tr class="clickable" data-gw-action="filter-port" data-gw-value="' + Number(p.dst_port) + '">'
        + '<td class="mono"><button type="button" class="text-btn" aria-label="Show events for port ' + Number(p.dst_port) + '">' + Number(p.dst_port) + '</button>' + lat + '</td>'
        + '<td>' + esc(p.service || "-") + '</td>'
        + '<td class="mono">' + Number(p.hits).toLocaleString() + '</td>'
        + '<td class="mono">' + Number(p.unique_sources) + '</td>'
        + '</tr>';
    }).join(""));
  }
}

/** Text of a row as a button, for screen readers and voice control. Its click bubbles to the row. */
function rowButton(text, attrs) {
  return '<button type="button" class="text-btn" tabindex="-1"' + (attrs || "") + '>' + esc(text) + '</button>';
}

/** Badges of the last default column: who blocked it, why it is quiet, and its flags. */
function eventBadges(ev) {
  let badges = "";
  if (ev.crowdsec_blocked) badges += '<span class="badge b-CS" title="' + esc(ev.crowdsec_reason) + '">Blocked by CrowdSec</span> ';
  if (ev.noise_reason === "greenbone-scan") badges += '<span class="badge b-GB">Greenbone Scan</span> ';
  else if (ev.noise_reason) badges += '<span class="badge b-INFO">' + esc(ev.noise_reason) + '</span> ';
  return badges + flagBadges(ev);
}

/** Source cell: name, addresses, and a dossier button when one exists. */
function eventSourceCell(ev) {
  const label = ev.src_name || ev.src_hostname || ev.src_ip || "unknown";
  const sub = [ev.src_ip, ev.src_mac, ev.src_vendor].filter(Boolean).join(" · ");
  return '<td class="c-source"><div class="mono">' + esc(label) + (ev.src_ip && gwDossierIps.has(ev.src_ip) ? '<button type="button" class="dossier-chip" data-gw-action="dossier" data-gw-stop="1" data-gw-value="' + esc(ev.src_ip) + '">DOSSIER</button>' : '') + '</div><div class="dim">' + esc(sub) + '</div></td>';
}

/** Target cell: address and port, then protocol and network. */
function eventTargetCell(ev) {
  const proto = [ev.protocol, ev.dst_network || (ev.dst_vlan ? "VLAN " + ev.dst_vlan : "")].filter(Boolean).join(" · ");
  return '<td><div class="mono">' + esc((ev.dst_ip || "-") + (ev.dst_port ? (":" + ev.dst_port) : "")) + '</div><div class="dim">' + esc(proto) + '</div></td>';
}

/** Description cell: the plain-English sentence when there is one, then the original text. */
function eventWhatCell(ev) {
  const raw = [ev.policy_name || ev.signature, ev.title].filter((t, i, all) => t && all.indexOf(t) === i).join(" · ") || "-";
  const say = ev.explain ? ev.explain.summary : "";
  return '<td>' + (say ? '<div class="ev-say">' + rowButton(say) + '</div><div class="dim ev-raw">' + esc(raw) : '<div>' + rowButton(raw)) + '</div></td>';
}

/** A cell with one plain value, or "-" when there is none. */
function plainCell(value) {
  return '<td class="mono">' + esc(value || "-") + '</td>';
}

// Columns of both tables in their default order. sorts maps API sort fields to header text.
// "optional" columns start hidden. "what", the description, can be moved but never hidden.
const COLUMNS = {
  events: [
    { id: "time", label: "Time (local)", sorts: { time: "Time (local)" }, cell: ev => '<td class="mono" style="white-space:nowrap">' + esc(ev.ts_local) + '</td>' },
    { id: "risk", label: "Risk", sorts: { risk: "Risk" }, cell: ev => '<td><span class="badge b-' + esc(ev.risk_label) + '">' + esc(ev.risk_label) + '</span></td>' },
    { id: "kind", label: "Kind", sorts: { tool: "Kind" }, cell: ev => '<td>' + toolBadgeHtml(ev.source_tool) + ' <span class="badge b-KIND">' + esc(ev.kind) + '</span></td>' },
    { id: "source", label: "Source Device", sorts: { source: "Source Device" }, cell: eventSourceCell },
    { id: "target", label: "Target", sorts: { target: "Target", port: "Port" }, cell: eventTargetCell },
    { id: "what", label: "What Happened", cell: eventWhatCell },
    { id: "flags", label: "Why It Was Flagged", cell: ev => '<td>' + eventBadges(ev) + '</td>' },
    { id: "noise", label: "Suppression Reason", optional: true, cell: ev => plainCell(ev.known_noise ? ev.noise_reason || "known noise" : "") },
    { id: "crowdsec", label: "CrowdSec", optional: true, cell: ev => plainCell(ev.crowdsec_blocked ? "Blocked" + (ev.crowdsec_reason ? ": " + ev.crowdsec_reason : "") : "") },
    { id: "dst_vlan", label: "Target VLAN", optional: true, cell: ev => plainCell(ev.dst_vlan ? "VLAN " + ev.dst_vlan + (ev.dst_network ? " (" + ev.dst_network + ")" : "") : "") },
    { id: "protocol", label: "Protocol", optional: true, cell: ev => plainCell(ev.protocol) },
    { id: "ingested", label: "Ingested (local)", optional: true, cell: ev => '<td class="mono" style="white-space:nowrap">' + esc(ev.ingested_local || "-") + '</td>' },
    { id: "trend", label: "Trend, 7 Days", title: "Events of the same type, from the same tool and source", optional: true, cell: ev => trendCellHtml(ev.trend) },
  ],
  incidents: [
    { id: "priority", label: "Priority", sorts: { priority: "Priority" }, cell: i => '<td><span class="badge b-' + esc(i.priority_label) + '">' + esc(i.priority_label) + '</span>'
      + (i.priority !== i.max_risk ? '<div class="dim">highest event: ' + esc(i.max_risk_label) + '</div>' : '') + '</td>' },
    { id: "source", label: "Source", cell: incidentSourceCell },
    { id: "what", label: "What Happened", cell: i => '<td><div title="' + esc(i.pattern_text) + '">' + rowButton(i.hits > 1 && i.pattern_label || i.title, ' aria-expanded="false"') + '</div><div class="dim">' + esc((i.hits > 1 && i.pattern_label ? i.title + " · " : "") + i.tools.join(", ")) + '</div></td>' },
    { id: "hits", label: "Events", sorts: { hits: "Events" }, cell: i => '<td class="inc-num">' + Number(i.hits).toLocaleString() + '</td>' },
    { id: "ports", label: "Ports", sorts: { ports: "Ports" }, cell: incidentPortsCell },
    { id: "targets", label: "Targets", sorts: { targets: "Targets" }, cell: i => '<td class="inc-num">' + (i.target ? esc(i.target) : Number(i.distinct_targets) || "-") + '</td>' },
    { id: "duration", label: "Duration", sorts: { duration: "Duration" }, cell: i => '<td class="inc-num">' + durationText(i.last_ms - i.first_ms) + '</td>' },
    { id: "last_seen", label: "Last Seen", sorts: { last_seen: "Last Seen" }, cell: i => '<td class="inc-num" title="' + esc(i.last_local) + '">' + attAgo(i.last_ms, Date.now()) + '</td>' },
    { id: "first_seen", label: "First Seen", optional: true, cell: i => '<td class="inc-num">' + attAgo(i.first_ms, Date.now()) + '</td>' },
    { id: "src_vlan", label: "Source VLAN", optional: true, cell: i => plainCell(i.src_vlan ? "VLAN " + i.src_vlan : "") },
    { id: "tools", label: "Source Tools", optional: true, cell: i => plainCell(i.tools.join(", ")) },
    { id: "trend", label: "Trend, 7 Days", title: "All stored events of the source, whatever the filters", optional: true, cell: i => trendCellHtml(i.trend) },
  ],
};
// These sort A to Z on the first click. Everything else starts with the highest or newest.
const TEXT_SORTS = ["tool", "source", "target"];

/** Column ids shown when nothing was chosen. */
function defaultColumns(table) {
  return COLUMNS[table].filter(c => !c.optional).map(c => c.id);
}

/** Read "time,risk,what" into column ids. Unknown and repeated ids are dropped; the description is always there. */
function parseColumns(table, text) {
  const known = COLUMNS[table].map(c => c.id);
  const ids = [...new Set(String(text || "").split(","))].filter(id => known.includes(id));
  if (!ids.length) return defaultColumns(table);
  return ids.includes("what") ? ids : [...ids, "what"];
}

/** True for a "field:direction" sort that this table has. */
function isSort(table, text) {
  const [field, dir, extra] = String(text).split(":");
  return extra === undefined && (dir === "asc" || dir === "desc")
    && COLUMNS[table].some(c => Object.keys(c.sorts || {}).includes(field));
}

/** The visible cells of one event or incident, in the chosen order. */
function rowCells(table, item) {
  return visibleColumns[table].map(id => COLUMNS[table].find(c => c.id === id).cell(item)).join("");
}

/** Header row of a table. Sortable headers are buttons, and aria-sort names the current order. */
function tableHeadHtml(table) {
  const [field, dir] = sorts[table].split(":");
  return visibleColumns[table].map(id => {
    const col = COLUMNS[table].find(c => c.id === id);
    const fields = Object.keys(col.sorts || {});
    if (!fields.length) return '<th scope="col">' + (col.title ? '<span tabindex="0" title="' + esc(col.title) + '">' + esc(col.label) + '</span>' : esc(col.label)) + '</th>';
    return '<th scope="col"' + (fields.includes(field) ? ' aria-sort="' + (dir === "asc" ? "ascending" : "descending") + '"' : '') + '>'
      + fields.map(f => '<button type="button" class="th-sort' + (f === field ? " on" : "") + '" data-gw-action="sort" data-gw-value="' + f + '" title="Sort by '
        + (f === "tool" ? "source tool" : esc(col.sorts[f].toLowerCase())) + '">' + esc(col.sorts[f]) + (f === field ? ' <span aria-hidden="true">' + (dir === "asc" ? "&#9650;" : "&#9660;") + '</span>' : '') + '</button>').join("")
      + '</th>';
  }).join("");
}

/** Draw both header rows, keeping keyboard focus on the header that was used. */
function renderTableHeads() {
  const used = document.activeElement && document.activeElement.closest(".th-sort");
  for (const table in COLUMNS) document.getElementById(table + "-head").innerHTML = tableHeadHtml(table);
  if (used) {
    const again = document.querySelector("#" + streamTable() + '-head [data-gw-value="' + used.dataset.gwValue + '"]');
    if (again) again.focus();
  }
  matchRowsToHeader();
}

/** Name of the table on screen: "events" or "incidents". */
function streamTable() {
  return incidentView ? "incidents" : "events";
}

/** Sort the table on screen by a field. The same field again turns the order around. */
function sortBy(field) {
  const table = streamTable();
  const [now, dir] = sorts[table].split(":");
  const next = now === field ? (dir === "asc" ? "desc" : "asc") : (TEXT_SORTS.includes(field) ? "asc" : "desc");
  sorts[table] = field + ":" + next;
  renderTableHeads();
  loadEvents(0);
}

/** Column chooser for the table on screen: shown columns in order, then hidden ones. */
function renderColumnsPanel() {
  const table = streamTable();
  const shown = visibleColumns[table];
  const rows = [...shown, ...COLUMNS[table].map(c => c.id).filter(id => !shown.includes(id))].map(id => {
    const label = esc(COLUMNS[table].find(c => c.id === id).label);
    const at = shown.indexOf(id);
    const move = (way, arrow, off) => '<button type="button" class="chip" data-gw-action="column-' + way + '" data-gw-value="' + id + '" aria-label="Move ' + label + ' ' + (way === "up" ? "left" : "right") + '"' + (off ? " disabled" : "") + '>' + arrow + '</button>';
    return '<div class="menu-row"><label class="toggle-lbl menu-name"><input type="checkbox" data-gw-action="column-toggle" data-gw-value="' + id + '"' + (at >= 0 ? " checked" : "") + (id === "what" ? " disabled" : "") + '> '
      + label + (id === "what" ? ' <span class="dim">always shown</span>' : '') + '</label>'
      + (at >= 0 ? move("up", "&larr;", at === 0) + move("down", "&rarr;", at === shown.length - 1) : "") + '</div>';
  });
  document.getElementById("columns-panel").innerHTML = '<strong>Columns of the ' + (table === "events" ? "event" : "incident") + ' list</strong>' + rows.join("")
    + '<button type="button" class="chip" data-gw-action="column-reset">Reset columns</button>';
}

/** Show, hide, move or reset columns of the table on screen. what: toggle, up, down or reset. */
function changeColumns(what, id) {
  const table = streamTable();
  let ids = [...visibleColumns[table]];
  const at = ids.indexOf(id);
  if (what === "reset") {
    ids = defaultColumns(table);
  } else if (what === "toggle" && at >= 0) {
    ids.splice(at, 1);
  } else if (what === "toggle") {
    // Put it before the first shown column that follows it in the default order.
    const order = COLUMNS[table].map(c => c.id);
    const next = ids.findIndex(other => order.indexOf(other) > order.indexOf(id));
    ids.splice(next < 0 ? ids.length : next, 0, id);
  } else {
    const to = at + (what === "up" ? -1 : 1);
    if (at < 0 || to < 0 || to >= ids.length) return;
    [ids[at], ids[to]] = [ids[to], ids[at]];
  }
  visibleColumns[table] = parseColumns(table, ids.join(","));
  renderTableHeads();
  renderColumnsPanel();
  // Redrawing the chooser drops the focus, so return to the same control, or to the row's
  // checkbox when its button went dark at the edge.
  const panel = document.getElementById("columns-panel");
  const same = panel.querySelector('[data-gw-action="column-' + what + '"]' + (id ? '[data-gw-value="' + id + '"]' : ""));
  const box = panel.querySelector('input[data-gw-value="' + id + '"]:not(:disabled)');
  (same && !same.disabled ? same : box || panel.querySelector("button:not(:disabled)")).focus();
  saveViewToUrl();
  renderViewChips();
  if (what !== "up" && what !== "down" && visibleColumns[table].includes("trend")) loadEvents(currentOffset);   // trends are only fetched while shown
  announce("Columns: " + visibleColumns[table].map(c => COLUMNS[table].find(x => x.id === c).label).join(", ") + ".");
}

/** One event as a table row, used by the event list and inside an open incident. */
function eventRowHtml(ev) {
  const risk = Number(ev.risk_code || 0);
  const rowCls = (risk >= 3 && ev.actionable && !ev.known_noise) ? " ev-alert-" + risk
    : ((risk <= 1 || ev.known_noise) ? " ev-quiet" : "");
  return '<tr class="clickable' + rowCls + '" data-gw-action="toggle-drawer" data-gw-value="' + esc(ev.event_id) + '">'
    + rowCells("events", ev) + '</tr>';
}

const TREND_TEXT = {
  new: ["▲ new", "warn", "First stored in the last 24 hours"],
  rising: ["▲ rising", "warn", "At least twice as many in the last 24 hours as in the 24 hours before"],
  falling: ["▼ falling", "ok", "At most half as many in the last 24 hours as in the 24 hours before"],
  steady: ["● steady", "info", "No clear change between the last 24 hours and the 24 hours before"],
  quiet: ["– quiet", "info", "None in the last 48 hours"],
};

/** The direction of activity as a badge: a sign and a word, never colour alone. */
function trendBadgeHtml(direction) {
  const [label, tone, text] = TREND_TEXT[direction] || [];
  return label ? '<span tabindex="-1" class="badge flag t-' + tone + '" title="' + esc(text) + '">' + label + '</span>' : "";
}

/** One row's Trend cell: a line of 7 daily counts, their total, and the direction. */
function trendCellHtml(t) {
  if (!t) return '<td class="dim ev-trend"><span title="No source was recorded, or trends are not available">-</span></td>';
  if (t.in_place) return '<td class="dim ev-trend"><span title="This tool updates one entry in place, so repeats are not stored">one entry</span></td>';
  const days = t.days.map(Number);
  return '<td class="ev-trend"><span class="ev-spark" role="img" aria-label="Events per day, oldest first: ' + days.join(", ") + '" title="Per day, oldest first: ' + days.join(", ") + '">'
    + renderSparklineSvg(days, "#00f0ff", 0) + '</span> <span class="mono">×' + Number(t.hits_7d).toLocaleString() + '</span> ' + trendBadgeHtml(t.direction) + '</td>';
}

/** A title that opens its event in the drawer, or plain text when the event is not known. */
function eventLinkHtml(eventId, title) {
  return eventId ? '<button type="button" class="linkish" data-gw-action="open-event" data-gw-value="' + esc(eventId) + '">' + esc(title) + '</button>' : esc(title);
}

/** API parameters for the current filters, and for the sort of one table. */
function streamParams(table) {
  const params = new URLSearchParams({
    q: document.getElementById("f-q").value.trim(),
    source_tool: activeTool,
    kind: document.getElementById("f-kind").value,
    risk: document.getElementById("f-risk").value,
    vlan: document.getElementById("f-vlan").value,
    port: document.getElementById("f-port").value.trim(),
    range: document.getElementById("f-range").value,
    hide_noise: document.getElementById("f-hide-noise").checked ? "1" : "0",
    crowdsec_only: document.getElementById("f-cs-only").checked ? "1" : "0",
    rollup: document.getElementById("f-rollup").checked ? "1" : "0",
    only: [...activeChips].join(","),
    ...pins,
  });
  if (sorts[table] !== DEFAULT_SORT[table]) {
    const [field, dir] = sorts[table].split(":");
    params.set("sort", field);
    params.set("dir", dir);
  }
  return params;
}

/** Download the matching events in the event list's order. The server stops at its row limit. */
async function exportEvents(format) {
  const params = streamParams("events");
  params.set("format", format);
  showNotice("Preparing the export...");
  try {
    const { r, body } = await apiFetch("/api/events/export?" + params.toString(), r => r.blob());
    const done = Number(r.headers.get("X-Exported")), total = Number(r.headers.get("X-Total-Matching"));
    const name = /filename="([\w.-]+)"/.exec(r.headers.get("Content-Disposition") || "");
    saveFile(body, name ? name[1] : "goosewatch-events." + format);
    showNotice(done < total
      ? "Exported the first " + done.toLocaleString() + " of " + total.toLocaleString() + " matching events. That is the limit, so narrow the filters to get the rest."
      : "Exported all " + total.toLocaleString() + " matching events.");
  } catch (err) {
    showNotice("Nothing was exported. " + err.message);
  }
}

// What the event stream shows: the filters and page it was asked for, its rows as text, the
// table and columns they were drawn with, and a function that draws them again.
let streamShown = { view: "", rows: "", table: "", cols: "", draw: null };

/** True while a redraw would move what the operator is reading or working on. */
function streamInUse() {
  const body = document.getElementById("tbl-" + streamTable());
  const selection = window.getSelection ? window.getSelection() : null;
  return Boolean(expandedEventId || selectedEventId || openIncident || currentOffset > 0
    || body.contains(document.activeElement)
    || (selection && !selection.isCollapsed && body.contains(selection.anchorNode))
    || body.getBoundingClientRect().top < document.getElementById("gw-topnav").offsetHeight);
}

/**
 * Whether freshly loaded rows should be left off the screen. Only an auto-refresh
 * of the same filters and page is held back, and only while the list is in use.
 */
function holdStream(inPlace, view, rows) {
  const same = rows === streamShown.rows;
  const hold = inPlace && view === streamShown.view && streamInUse();
  const notice = document.getElementById("new-data");
  if (hold && !same && notice.hidden) announce("New data available in the event stream.");
  notice.hidden = !hold || same;
  return hold;
}

/** Draw the rows on screen again when their columns changed, so they always match the header. */
function matchRowsToHeader() {
  const cols = streamShown.draw ? visibleColumns[streamShown.table].join(",") : "";
  if (cols === streamShown.cols) return;
  streamShown.cols = cols;
  streamShown.draw();
}

/** Load one page of the event stream. Without an offset, refresh the current page in place. */
async function loadEvents(offset) {
  const inPlace = offset === undefined;
  if (!inPlace) currentOffset = Math.max(0, offset);
  saveViewToUrl();
  renderFilterRow();
  renderViewChips();
  const request = ++eventsRequest;
  const table = streamTable();
  const fold = document.getElementById("f-rollup").checked;
  const params = streamParams(table);
  params.set("explain", "1");
  if (visibleColumns[streamTable()].includes("trend")) params.set("trend", "1");
  params.set("limit", String(PAGE_LIMIT));
  params.set("offset", String(currentOffset));

  const view = table + "?" + params.toString();
  return loadPanel("events", async () => {
    const d = await apiGet("/api/" + view);
    if (request === eventsRequest && !Number(d.total)) await checkAnyEvents();
    return d;
  }, d => {
    const rows = d.incidents || d.events || [];
    const text = JSON.stringify(rows);
    if (holdStream(inPlace, view, text)) return document.getElementById("new-data").hidden;
    const draw = () => table === "incidents" ? renderIncidents(d, params) : renderEvents(d, fold);
    streamShown = { view, rows: text, table, cols: visibleColumns[table].join(","), draw };
    draw();
    if (!inPlace) announce(document.getElementById("events-count-lbl").textContent + ". " + document.getElementById("pager-info").textContent + ".");
  }, { view });
}

function renderEvents(d, fold) {
  document.getElementById("events-table").hidden = false;
  document.getElementById("incidents-table").hidden = true;
  lastTotalMatched = Number(d.total || 0);
  document.getElementById("events-count-lbl").textContent = lastTotalMatched.toLocaleString() + " matching events"
    + (fold ? " · " + Number(d.folded_count || 0).toLocaleString() + " folded into incidents" : "");
  const start = lastTotalMatched === 0 ? 0 : currentOffset + 1;
  const end = Math.min(lastTotalMatched, currentOffset + (d.events ? d.events.length : 0));
  document.getElementById("pager-info").textContent = "Showing " + start + " - " + end + " of " + lastTotalMatched.toLocaleString();
  document.getElementById("btn-prev").disabled = currentOffset <= 0;
  document.getElementById("btn-next").disabled = (currentOffset + PAGE_LIMIT) >= lastTotalMatched;

  const tbody = document.getElementById("tbl-events");
  if (!d.events || d.events.length === 0) {
    showEmpty("tbl-events", "No events match these filters. Try a longer time range, fewer one-click filters, or unchecking Hide suppressed.");
    return;
  }

  const html = d.events.map(eventRowHtml).join("");
  const hadFocus = tbody.contains(document.activeElement);
  tbody.innerHTML = html;
  selectEventRow(selectedEventId, hadFocus && selectedEventId);
}

// Flags of GooseWatch's own events: [label, colour, what it means]. Text for the tooltips.
const FLAG_INFO = {
  honeypot_hit: ["Honeypot", "danger", "It contacted a honeypot, a decoy nothing should normally use. Always raises the score."],
  cross_vlan: ["Crossed VLANs", "warn", "Source and target are on different VLANs. Raises the score, more so on a sensitive port."],
  lateral_port: ["Sensitive port", "warn", "The port is used for remote access, file sharing, databases or containers."],
  wan_inbound: ["From internet", "info", "It came from outside your network. For context only: it does not raise the score."],
  unknown_device: ["Unknown device", "warn", "The source is not in the client list. Raises honeypot hits to critical."],
  port_sweep: ["Port sweep", "danger", "The source tried at least 5 ports within 10 minutes. Raises the score."],
  ips_high_sev: ["Serious intrusion alert", "danger", "Intrusion detection rated it high severity. Raises the score."],
  known_noise: ["Known noise", "ok", "It matches something marked as expected. Lowers the score."],
};

// What plugins say about their own flags and events: tool id -> {name, contract}. Filled by loadFeeds().
// A Map, and Object.hasOwn below, so that a flag called "constructor" finds nothing.
let pluginContracts = new Map();

/** Remember the plugins' descriptors, and relabel badges that were drawn before they arrived. */
function setPluginContracts(feeds) {
  pluginContracts = new Map(feeds.filter(f => f.contract).map(f => [f.tool_id, { name: f.display_name || f.tool_id, contract: f.contract }]));
  for (const el of document.querySelectorAll("[data-gw-flag]")) {
    const [label, text] = pluginFlagText(el.dataset.gwTool, el.dataset.gwFlag);
    el.textContent = label;
    el.title = text;
  }
}

/** The plugin's description of one of its flags, {label, meaning, check}, or null. */
function pluginFlag(tool, flag) {
  const plugin = pluginContracts.get(tool);
  return plugin && Object.hasOwn(plugin.contract.flags, flag) ? plugin.contract.flags[flag] : null;
}

/** [label, tooltip] of a plugin's flag. Without a description, the flag's own name. */
function pluginFlagText(tool, flag) {
  const info = pluginFlag(tool, flag);
  return info ? [info.label, info.meaning + " (" + pluginContracts.get(tool).name + ")"]
    : [flag.replace(/[_-]+/g, " "), "Flag set by " + tool];
}

/** Flag names of an event, without "none". */
function flagNames(ev) {
  return String(ev.flags_csv || "").split(",").map(f => f.trim()).filter(f => f && f !== "none");
}

/** Readable badges for an event's flags. Plugins name and describe their own flags. */
function flagBadges(ev) {
  const native = ev.source_tool === "unifi";
  return flagNames(ev).map(f => {
    if (native && FLAG_INFO[f]) {
      const [label, tone, text] = FLAG_INFO[f];
      return '<span tabindex="-1" class="badge flag t-' + tone + '" title="' + esc(text) + '">' + esc(label) + '</span>';
    }
    const [label, text] = pluginFlagText(ev.source_tool, f);
    return '<span tabindex="-1" class="badge flag t-info" data-gw-tool="' + esc(ev.source_tool) + '" data-gw-flag="' + esc(f) + '" title="' + esc(text) + '">' + esc(label) + '</span>';
  }).join(" ");
}

/** What a plugin says about an event key: the exact entry, or else the longest one that ends in "*". */
function pluginEventText(contract, key) {
  if (!key) return "";
  if (Object.hasOwn(contract.event_keys, key)) return contract.event_keys[key];
  const match = Object.keys(contract.event_keys)
    .filter(k => k.endsWith("*") && key.startsWith(k.slice(0, -1)))
    .sort((a, b) => b.length - a.length)[0];
  return match ? contract.event_keys[match] : "";
}

/**
 * "Why this was flagged" and "What to check" for a plugin event, in the plugin's own words.
 * Returns "" when the plugin describes nothing about this event; the caller then shows the bare flags.
 */
function pluginExplainHtml(ev) {
  const plugin = pluginContracts.get(ev.source_tool);
  if (!plugin) return "";
  const names = [...new Set(flagNames(ev))];
  const about = pluginEventText(plugin.contract, ev.event_code);
  if (!about && !names.some(f => pluginFlag(ev.source_tool, f))) return "";
  const steps = [...new Set(names.flatMap(f => (pluginFlag(ev.source_tool, f) || { check: [] }).check))];
  return (about ? '<p>' + esc(about) + '</p>' : '')
    + '<ul class="ev-reasons">' + names.map(f => {
      const info = pluginFlag(ev.source_tool, f);
      return '<li><span class="badge t-info">' + esc(pluginFlagText(ev.source_tool, f)[0]) + '</span> '
        + (info ? esc(info.meaning) : '<span class="dim">No description from the plugin.</span>') + '</li>';
    }).join("") + '</ul>'
    + '<p class="dim">Explained and scored by ' + esc(plugin.name) + ', not by GooseWatch.</p>'
    + (steps.length ? '<h3>What to check</h3><div class="ev-check"><strong>Suggested by ' + esc(plugin.name) + '</strong><ul>'
      + steps.map(t => '<li>' + esc(t) + '</li>').join("") + '</ul></div>' : '');
}

// ---------------------------------------------------------------------------
// Incidents: bursts of events from one source
// ---------------------------------------------------------------------------
let incidentQuery = "";   // filters behind the incidents on screen, reused to list their events

function durationText(ms) {
  const min = Math.round(ms / 60000);
  if (min < 1) return "under 1m";
  if (min < 60) return min + "m";
  if (min < 48 * 60) return Math.floor(min / 60) + "h " + (min % 60) + "m";
  return Math.round(min / 1440) + " days";
}

/** Fill the table with incidents. Called by loadEvents() with the same filters. */
function renderIncidents(d, params) {
  params.delete("offset");
  params.delete("limit");
  params.delete("sort");   // sorts incidents; an incident's own events stay newest first
  params.delete("dir");
  incidentQuery = params.toString();
  document.getElementById("events-table").hidden = true;
  document.getElementById("incidents-table").hidden = false;
  document.getElementById("tbl-events").innerHTML = "";
  const list = d.incidents || [];
  const num = v => Number(v).toLocaleString();
  lastTotalMatched = Number(d.total || 0);
  // Say so when only the newest events were grouped, so nothing older looks clear.
  document.getElementById("events-count-lbl").textContent = num(d.total) + " incidents, " + num(d.needs_attention) + " need attention · from "
    + (d.events_covered < d.events_matching
      ? "the newest " + num(d.events_covered) + " of " + num(d.events_matching) + " events (last " + durationText(Date.now() - d.oldest_ms) + ")"
      : num(d.events_covered) + " events");
  document.getElementById("pager-info").textContent = "Showing " + (list.length ? currentOffset + 1 : 0) + " - " + (currentOffset + list.length) + " of " + num(d.total);
  document.getElementById("btn-prev").disabled = currentOffset <= 0;
  document.getElementById("btn-next").disabled = currentOffset + PAGE_LIMIT >= lastTotalMatched;

  const tbody = document.getElementById("tbl-incidents");
  const hadFocus = tbody.contains(document.activeElement);
  tbody.innerHTML = list.map(incidentRowHtml).join("");
  if (!list.length) showEmpty("tbl-incidents", "No incidents match these filters. Try a longer time range or fewer filters.");
  const again = openIncident && [...streamRows()].find(r => r.dataset.gwValue === openIncident);
  openIncident = null;
  if (again) toggleIncident(again);
  selectEventRow(selectedEventId, hadFocus && selectedEventId);
}

/** Incident source cell: name, then address and where it came from. */
function incidentSourceCell(i) {
  const where = i.wan_inbound ? "Internet" : (i.src_vlan ? "VLAN " + Number(i.src_vlan) : "");
  return '<td><div class="mono">' + esc(i.source) + '</div><div class="dim">' + esc([i.src_ip !== i.source ? i.src_ip : "", where].filter(Boolean).join(" · ")) + '</div></td>';
}

/** Incident ports cell: up to three ports by name, else how many and their range. */
function incidentPortsCell(i) {
  return '<td class="inc-num">' + (i.distinct_ports > 3
    ? Number(i.distinct_ports) + ' <span class="dim">(' + Number(i.port_min) + " to " + Number(i.port_max) + ")</span>"
    : i.ports.map(p => esc((p.service ? p.service + " " : "") + p.dst_port)).join(", ") || "-") + '</td>';
}

/** One incident as a table row. */
function incidentRowHtml(i) {
  const cls = i.needs_attention ? " ev-alert-" + Number(i.priority) : (i.priority <= 1 ? " ev-quiet" : "");
  return '<tr class="clickable' + cls + '" data-gw-action="toggle-incident" data-gw-value="' + esc(i.group + "@" + i.last_ms) + '"'
    + ' data-group="' + esc(i.group) + '" data-since="' + Number(i.first_ms) + '" data-until="' + Number(i.last_ms) + '" data-hits="' + Number(i.hits) + '">'
    + rowCells("incidents", i) + '</tr>';
}

/** Open or close an incident's list of events. One is open at a time. */
function toggleIncident(row) {
  const wasOpen = Boolean(row.nextElementSibling && row.nextElementSibling.matches(".inc-events"));
  document.querySelectorAll("#tbl-incidents > tr.inc-events").forEach(r => r.remove());
  document.querySelectorAll("#tbl-incidents > tr > td [aria-expanded=true]").forEach(r => r.setAttribute("aria-expanded", "false"));
  selectEventRow(row.dataset.gwValue, false);
  openIncident = wasOpen ? null : row.dataset.gwValue;
  if (wasOpen) return;
  row.querySelector("[aria-expanded]").setAttribute("aria-expanded", "true");
  const detail = document.createElement("tr");
  detail.className = "inc-events";
  const heads = visibleColumns.events.map(id => '<th scope="col"' + (id === "source" ? ' class="c-source"' : '') + '>' + esc(COLUMNS.events.find(c => c.id === id).label) + '</th>').join("");
  detail.innerHTML = '<td colspan="' + visibleColumns.incidents.length + '"><table class="ev-compact" aria-label="Events of this incident"><thead class="sr-only"><tr>' + heads + '</tr></thead><tbody></tbody></table>'
    + '<button type="button" class="secondary" data-gw-action="incident-more">Loading...</button></td>';
  Object.assign(detail.dataset, { group: row.dataset.group, since: row.dataset.since, until: row.dataset.until, hits: row.dataset.hits });
  row.after(detail);
  loadIncidentEvents(detail.querySelector("button"));
}

/** Append the open incident's next events. */
async function loadIncidentEvents(btn) {
  const detail = btn.closest("tr.inc-events");
  const tbody = detail.querySelector("tbody");
  const params = new URLSearchParams(incidentQuery);
  params.set("group", detail.dataset.group);
  params.set("since", detail.dataset.since);
  params.set("until", detail.dataset.until);
  params.set("offset", String(tbody.rows.length));
  params.set("limit", "25");
  params.set("trend", visibleColumns.events.includes("trend") ? "1" : "0");  // its rows use the event columns
  btn.disabled = true;
  try {
    const d = await apiGet("/api/events?" + params.toString());
    tbody.insertAdjacentHTML("beforeend", d.events.map(eventRowHtml).join(""));
    const left = d.total - tbody.rows.length;
    btn.hidden = left <= 0;
    btn.textContent = "Show more (" + left.toLocaleString() + " left)";
  } catch (err) {
    btn.textContent = "Could not load the events. Try again";
    btn.title = err.message;
    announceFailure("events of this incident");
  }
  btn.disabled = false;
}

// ---------------------------------------------------------------------------
// Event detail drawer
// ---------------------------------------------------------------------------
let drawerEvent = null;   // event shown in the drawer, used by its buttons

function toggleDrawer(eventId) {
  if (expandedEventId === eventId) { closeEventDrawer(); return; }
  selectEventRow(eventId, false);
  openEventDrawer(eventId).then(() => {
    if (expandedEventId === eventId) document.getElementById("ev-drawer-title").focus({ preventScroll: true });
  });
}

let drawerOpener = null;  // control that opened the drawer, to give focus back

function closeEventDrawer() {
  if (!expandedEventId) return;
  expandedEventId = null;
  drawerEvent = null;
  document.getElementById("ev-drawer").classList.remove("open");
  saveViewToUrl();
  // Opened from the stream: go to the selected row, which j and k may have moved since.
  const elsewhere = drawerOpener && !document.getElementById("event-stream-panel").contains(drawerOpener);
  if (elsewhere && returnFocus(drawerOpener)) return;
  if (selectedEventId) selectEventRow(selectedEventId, true);
}

async function openEventDrawer(eventId) {
  if (!expandedEventId) drawerOpener = document.activeElement;
  hideTip();
  expandedEventId = eventId;
  drawerEvent = null;
  const body = document.getElementById("ev-drawer-body");
  setHtml(body, stateHtml("loading", "Fetching the event."));
  document.getElementById("ev-drawer").classList.add("open");
  saveViewToUrl();
  let d;
  try {
    d = await apiGet("/api/event?id=" + encodeURIComponent(eventId));
  } catch (err) {
    if (expandedEventId !== eventId) return;
    const gone = err.message.includes("HTTP 404");
    setHtml(body, gone ? stateHtml("unloaded", "This event is no longer stored in the live database. It may have been archived or deleted.")
      : stateHtml("error", "This event could not be loaded. " + err.message, "event-drawer"));
    announceFailure("event details");
    return;
  }
  if (expandedEventId !== eventId) return;  // another event was opened meanwhile
  drawerEvent = d.event;
  setHtml(body, eventDetailHtml(d));
  body.scrollTop = 0;
  loadEventContext(eventId);
}

/** Open an event from outside its own row: a link in a panel, another drawer, or the address. */
function openEventFrom(eventId) {
  if (!eventId) return;
  closeDossierDrawer();
  if ([...streamRows()].some(r => r.dataset.gwValue === eventId)) selectEventRow(eventId, false);
  openEventDrawer(eventId).then(() => {
    if (expandedEventId === eventId) document.getElementById("ev-drawer-title").focus({ preventScroll: true });
  });
}

/** The event named in a query string, or "". The server checks whether it exists. */
function eventFromSearch(search) {
  const id = (new URLSearchParams(search).get("event") || "").trim();
  return id.length <= 300 ? id : "";
}

/** Address that opens one event and keeps the filters and the #view of the current one. */
function eventDeepLink(href, eventId) {
  const url = new URL(href);
  url.searchParams.set("event", eventId);
  return url.toString();
}

/** Copy the open event's address. Browsers allow the clipboard on https or localhost only, so there is a fallback. */
async function copyEventLink(btn) {
  if (!drawerEvent) return;
  const link = eventDeepLink(location.href, drawerEvent.event_id);
  const status = document.getElementById("ev-link-status");
  try {
    await navigator.clipboard.writeText(link);
    status.textContent = "Link copied.";
  } catch (e) {
    status.innerHTML = 'Copy this link: <input type="text" readonly aria-label="Link to this event" style="width:100%">';
    const box = status.querySelector("input");
    box.value = link;
    box.focus();
    box.select();
    try { if (document.execCommand("copy")) { status.textContent = "Link copied."; btn.focus(); } } catch (_) { /* the text stays selected */ }
  }
}

/** Fill the drawer's context part. It loads after the event, so a slow or missing lookup never holds the drawer up. */
async function loadEventContext(eventId) {
  const current = () => expandedEventId === eventId && drawerEvent && document.getElementById("ev-context");
  if (!current()) return;
  setHtml(current(), stateHtml("loading", "Looking for related events."));
  let html;
  try {
    const context = await apiGet("/api/event/context?id=" + encodeURIComponent(eventId));
    if (!current()) return;   // closed, or another event was opened meanwhile
    html = eventContextHtml(context, drawerEvent).replace(/tabindex="-1"/g, 'tabindex="0"');
  } catch (err) {
    if (!current()) return;
    if (String(err).includes("HTTP 501")) {
      html = stateHtml("unloaded", "Related events are off: goosewatch_context.py is not installed next to the web server.");
    } else {
      html = stateHtml("error", "Related events could not be loaded. " + err.message, "event-context");
      announceFailure("related events");
    }
  }
  setHtml(current(), html);
}

const WHY_RELATED = { source: "same source", target: "same target", container: "same container", vpn_group: "same VPN group", device: "same device or share" };
const KNOWN_ROWS = [["identity", "Identity"], ["exposure", "Exposure"], ["vulnerabilities", "Known flaws"], ["intelligence", "Reputation"]];
const NOT_READ = '<div class="gw-state gw-state-unloaded"><strong>Not loaded.</strong> This part could not be read. The rest is not affected.</div>';

/** The drawer's context part, from GET /api/event/context. A part that is null failed on its own. */
function eventContextHtml(c, ev) {
  const num = v => Number(v || 0).toLocaleString();
  const plural = (n, word) => num(n) + " " + word + (Number(n) === 1 ? "" : "s");
  const line = (e, extra) => '<div class="dim mono">' + esc(e.ts_local) + '</div>'
    + toolBadgeHtml(e.source_tool) + ' <span class="badge b-' + esc(e.risk_label) + '">' + esc(e.risk_label) + '</span> '
    + eventLinkHtml(e.event_id, e.title) + (extra ? '<div class="dim">' + extra + '</div>' : '');
  const list = events => '<ul class="ev-timeline">' + events.map(e => '<li>' + line(e) + '</li>').join("") + '</ul>';

  // Repeats of this type of event
  let html = '<h3>How often this happens</h3>';
  const s = c.repeats && c.repeats.summary;
  if (!c.repeats) html += NOT_READ;
  else if (!s) html += '<div class="dim">No source was recorded, so repeats cannot be counted.</div>';
  else if (s.in_place) html += '<div class="dim">' + esc(ev.source_tool) + ' updates one entry in place, so repeats are not stored.</div>';
  else {
    html += '<div>' + (s.is_first ? '<span class="badge t-warn">First stored occurrence</span> ' : '') + trendBadgeHtml(s.trend) + '</div>'
      + '<dl class="ev-facts"><dt>Last 24h</dt><dd>' + num(s.hits_24h) + '</dd><dt>24h before</dt><dd>' + num(s.hits_previous_24h) + '</dd>'
      + '<dt>First</dt><dd>' + attAgo(s.first_ms, c.now_ms) + '</dd><dt>Last</dt><dd>' + attAgo(s.last_ms, c.now_ms) + '</dd>'
      + '<dt>Stored</dt><dd>' + num(s.hits_total) + '</dd></dl>'
      + '<div class="dim">Same type of event, from the same tool and source.</div>';
  }
  html += '<div class="dim">Counts cover the events currently stored in the live database. Older events may have been archived.</div>';

  // Cached facts about both sides
  html += '<h3>What is already known</h3>';
  const k = c.known;
  if (!k) html += NOT_READ;
  else if (!k.source && !k.target) html += '<div class="dim">This event names no address or container.</div>';
  else {
    const sides = [["Source", k.source], ["Target", k.target]].filter(p => p[1]);
    const when = v => typeof v === "number" ? attAgo(v, c.now_ms) : v;
    html += '<table class="ev-known"><thead><tr><td></td>' + sides.map(p => '<th scope="col">' + p[0] + '<div class="dim mono">' + esc(p[1].label) + '</div></th>').join("") + '</tr></thead><tbody>'
      + KNOWN_ROWS.map(([key, label]) => '<tr><th scope="row">' + label + '</th>' + sides.map(p => {
        const f = p[1].facts[key];
        return f.value
          ? '<td class="' + (f.tone === "warn" ? "warn" : "") + '">' + esc(f.value) + '<div class="dim">' + (f.recorded ? 'recorded ' + esc(when(f.recorded)) : 'time not recorded') + '</div></td>'
          : '<td class="dim">unknown</td>';
      }).join("") + '</tr>').join("") + '</tbody></table>'
      + '<div class="dim">Unknown means that nothing is stored. It does not mean safe.'
      + (k.lookup_installed ? '' : ' The honksec_common helper is not installed, so most of this cannot be looked up.') + '</div>';
  }

  // GooseChain, in both directions, and the burst
  html += '<h3>Part of</h3>';
  const g = c.chain;
  if (!g) html += NOT_READ;
  else if (g.role === "incident") {
    html += (g.events.length ? '<div>Events that this GooseChain incident lists:</div>' + list(g.events) : '<div class="dim">None of the events that this incident lists are stored.</div>')
      + (g.missing ? '<div class="dim">' + plural(g.missing, "listed event") + (Number(g.missing) === 1 ? ' is' : ' are') + ' no longer stored.</div>' : '')
      + (g.maybe_incomplete ? '<div class="dim">This list may be incomplete: GooseChain stores at most 10 events per incident' + (g.event_count ? ', and this one counted ' + num(g.event_count) : '') + '.</div>' : '');
    const entity = ev.src_ip || ev.src_mac || ev.src_name;
    if (entity) html += '<div class="ev-actions" style="margin-top:6px">' + approxButtonHtml(entity, ev.ts_ms, "Show related activity (approximate)") + '</div>';
  } else {
    html += g.events.length ? '<div>GooseChain incidents that list this event:</div>' + list(g.events)
      : '<div class="dim">No stored GooseChain incident lists this event. An incident names at most 10 events, so it can belong to a larger one.</div>';
  }
  const b = c.burst;
  if (b && b.hits > 1) {
    html += '<div class="ev-actions" style="margin-top:6px"><button type="button" class="secondary" data-gw-action="open-burst" data-gw-group="' + esc(b.group) + '" data-gw-since="' + Number(b.first_ms)
      + '" data-gw-until="' + Number(b.last_ms) + '" data-gw-noise="' + (b.suppressed ? 1 : 0) + '">Show this burst: ' + (b.capped ? "at least " : "") + plural(b.hits, "event") + ' over ' + durationText(b.last_ms - b.first_ms) + '</button></div>';
  }

  // Timeline
  html += '<h3>Around the same time</h3>';
  const r = c.related;
  if (!r) return html + NOT_READ;
  const hidden = (n, side) => n ? '<li class="dim">' + num(n) + ' more ' + side + '</li>' : '';
  const item = e => '<li class="' + (e.known_noise ? "quiet" : "") + '">'
    + line(e, e.why.map(w => esc(WHY_RELATED[w] || w)).join(", ") + (e.known_noise ? " · suppressed" : "")) + '</li>';
  const isBefore = e => e.ts_ms < ev.ts_ms || (e.ts_ms === ev.ts_ms && e.event_id < ev.event_id);
  if (!r.events.length) return html + '<div class="dim">No other stored event within ' + num(r.window_hours) + ' hours shares its source, target, container or VPN group.</div>';
  return html + '<ul class="ev-timeline">' + hidden(r.more_before, "earlier") + r.events.filter(isBefore).map(item).join("")
    + '<li class="now"><strong>This event</strong> <span class="dim mono">' + esc(ev.ts_local) + '</span></li>'
    + r.events.filter(e => !isBefore(e)).map(item).join("") + hidden(r.more_after, "later") + '</ul>'
    + '<div class="dim">From all tools, up to ' + num(r.window_hours) + ' hours before and after.</div>';
}

/** Button for the events of one source in the 24 hours up to a time, when the exact events are not known. */
function approxButtonHtml(entity, untilMs, text, cls) {
  return '<button type="button" class="' + (cls || "secondary") + '" data-gw-action="approx-events" data-gw-value="' + esc(entity) + '" data-gw-until="' + Number(untilMs || 0) + '">' + esc(text) + '</button>';
}

/** Show the last 24 hours of one source up to a time, labelled as an approximation. */
function showApproximate(entity, untilMs) {
  const exact = /^[0-9.]+$|:.*:/.test(entity);  // an IP or MAC address; anything else is searched as text
  const day = 24 * 3600 * 1000;
  showFiltered({ src: exact ? entity : "", since: untilMs ? String(untilMs - day) : "", until: untilMs ? String(untilMs) : "", approx: "1" }, exact ? "" : entity, false);
}

/** Replace every filter with these, and bring the event list on screen from any view. */
async function showFiltered(values, search, hideNoise) {
  for (const id of ["f-kind", "f-risk", "f-vlan"]) document.getElementById(id).value = "all";
  document.getElementById("f-q").value = search;
  document.getElementById("f-port").value = "";
  document.getElementById("f-range").value = "all";
  document.getElementById("f-hide-noise").checked = hideNoise;
  document.getElementById("f-cs-only").checked = false;
  document.getElementById("f-rollup").checked = false;
  clearChips();
  Object.assign(pins, values);
  incidentView = false;
  const otherTool = activeTool !== "all";
  activeTool = "all";
  document.getElementById("f-tool").value = "all";
  renderFeedActiveState();
  showChipState();
  closeDossierDrawer();
  if (gwCurrentView !== "security") switchView("security");
  await (otherTool ? loadAll() : loadEvents(0));
  if (!topDrawer()) focusOn(document.getElementById("event-stream-panel"));   // the button that was used may be hidden now
  scrollToStream();
}

function eventDetailHtml(d) {
  const ev = d.event, x = ev.explain, src = d.source;
  const button = (value, text) => '<button type="button" class="secondary" data-gw-action="pivot" data-gw-value="' + value + '">' + text + '</button>';
  const flags = flagBadges(ev).replace(/tabindex="-1"/g, 'tabindex="0"');   // in the drawer Tab reaches each badge
  let html = '<div>' + toolBadgeHtml(ev.source_tool) + ' <span class="badge b-' + esc(ev.risk_label) + '">' + esc(ev.risk_label) + '</span> <span class="dim">' + esc(ev.ts_local) + '</span></div>'
    + '<p class="ev-story">' + esc(x ? x.summary : (ev.title || ev.message || "No description.")) + '</p>';
  if (ev.known_noise) html += '<p class="dim">Suppressed as known noise' + (ev.noise_reason ? ': ' + esc(ev.noise_reason) : '') + '</p>';

  html += '<h3>Why this was flagged</h3>';
  if (x) {
    html += '<ul class="ev-reasons">' + x.reasons.map(r => '<li><span class="badge t-' + esc(r.tone) + '">' + esc(r.label) + '</span> ' + esc(r.text) + '</li>').join("") + '</ul>'
      + '<h3>What to check</h3><div class="ev-check"><strong>' + esc(x.action.title) + '</strong><ul>' + x.action.steps.map(t => '<li>' + esc(t) + '</li>').join("") + '</ul></div>';
    if (x.service.label) html += '<h3>About the target port</h3><div><strong>' + esc(x.service.label) + '.</strong> ' + esc(x.service.note) + '</div>';
  } else {
    html += pluginExplainHtml(ev) || (flags || '<span class="dim">No flags recorded.</span>')
      + (ev.source_tool !== "unifi" ? '<p class="dim">Scored by ' + esc(ev.source_tool) + ', which wrote the description above.</p>' : '');
  }

  html += '<h3>Source</h3>';
  if (src) {
    html += '<dl class="ev-facts">'
      + '<dt>Name</dt><dd>' + esc(ev.src_name || ev.src_hostname || "not named") + '</dd>'
      + '<dt>First seen</dt><dd>' + attAgo(src.first_seen_ms, d.now_ms) + '</dd>'
      + '<dt>Last seen</dt><dd>' + attAgo(src.last_seen_ms, d.now_ms) + '</dd>'
      + '<dt>Events</dt><dd>' + src.hits_24h.toLocaleString() + ' in 24h, ' + src.hits_7d.toLocaleString() + ' in 7 days, ' + src.hits_total.toLocaleString() + ' in the archive</dd>'
      + '<dt>Top ports</dt><dd>' + (src.top_ports.map(p => esc((p.service ? p.service + " " : "") + p.dst_port) + ' <span class="dim">×' + p.hits.toLocaleString() + '</span>').join(", ") || "none recorded") + '</dd>'
      + '<dt>Rules</dt><dd>' + (src.rules.map(r => '#' + Number(r.id) + ' ' + esc(r.note || "no note") + ' <span class="dim">(' + (r.matches_event ? "covers this event" : "same source, other events") + ')</span>').join("<br>") || "no suppression rules") + '</dd>'
      + '</dl>';
  } else {
    html += '<div class="dim">' + (ev.src_device ? esc(ev.src_device) : 'No network address was recorded.') + '</div>';
  }

  const pivots = (src ? button("source", "Filter by this source") : "")
    + (ev.dst_ip || ev.dst_port ? button("target", "Filter by this target" + (ev.dst_port ? "/port" : "")) : "")
    + (ev.src_vlan && ev.dst_vlan ? button("vlans", "Filter by this VLAN pair") : "");
  html += (pivots ? '<h3>Show similar events</h3><div class="ev-actions">' + pivots + '</div>' : "")
    + '<h3>Act</h3><div class="ev-actions">'
    + '<button type="button" data-gw-action="rule-form">Create suppression rule</button>'
    + (ev.src_ip && gwDossierIps.has(ev.src_ip) ? '<button type="button" class="secondary" data-gw-action="dossier" data-gw-value="' + esc(ev.src_ip) + '">Open attacker dossier</button>' : '')
    + (ev.src_ip || ev.src_mac || ev.src_device ? '<button type="button" class="secondary" data-gw-action="entity-view" data-gw-value="' + esc(ev.src_ip || ev.src_mac || ev.src_device) + '">Open entity view</button>' : '')
    + '<button type="button" class="secondary" data-gw-action="copy-event-link">Copy link</button>'
    + '<button type="button" class="secondary" data-gw-action="pelicancase-capture" data-gw-ip="' + esc(ev.src_ip) + '" data-gw-mac="' + esc(ev.src_mac) + '" data-gw-event-id="' + esc(ev.event_id) + '">PelicanCase triage</button>'
    + (ev.src_mac || ev.src_ip ? '<button type="button" class="danger" data-gw-action="goosecage-quarantine" data-gw-ip="' + esc(ev.src_ip) + '" data-gw-mac="' + esc(ev.src_mac) + '">GooseCage quarantine</button>' : '')
    + '</div><div id="ev-link-status" class="dim" role="status"></div><div id="ev-rule-slot"></div>'
    + '<div id="ev-context"></div>';

  let raw = ev.raw_json || "{}";
  try { raw = JSON.stringify(JSON.parse(raw), null, 2); } catch (_) {}
  const facts = [["Event ID", ev.event_id], ["Source", [ev.src_ip, ev.src_mac, ev.src_vendor].filter(Boolean).join(" · ")],
    ["Source VLAN", ev.src_vlan + (ev.src_network ? " (" + ev.src_network + ")" : "")], ["Target", [ev.dst_ip, ev.dst_name].filter(Boolean).join(" · ")],
    ["Target VLAN", ev.dst_vlan + (ev.dst_network ? " (" + ev.dst_network + ")" : "")], ["Port", ev.dst_port], ["Protocol", ev.protocol],
    ["Kind", ev.kind], ["Policy", ev.policy_name], ["Signature", ev.signature], ["Message", ev.message],
    ["Risk", ev.risk_code + " " + ev.risk_label], ["flags_mask", ev.flags_mask], ["flags_csv", ev.flags_csv], ["actionable", ev.actionable]];
  return html + '<details><summary>Raw details</summary><dl class="ev-facts mono" style="font-size:11px;margin-top:8px">'
    + facts.map(f => '<dt>' + f[0] + '</dt><dd>' + esc(f[1] === "" || f[1] == null ? "-" : f[1]) + '</dd>').join("")
    + '</dl><pre class="raw-json">' + esc(raw) + '</pre></details>';
}

/** Drawer buttons that filter the event stream to events like the open one. */
function pivotFromEvent(what) {
  const ev = drawerEvent;
  if (!ev) return;
  for (const id of ["f-kind", "f-risk", "f-vlan"]) document.getElementById(id).value = "all";
  document.getElementById("f-q").value = "";
  document.getElementById("f-port").value = "";
  clearChips();
  if (gwCurrentView !== "security") switchView("security");
  // A suppressed event would otherwise vanish from its own results.
  if (ev.known_noise) document.getElementById("f-hide-noise").checked = false;
  if (what === "source") {
    pinFilters({ src: eventSourceKey(ev)[1] });
  } else if (what === "target") {
    document.getElementById("f-port").value = ev.dst_port || "";
    pinFilters({ dst: ev.dst_ip });
  } else {
    document.getElementById("f-vlan").value = String(ev.src_vlan);
    pinFilters({ dst_vlan: String(ev.dst_vlan) });
  }
}

/**
 * Source field for filters and suppression prefill: [column, value].
 * Inbound WAN traffic is keyed by IP. A MAC seen on that side belongs to the
 * gateway, so a rule on src_mac would hide unrelated internet sources.
 * LAN events keep the MAC when one was recorded.
 */
function eventSourceKey(ev) {
  if (ev && ev.wan_inbound && ev.src_ip) return ["src_ip", ev.src_ip];
  if (ev && ev.src_mac) return ["src_mac", ev.src_mac];
  if (ev && ev.src_ip) return ["src_ip", ev.src_ip];
  return ["", ""];
}

/** Suppression rule form, filled in from the open event. Unticked fields match anything. */
function showRuleForm() {
  const ev = drawerEvent, slot = document.getElementById("ev-rule-slot");
  if (!ev || slot.firstChild) return;
  const field = (name, value, label) => value ? '<label><input type="checkbox" name="' + name + '" checked> ' + label + ' <span class="mono">' + esc(value) + '</span></label>' : '';
  const src = eventSourceKey(ev);
  slot.innerHTML = '<form class="ev-rule-form"><strong>Hide events that match all of these</strong>'
    + field(src[0], src[1], "Source")
    + field("kind", ev.kind, "Kind") + field("dst_port", ev.dst_port, "Target port") + field("policy_name", ev.policy_name, "Policy")
    + '<label><span>Note</span> <input type="text" name="note" maxlength="200" placeholder="Why this is expected"></label>'
    + '<div class="dim" role="status" style="margin:6px 0"></div>'
    + '<button type="submit">Save rule</button></form>';
  const form = slot.firstChild;
  form.addEventListener("submit", e => { e.preventDefault(); saveRule(form, ev); });
  form.elements.note.focus();
}

async function saveRule(form, ev) {
  const status = form.querySelector("[role=status]");
  const rule = { note: form.elements.note.value.trim() };
  for (const box of form.querySelectorAll("input[type=checkbox]:checked")) rule[box.name] = ev[box.name];
  if (Object.keys(rule).length < 2) {
    status.textContent = "Tick at least one field, or the rule would hide everything.";
    return;
  }
  const btn = form.querySelector("button");
  btn.disabled = true;
  status.textContent = "Saving...";
  try {
    const r = await fetch("/api/suppressions", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(rule) });
    const reply = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(reply.error || "HTTP " + r.status);
    form.innerHTML = '<div role="status">Rule #' + Number(reply.id) + ' saved. Matching events are now hidden.' + (reply.warning ? ' ' + esc(reply.warning) : '') + '</div>';
    await loadAll();
  } catch (err) {
    btn.disabled = false;
    status.textContent = "The rule was not saved: " + err.message;
  }
}

function pageStep(dir) {
  const next = currentOffset + dir * PAGE_LIMIT;
  if (next >= 0 && next < lastTotalMatched) loadEvents(next);
}

function loadRules() {
  return loadPanel("rules", () => apiGet("/api/suppressions"), renderRules);
}

function renderRules(d) {
  const tbody = document.getElementById("tbl-rules");
  if (!d.rules || d.rules.length === 0) {
    showState("tbl-rules", "empty", 'No custom suppression rules. Open an event and choose "Create suppression rule".');
    return;
  }
  setHtml(tbody, d.rules.map(r => '<tr>'
    + '<td class="mono">#' + r.id + '</td>'
    + '<td class="mono">' + esc(r.src_mac || r.src_ip || "any") + '</td>'
    + '<td class="mono">' + esc(r.kind || "any") + '</td>'
    + '<td class="mono">' + (r.dst_port != null ? r.dst_port : "any") + '</td>'
    + '<td>' + esc(r.policy_name || "any") + '</td>'
    + '<td>' + esc(r.note || "-") + '</td>'
    + '<td><button class="danger" aria-label="Delete rule ' + r.id + '" onclick="deleteRule(' + r.id + ')">Delete</button></td>'
    + '</tr>').join(""));
}

async function deleteRule(id) {
  const r = await fetch("/api/suppressions/" + id, { method: "DELETE" });
  if (!r.ok) {
    alert("Delete failed: HTTP " + r.status);
    return;
  }
  const deleted = await r.json();
  if (deleted.warning) alert(deleted.warning);
  await loadAll();
}

/* switchView() moved below: now handles security / flockwatch / pelicanbrief. */

function renderSparklineSvg(values, color, minFloor) {
  if (!values || values.length === 0) {
    return '<div class="dim" style="font-size:0.78rem;">Waiting for samples...</div>';
  }
  const w = 260, h = 44, pad = 4;
  const mn = minFloor != null ? Math.min(minFloor, ...values) : Math.min(...values);
  const mx = Math.max(...values, mn + 0.01);
  const step = values.length > 1 ? (w - 2 * pad) / (values.length - 1) : 0;
  const pts = values.map((v, i) => {
    const x = pad + i * step;
    const y = h - pad - ((v - mn) / (mx - mn)) * (h - 2 * pad);
    return x.toFixed(1) + "," + y.toFixed(1);
  }).join(" ");
  const last = values[values.length - 1];
  const lastX = pad + (values.length - 1) * step;
  const lastY = h - pad - ((last - mn) / (mx - mn)) * (h - 2 * pad);
  return '<svg viewBox="0 0 ' + w + ' ' + h + '" width="100%" height="' + h + '" style="display:block;">'
    + '<polyline fill="none" stroke="' + color + '" stroke-width="2" points="' + pts + '"/>'
    + '<circle cx="' + lastX.toFixed(1) + '" cy="' + lastY.toFixed(1) + '" r="3" fill="' + color + '"/>'
    + '</svg>';
}

function loadFlockWatch() {
  return loadPanel("flockwatch", () => apiGet("/api/flockwatch"), d => {
    const lat = d.latest;
    const gradeEl = document.getElementById("fw-strip-grade");
    if (!lat) {
      if (gradeEl) gradeEl.textContent = "--";
      showState("fw-resources-body", "empty", "FlockWatch has not sent a sample.");
      showState("fw-heals-body", "empty", "FlockWatch has not sent a sample.");
      return;
    }
    const g = lat.health_grade || "A+";
    const sc = Number(lat.health_score || 0);
    if (gradeEl) {
      gradeEl.textContent = g + " " + sc;
      gradeEl.className = "fw-grade" + (sc < 70 ? " crit" : (sc < 90 ? " warn" : ""));
    }
    const local = lat.local_host || {};
    const db = lat.sqlite_db || {};
    const gw = lat.goosewatch || {};
    const fl = lat.flags || {};

    const setTxt = (id, txt) => { const el = document.getElementById(id); if (el) el.textContent = txt; };
    setTxt("fw-strip-load", "Load: " + Number(local.load_1m || 0).toFixed(2));
    setTxt("fw-strip-ram", "RAM Avail: " + Number(local.mem_avail_mb || 0) + " MB");
    setTxt("fw-strip-temp", "Temp: " + Number(local.temp_c || 0).toFixed(1) + "°C");
    setTxt("fw-strip-db", "DB/WAL: " + Number(db.db_size_mb || 0).toFixed(1) + " / " + Number(db.wal_size_mb || 0).toFixed(1) + " MB");

    const flEl = document.getElementById("fw-strip-flags");
    const hung = Number(fl.hung_count || 0);
    const rloops = Number(fl.retry_loop_count || 0);
    const stale = Number(fl.stale_count || 0);
    if (flEl) {
      flEl.textContent = hung + " hung · " + rloops + " retry loops" + (stale > 0 ? " · " + stale + " stale" : "");
      flEl.className = "fw-pill " + ((hung > 0 || rloops > 0 || stale > 0) ? "alert" : "ok");
    }

    setTxt("fw-kpi-grade", g);
    setTxt("fw-kpi-score", "Score " + sc + " / 100 · " + (d.status || "OK"));
    setTxt("fw-kpi-load", Number(local.load_1m || 0).toFixed(2) + " / " + Number(local.load_5m || 0).toFixed(2));
    setTxt("fw-kpi-temp", "CPU Temp: " + Number(local.temp_c || 0).toFixed(1) + "°C");
    setTxt("fw-kpi-ram", Number(local.mem_avail_mb || 0) + " MB");
    setTxt("fw-kpi-ram-sub", Number(local.mem_used_mb || 0) + " / " + Number(local.mem_total_mb || 0) + " MB used");
    setTxt("fw-kpi-gw", Number(gw.rss_mb || 0).toFixed(1) + " MB");
    setTxt("fw-kpi-gw-sub", "CPU " + Number(gw.cpu_pct || 0).toFixed(1) + "% · " + Number(gw.restarts_1h || 0) + " restarts/1h");
    setTxt("fw-kpi-db", Number(db.db_size_mb || 0).toFixed(1) + " / " + Number(db.wal_size_mb || 0).toFixed(1) + " MB");
    setTxt("fw-kpi-disk", "SD Disk: " + Number(local.disk_pct || 0).toFixed(0) + "% (" + Number(local.disk_free_gb || 0).toFixed(1) + " GB free)");
    setTxt("fw-last-sample", "Last sample: " + (lat.ts_local || "--"));

    const series = d.series || [];
    const spLoad = document.getElementById("fw-sp-load");
    const spRam = document.getElementById("fw-sp-ram");
    const spDb = document.getElementById("fw-sp-db");
    setTxt("fw-sp-load-val", Number(local.load_1m || 0).toFixed(2));
    setTxt("fw-sp-ram-val", Number(local.mem_avail_mb || 0) + " MB");
    setTxt("fw-sp-db-val", (Number(db.db_size_mb || 0) + Number(db.wal_size_mb || 0)).toFixed(1) + " MB");
    if (spLoad) spLoad.innerHTML = renderSparklineSvg(series.map(s => Number(s.load_1m || 0)), "#00f0ff", 0);
    if (spRam) spRam.innerHTML = renderSparklineSvg(series.map(s => Number(s.mem_avail_mb || 0)), "#a3e635", 0);
    if (spDb) spDb.innerHTML = renderSparklineSvg(series.map(s => Number(s.db_size_mb || 0) + Number(s.wal_size_mb || 0)), "#fbbf24", 0);

    const rollups = (d.rollups_24h && d.rollups_24h.per_resource) || {};
    const resRows = d.resources || [];
    const tbody = document.getElementById("fw-resources-body");
    if (tbody) {
      if (resRows.length === 0) {
        showState("fw-resources-body", "empty", "The last sample lists no resources.");
      } else {
        setHtml(tbody, resRows.map(r => {
          const ru = rollups[r.resource] || {};
          const sev = String(r.severity || "INFO").toUpperCase();
          const sevCls = sev === "CRITICAL" ? "b-CRIT" : (sev === "HIGH" ? "b-HIGH" : (sev === "MEDIUM" ? "b-MED" : (sev === "LOW" ? "b-LOW" : "b-INFO")));
          const avgMs = ru.avg_runtime_ms != null ? Math.round(ru.avg_runtime_ms) : (r.runtime_ms || 0);
          const p95Ms = ru.p95_runtime_ms != null ? Math.round(ru.p95_runtime_ms) : (r.runtime_ms || 0);
          const rssMb = r.rss_kb ? (Number(r.rss_kb) / 1024).toFixed(1) : "-";
          const hb = r.heartbeat_age_sec != null && r.kind !== "host" && r.kind !== "db" ? (r.heartbeat_age_sec + "s") : "-";
          return '<tr>'
            + '<td class="mono">' + esc(r.resource) + '</td>'
            + '<td>' + esc(r.kind) + '</td>'
            + '<td class="mono">' + esc(r.classification) + '</td>'
            + '<td><span class="badge ' + sevCls + '">' + esc(sev) + '</span></td>'
            + '<td class="mono">' + (r.kind === "sensor" ? (avgMs + " / " + p95Ms) : "-") + '</td>'
            + '<td class="mono">' + rssMb + '</td>'
            + '<td class="mono">' + hb + '</td>'
            + '<td class="mono">' + Number(r.failures_1h || 0) + ' / ' + Number(r.restarts_1h || 0) + '</td>'
            + '<td class="mono">' + esc(r.recommended_action || "no_action") + '</td>'
            + '</tr>';
        }).join(""));
      }
    }

    const heals = d.heals || [];
    const hBody = document.getElementById("fw-heals-body");
    if (hBody) {
      if (heals.length === 0) {
        showState("fw-heals-body", "empty", "No self-heal actions are recorded.");
      } else {
        setHtml(hBody, heals.map(h => '<tr>'
          + '<td class="mono">' + esc(h.ts_local || "") + '</td>'
          + '<td class="mono">' + esc(h.resource || "") + '</td>'
          + '<td class="mono">' + esc(h.action || "") + '</td>'
          + '<td><span class="badge ' + (h.outcome === "ok" ? "b-INFO" : "b-HIGH") + '">' + esc(h.outcome || "") + '</span></td>'
          + '<td>' + esc(h.detail || "") + '</td>'
          + '</tr>').join(""));
      }
    }
  });
}

async function loadAll() {
  try {
    const results = await Promise.all([loadFeeds(), loadCageAndTriage(), loadFlockWatch(), loadSummary(), loadTelemetry(), loadAttention(), loadScanners(), loadEvents(0), loadRules()]);
    announce(results.every(Boolean) ? "Dashboard refreshed." : "Refresh finished with errors.");
    refreshBroke = false;
  } catch (err) {
    refreshStopped(err);
  } finally {
    finishRefresh();
  }
}

readViewFromUrl();
keysOn = readPreference("gw-single-keys") !== "off";
autoSeconds = AUTO_SECONDS.includes(Number(readPreference("gw-auto-refresh"))) ? Number(readPreference("gw-auto-refresh")) : 0;
if (eventFromSearch(location.search)) openEventDrawer(eventFromSearch(location.search));
loadAll();


/* ============================================================================
 * GooseWatch view switching + PelicanBrief Archive
 *
 * Views: "security" (default timeline), "flockwatch" (telemetry, if present),
 *        "pelicanbrief" (daily report archive).
 * Deep links: /#pelicanbrief, /#pelicanbrief/YYYY-MM-DD, /#flockwatch, /#security
 * ========================================================================== */

/** Views this build actually contains (FlockWatch tab is optional). */
const GW_VIEWS = ["security", "pelicanbrief", "birdbrain"].concat(document.getElementById("view-flockwatch") ? ["flockwatch"] : []);
/** Currently displayed view. */
let gwCurrentView = "security";
/** Brief date requested via hash before the archive list finished loading. */
let pbPendingDate = "";
/** True once the archive list has been loaded at least once. */
let pbListLoaded = false;

/**
 * Show one top-level view and hide the others; sync tab/nav highlight + URL hash.
 * @param {string} view  One of GW_VIEWS (unknown values fall back to "security").
 * @param {{fromHash?: boolean, date?: string}} [opts]
 */
function switchView(view, opts) {
  opts = opts || {};
  if (GW_VIEWS.indexOf(view) < 0) view = "security";
  gwCurrentView = view;
  for (const v of ["security", "flockwatch", "pelicanbrief", "birdbrain"]) {
    const panel = document.getElementById("view-" + v);
    if (panel) panel.style.display = (v === view) ? "" : "none";
    for (const prefix of ["tab-btn-", "nav-btn-"]) {
      const btn = document.getElementById(prefix + v);
      if (btn) {
        btn.classList.toggle("active", v === view);
        btn.setAttribute("aria-pressed", v === view ? "true" : "false");
      }
    }
  }
  // Reflect the view in the URL so it can be bookmarked / shared / reloaded.
  if (!opts.fromHash) {
    const want = view === "security" ? "" : "#" + view + (view === "pelicanbrief" && opts.date ? "/" + opts.date : "");
    try {
      if (want) history.replaceState(null, "", location.pathname + location.search + want);
      else if (location.hash) history.replaceState(null, "", location.pathname + location.search);
    } catch (e) { /* history may be unavailable in some embedded browsers */ }
  }
  if (view === "flockwatch" && typeof loadFlockWatch === "function") loadFlockWatch();
  if (view === "birdbrain" && typeof loadBirdBrain === "function") loadBirdBrain();
  if (view === "pelicanbrief") {
    if (opts.date) pbPendingDate = opts.date;
    loadPelicanBriefsList();
  }
  // Bring the chosen view on screen: Security Ops starts at the top; the other
  // views sit below the hero banner, so scroll straight to their panel.
  if (view === "security") {
    if (!opts.fromHash) window.scrollTo({ top: 0, behavior: "auto" });
  } else {
    const panel = document.getElementById("view-" + view);
    const nav = document.getElementById("gw-topnav");
    if (panel) {
      const navH = nav ? nav.getBoundingClientRect().height + 12 : 0;
      const y = panel.getBoundingClientRect().top + window.scrollY - navH;
      window.scrollTo({ top: Math.max(0, y), behavior: "auto" });
    }
  }
}

/** Parse location.hash into {view, date}. */
function gwParseHash() {
  const raw = String(location.hash || "").replace(/^#\/?/, "");
  const parts = raw.split("/");
  const view = (parts[0] || "security").toLowerCase();
  const date = (parts[1] && /^\d{4}-\d{2}-\d{2}$/.test(parts[1])) ? parts[1] : "";
  return { view: view, date: date };
}

/** Apply the current URL hash (initial load and back/forward navigation). */
function gwApplyHash() {
  const h = gwParseHash();
  if (h.view === "security" && !location.hash) {
    if (gwCurrentView !== "security") switchView("security", { fromHash: true });
    return;
  }
  switchView(h.view, { fromHash: true, date: h.date });
}
window.addEventListener("hashchange", gwApplyHash);

/* ==========================================================================
 * BirdBrain Behavioral Fingerprinter View Controller
 * ========================================================================== */
let bbDriftFilter = "pending";
let bbProfilesCache = [];

function bbRenderSparkbar(baseMask, liveMask) {
  const b = Number(baseMask || 0);
  const l = Number(liveMask || 0);
  const hours = mask => [...Array(24).keys()].filter(h => mask & (1 << h));
  const list = mask => hours(mask).map(h => String(h).padStart(2, "0")).join(", ") || "none";
  const drift = b ? l & ~b : 0;
  let bars = '<span class="bb-spark" tabindex="0" role="img" aria-label="Active hours today: ' + list(l) + '. Usual hours: ' + list(b) + '. Outside usual hours: ' + list(drift)
    + '." title="24h local activity (00:00-23:00 local time): teal=live+baseline, blue=baseline only, red=off-hours drift">';
  for (let h = 0; h < 24; h++) {
    const inBase = (b & (1 << h)) !== 0;
    const inLive = (l & (1 << h)) !== 0;
    let cls = "";
    if (inLive && !inBase && b !== 0) cls = " drift";
    else if (inLive) cls = " live";
    else if (inBase) cls = " base";
    bars += '<span class="bb-spark-bar' + cls + '"></span>';
  }
  return bars + '</span>' + (drift ? '<div class="dim">Off-hours: ' + list(drift) + '</div>' : '');
}

function setBbDriftFilter(st) {
  bbDriftFilter = st;
  for (const k of ["pending", "approved", "dismissed", "all"]) {
    const el = document.getElementById("bb-df-" + k);
    if (el) { el.classList.toggle("active", k === st); el.setAttribute("aria-pressed", String(k === st)); }
  }
  loadBirdBrainDrift();
}

async function loadBirdBrain() {
  return (await Promise.all([loadBirdBrainProfiles(), loadBirdBrainDrift()])).every(Boolean);
}

function loadBirdBrainProfiles() {
  return loadPanel("birdbrain", () => Promise.all([apiGet("/api/birdbrain/summary"), apiGet("/api/birdbrain/profiles")]), ([sum, prof]) => {
    bbProfilesCache = Array.isArray(prof.profiles) ? prof.profiles : [];

    pbSet("bb-kpi-total", String(sum.total_profiles || 0));
    pbSet("bb-kpi-active", (sum.active_24h || sum.total_profiles || 0) + " profiled LAN hosts");
    pbSet("bb-kpi-maturity", (sum.learning_profiles || 0) + " / " + (sum.frozen_profiles || 0));
    pbSet("bb-kpi-suppress", (sum.suppress_eligible || 0) + " suppress-eligible");
    pbSet("bb-kpi-drift", String(sum.pending_drift || 0));
    pbSet("bb-kpi-anom", String(sum.anomalies_24h || 0));

    if ((sum.frozen_profiles || 0) === 0 && (sum.learning_profiles || 0) > 0) {
      pbSet("bb-banner-title", "OBSERVATION / 7-DAY LEARNING MODE ACTIVE (" + (sum.learning_profiles || 0) + " HOSTS LEARNING)");
      pbSet("bb-banner-pill", "Auto-Suppression: LOCKED OFF");
    } else {
      pbSet("bb-banner-title", "BIRDBRAIN BASELINE GUARD ACTIVE (" + (sum.frozen_profiles || 0) + " FROZEN · " + (sum.learning_profiles || 0) + " LEARNING)");
      pbSet("bb-banner-pill", (sum.suppress_eligible || 0) + " Suppress-Eligible");
    }

    bbRenderProfilesTable();
  });
}

function loadBirdBrainDrift() {
  const filter = bbDriftFilter;
  return loadPanel("drift", () => apiGet("/api/birdbrain/drift?status=" + encodeURIComponent(filter)), data => {
    const rows = Array.isArray(data.candidates) ? data.candidates : [];
    if (!rows.length) {
      if (filter === "all") showState("bb-drift-body", "empty", "No drift candidates are recorded.");
      else showState("bb-drift-body", "filtered", "No " + filter + " drift candidates. Choose All to see the others.");
      return;
    }
    pbHtml("bb-drift-body", rows.map(c => {
      const hostLabel = (c.host_name && c.host_name !== c.host_ip)
        ? ('<div><strong>' + esc(c.host_name) + '</strong></div><div class="mono dim" style="font-size:0.74rem;">' + esc(c.host_ip) + '</div>')
        : ('<span class="mono">' + esc(c.host_ip) + '</span>');
      const actions = c.status === "pending"
        ? ('<button type="button" class="bb-btn-sm bb-btn-approve" onclick="bbApproveDrift(' + Number(c.id) + ')">Approve as Nominal</button> '
          + '<button type="button" class="bb-btn-sm bb-btn-dismiss" onclick="bbDismissDrift(' + Number(c.id) + ')">Dismiss</button>')
        : ('<span class="dim" style="font-size:0.76rem;">' + esc(c.status) + '</span>');
      return '<tr>'
        + '<td>' + hostLabel + '</td>'
        + '<td class="mono">' + esc(c.drift_type) + '</td>'
        + '<td class="mono">' + esc(c.drift_value) + '</td>'
        + '<td style="font-size:0.8rem;">' + esc(c.detail || "") + '</td>'
        + '<td class="mono">' + Number(c.hit_count || 1) + '</td>'
        + '<td><span class="fw-pill ' + (c.status === "pending" ? "alert" : "ok") + '">' + esc(c.status) + '</span></td>'
        + '<td style="white-space:nowrap;">' + actions + '</td>'
        + '</tr>';
    }).join(""));
  }, { view: filter });
}

function bbRenderProfilesTable() {
  if (!GW_PANELS.birdbrain.request || (!GW_PANELS.birdbrain.updated && GW_PANELS.birdbrain.error)) return;   // nothing loaded to filter
  const qEl = document.getElementById("bb-search");
  const q = (qEl ? qEl.value : "").trim().toLowerCase();
  const filtered = bbProfilesCache.filter(p => {
    if (!q) return true;
    return String(p.host_ip || "").toLowerCase().includes(q)
      || String(p.host_name || "").toLowerCase().includes(q)
      || String(p.vlan_or_role || "").toLowerCase().includes(q)
      || String(p.live_classification || "").toLowerCase().includes(q);
  });
  pbSet("bb-profiles-sub", filtered.length + " of " + bbProfilesCache.length + " host(s)");
  if (!filtered.length) {
    if (bbProfilesCache.length) showState("bb-profiles-body", "filtered", "No host profile matches this search.");
    else showState("bb-profiles-body", "empty", "BirdBrain has not profiled a host.");
    return;
  }
  pbHtml("bb-profiles-body", filtered.map(p => {
    const title = (p.host_name && p.host_name !== p.host_ip)
      ? ('<div><strong>' + esc(p.host_name) + '</strong></div><div class="mono dim" style="font-size:0.74rem;">' + esc(p.host_ip) + ' · ' + esc(p.vlan_or_role || "LAN") + '</div>')
      : ('<div class="mono"><strong>' + esc(p.host_ip) + '</strong></div><div class="dim" style="font-size:0.74rem;">' + esc(p.vlan_or_role || "LAN") + '</div>');
    const isFrozen = Number(p.baseline_frozen || 0) === 1;
    const days = Number(p.days_observed || 1);
    const matBadge = isFrozen
      ? ('<span class="bb-badge-frozen">Established · Frozen (Day ' + days + ')</span>')
      : ('<span class="bb-badge-learn">Learning Day ' + Math.min(days, 7) + '/7</span>');
    const gb = (p.greenbone && typeof p.greenbone === "object") ? p.greenbone : null;
    const gbChip = (gb && (Number(gb.high || 0) > 0 || Number(gb.medium || 0) > 0))
      ? (' · <span class="pill ' + (Number(gb.high || 0) > 0 ? 'red' : 'yellow') + '" style="padding:1px 6px;font-size:0.7rem;" tabindex="0" title="Greenbone weekly snapshot (CVSS ' + Number(gb.max_cvss || 0).toFixed(1) + ')">GB ' + (gb.high ? gb.high + 'H/' : '') + gb.medium + 'M</span>')
      : '';
    const fp = Number(p.peer_count || 0) + ' peers · ' + Number(p.port_count || 0) + ' ports · '
      + Number(p.asn_count || 0) + ' ASNs · ' + Number(p.domain_count || 0) + ' domains' + gbChip;
    const cls = String(p.live_classification || "LEARNING");
    const clsColor = (cls === "SEVERE_DEVIATION" || cls === "BEHAVIORAL_ANOMALY") ? "alert" : "ok";
    const lockBtn = isFrozen
      ? ('<button type="button" class="bb-btn-sm bb-btn-dismiss" data-ip="' + esc(p.host_ip) + '" onclick="bbToggleFreeze(this.dataset.ip, false)">Unfreeze</button>')
      : ('<button type="button" class="bb-btn-sm bb-btn-freeze" data-ip="' + esc(p.host_ip) + '" onclick="bbToggleFreeze(this.dataset.ip, true)">Freeze Baseline</button>');
    return '<tr>'
      + '<td>' + title + '</td>'
      + '<td>' + matBadge + '</td>'
      + '<td>' + bbRenderSparkbar(p.baseline_hour_mask, p.live_hour_mask) + '</td>'
      + '<td style="font-size:0.78rem;">' + fp + '</td>'
      + '<td class="mono">' + Number(p.live_events_24h || 0).toLocaleString() + '</td>'
      + '<td><span class="fw-pill ' + clsColor + '">' + Number(p.live_deviation_score || 0) + '/100 · ' + esc(cls) + '</span></td>'
      + '<td>' + lockBtn + '</td>'
      + '</tr>';
  }).join(""));
}

async function bbApproveDrift(id) {
  await fetch("/api/birdbrain/drift/" + encodeURIComponent(id) + "/approve", { method: "POST" });
  await loadBirdBrain();
}

async function bbDismissDrift(id) {
  await fetch("/api/birdbrain/drift/" + encodeURIComponent(id) + "/dismiss", { method: "POST" });
  await loadBirdBrain();
}

async function bbToggleFreeze(ip, freeze) {
  const action = freeze ? "freeze" : "unfreeze";
  await fetch("/api/birdbrain/profiles/" + encodeURIComponent(ip) + "/" + action, { method: "POST" });
  await loadBirdBrain();
}


/** Small helper: set textContent of an element if it exists. */
function pbSet(id, text) {
  const el = document.getElementById(id);
  if (el) el.textContent = (text == null) ? "" : String(text);
}

/** Small helper: set innerHTML of an element if it exists. */
function pbHtml(id, html) {
  const el = document.getElementById(id);
  if (el) setHtml(el, html);
}

/** Coerce a possibly-missing value to a finite number (default 0). */
function pbNum(v) {
  const n = Number(v);
  return Number.isFinite(n) ? n : 0;
}

/** Render a list of strings (or objects with title/text/detail) into a <ul>. */
function pbListHtml(items, emptyText) {
  const arr = Array.isArray(items) ? items : (items ? [items] : []);
  if (arr.length === 0) return '<li class="dim">' + esc(emptyText) + '</li>';
  return arr.map(it => {
    if (it && typeof it === "object") {
      return '<li>' + esc(it.title || it.text || it.detail || it.summary || JSON.stringify(it)) + '</li>';
    }
    return '<li>' + esc(it) + '</li>';
  }).join("");
}

/** A device or address that opens its entity view. */
function entityLinkHtml(entity, label) {
  const text = label || entity || "";
  if (!entity || entity === "unknown") return esc(text);
  return '<button type="button" class="linkish" data-gw-action="entity-view" data-gw-value="' + esc(entity) + '">' + esc(text) + '</button>';
}

/**
 * Summary cell of a GooseChain row in an archived brief. It opens the stored event, or an
 * approximate filter when the event is gone or could not be matched.
 */
function briefChainHtml(c, generatedMs) {
  const title = c.title || c.message || "GooseChain incident";
  const link = c.link || {};
  if (link.event_id) {
    return eventLinkHtml(link.event_id, title) + (link.state === "updated" ? '<div class="dim">GooseChain has updated this incident since the brief.</div>' : '');
  }
  return esc(title) + '<div class="dim">' + (link.state === "gone" ? 'The original event is no longer stored. ' : '')
    + (c.entity && c.entity !== "unknown" ? approxButtonHtml(c.entity, c.ts_ms || generatedMs, "Show its events from that day (approximate)", "linkish") : '') + '</div>';
}

/** Badge class for a risk label such as CRITICAL / HIGH / MEDIUM. */
function pbRiskBadge(label) {
  const l = String(label || "INFO").toUpperCase();
  const cls = l === "CRITICAL" ? "b-CRIT" : (l === "HIGH" ? "b-HIGH" : (l === "MEDIUM" ? "b-MED" : (l === "LOW" ? "b-LOW" : "b-INFO")));
  return '<span class="badge ' + cls + '">' + esc(l) + '</span>';
}

/**
 * Load the list of archived brief dates into the dropdown, then open either the
 * date requested through the URL hash, the currently selected date, or the
 * newest brief.
 */
let pbGreenboneSnapshot = null;
let pbBrief = null;        // brief on screen
let pbWantedDate = "";     // brief asked for last

/** Show the brief's own Greenbone summary, else the live snapshot, else say that it is unknown. */
function pbShowGreenbone() {
  const r = (pbBrief && pbBrief.report && typeof pbBrief.report === "object") ? pbBrief.report : {};
  const own = r.greenbone_summary && typeof r.greenbone_summary === "object" && r.greenbone_summary.available ? r.greenbone_summary : null;
  if (own || pbGreenboneSnapshot) {
    renderPelicanGreenbone(own || pbGreenboneSnapshot);
  } else if (GW_PANELS.greenbone.error) {
    pbSet("pb-gb-badge", "Greenbone: Unknown");
    pbSet("pb-gb-summary", "The snapshot could not be loaded, so the exposure is unknown.");
  }
}

/**
 * Render the compact Greenbone LAN Exposure card inside PelicanBrief using
 * either the archived report's embedded greenbone_summary or the live
 * /api/greenbone/snapshot payload.
 */
function renderPelicanGreenbone(gb) {
  if (!gb || !gb.available) {
    pbSet("pb-gb-badge", "Greenbone: No snapshot");
    pbSet("pb-gb-summary", "No cached Greenbone weekly LAN snapshot found on disk yet. Snapshots export automatically after Saturday scans.");
    pbHtml("pb-gb-pills", "");
    const tw = document.getElementById("pb-gb-table-wrap");
    if (tw) tw.style.display = "none";
    return;
  }
  const t = gb.totals || {};
  const crit = pbNum(t.critical);
  const hi = pbNum(t.high);
  const med = pbNum(t.medium);
  const lo = pbNum(t.low);
  const ov = pbNum(t.overridden);
  const scanned = pbNum(gb.hosts_scanned);
  const scanDate = gb.scan_date || "recent";
  const diff = gb.diff_vs_prev || {};

  pbSet("pb-gb-badge", "Greenbone: " + scanDate + " · " + (crit + hi) + "H / " + med + "M");
  let sumText = "Vulnerability scan (" + scanDate + ") covered " + scanned + " hosts: " +
    (crit + hi) + " high, " + med + " medium, " + lo + " low active findings (" + ov + " overridden/accepted).";
  if (diff && diff.available) {
    sumText += " vs " + (diff.prev_report_date || "prev") + ": +" + pbNum(diff.new_count) +
      " new, -" + pbNum(diff.resolved_count) + " resolved.";
  }
  pbSet("pb-gb-summary", sumText);

  const gp = [];
  gp.push('<span class="fw-pill">' + scanned + ' hosts scanned</span>');
  gp.push('<span class="fw-pill" style="' + ((crit + hi) > 0 ? 'border-color:rgba(255,42,133,0.6);color:#ff7ab6;' : '') + '">' + (crit + hi) + ' High/Crit</span>');
  gp.push('<span class="fw-pill" style="' + (med > 0 ? 'border-color:rgba(251,191,36,0.55);color:#fde68a;' : '') + '">' + med + ' Medium</span>');
  gp.push('<span class="fw-pill">' + lo + ' Low</span>');
  if (ov > 0) gp.push('<span class="fw-pill">' + ov + ' Overridden</span>');
  if (diff && diff.available) {
    gp.push('<span class="fw-pill">vs ' + esc(diff.prev_report_date || "prev") + ': +' + pbNum(diff.new_count) + ' / -' + pbNum(diff.resolved_count) + '</span>');
  }
  pbHtml("pb-gb-pills", gp.join(""));

  let topHosts = Array.isArray(gb.top_hosts) ? gb.top_hosts : [];
  if (!topHosts.length && gb.hosts && typeof gb.hosts === "object") {
    topHosts = Object.values(gb.hosts)
      .filter(h => h && ((pbNum(h.high_count) + pbNum(h.medium_count)) > 0))
      .map(h => ({
        ip: h.ip || "",
        hostname: h.hostname || "",
        high: pbNum(h.high_count),
        medium: pbNum(h.medium_count),
        low: pbNum(h.low_count),
        max_cvss: Number(h.max_cvss || 0),
        open_ports: Array.isArray(h.open_ports) ? h.open_ports : [],
        top_finding: (Array.isArray(h.findings) && h.findings[0]) ? h.findings[0].name : "",
        top_port: (Array.isArray(h.findings) && h.findings[0]) ? h.findings[0].port : "",
      }))
      .sort((a, b) => (b.high - a.high) || (b.medium - a.medium) || (b.max_cvss - a.max_cvss));
  }

  const tw = document.getElementById("pb-gb-table-wrap");
  if (topHosts.length > 0) {
    if (tw) tw.style.display = "block";
    pbHtml("pb-gb-body", topHosts.slice(0, 8).map(h => {
      const label = h.hostname ? (esc(h.ip) + ' <span class="dim">(' + esc(String(h.hostname).split(".")[0]) + ')</span>') : esc(h.ip);
      const counts = (h.high ? '<span class="pill red" style="padding:1px 6px;">' + h.high + 'H</span> ' : '') +
        (h.medium ? '<span class="pill yellow" style="padding:1px 6px;">' + h.medium + 'M</span> ' : '') +
        (h.low ? '<span class="dim mono" style="font-size:0.75rem;">' + h.low + 'L</span>' : '');
      const ports = Array.isArray(h.open_ports) && h.open_ports.length ? esc(h.open_ports.slice(0, 5).join(", ")) + (h.open_ports.length > 5 ? " +" + (h.open_ports.length - 5) : "") : "--";
      const topDesc = (h.top_port ? '<span class="mono">' + esc(h.top_port) + '</span> · ' : '') + esc(h.top_finding || "--");
      return '<tr><td class="mono">' + label + '</td><td>' + counts + '</td><td class="mono">' + Number(h.max_cvss || 0).toFixed(1) + '</td><td class="mono" style="font-size:0.76rem;">' + ports + '</td><td style="font-size:0.8rem;">' + topDesc + '</td></tr>';
    }).join(""));
  } else {
    if (tw) tw.style.display = "none";
  }
}

/**
 * Fetch the live read-only Greenbone snapshot from /api/greenbone/snapshot.
 * @param {string} bust Optional cache-busting query string (e.g. "?_t=12345").
 */
async function loadGreenboneSnapshot(bust) {
  const ok = await loadPanel("greenbone", () => apiGet("/api/greenbone/snapshot" + (bust || "")), d => { pbGreenboneSnapshot = d; });
  pbShowGreenbone();
  return ok;
}

/**
 * Load the list of archived brief dates into the dropdown, then open either the
 * date requested through the URL hash, the currently selected date, or the
 * newest brief.
 * @param {string} bust Optional cache-busting query string.
 */
async function loadPelicanBriefsList(bust) {
  const sel = document.getElementById("pb-date-select");
  const q = bust || "";
  const fillBrief = (kind, text) => GW_PANELS.brief.bodies.forEach(id => showState(id, kind, text));
  if (!GW_PANELS.brief.updated) fillBrief("loading");
  const greenbone = loadGreenboneSnapshot(q);
  const listed = await loadPanel("briefs", () => apiGet("/api/briefs" + q), d => {
    const briefs = Array.isArray(d.briefs) ? d.briefs : [];
    if (briefs.length === 0) {
      setOptions(sel, '<option value="">No archived briefs yet</option>');
      pbSet("pb-verdict", "No PelicanBrief has been archived yet. The daily brief is generated each morning.");
      fillBrief("empty", "No brief has been archived.");
      return;
    }
    const prev = pbPendingDate || sel.value;
    setOptions(sel, briefs.map(b => {
      const dt = String(b.brief_date || "");
      const label = dt + "  \u00b7  Grade " + (b.posture_grade || "?") + " (" + (b.posture_status || "?") + ")  \u00b7  score " + pbNum(b.threat_score) + "/100";
      return '<option value="' + esc(dt) + '">' + esc(label) + '</option>';
    }).join(""));
    const dates = briefs.map(b => String(b.brief_date || ""));
    sel.value = (prev && dates.indexOf(prev) >= 0) ? prev : dates[0];
    pbPendingDate = "";
    pbListLoaded = true;
  }, {
    failed: () => {
      sel.innerHTML = '<option value="">Archive not loaded</option>';
      pbSet("pb-verdict", "The PelicanBrief archive could not be loaded.");
      fillBrief("unloaded");
    },
  });
  const brief = await loadPelicanBriefDate(sel.value || pbPendingDate, q);
  return (await greenbone) && listed && brief;
}

/**
 * Fetch one archived brief by YYYY-MM-DD and render it.
 * @param {string} date
 * @param {string} bust Optional cache-busting query string.
 */
async function loadPelicanBriefDate(date, bust) {
  if (!date) return true;
  pbWantedDate = date;
  return loadPanel("brief", () => apiGet("/api/briefs/" + encodeURIComponent(date) + (bust || "")), d => {
    pbBrief = d;
    renderPelicanBrief(d);
    if (gwCurrentView === "pelicanbrief") {
      try { history.replaceState(null, "", location.pathname + location.search + "#pelicanbrief/" + date); } catch (e) {}
    }
  }, {
    view: date,
    failed: () => {
      pbSet("pb-headline", "PelicanBrief " + date);
      pbSet("pb-verdict", "This brief could not be loaded.");
    },
  });
}

/**
 * Explicit handler for the PelicanBrief Refresh button: bypasses browser cache,
 * re-fetches /api/briefs, /api/briefs/<date>, and /api/greenbone/snapshot, and
 * provides clear visual feedback on both desktop and phone.
 */
async function refreshPelicanBrief() {
  const btn = document.getElementById("pb-refresh-btn");
  const st = document.getElementById("pb-refresh-status");
  if (btn) {
    btn.disabled = true;
    btn.textContent = "Refreshing...";
  }
  if (st) st.textContent = "Syncing...";
  const bust = "?_t=" + Date.now();
  try {
    const ok = await loadPelicanBriefsList(bust);
    if (st) st.textContent = ok ? "Updated " + clockText(Date.now()) : "Refresh failed";
    if (ok) announce("PelicanBrief refreshed.");
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = "Refresh";
    }
  }
}

/**
 * Render a /api/briefs/<date> payload into the PelicanBrief panel.
 * Every field is read defensively so missing/null keys never throw.
 * @param {object} d  API payload: top-level metadata plus nested `report`.
 */
function renderPelicanBrief(d) {
  d = d || {};
  const r = (d.report && typeof d.report === "object") ? d.report : {};
  const m = (r.metrics && typeof r.metrics === "object") ? r.metrics : {};
  const pick = (k, dflt) => (r[k] != null ? r[k] : (d[k] != null ? d[k] : dflt));

  const date = pick("brief_date", "");
  const grade = String(pick("posture_grade", "--"));
  const status = String(pick("posture_status", "--")).toUpperCase();
  const score = pbNum(pick("threat_score", 0));
  const driver = String(r.primary_driver || "--");

  // Hero: grade, status, score, verdict.
  const gradeEl = document.getElementById("pb-grade");
  if (gradeEl) {
    gradeEl.textContent = grade;
    const known = ["GREEN", "AMBER", "ORANGE", "RED"];
    gradeEl.className = "pb-grade-val pb-grade-" + (known.indexOf(status) >= 0 ? status : "UNKNOWN");
  }
  pbSet("pb-status", "STATUS: " + status + (r.escalation_flag ? " \u00b7 ESCALATE" : ""));
  pbSet("pb-score", "Threat Score: " + score + " / 100");
  pbSet("pb-headline", "PelicanBrief for " + date + " \u2014 Grade " + grade + " (" + status + ")");
  const genMs = Number(pick("generated_at_ms", pick("generated_at", 0))) || 0;
  const ageHrs = genMs > 0 ? Math.max(0, (Date.now() - genMs) / 3600000) : 0;
  const isStaleBrief = genMs > 0 && ageHrs > 30;
  pbSet("pb-generated", "Brief Date: " + (date || "--") + " · Generated: " + pick("generated_local", "--") + (isStaleBrief ? (" · STALE (" + ageHrs.toFixed(1) + "h old)") : ""));
  pbSet("pb-verdict", r.executive_verdict || d.summary_text || "No summary text recorded for this brief.");

  // Summary pills.
  const noise = (r.blocked_perimeter_noise && typeof r.blocked_perimeter_noise === "object") ? r.blocked_perimeter_noise
    : ((m.blocked_perimeter_noise && typeof m.blocked_perimeter_noise === "object") ? m.blocked_perimeter_noise : {});
  const pills = [];
  const pill = (txt, cls) => pills.push('<span class="fw-pill' + (cls ? " " + cls : "") + '">' + esc(txt) + '</span>');
  if (m.total_events_24h != null) pill(pbNum(m.total_events_24h).toLocaleString() + " events / " + pbNum(r.window_hours || 24) + "h");
  pill("Actionable CRIT " + pbNum(m.crit_events), pbNum(m.crit_events) > 0 ? "alert" : "ok");
  pill("Actionable HIGH " + pbNum(m.high_events), pbNum(m.high_events) > 0 ? "alert" : "ok");
  const kc = pbNum(m.kill_chain_crit) + pbNum(m.kill_chain_high);
  pill("Kill-chains " + kc, kc > 0 ? "alert" : "ok");
  pill("Canary hits " + pbNum(m.canary_hits), pbNum(m.canary_hits) > 0 ? "alert" : "ok");
  if (isStaleBrief) pill("STALE BRIEF (" + date + ", " + ageHrs.toFixed(1) + "h old)", "alert");
  if (noise.total != null) pill("Blocked or routine events " + pbNum(noise.total) + " (excluded)");
  if (m.high_risk_external_ips != null) pill("High-risk external IPs " + pbNum(m.high_risk_external_ips));
  const dod = r.day_over_day_delta;
  if (dod && typeof dod === "object" && dod.threat_score_delta != null) {
    const dv = pbNum(dod.threat_score_delta);
    pill("Day-over-day score " + (dv > 0 ? "+" : "") + dv);
  }
  pbHtml("pb-pills", pills.join(""));

  // Concerns & recommended actions.
  pbSet("pb-driver-label", "Primary Driver: " + driver);
  pbHtml("pb-concerns", pbListHtml(r.top_concerns, "No notable concerns recorded."));
  pbHtml("pb-actions", pbListHtml(r.recommended_actions, "No action needed."));

  // FlockWatch 24h performance summary embedded by GooseIntel.
  const fw = (r.flockwatch_performance && typeof r.flockwatch_performance === "object") ? r.flockwatch_performance : null;
  if (fw) {
    const det = (fw.details && typeof fw.details === "object") ? fw.details : {};
    const fwScore = pbNum(fw.health_score != null ? fw.health_score : det.health_score);
    pbSet("pb-fw-badge", "FlockWatch: " + (fw.health_grade || det.health_grade || "--") + " " + fwScore + "/100");
    const badge = document.getElementById("pb-fw-badge");
    if (badge) badge.className = "pill " + (fwScore >= 90 ? "green" : (fwScore >= 70 ? "purple" : "magenta"));
    pbSet("pb-fw-summary", fw.summary_text || det.summary_text || "No FlockWatch performance summary recorded in this brief.");
    const flags = (det.flags && typeof det.flags === "object") ? det.flags : {};
    const fp = [];
    if (fw.status || det.status) fp.push('<span class="fw-pill">' + esc(fw.status || det.status) + '</span>');
    if (flags.hung_count != null) fp.push('<span class="fw-pill ' + (pbNum(flags.hung_count) ? "alert" : "ok") + '">' + pbNum(flags.hung_count) + ' hung</span>');
    if (flags.retry_loop_count != null) fp.push('<span class="fw-pill ' + (pbNum(flags.retry_loop_count) ? "alert" : "ok") + '">' + pbNum(flags.retry_loop_count) + ' retry loops</span>');
    if (flags.heals_24h != null) fp.push('<span class="fw-pill">' + pbNum(flags.heals_24h) + ' self-heals</span>');
    if (det.resources_total != null) fp.push('<span class="fw-pill">' + pbNum(det.resources_healthy) + '/' + pbNum(det.resources_total) + ' resources healthy</span>');
    if (fw.ts_local) fp.push('<span class="fw-pill">Sample: ' + esc(fw.ts_local) + '</span>');
    pbHtml("pb-fw-pills", fp.join(""));
    pbHtml("pb-fw-takeaways", Array.isArray(det.takeaways) && det.takeaways.length ? pbListHtml(det.takeaways, "") : "");
  } else {
    pbSet("pb-fw-badge", "FlockWatch: --");
    pbSet("pb-fw-summary", "No FlockWatch performance summary recorded in this brief.");
    pbHtml("pb-fw-pills", "");
    pbHtml("pb-fw-takeaways", "");
  }

  // BirdBrain behavioral baselines compact summary (read-only)
  const bb = (r.birdbrain_summary && typeof r.birdbrain_summary === "object") ? r.birdbrain_summary : null;
  if (bb) {
    const tot = pbNum(bb.total_profiles);
    const lrn = pbNum(bb.learning_profiles);
    const frz = pbNum(bb.frozen_profiles);
    const pdr = pbNum(bb.pending_drift);
    const anm = pbNum(bb.anomalies_24h);
    pbSet("pb-bb-badge", tot > 0 ? ("BirdBrain: " + tot + " hosts · " + (frz > 0 ? frz + " frozen" : lrn + " learning")) : "BirdBrain: Initializing");
    pbSet("pb-bb-summary", lrn > 0 && frz === 0
      ? "7-day observation/learning window active across " + tot + " LAN hosts. Auto-suppression remains locked off until baselines freeze; learning profiles do not inflate PelicanBrief's threat score."
      : "Monitoring " + tot + " LAN host fingerprints (" + frz + " frozen, " + lrn + " learning) with " + pdr + " pending drift candidate(s).");
    const bp = [];
    bp.push('<span class="fw-pill">' + tot + ' hosts profiled</span>');
    bp.push('<span class="fw-pill">' + lrn + ' learning</span>');
    bp.push('<span class="fw-pill ok">' + frz + ' frozen</span>');
    bp.push('<span class="fw-pill ' + (pdr > 0 ? 'alert' : 'ok') + '">' + pdr + ' pending drift</span>');
    bp.push('<span class="fw-pill ' + (anm > 0 ? 'alert' : 'ok') + '">' + anm + ' anomalies (24h)</span>');
    pbHtml("pb-bb-pills", bp.join(""));
  } else {
    pbSet("pb-bb-badge", "BirdBrain: --");
    pbSet("pb-bb-summary", "No BirdBrain baseline snapshot recorded in this brief.");
    pbHtml("pb-bb-pills", "");
  }

  // Greenbone LAN Exposure weekly snapshot (read-only; prefers archived summary, falls back to live snapshot)
  pbShowGreenbone();

  // Per-tool breakdown.
  const tools = Array.isArray(r.per_tool_breakdown) ? r.per_tool_breakdown : [];
  pbSet("pb-tools-sub", tools.length + " module(s)");
  pbHtml("pb-tools-body", tools.length === 0
    ? '<tr><td colspan="7" class="dim">No per-tool data recorded.</td></tr>'
    : tools.map(t => '<tr>'
        + '<td class="mono">' + esc(t.tool_id || "") + '</td>'
        + '<td class="mono">' + pbNum(t.total_events).toLocaleString() + '</td>'
        + '<td class="mono">' + pbNum(t.crit) + '</td>'
        + '<td class="mono">' + pbNum(t.high) + '</td>'
        + '<td class="mono">' + pbNum(t.med) + '</td>'
        + '<td class="mono">' + (pbNum(t.low) + pbNum(t.info)).toLocaleString() + '</td>'
        + '<td class="mono">' + pbNum(t.actionable) + '</td>'
        + '</tr>').join(""));

  // GooseChain kill-chain incidents.
  const chains = Array.isArray(r.kill_chain_incidents) ? r.kill_chain_incidents : [];
  pbSet("pb-chains-sub", chains.length + " recorded");
  pbHtml("pb-chains-body", chains.length === 0
    ? '<tr><td colspan="4" class="dim">None in 24h window.</td></tr>'
    : chains.map(c => '<tr>'
        + '<td class="mono">' + esc(c.ts_local || "") + '</td>'
        + '<td>' + pbRiskBadge(c.risk_label) + '</td>'
        + '<td class="mono">' + entityLinkHtml(c.entity) + '</td>'
        + '<td>' + briefChainHtml(c, pbNum(d.generated_ms)) + '</td>'
        + '</tr>').join(""));

  // GooseIntel external attacker dossiers (clickable -> Attacker Dossier Drawer).
  const dossiers = Array.isArray(r.external_dossiers) ? r.external_dossiers : [];
  dossiers.forEach(x => { if (x && x.ip) { gwDossierIps.add(x.ip); gwDossierCache.set(x.ip, x); } });
  pbSet("pb-intel-sub", dossiers.length + " dossier(s) · click any row for full dossier");
  pbHtml("pb-intel-body", dossiers.length === 0
    ? '<tr><td colspan="4" class="dim">No external dossiers.</td></tr>'
    : dossiers.map(x => {
        const ip = x.ip || "";
        const asnCc = [x.asn, x.country].filter(Boolean).join(" · ");
        const blk = pbNum(x.blocked_count_24h);
        const alw = pbNum(x.allowed_count_24h);
        const reachedBadge = x.reached_lan
          ? '<span class="dossier-pill danger">REACHED LAN</span>'
          : '<span class="dossier-pill ok">BLOCKED WAN</span>';
        const blPills = Array.isArray(x.blocklist_hits) && x.blocklist_hits.length
          ? ' ' + x.blocklist_hits.map(b => '<span class="dossier-pill warn">' + esc(b) + '</span>').join(' ')
          : '';
        const tempoTxt = x.tempo ? '<div class="dim mono" style="margin-top:3px;font-size:11px;">' + esc(x.tempo) + (x.active_days_30d > 1 ? ' · ' + pbNum(x.active_days_30d) + 'd' : '') + '</div>' : '';
        const verdictSub = x.verdict_text ? '<div class="pb-verdict-sub">' + esc(x.verdict_text) + '</div>' : '';
        return '<tr class="clickable" data-gw-action="dossier" data-gw-value="' + esc(ip) + '">'
          + '<td><div class="mono" style="color:var(--cyan);font-weight:600;"><button type="button" class="text-btn" aria-label="Open dossier for ' + esc(ip) + '">' + esc(ip) + '</button></div>' + (asnCc ? '<div class="dim mono" style="font-size:11px;">' + esc(asnCc) + '</div>' : '') + '</td>'
          + '<td class="mono"><strong>' + pbNum(x.risk_score) + '</strong>' + (x.severity ? '<div style="margin-top:3px;">' + pbRiskBadge(x.severity) + '</div>' : '') + '</td>'
          + '<td>' + reachedBadge + '<div class="dim mono" style="margin-top:3px;font-size:11px;">' + blk + ' blk / ' + alw + ' alw</div>' + tempoTxt + '</td>'
          + '<td><div>' + esc(x.org || x.attribution_note || "-") + blPills + '</div>' + verdictSub + '</td>'
          + '</tr>';
      }).join(""));

  // Top noisy / suspicious devices.
  const devs = Array.isArray(r.top_devices) ? r.top_devices : [];
  pbHtml("pb-devices-body", devs.length === 0
    ? '<tr><td colspan="4" class="dim">None recorded.</td></tr>'
    : devs.map(v => '<tr>'
        + '<td class="mono">' + entityLinkHtml(v.src_ip || v.label, v.label) + '</td>'
        + '<td class="mono">' + pbNum(v.event_count).toLocaleString() + '</td>'
        + '<td class="mono">' + pbNum(v.actionable_count) + '</td>'
        + '<td>' + pbRiskBadge(v.max_risk_label) + '</td>'
        + '</tr>').join(""));
}


// ============================================================================
// GooseIntel External Attacker Dossier Drawer (v1.1.0)
// ============================================================================
const gwDossierIps = new Set();
const gwDossierCache = new Map();
let gwActiveDossierIp = "";
let gwCvesExpanded = false;

async function loadDossierIndex() {
  try {
    const d = await apiGet("/api/intel/dossiers?limit=200");
    if (d && Array.isArray(d.dossiers)) {
      d.dossiers.forEach(item => {
        if (item && item.ip) {
          gwDossierIps.add(item.ip);
          gwDossierCache.set(item.ip, item);
        }
      });
    }
  } catch (e) {
    // Non-fatal: drawer can still fetch /api/intel/dossier?ip=... on demand
  }
}

let dossierOpener = null;   // control that opened the drawer, to give focus back
let dossierRequest = 0;     // drops answers for a dossier that is no longer shown

/** Open the drawer shared by dossiers and the entity view. Returns this request's number. */
function showDossierPanel(title, meta) {
  const backdrop = document.getElementById("dossier-backdrop");
  if (!backdrop.classList.contains("open")) dossierOpener = document.activeElement;
  hideTip();
  document.getElementById("dossier-title").textContent = title;
  document.getElementById("dossier-meta").textContent = meta;
  backdrop.classList.add("open");
  document.body.style.overflow = "hidden";
  document.getElementById("dossier-title").focus({ preventScroll: true });
  return ++dossierRequest;
}

function closeDossierDrawer() {
  const el = document.getElementById("dossier-backdrop");
  if (!el.classList.contains("open")) return;
  dossierRequest++;
  el.classList.remove("open");
  document.body.style.overflow = "";
  returnFocus(dossierOpener);
}

async function openDossierDrawer(ip) {
  if (!ip) return;
  gwActiveDossierIp = ip;
  gwCvesExpanded = false;
  const metaEl = document.getElementById("dossier-meta");
  const bodyEl = document.getElementById("dossier-body");
  const request = showDossierPanel(ip, "Fetching live passive dossier...");
  setHtml(bodyEl, stateHtml("loading", "Fetching passive threat intelligence."));

  // Show cached dossier immediately if we have it, then refresh from API
  const cached = gwDossierCache.get(ip);
  if (cached) renderDossierDrawer(cached);
  try {
    const res = await apiGet("/api/intel/dossier?ip=" + encodeURIComponent(ip));
    if (request !== dossierRequest) return;  // closed, or another dossier was opened meanwhile
    if (res && res.found && res.dossier) {
      gwDossierIps.add(ip);
      gwDossierCache.set(ip, res.dossier);
      renderDossierDrawer(res.dossier);
    } else if (!cached) {
      metaEl.textContent = "No GooseIntel dossier archived for this IP yet.";
      setHtml(bodyEl, stateHtml("empty", "GooseIntel has not enriched this IP. You can still inspect its raw events in Security Ops below."));
    }
  } catch (e) {
    if (request !== dossierRequest) return;
    announceFailure("dossier");
    if (cached) {
      const when = cached.last_enriched_local || cached.last_seen_local;
      bodyEl.insertAdjacentHTML("afterbegin", stateHtml("stale", "The dossier could not be refreshed. " + e.message
        + " Showing the copy that is already on this page" + (when ? ", recorded " + when : "") + ".", "dossier-drawer"));
    } else {
      metaEl.textContent = "Error loading dossier";
      setHtml(bodyEl, stateHtml("error", "The dossier could not be loaded. " + e.message, "dossier-drawer"));
    }
  }
}

function toggleDossierCves() {
  gwCvesExpanded = !gwCvesExpanded;
  if (gwActiveDossierIp && gwDossierCache.has(gwActiveDossierIp)) {
    renderDossierDrawer(gwDossierCache.get(gwActiveDossierIp));
  }
}

function renderDossierDrawer(d) {
  const titleEl = document.getElementById("dossier-title");
  const metaEl = document.getElementById("dossier-meta");
  const bodyEl = document.getElementById("dossier-body");
  if (!d || !bodyEl) return;

  titleEl.textContent = d.ip || "--";
  const orgBits = [d.org || "Unknown Org", d.asn, d.country, d.network_cidr].filter(Boolean);
  metaEl.textContent = orgBits.join(" · ");

  const pills = [];
  const sev = (d.severity || "INFO").toUpperCase();
  pills.push('<span class="dossier-pill ' + (sev === "CRITICAL" || sev === "HIGH" ? "danger" : (sev === "MEDIUM" ? "warn" : "")) + '">RISK ' + pbNum(d.risk_score) + '/100 · ' + esc(sev) + '</span>');
  pills.push('<span class="dossier-pill muted">' + esc(d.category || "external_unknown") + '</span>');
  pills.push(d.reached_lan
    ? '<span class="dossier-pill danger">REACHED LAN</span>'
    : '<span class="dossier-pill ok">BLOCKED AT WAN</span>');
  if (d.crowdsec_banned) pills.push('<span class="dossier-pill warn">CROWDSEC BANNED</span>');
  if (d.is_tor) pills.push('<span class="dossier-pill warn">TOR EXIT</span>');
  if (d.is_scanner_tag) pills.push('<span class="dossier-pill muted">KNOWN SCANNER</span>');
  if (d.is_cloud_vps) pills.push('<span class="dossier-pill muted">CLOUD / VPS</span>');
  if (Array.isArray(d.blocklist_hits)) {
    d.blocklist_hits.forEach(b => pills.push('<span class="dossier-pill danger">' + esc(String(b).toUpperCase()) + '</span>'));
  }

  const verdictHtml = '<div class="dossier-verdict sev-' + esc(sev) + '">'
    + '<span class="dossier-verdict-lbl">Plain-English Verdict</span>'
    + esc(d.verdict_text || d.attribution_note || "Passive dossier recorded.")
    + '</div>';

  const ports = Array.isArray(d.target_ports) ? d.target_ports : [];
  const sensors = Array.isArray(d.sensors_seen) ? d.sensors_seen : [];
  const portsHtml = ports.length
    ? ports.map(p => '<span class="dossier-pill">' + esc(p) + '</span>').join(" ")
    : '<span class="dim">None recorded in 24h</span>';
  const sensorsHtml = sensors.length
    ? sensors.map(s => '<span class="dossier-pill muted">' + esc(s) + '</span>').join(" ")
    : '<span class="dim">None</span>';

  const localSec = '<div class="dossier-sec">'
    + '<h3>What It Did to Your Network</h3>'
    + '<div class="dossier-grid">'
    + '<div class="dossier-kv"><div class="k">24h Traffic (Blocked / Allowed)</div><div class="v">' + pbNum(d.blocked_count_24h) + ' blocked / ' + pbNum(d.allowed_count_24h) + ' allowed</div></div>'
    + '<div class="dossier-kv"><div class="k">Tempo</div><div class="v">' + esc(d.tempo || "one_shot_burst") + '</div></div>'
    + '<div class="dossier-kv"><div class="k">Repeat History (30d)</div><div class="v">' + pbNum(d.active_days_30d) + ' active day(s) · ' + pbNum(d.total_events_30d) + ' events</div></div>'
    + '<div class="dossier-kv"><div class="k">Campaign Peers (24h)</div><div class="v">' + pbNum(d.subnet_24_peers_24h) + ' in /24 · ' + pbNum(d.asn_peers_24h) + ' in ASN</div></div>'
    + '<div class="dossier-kv"><div class="k">First Seen Ever</div><div class="v">' + esc(d.first_seen_ever_local || d.first_seen_local || "-") + '</div></div>'
    + '<div class="dossier-kv"><div class="k">Last Seen</div><div class="v">' + esc(d.last_seen_local || d.last_enriched_local || "-") + '</div></div>'
    + '</div>'
    + '<div style="margin-top:10px;"><div class="k" style="font-family:var(--mono);font-size:10px;color:var(--text-dim);text-transform:uppercase;margin-bottom:5px;">Target Ports &amp; Services</div><div class="dossier-pills">' + portsHtml + '</div></div>'
    + '<div style="margin-top:10px;"><div class="k" style="font-family:var(--mono);font-size:10px;color:var(--text-dim);text-transform:uppercase;margin-bottom:5px;">Sensors Seen</div><div class="dossier-pills">' + sensorsHtml + '</div></div>'
    + '</div>';

  const blHits = Array.isArray(d.blocklist_hits) ? d.blocklist_hits : [];
  const blHtml = blHits.length
    ? blHits.map(b => '<span class="dossier-pill danger">' + esc(b) + '</span>').join(" ")
    : '<span class="dossier-pill ok">Clean (Spamhaus DROP, FireHOL L1, Feodo C2, ET)</span>';

  const hostnames = [];
  if (d.ptr_host) hostnames.push("PTR: " + d.ptr_host);
  if (Array.isArray(d.shodan_hostnames)) {
    d.shodan_hostnames.forEach(h => { if (h && h !== d.ptr_host) hostnames.push(h); });
  }
  const hostHtml = hostnames.length
    ? hostnames.map(h => '<span class="dossier-pill muted">' + esc(h) + '</span>').join(" ")
    : '<span class="dim">No PTR or Shodan hostnames</span>';

  const shPorts = Array.isArray(d.shodan_ports) ? d.shodan_ports : [];
  const shCpes = Array.isArray(d.shodan_cpes) ? d.shodan_cpes : [];
  const shVulns = Array.isArray(d.shodan_vulns) ? d.shodan_vulns : [];
  const shownVulns = gwCvesExpanded ? shVulns : shVulns.slice(0, 8);
  const vulnHtml = shVulns.length
    ? shownVulns.map(v => '<span class="dossier-pill warn">' + esc(v) + '</span>').join(" ")
      + (shVulns.length > 8
        ? ' <button type="button" class="dossier-chip" onclick="toggleDossierCves()">' + (gwCvesExpanded ? 'Show fewer' : '+' + (shVulns.length - 8) + ' more CVEs') + '</button>'
        : '')
    : '<span class="dim">None listed in Shodan InternetDB</span>';

  const intelSec = '<div class="dossier-sec">'
    + '<h3>Passive Threat Intelligence (Zero Packets Sent)</h3>'
    + '<div style="margin-bottom:10px;"><div class="k" style="font-family:var(--mono);font-size:10px;color:var(--text-dim);text-transform:uppercase;margin-bottom:5px;">Blocklist Matches</div><div class="dossier-pills">' + blHtml + '</div></div>'
    + '<div style="margin-bottom:10px;"><div class="k" style="font-family:var(--mono);font-size:10px;color:var(--text-dim);text-transform:uppercase;margin-bottom:5px;">PTR &amp; Shodan Hostnames</div><div class="dossier-pills">' + hostHtml + '</div></div>'
    + '<div style="margin-bottom:10px;"><div class="k" style="font-family:var(--mono);font-size:10px;color:var(--text-dim);text-transform:uppercase;margin-bottom:5px;">Shodan Open Ports (' + shPorts.length + ')</div><div class="dossier-pills">' + (shPorts.length ? shPorts.slice(0, 24).map(p => '<span class="dossier-pill">' + esc(p) + '</span>').join(" ") : '<span class="dim">None</span>') + '</div></div>'
    + '<div style="margin-bottom:10px;"><div class="k" style="font-family:var(--mono);font-size:10px;color:var(--text-dim);text-transform:uppercase;margin-bottom:5px;">Shodan Software Fingerprints / CPEs (' + shCpes.length + ')</div><div class="dossier-pills">' + (shCpes.length ? shCpes.slice(0, 12).map(c => '<span class="dossier-pill muted">' + esc(c) + '</span>').join(" ") : '<span class="dim">None</span>') + '</div></div>'
    + '<div><div class="k" style="font-family:var(--mono);font-size:10px;color:var(--text-dim);text-transform:uppercase;margin-bottom:5px;">Shodan CVEs (' + shVulns.length + ')</div><div class="dossier-pills">' + vulnHtml + '</div></div>'
    + '</div>';

  setHtml(bodyEl, '<div class="dossier-pills">' + pills.join(" ") + '</div>' + verdictHtml + localSec + intelSec);
}

function viewDossierEventsInSecurityOps(ipArg) {
  const ip = ipArg || gwActiveDossierIp;
  if (!ip) return;
  closeDossierDrawer();
  switchView("security");
  const qEl = document.getElementById("f-q");
  const noiseEl = document.getElementById("f-hide-noise");
  const rangeEl = document.getElementById("f-range");
  if (qEl) qEl.value = ip;
  if (noiseEl) noiseEl.checked = false;
  document.getElementById("f-rollup").checked = false;
  clearChips();
  if (rangeEl) rangeEl.value = "24h";
  activeTool = "all";
  const toolEl = document.getElementById("f-tool");
  if (toolEl) toolEl.value = "all";
  loadEvents(0);
  const tbl = document.getElementById("tbl-events");
  if (tbl && tbl.scrollIntoView) {
    const calm = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    setTimeout(() => tbl.scrollIntoView({ behavior: calm ? "auto" : "smooth", block: "start" }), 120);
    focusOn(document.getElementById("event-stream-panel"));   // the opener may be in a view that is now hidden
  }
}

loadDossierIndex();

// Open the view named in the URL hash once the page has loaded.
if (location.hash) gwApplyHash();
</script>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# HTTP Request Handler
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Admin write-route protection (suppression rules + BirdBrain triage)
# ---------------------------------------------------------------------------
# The dashboard itself has no login, so the routes that CHANGE security state
# (create/delete suppression rules, approve/dismiss BirdBrain drift, freeze or
# unfreeze BirdBrain host profiles) are restricted here. A mutating admin
# request is accepted only when ALL of these hold:
#   1. Source IP allowlist: the TCP peer address is inside one of the IPs/CIDRs
#      in GOOSEWATCH_ADMIN_ALLOWED_IPS (default: loopback only, 127.0.0.1,::1).
#      IPv4, IPv6 and IPv4-mapped IPv6 (::ffff:a.b.c.d) addresses are supported;
#      mapped addresses are compared as plain IPv4. Only the real socket peer is
#      trusted; proxy headers such as X-Forwarded-For are deliberately ignored.
#   2. Optional admin token: when GOOSEWATCH_ADMIN_TOKEN is set (non-empty), the
#      request must carry the same value in the X-Admin-Token header
#      (constant-time hmac.compare_digest comparison).
#   3. Same-origin check (CSRF defence): when a browser sends an Origin header,
#      its host[:port] must equal the request Host header, otherwise the
#      cross-site request is rejected. Requests without Origin (curl, scripts)
#      are still subject to checks 1 and 2.
# Rejected requests get HTTP 403 with a JSON error, and the client IP plus the
# reason are logged (never the token). Sensor ingest routes (/api/ingest and the
# other plugin POST endpoints) keep their separate INGEST_ALLOWED_IPS check.
ADMIN_ALLOWED_NETWORKS: list = []
for _entry in os.environ.get("GOOSEWATCH_ADMIN_ALLOWED_IPS", "127.0.0.1,::1").split(","):
    _entry = _entry.strip()
    if not _entry:
        continue
    try:
        _net = ipaddress.ip_network(_entry, strict=False)
    except ValueError:
        # Fail closed: an unparsable entry is ignored (never widens access).
        sys.stderr.write(f"[goosewatch] ignoring invalid GOOSEWATCH_ADMIN_ALLOWED_IPS entry: {_entry!r}\n")
        continue
    if isinstance(_net, ipaddress.IPv6Network) and _net.prefixlen >= 96 and _net.network_address.ipv4_mapped:
        # e.g. ::ffff:192.0.2.0/120 -> 192.0.2.0/24
        _net = ipaddress.ip_network(
            f"{_net.network_address.ipv4_mapped}/{_net.prefixlen - 96}", strict=False
        )
    ADMIN_ALLOWED_NETWORKS.append(_net)

ADMIN_TOKEN = os.environ.get("GOOSEWATCH_ADMIN_TOKEN", "")

# Routes that mutate admin/triage state and therefore require the checks above.
ADMIN_WRITE_PATTERNS = (
    re.compile(r"^/api/suppressions/?$"),
    re.compile(r"^/api/suppressions/\d+$"),
    re.compile(r"^/api/birdbrain/drift/\d+/(approve|dismiss)$"),
    re.compile(r"^/api/birdbrain/profiles/[^/]+/(freeze|unfreeze)$"),
    re.compile(r"^/api/goosecage/quarantine/?$"),
    re.compile(r"^/api/goosecage/release/?$"),
    re.compile(r"^/api/pelicancase/capture/?$"),
)


def _normalize_ip(value: str):
    """Parse an IP string, unmap IPv4-mapped IPv6, drop any IPv6 zone id; None if invalid."""
    try:
        addr = ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def admin_ip_allowed(client_ip: str) -> bool:
    """True when client_ip falls inside any configured admin allowlist network."""
    addr = _normalize_ip(client_ip)
    if addr is None:
        return False
    return any(addr.version == net.version and addr in net for net in ADMIN_ALLOWED_NETWORKS)


def is_admin_write_route(method: str, path: str) -> bool:
    """True for POST/DELETE requests to the suppression or BirdBrain triage routes."""
    if method not in ("POST", "DELETE"):
        return False
    return any(p.fullmatch(path) for p in ADMIN_WRITE_PATTERNS)



class HoneypotWebHandler(BaseHTTPRequestHandler):
    """Threaded LAN-only HTTP handler serving the SPA and JSON APIs."""

    def log_message(self, fmt: str, *args) -> None:
        ts = datetime.datetime.now(LOCAL_TZ).strftime("%Y-%m-%d %H:%M:%S %Z")
        sys.stderr.write(f"[{ts}] {self.address_string()} - {fmt % args}\n")

    # --- DevSecOps HTTP hardening -------------------------------
    # Browser security headers applied to every response (HTML, JSON, errors).
    # The dashboard is a single page with one inline <script>, one inline <style>,
    # inline event-handler attributes and inline style attributes, so script-src
    # and style-src must allow 'unsafe-inline'. Everything else is locked to
    # same-origin; framing, plugins, and <base> overrides are forbidden.
    SECURITY_HEADERS = (
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "no-referrer"),
        (
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "font-src 'self' data:; connect-src 'self'; object-src 'none'; "
            "base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        ),
        ("Cross-Origin-Opener-Policy", "same-origin"),
        ("Cross-Origin-Resource-Policy", "same-origin"),
    )
    # Slow-loris / idle-client protection: each request socket times out after 15 s.
    REQUEST_TIMEOUT_SEC = 15

    def setup(self) -> None:
        """Set a 15-second timeout on the client socket before handling the request."""
        super().setup()
        try:
            self.request.settimeout(self.REQUEST_TIMEOUT_SEC)
        except OSError:
            pass

    def end_headers(self) -> None:
        """Append the security headers to every response, then finish the header block."""
        for name, value in self.SECURITY_HEADERS:
            self.send_header(name, value)
        super().end_headers()

    def parse_content_length(self) -> int:
        """
        Return the request Content-Length as a non-negative integer.

        A missing header means 0. Negative values, signs, whitespace-only values,
        or any non-digit characters are rejected with ValueError (callers answer 400).
        """
        raw = self.headers.get("Content-Length")
        if raw is None:
            return 0
        raw = raw.strip()
        if raw == "":
            return 0
        if not re.fullmatch(r"[0-9]{1,12}", raw):
            raise ValueError("invalid Content-Length")
        return int(raw)

    def log_request_error(self, exc: BaseException, status: int) -> None:
        """Log the full exception internally; clients only receive a generic message."""
        ts = datetime.datetime.now(LOCAL_TZ).strftime("%Y-%m-%d %H:%M:%S %Z")
        method = getattr(self, "command", "?")
        path = urllib.parse.urlparse(getattr(self, "path", "") or "").path
        sys.stderr.write(
            f"[{ts}] {self.address_string()} - {method} {path} -> {status}: "
            f"{type(exc).__name__}: {exc}\n"
        )

    def send_json(self, payload: dict, status: int = HTTPStatus.OK) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def send_html(self, html: str, status: int = HTTPStatus.OK) -> None:
        body = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def send_download(self, text: str, fmt: str, filename: str, headers: dict[str, Any]) -> None:
        """Send a CSV or JSON file for the browser to save, with extra headers that describe it."""
        body = text.encode("utf-8", "replace")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", ("text/csv" if fmt == "csv" else "application/json") + "; charset=utf-8")
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for name, value in headers.items():
            self.send_header(name, str(value))
        self.end_headers()
        self.wfile.write(body)

    def send_static_icon(self, filename: str) -> None:
        """Serve a read-only HonkSec PNG icon after strict allowlist & path-containment checks."""
        if not filename.endswith(".png") or "/" in filename or "\\" in filename or ".." in filename:
            self.send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)
            return
        slug = filename[:-4]
        if slug not in ALLOWED_ICON_SLUGS:
            self.send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)
            return
        base_dir = STATIC_ICONS_DIR.resolve()
        icon_path = (base_dir / f"{slug}.png").resolve()
        if icon_path.parent != base_dir or not icon_path.is_file():
            self.send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)
            return
        body = icon_path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "image/png")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "public, max-age=86400")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        try:
            if path == "/" or path == "/index.html":
                self.send_html(INDEX_HTML)
            elif path == "/favicon.ico":
                self.send_static_icon("honksec.png")
            elif path.startswith("/static/icons/"):
                self.send_static_icon(path[len("/static/icons/"):])
            elif path == "/api/feeds":
                self.handle_feeds()
            elif path == "/api/flockwatch":
                self.handle_flockwatch_get()
            elif path == "/api/intel/dossiers":
                self.handle_intel_dossiers_get(qs)
            elif path == "/api/intel/dossier":
                self.handle_intel_dossier_get(qs)
            elif path == "/api/intel/summary":
                self.handle_intel_summary_get(qs)
            elif path == "/api/birdbrain/summary":
                self.handle_birdbrain_summary()
            elif path == "/api/birdbrain/profiles":
                self.handle_birdbrain_profiles()
            elif path == "/api/birdbrain/drift":
                self.handle_birdbrain_drift(qs)
            elif path == "/api/birdbrain/check":
                self.handle_birdbrain_check(qs)
            elif path == "/api/greenbone/snapshot":
                self.handle_greenbone_snapshot()
            elif path == "/api/greenbone/status":
                self.handle_greenbone_status_get()
            elif path == "/api/briefs":
                self.handle_briefs_list_get()
            elif path.startswith("/api/briefs/"):
                self.handle_brief_detail_get(path[len("/api/briefs/"):])
            elif path == "/api/summary":
                self.handle_summary(qs)
            elif path == "/api/attention":
                self.handle_attention(qs)
            elif path == "/api/telemetry":
                self.handle_telemetry(qs)
            elif path == "/api/events":
                self.handle_events(qs)
            elif path == "/api/events/export":
                self.handle_events_export(qs)
            elif path == "/api/incidents":
                self.handle_incidents(qs)
            elif path == "/api/event":
                self.handle_event_detail(qs)
            elif path == "/api/event/context":
                self.handle_event_context(qs)
            elif path == "/api/scanners":
                self.handle_scanners(qs)
            elif path == "/api/suppressions":
                self.handle_list_suppressions()
            elif path == "/api/goosecage/status":
                self.handle_goosecage_status_get()
            elif path == "/api/pelicancase/list":
                self.handle_pelicancase_list_get()
            elif path == "/api/pelicancase/download":
                self.handle_pelicancase_download_get(qs)
            elif path == "/api/entity":
                self.handle_entity_get(qs)
            else:
                self.send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)
        except SortError as exc:
            self.send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
        except Exception as exc:
            self.log_request_error(exc, HTTPStatus.INTERNAL_SERVER_ERROR)
            self.send_json({"error": "internal server error"}, HTTPStatus.INTERNAL_SERVER_ERROR)

    def admin_write_denial_reason(self) -> str | None:
        """Return why this admin write must be rejected, or None when it is allowed.

        Checks, in order: source IP allowlist, optional X-Admin-Token, and the
        same-origin (Origin vs Host) CSRF check. See the "Admin write-route
        protection" configuration block for details.
        """
        client_ip = self.client_address[0]
        if not admin_ip_allowed(client_ip):
            return "client IP not in GOOSEWATCH_ADMIN_ALLOWED_IPS"
        if ADMIN_TOKEN:
            supplied = self.headers.get("X-Admin-Token", "")
            if not hmac.compare_digest(supplied.encode("utf-8"), ADMIN_TOKEN.encode("utf-8")):
                return "missing or invalid X-Admin-Token"
        origin = self.headers.get("Origin")
        if origin is not None:
            origin = origin.strip()
            host = (self.headers.get("Host") or "").strip().lower()
            try:
                origin_host = (urllib.parse.urlsplit(origin).netloc or "").lower()
            except ValueError:
                origin_host = ""
            # "null" origins (sandboxed frames, some redirects) have no host and are rejected.
            if not origin_host or not host or origin_host != host:
                return "cross-origin request (Origin does not match Host)"
        return None

    def reject_admin_write_if_unauthorized(self, method: str) -> bool:
        """Send 403 and return True when a mutating admin route fails the write checks."""
        path = urllib.parse.urlparse(self.path).path
        if not is_admin_write_route(method, path):
            return False
        reason = self.admin_write_denial_reason()
        if reason is None:
            return False
        client_ip = self.client_address[0]
        ts = datetime.datetime.now(LOCAL_TZ).strftime("%Y-%m-%d %H:%M:%S %Z")
        sys.stderr.write(f"[{ts}] admin write rejected: {method} {path} from {client_ip}: {reason}\n")
        # The request body (if any) is left unread, so close the connection afterwards.
        self.close_connection = True
        self.send_json({"error": "forbidden: admin write not allowed"}, HTTPStatus.FORBIDDEN)
        return True


    def do_POST(self) -> None:
        if self.reject_admin_write_if_unauthorized("POST"):
            return
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/api/suppressions":
            try:
                length = self.parse_content_length()
                raw = self.rfile.read(min(length, 65536)).decode("utf-8")
                body = json.loads(raw or "{}")
                self.handle_create_suppression(body)
            except Exception as exc:
                self.log_request_error(exc, HTTPStatus.BAD_REQUEST)
                self.send_json({"error": "bad request"}, HTTPStatus.BAD_REQUEST)
        elif parsed.path == "/api/intel/dossier":
            client_ip = self.client_address[0]
            if client_ip not in INGEST_ALLOWED_IPS:
                self.send_json({"error": f"intel dossier forbidden from {client_ip}"}, HTTPStatus.FORBIDDEN)
                return
            try:
                length = self.parse_content_length()
                if length > 2 * 1024 * 1024:
                    self.send_json({"error": "payload too large (max 2 MiB)"}, HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
                    return
                raw = self.rfile.read(length).decode("utf-8")
                body = json.loads(raw or "{}")
                self.handle_intel_dossier_post(body)
            except Exception as exc:
                self.log_request_error(exc, HTTPStatus.BAD_REQUEST)
                self.send_json({"error": "bad request"}, HTTPStatus.BAD_REQUEST)
        elif parsed.path == "/api/briefs":
            client_ip = self.client_address[0]
            if client_ip not in INGEST_ALLOWED_IPS:
                self.send_json({"error": f"pelicanbrief post forbidden from {client_ip}"}, HTTPStatus.FORBIDDEN)
                return
            try:
                length = self.parse_content_length()
                if length > 2 * 1024 * 1024:
                    self.send_json({"error": "payload too large (max 2 MiB)"}, HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
                    return
                raw = self.rfile.read(length).decode("utf-8")
                body = json.loads(raw or "{}")
                self.handle_brief_post(body)
            except Exception as exc:
                self.log_request_error(exc, HTTPStatus.BAD_REQUEST)
                self.send_json({"error": "bad request"}, HTTPStatus.BAD_REQUEST)
        elif parsed.path == "/api/intel/perf-summary":
            client_ip = self.client_address[0]
            if client_ip not in INGEST_ALLOWED_IPS:
                self.send_json({"error": f"intel perf-summary forbidden from {client_ip}"}, HTTPStatus.FORBIDDEN)
                return
            try:
                length = self.parse_content_length()
                if length > 1 * 1024 * 1024:
                    self.send_json({"error": "payload too large (max 1 MiB)"}, HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
                    return
                raw = self.rfile.read(length).decode("utf-8")
                body = json.loads(raw or "{}")
                self.handle_intel_perf_summary_post(body)
            except Exception as exc:
                self.log_request_error(exc, HTTPStatus.BAD_REQUEST)
                self.send_json({"error": "bad request"}, HTTPStatus.BAD_REQUEST)
        elif parsed.path == "/api/flockwatch/sample":
            client_ip = self.client_address[0]
            if client_ip not in INGEST_ALLOWED_IPS:
                self.send_json({"error": f"flockwatch sample forbidden from {client_ip}"}, HTTPStatus.FORBIDDEN)
                return
            try:
                length = self.parse_content_length()
                if length > 2 * 1024 * 1024:
                    self.send_json({"error": "payload too large (max 2 MiB)"}, HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
                    return
                raw = self.rfile.read(length).decode("utf-8")
                body = json.loads(raw or "{}")
                self.handle_flockwatch_sample_post(body)
            except Exception as exc:
                self.log_request_error(exc, HTTPStatus.BAD_REQUEST)
                self.send_json({"error": "bad request"}, HTTPStatus.BAD_REQUEST)
        elif re.fullmatch(r"/api/birdbrain/drift/(\d+)/(approve|dismiss)", parsed.path):
            m = re.fullmatch(r"/api/birdbrain/drift/(\d+)/(approve|dismiss)", parsed.path)
            try:
                self.handle_birdbrain_drift_action(int(m.group(1)), m.group(2))
            except Exception as exc:
                self.log_request_error(exc, HTTPStatus.BAD_REQUEST)
                self.send_json({"error": "bad request"}, HTTPStatus.BAD_REQUEST)
        elif re.fullmatch(r"/api/birdbrain/profiles/([^/]+)/(freeze|unfreeze)", parsed.path):
            m = re.fullmatch(r"/api/birdbrain/profiles/([^/]+)/(freeze|unfreeze)", parsed.path)
            try:
                host_ip = urllib.parse.unquote(m.group(1))
                self.handle_birdbrain_profile_freeze(host_ip, m.group(2) == "freeze")
            except Exception as exc:
                self.log_request_error(exc, HTTPStatus.BAD_REQUEST)
                self.send_json({"error": "bad request"}, HTTPStatus.BAD_REQUEST)
        elif parsed.path in ("/api/goosecage/quarantine", "/api/goosecage/quarantine/"):
            self.handle_goosecage_post(release=False)
        elif parsed.path in ("/api/goosecage/release", "/api/goosecage/release/"):
            self.handle_goosecage_post(release=True)
        elif parsed.path in ("/api/pelicancase/capture", "/api/pelicancase/capture/"):
            self.handle_pelicancase_capture_post()
        elif parsed.path in ("/api/greenbone/targeted-scan", "/api/greenbone/targeted-scan/"):
            if self.reject_admin_write_if_unauthorized("POST"):
                return
            self.handle_greenbone_targeted_scan_post()
        elif parsed.path == "/api/ingest":
            client_ip = self.client_address[0]
            if client_ip not in INGEST_ALLOWED_IPS:
                self.send_json({"error": f"ingest forbidden from {client_ip}"}, HTTPStatus.FORBIDDEN)
                return
            try:
                length = self.parse_content_length()
                if length > 4 * 1024 * 1024:
                    self.send_json({"error": "payload too large (max 4 MiB)"}, HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
                    return
                raw = self.rfile.read(length).decode("utf-8")
                body = json.loads(raw or "{}")
                self.handle_ingest(body)
            except Exception as exc:
                self.log_request_error(exc, HTTPStatus.BAD_REQUEST)
                self.send_json({"error": "bad request"}, HTTPStatus.BAD_REQUEST)
        else:
            self.send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)

    def do_DELETE(self) -> None:
        if self.reject_admin_write_if_unauthorized("DELETE"):
            return
        parsed = urllib.parse.urlparse(self.path)
        m = re.fullmatch(r"/api/suppressions/(\d+)", parsed.path)
        if not m:
            self.send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)
            return
        try:
            self.handle_delete_suppression(int(m.group(1)))
        except Exception as exc:
            self.log_request_error(exc, HTTPStatus.INTERNAL_SERVER_ERROR)
            self.send_json({"error": "internal server error"}, HTTPStatus.INTERNAL_SERVER_ERROR)

    # --- API Handlers ---
    def handle_flockwatch_sample_post(self, body: dict) -> None:
        '''
        Store a lightweight 5-minute FlockWatch performance sample and any
        bounded self-heal log entries, auto-pruning samples older than 7 days
        and heal logs older than 30 days to keep SQLite compact.
        '''
        now_ms = int(body.get("ts_ms") or int(time.time() * 1000))
        local = body.get("local_host") or {}
        db_info = body.get("sqlite_db") or {}
        gw = body.get("goosewatch") or {}
        flags = body.get("flags") or {}
        resources = body.get("resources") or []
        heals = body.get("heals") or []

        conn = get_db()
        try:
            cur = conn.execute(
                '''
                INSERT INTO flockwatch_samples (
                    ts_ms, health_score, health_grade,
                    local_load_1m, local_load_5m, local_load_15m,
                    local_mem_used_mb, local_mem_avail_mb, local_mem_total_mb,
                    local_temp_c, local_disk_pct, local_disk_free_gb,
                    db_size_mb, wal_size_mb,
                    gw_rss_mb, gw_cpu_pct, gw_restarts_1h,
                    hung_count, retry_loop_count, stale_count,
                    resources_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''',
                (
                    now_ms,
                    int(body.get("health_score", 100)),
                    str(body.get("health_grade", "A+"))[:8],
                    float(local.get("load_1m", 0.0)),
                    float(local.get("load_5m", 0.0)),
                    float(local.get("load_15m", 0.0)),
                    int(local.get("mem_used_mb", 0)),
                    int(local.get("mem_avail_mb", 0)),
                    int(local.get("mem_total_mb", 0)),
                    float(local.get("temp_c", 0.0)),
                    float(local.get("disk_pct", 0.0)),
                    float(local.get("disk_free_gb", 0.0)),
                    float(db_info.get("db_size_mb", 0.0)),
                    float(db_info.get("wal_size_mb", 0.0)),
                    float(gw.get("rss_mb", 0.0)),
                    float(gw.get("cpu_pct", 0.0)),
                    int(gw.get("restarts_1h", 0)),
                    int(flags.get("hung_count", 0)),
                    int(flags.get("retry_loop_count", 0)),
                    int(flags.get("stale_count", 0)),
                    json.dumps(resources, separators=(",", ":")),
                ),
            )
            sample_id = cur.lastrowid

            heals_inserted = 0
            for h in heals:
                if not isinstance(h, dict):
                    continue
                conn.execute(
                    '''
                    INSERT INTO flockwatch_heals (ts_ms, resource, action, outcome, detail)
                    VALUES (?, ?, ?, ?, ?)
                    ''',
                    (
                        int(h.get("ts_ms") or now_ms),
                        str(h.get("resource") or "")[:64],
                        str(h.get("action") or "")[:64],
                        str(h.get("outcome") or "ok")[:32],
                        str(h.get("detail") or "")[:400],
                    ),
                )
                heals_inserted += 1

            cutoff_samples = now_ms - (7 * 86400 * 1000)
            cutoff_heals = now_ms - (30 * 86400 * 1000)
            pruned = conn.execute("DELETE FROM flockwatch_samples WHERE ts_ms < ?", (cutoff_samples,)).rowcount
            conn.execute("DELETE FROM flockwatch_heals WHERE ts_ms < ?", (cutoff_heals,))
            conn.commit()
            self.send_json({
                "ok": True,
                "sample_id": sample_id,
                "heals_inserted": heals_inserted,
                "pruned_samples": pruned,
            })
        finally:
            conn.close()

    def handle_brief_post(self, body: dict) -> None:
        """Upsert a PelicanBrief daily security report keyed by brief_date (YYYY-MM-DD)."""
        brief_date = str(body.get("brief_date") or "").strip()
        if not re.match(r"^\d{4}-\d{2}-\d{2}$", brief_date):
            self.send_json({"error": "brief_date must be YYYY-MM-DD"}, HTTPStatus.BAD_REQUEST)
            return
        now_ms = int(body.get("generated_ms") or int(time.time() * 1000))
        gen_local = str(body.get("generated_local") or format_ts_local(now_ms))
        posture_grade = str(body.get("posture_grade") or "A+").strip()[:8]
        posture_status = str(body.get("posture_status") or "GREEN").strip()[:16]
        threat_score = max(0, min(100, int(body.get("threat_score") or 0)))
        summary_text = str(body.get("summary_text") or "").strip()[:4000]
        report_obj = body.get("report") if isinstance(body.get("report"), dict) else body
        report_json = json.dumps(report_obj, ensure_ascii=False)

        conn = get_db()
        try:
            conn.execute(
                """
                INSERT INTO pelican_briefs (
                    brief_date, generated_ms, generated_local,
                    posture_grade, posture_status, threat_score,
                    summary_text, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(brief_date) DO UPDATE SET
                    generated_ms    = excluded.generated_ms,
                    generated_local = excluded.generated_local,
                    posture_grade   = excluded.posture_grade,
                    posture_status  = excluded.posture_status,
                    threat_score    = excluded.threat_score,
                    summary_text    = excluded.summary_text,
                    report_json     = excluded.report_json
                """,
                (
                    brief_date, now_ms, gen_local,
                    posture_grade, posture_status, threat_score,
                    summary_text, report_json,
                ),
            )
            conn.commit()
            self.send_json({
                "ok": True,
                "brief_date": brief_date,
                "posture_grade": posture_grade,
                "posture_status": posture_status,
                "threat_score": threat_score,
            })
        finally:
            conn.close()

    def handle_briefs_list_get(self) -> None:
        """Return all archived PelicanBrief dates newest-first with headline metadata."""
        conn = get_db()
        try:
            rows = conn.execute(
                """
                SELECT brief_date, generated_ms, generated_local,
                       posture_grade, posture_status, threat_score, summary_text
                FROM pelican_briefs
                ORDER BY brief_date DESC
                LIMIT 365
                """
            ).fetchall()
            briefs = [
                {
                    "brief_date": r["brief_date"],
                    "generated_ms": int(r["generated_ms"] or 0),
                    "generated_local": r["generated_local"] or format_ts_local(int(r["generated_ms"] or 0)),
                    "posture_grade": r["posture_grade"] or "A+",
                    "posture_status": r["posture_status"] or "GREEN",
                    "threat_score": int(r["threat_score"] or 0),
                    "summary_text": r["summary_text"] or "",
                }
                for r in rows
            ]
            self.send_json({
                "commander": "GooseWatch",
                "module": "PelicanBrief",
                "count": len(briefs),
                "briefs": briefs,
            })
        finally:
            conn.close()

    def handle_brief_detail_get(self, date_str: str) -> None:
        """Return the full archived PelicanBrief JSON for a specific YYYY-MM-DD date."""
        clean_date = urllib.parse.unquote(date_str).strip().rstrip("/")
        if not re.match(r"^\d{4}-\d{2}-\d{2}$", clean_date):
            self.send_json({"error": "invalid brief_date format (expected YYYY-MM-DD)"}, HTTPStatus.BAD_REQUEST)
            return
        conn = get_db()
        try:
            row = conn.execute(
                """
                SELECT brief_date, generated_ms, generated_local,
                       posture_grade, posture_status, threat_score,
                       summary_text, report_json
                FROM pelican_briefs
                WHERE brief_date = ?
                """,
                (clean_date,),
            ).fetchone()
            if not row:
                self.send_json({"error": f"no PelicanBrief archived for {clean_date}"}, HTTPStatus.NOT_FOUND)
                return
            try:
                rep = json.loads(row["report_json"] or "{}")
            except Exception:
                rep = {}
            if goosewatch_context is not None:
                try:
                    goosewatch_context.link_brief_chains(conn, rep)
                except (sqlite3.Error, TypeError, ValueError) as exc:  # the brief itself matters more
                    print(f"[goosewatch] brief rows are not linked: {exc}", file=sys.stderr, flush=True)
            self.send_json({
                "commander": "GooseWatch",
                "module": "PelicanBrief",
                "brief_date": row["brief_date"],
                "generated_ms": int(row["generated_ms"] or 0),
                "generated_local": row["generated_local"] or format_ts_local(int(row["generated_ms"] or 0)),
                "posture_grade": row["posture_grade"] or "A+",
                "posture_status": row["posture_status"] or "GREEN",
                "threat_score": int(row["threat_score"] or 0),
                "summary_text": row["summary_text"] or "",
                "report": rep,
            })
        finally:
            conn.close()

    def handle_intel_dossier_post(self, body: dict) -> None:
        '''
        Upsert one or more passive GooseIntel attacker dossiers (verified by
        Rattle gooseintel-audit) into intel_dossiers, preserving first_seen_ms.
        '''
        items = body.get("dossiers") if isinstance(body.get("dossiers"), list) else ([body] if body.get("ip") else [])
        now_ms = int(time.time() * 1000)
        upserted = 0
        with get_db() as conn:
            ensure_commander_schema(conn)
            for d in items:
                if not isinstance(d, dict):
                    continue
                ip = str(d.get("ip") or "").strip()[:64]
                if not ip:
                    continue
                ts_ms = int(d.get("last_enriched_ms") or now_ms)
                conn.execute(
                    '''
                    INSERT INTO intel_dossiers (
                        ip, first_seen_ms, last_enriched_ms, category, severity,
                        risk_score, actionable, attribution_note, asn, org, country,
                        network_cidr, ptr_host, is_tor, crowdsec_banned,
                        shodan_vuln_count, shodan_open_ports, is_scanner_tag,
                        is_cloud_vps, is_bulletproof_or_proxy, event_count_24h,
                        max_event_sev, in_kill_chain, shodan_tags_json,
                        shodan_ports_json, shodan_vulns_json, raw_intel_json,
                        blocked_count_24h, allowed_count_24h, reached_lan,
                        target_ports_json, sensors_seen_json, tempo,
                        first_seen_ever_ms, last_seen_ms, active_days_30d,
                        total_events_30d, subnet_24_peers_24h, asn_peers_24h,
                        blocklist_hits_json, blocklist_count,
                        shodan_hostnames_json, shodan_cpes_json, verdict_text
                    ) VALUES (
                        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                    )
                    ON CONFLICT(ip) DO UPDATE SET
                        last_enriched_ms        = excluded.last_enriched_ms,
                        category                = excluded.category,
                        severity                = excluded.severity,
                        risk_score              = excluded.risk_score,
                        actionable              = excluded.actionable,
                        attribution_note        = excluded.attribution_note,
                        asn                     = excluded.asn,
                        org                     = excluded.org,
                        country                 = excluded.country,
                        network_cidr            = excluded.network_cidr,
                        ptr_host                = excluded.ptr_host,
                        is_tor                  = excluded.is_tor,
                        crowdsec_banned         = excluded.crowdsec_banned,
                        shodan_vuln_count       = excluded.shodan_vuln_count,
                        shodan_open_ports       = excluded.shodan_open_ports,
                        is_scanner_tag          = excluded.is_scanner_tag,
                        is_cloud_vps            = excluded.is_cloud_vps,
                        is_bulletproof_or_proxy = excluded.is_bulletproof_or_proxy,
                        event_count_24h         = excluded.event_count_24h,
                        max_event_sev           = excluded.max_event_sev,
                        in_kill_chain           = excluded.in_kill_chain,
                        shodan_tags_json        = excluded.shodan_tags_json,
                        shodan_ports_json       = excluded.shodan_ports_json,
                        shodan_vulns_json       = excluded.shodan_vulns_json,
                        raw_intel_json          = excluded.raw_intel_json,
                        blocked_count_24h       = excluded.blocked_count_24h,
                        allowed_count_24h       = excluded.allowed_count_24h,
                        reached_lan             = excluded.reached_lan,
                        target_ports_json       = excluded.target_ports_json,
                        sensors_seen_json       = excluded.sensors_seen_json,
                        tempo                   = excluded.tempo,
                        first_seen_ever_ms      = CASE WHEN excluded.first_seen_ever_ms > 0 THEN excluded.first_seen_ever_ms ELSE intel_dossiers.first_seen_ever_ms END,
                        last_seen_ms            = excluded.last_seen_ms,
                        active_days_30d         = excluded.active_days_30d,
                        total_events_30d        = excluded.total_events_30d,
                        subnet_24_peers_24h     = excluded.subnet_24_peers_24h,
                        asn_peers_24h           = excluded.asn_peers_24h,
                        blocklist_hits_json     = excluded.blocklist_hits_json,
                        blocklist_count         = excluded.blocklist_count,
                        shodan_hostnames_json   = excluded.shodan_hostnames_json,
                        shodan_cpes_json        = excluded.shodan_cpes_json,
                        verdict_text            = excluded.verdict_text
                    ''',
                    (
                        ip,
                        int(d.get("first_seen_ms") or ts_ms),
                        ts_ms,
                        str(d.get("category") or "external_unknown")[:64],
                        str(d.get("severity") or "INFO").upper()[:16],
                        max(0, min(100, int(d.get("risk_score") or 0))),
                        1 if d.get("actionable") else 0,
                        str(d.get("attribution_note") or "")[:512],
                        str(d.get("asn") or "")[:64],
                        str(d.get("org") or "")[:256],
                        str(d.get("country") or "")[:16],
                        str(d.get("network_cidr") or "")[:64],
                        str(d.get("ptr_host") or "")[:256],
                        1 if d.get("is_tor") else 0,
                        1 if d.get("crowdsec_banned") else 0,
                        int(d.get("shodan_vuln_count") or 0),
                        int(d.get("shodan_open_ports") or 0),
                        1 if d.get("is_scanner_tag") else 0,
                        1 if d.get("is_cloud_vps") else 0,
                        1 if d.get("is_bulletproof_or_proxy") else 0,
                        int(d.get("event_count_24h") or 0),
                        int(d.get("max_event_sev") or 0),
                        1 if d.get("in_kill_chain") else 0,
                        json.dumps(d.get("shodan_tags") or [], ensure_ascii=False),
                        json.dumps(d.get("shodan_ports") or [], ensure_ascii=False),
                        json.dumps(d.get("shodan_vulns") or [], ensure_ascii=False),
                        json.dumps(d.get("raw_intel") or {}, ensure_ascii=False),
                        int(d.get("blocked_count_24h") or 0),
                        int(d.get("allowed_count_24h") or 0),
                        1 if d.get("reached_lan") else 0,
                        json.dumps(d.get("target_ports") or [], ensure_ascii=False),
                        json.dumps(d.get("sensors_seen") or [], ensure_ascii=False),
                        str(d.get("tempo") or "one_shot_burst")[:48],
                        int(d.get("first_seen_ever_ms") or d.get("first_seen_ms") or ts_ms),
                        int(d.get("last_seen_ms") or ts_ms),
                        int(d.get("active_days_30d") or 0),
                        int(d.get("total_events_30d") or 0),
                        int(d.get("subnet_24_peers_24h") or 0),
                        int(d.get("asn_peers_24h") or 0),
                        json.dumps(d.get("blocklist_hits") or [], ensure_ascii=False),
                        int(d.get("blocklist_count") or len(d.get("blocklist_hits") or [])),
                        json.dumps(d.get("shodan_hostnames") or [], ensure_ascii=False),
                        json.dumps(d.get("shodan_cpes") or [], ensure_ascii=False),
                        str(d.get("verdict_text") or "")[:1024],
                    ),
                )
                upserted += 1
            conn.commit()
        self.send_json({"ok": True, "upserted": upserted})

    def handle_intel_perf_summary_post(self, body: dict) -> None:
        '''
        Store a compiled FlockWatch 24h performance & health summary generated
        by GooseIntel for PelicanBrief consumption, pruning rows older than 30d.
        '''
        now_ms = int(body.get("ts_ms") or int(time.time() * 1000))
        window_hours = int(body.get("window_hours") or 24)
        health_score = max(0, min(100, int(body.get("health_score") if body.get("health_score") is not None else 100)))
        health_grade = str(body.get("health_grade") or "A+")[:8]
        status = str(body.get("status") or "HEALTHY")[:32]
        summary_text = str(body.get("summary_text") or "")[:4096]
        summary_json = json.dumps(body, ensure_ascii=False)
        cutoff = now_ms - (30 * 86400 * 1000)

        with get_db() as conn:
            ensure_commander_schema(conn)
            conn.execute(
                '''
                INSERT INTO intel_perf_summaries (
                    ts_ms, window_hours, health_score, health_grade, status,
                    summary_text, summary_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ''',
                (now_ms, window_hours, health_score, health_grade, status, summary_text, summary_json),
            )
            conn.execute("DELETE FROM intel_perf_summaries WHERE ts_ms < ?", (cutoff,))
            conn.commit()
        self.send_json({"ok": True, "ts_ms": now_ms, "health_score": health_score, "health_grade": health_grade})

    def _serialize_dossier_row(self, r: sqlite3.Row) -> dict:
        '''Convert an intel_dossiers SQLite row into a clean API JSON dict.'''
        def _jload(val: str, fallback):
            try:
                return json.loads(val) if val else fallback
            except Exception:
                return fallback
        return {
            "ip": r["ip"],
            "first_seen_ms": int(r["first_seen_ms"]),
            "first_seen_local": format_ts_local(int(r["first_seen_ms"])),
            "last_enriched_ms": int(r["last_enriched_ms"]),
            "last_enriched_local": format_ts_local(int(r["last_enriched_ms"])),
            "category": r["category"],
            "severity": r["severity"],
            "risk_score": int(r["risk_score"]),
            "actionable": bool(r["actionable"]),
            "attribution_note": r["attribution_note"],
            "asn": r["asn"],
            "org": r["org"],
            "country": r["country"],
            "network_cidr": r["network_cidr"],
            "ptr_host": r["ptr_host"],
            "is_tor": bool(r["is_tor"]),
            "crowdsec_banned": bool(r["crowdsec_banned"]),
            "shodan_vuln_count": int(r["shodan_vuln_count"]),
            "shodan_open_ports": int(r["shodan_open_ports"]),
            "is_scanner_tag": bool(r["is_scanner_tag"]),
            "is_cloud_vps": bool(r["is_cloud_vps"]),
            "is_bulletproof_or_proxy": bool(r["is_bulletproof_or_proxy"]),
            "event_count_24h": int(r["event_count_24h"]),
            "max_event_sev": int(r["max_event_sev"]),
            "in_kill_chain": bool(r["in_kill_chain"]),
            "shodan_tags": _jload(r["shodan_tags_json"], []),
            "shodan_ports": _jload(r["shodan_ports_json"], []),
            "shodan_vulns": _jload(r["shodan_vulns_json"], []),
            "shodan_hostnames": _jload(r["shodan_hostnames_json"], []) if "shodan_hostnames_json" in r.keys() else [],
            "shodan_cpes": _jload(r["shodan_cpes_json"], []) if "shodan_cpes_json" in r.keys() else [],
            "blocked_count_24h": int(r["blocked_count_24h"]) if "blocked_count_24h" in r.keys() else 0,
            "allowed_count_24h": int(r["allowed_count_24h"]) if "allowed_count_24h" in r.keys() else 0,
            "reached_lan": bool(r["reached_lan"]) if "reached_lan" in r.keys() else False,
            "target_ports": _jload(r["target_ports_json"], []) if "target_ports_json" in r.keys() else [],
            "sensors_seen": _jload(r["sensors_seen_json"], []) if "sensors_seen_json" in r.keys() else [],
            "tempo": r["tempo"] if "tempo" in r.keys() else "one_shot_burst",
            "first_seen_ever_ms": int(r["first_seen_ever_ms"]) if "first_seen_ever_ms" in r.keys() and r["first_seen_ever_ms"] else int(r["first_seen_ms"]),
            "first_seen_ever_local": format_ts_local(int(r["first_seen_ever_ms"]) if "first_seen_ever_ms" in r.keys() and r["first_seen_ever_ms"] else int(r["first_seen_ms"])),
            "last_seen_ms": int(r["last_seen_ms"]) if "last_seen_ms" in r.keys() and r["last_seen_ms"] else int(r["last_enriched_ms"]),
            "last_seen_local": format_ts_local(int(r["last_seen_ms"]) if "last_seen_ms" in r.keys() and r["last_seen_ms"] else int(r["last_enriched_ms"])),
            "active_days_30d": int(r["active_days_30d"]) if "active_days_30d" in r.keys() else 0,
            "total_events_30d": int(r["total_events_30d"]) if "total_events_30d" in r.keys() else 0,
            "subnet_24_peers_24h": int(r["subnet_24_peers_24h"]) if "subnet_24_peers_24h" in r.keys() else 0,
            "asn_peers_24h": int(r["asn_peers_24h"]) if "asn_peers_24h" in r.keys() else 0,
            "blocklist_hits": _jload(r["blocklist_hits_json"], []) if "blocklist_hits_json" in r.keys() else [],
            "blocklist_count": int(r["blocklist_count"]) if "blocklist_count" in r.keys() else 0,
            "verdict_text": r["verdict_text"] if "verdict_text" in r.keys() else "",
        }

    def handle_intel_dossier_get(self, qs: dict) -> None:
        '''Return a single passive GooseIntel attacker dossier by IP (?ip=<ip>).'''
        ip = (qs.get("ip") or [""])[0].strip()[:64]
        if not ip:
            self.send_json({"error": "missing ip parameter"}, HTTPStatus.BAD_REQUEST)
            return
        with get_db() as conn:
            ensure_commander_schema(conn)
            row = conn.execute("SELECT * FROM intel_dossiers WHERE ip = ?", (ip,)).fetchone()
        if not row:
            self.send_json({"found": False, "ip": ip}, HTTPStatus.NOT_FOUND)
            return
        self.send_json({"found": True, "ip": ip, "dossier": self._serialize_dossier_row(row)})

    def handle_intel_dossiers_get(self, qs: dict) -> None:
        '''Return passive GooseIntel attacker dossiers ordered by risk score.'''
        limit = max(1, min(200, int((qs.get("limit") or ["50"])[0])))
        min_score = max(0, min(100, int((qs.get("min_score") or ["0"])[0])))
        category = (qs.get("category") or ["all"])[0].strip().lower()

        where = ["risk_score >= ?"]
        params: list = [min_score]
        if category and category != "all":
            where.append("category = ?")
            params.append(category)

        with get_db() as conn:
            try:
                rows = conn.execute(
                    f"SELECT * FROM intel_dossiers WHERE {' AND '.join(where)} ORDER BY risk_score DESC, last_enriched_ms DESC LIMIT ?",
                    (*params, limit),
                ).fetchall()
            except sqlite3.OperationalError:
                rows = []
        dossiers = [self._serialize_dossier_row(r) for r in rows]
        self.send_json({
            "commander": "GooseWatch",
            "module": "GooseIntel",
            "version": "1.0.0",
            "count": len(dossiers),
            "dossiers": dossiers,
        })

    def handle_intel_summary_get(self, qs: dict) -> None:
        '''
        Return the unified PelicanBrief-ready GooseIntel summary containing
        top passive attacker dossiers and the latest FlockWatch 24h performance
        & health summary.
        '''
        limit = max(1, min(50, int((qs.get("limit") or ["10"])[0])))
        now_ms = int(time.time() * 1000)
        with get_db() as conn:
            try:
                d_rows = conn.execute(
                    "SELECT * FROM intel_dossiers ORDER BY risk_score DESC, last_enriched_ms DESC LIMIT ?",
                    (limit,),
                ).fetchall()
                tot_row = conn.execute(
                    "SELECT COUNT(*) AS total, SUM(CASE WHEN actionable = 1 THEN 1 ELSE 0 END) AS actionable, SUM(CASE WHEN risk_score >= 70 THEN 1 ELSE 0 END) AS high_risk FROM intel_dossiers"
                ).fetchone()
                cat_rows = conn.execute(
                    "SELECT category, COUNT(*) AS cnt FROM intel_dossiers GROUP BY category"
                ).fetchall()
            except sqlite3.OperationalError:
                d_rows, tot_row, cat_rows = [], None, []

            try:
                perf_row = conn.execute(
                    "SELECT ts_ms, window_hours, health_score, health_grade, status, summary_text, summary_json FROM intel_perf_summaries ORDER BY ts_ms DESC LIMIT 1"
                ).fetchone()
            except sqlite3.OperationalError:
                perf_row = None

        perf_obj = None
        if perf_row:
            try:
                perf_detail = json.loads(perf_row["summary_json"]) if perf_row["summary_json"] else {}
            except Exception:
                perf_detail = {}
            perf_obj = {
                "ts_ms": int(perf_row["ts_ms"]),
                "ts_local": format_ts_local(int(perf_row["ts_ms"])),
                "window_hours": int(perf_row["window_hours"]),
                "health_score": int(perf_row["health_score"]),
                "health_grade": perf_row["health_grade"],
                "status": perf_row["status"],
                "summary_text": perf_row["summary_text"],
                "details": perf_detail,
            }

        self.send_json({
            "commander": "GooseWatch",
            "module": "GooseIntel",
            "version": "1.0.0",
            "generated_ms": now_ms,
            "generated_local": format_ts_local(now_ms),
            "dossier_stats": {
                "total": int(tot_row["total"] or 0) if tot_row else 0,
                "actionable": int(tot_row["actionable"] or 0) if tot_row else 0,
                "high_risk": int(tot_row["high_risk"] or 0) if tot_row else 0,
                "by_category": {r["category"]: int(r["cnt"]) for r in cat_rows},
            },
            "top_dossiers": [self._serialize_dossier_row(r) for r in d_rows],
            "performance_summary": perf_obj,
        })

    def handle_flockwatch_get(self) -> None:
        '''
        Return live FlockWatch status, Local host vitals, SQLite DB/WAL health,
        per-resource 24h performance rollups (avg/p95 runtime, RSS, failures),
        recent time-series samples (for sparklines), and bounded self-heal log.
        Consumed by both the GooseWatch UI and GooseIntel/PelicanBrief.
        '''
        conn = get_db()
        try:
            now_ms = int(time.time() * 1000)
            cutoff_24h = now_ms - (86400 * 1000)

            latest_row = conn.execute(
                "SELECT * FROM flockwatch_samples ORDER BY ts_ms DESC LIMIT 1"
            ).fetchone()

            if not latest_row:
                self.send_json({
                    "commander": "GooseWatch",
                    "module": "FlockWatch",
                    "version": "1.0.0",
                    "status": "NO_DATA",
                    "latest": None,
                    "resources": [],
                    "rollups_24h": {"samples_24h": 0, "per_resource": {}},
                    "series": [],
                    "heals": [],
                })
                return

            try:
                latest_resources = json.loads(latest_row["resources_json"] or "[]")
            except Exception:
                latest_resources = []

            score = int(latest_row["health_score"])
            hung_cnt = int(latest_row["hung_count"])
            rloop_cnt = int(latest_row["retry_loop_count"])
            if score < 70 or hung_cnt > 0 or rloop_cnt > 0:
                overall_status = "CRITICAL"
            elif score < 90 or int(latest_row["stale_count"]) > 0:
                overall_status = "DEGRADED"
            else:
                overall_status = "OK"

            latest_payload = {
                "ts_ms": int(latest_row["ts_ms"]),
                "ts_local": format_ts_local(int(latest_row["ts_ms"])),
                "health_score": score,
                "health_grade": latest_row["health_grade"],
                "local_host": {
                    "load_1m": round(float(latest_row["local_load_1m"]), 2),
                    "load_5m": round(float(latest_row["local_load_5m"]), 2),
                    "load_15m": round(float(latest_row["local_load_15m"]), 2),
                    "mem_used_mb": int(latest_row["local_mem_used_mb"]),
                    "mem_avail_mb": int(latest_row["local_mem_avail_mb"]),
                    "mem_total_mb": int(latest_row["local_mem_total_mb"]),
                    "temp_c": round(float(latest_row["local_temp_c"]), 1),
                    "disk_pct": round(float(latest_row["local_disk_pct"]), 1),
                    "disk_free_gb": round(float(latest_row["local_disk_free_gb"]), 2),
                },
                "sqlite_db": {
                    "db_size_mb": round(float(latest_row["db_size_mb"]), 2),
                    "wal_size_mb": round(float(latest_row["wal_size_mb"]), 2),
                },
                "goosewatch": {
                    "rss_mb": round(float(latest_row["gw_rss_mb"]), 2),
                    "cpu_pct": round(float(latest_row["gw_cpu_pct"]), 2),
                    "restarts_1h": int(latest_row["gw_restarts_1h"]),
                },
                "flags": {
                    "hung_count": hung_cnt,
                    "retry_loop_count": rloop_cnt,
                    "stale_count": int(latest_row["stale_count"]),
                },
            }

            rows_24h = conn.execute(
                '''
                SELECT ts_ms, health_score, local_load_1m, local_mem_avail_mb, local_temp_c,
                       db_size_mb, wal_size_mb, resources_json
                FROM flockwatch_samples
                WHERE ts_ms >= ?
                ORDER BY ts_ms ASC
                ''',
                (cutoff_24h,),
            ).fetchall()

            per_res_acc: dict[str, dict] = {}
            scores_24h = []
            loads_24h = []
            mems_24h = []
            temps_24h = []
            wals_24h = []

            for r in rows_24h:
                scores_24h.append(int(r["health_score"]))
                loads_24h.append(float(r["local_load_1m"]))
                mems_24h.append(int(r["local_mem_avail_mb"]))
                temps_24h.append(float(r["local_temp_c"]))
                wals_24h.append(float(r["wal_size_mb"]))
                try:
                    rlist = json.loads(r["resources_json"] or "[]")
                except Exception:
                    rlist = []
                for item in rlist:
                    if not isinstance(item, dict):
                        continue
                    rname = str(item.get("resource") or "")
                    if not rname:
                        continue
                    acc = per_res_acc.setdefault(rname, {
                        "runtimes": [],
                        "max_rss_kb": 0,
                        "max_failures_1h": 0,
                        "max_restarts_1h": 0,
                        "non_healthy_samples": 0,
                        "total_samples": 0,
                    })
                    acc["total_samples"] += 1
                    rt = int(item.get("runtime_ms") or 0)
                    if rt > 0:
                        acc["runtimes"].append(rt)
                    acc["max_rss_kb"] = max(acc["max_rss_kb"], int(item.get("rss_kb") or 0))
                    acc["max_failures_1h"] = max(acc["max_failures_1h"], int(item.get("failures_1h") or 0))
                    acc["max_restarts_1h"] = max(acc["max_restarts_1h"], int(item.get("restarts_1h") or 0))
                    if str(item.get("classification") or "healthy") != "healthy":
                        acc["non_healthy_samples"] += 1

            per_resource_rollup = {}
            for rname, acc in per_res_acc.items():
                rts = sorted(acc["runtimes"])
                avg_rt = round(sum(rts) / len(rts), 1) if rts else 0.0
                p95_rt = rts[int(0.95 * (len(rts) - 1))] if rts else 0
                per_resource_rollup[rname] = {
                    "avg_runtime_ms": avg_rt,
                    "p95_runtime_ms": p95_rt,
                    "max_rss_mb": round(acc["max_rss_kb"] / 1024.0, 2),
                    "max_failures_1h": acc["max_failures_1h"],
                    "max_restarts_1h": acc["max_restarts_1h"],
                    "non_healthy_samples": acc["non_healthy_samples"],
                    "total_samples": acc["total_samples"],
                }

            heals_24h_count = conn.execute(
                "SELECT COUNT(*) AS c FROM flockwatch_heals WHERE ts_ms >= ?",
                (cutoff_24h,),
            ).fetchone()["c"]

            series_rows = conn.execute(
                '''
                SELECT ts_ms, health_score, local_load_1m, local_mem_avail_mb, local_temp_c, db_size_mb, wal_size_mb
                FROM flockwatch_samples
                ORDER BY ts_ms DESC
                LIMIT 48
                '''
            ).fetchall()
            series = [
                {
                    "ts_ms": int(s["ts_ms"]),
                    "ts_local": format_ts_local(int(s["ts_ms"])),
                    "health_score": int(s["health_score"]),
                    "load_1m": round(float(s["local_load_1m"]), 2),
                    "mem_avail_mb": int(s["local_mem_avail_mb"]),
                    "temp_c": round(float(s["local_temp_c"]), 1),
                    "db_size_mb": round(float(s["db_size_mb"]), 2),
                    "wal_size_mb": round(float(s["wal_size_mb"]), 2),
                }
                for s in reversed(series_rows)
            ]

            heal_rows = conn.execute(
                "SELECT ts_ms, resource, action, outcome, detail FROM flockwatch_heals ORDER BY ts_ms DESC LIMIT 25"
            ).fetchall()
            heals = [
                {
                    "ts_ms": int(h["ts_ms"]),
                    "ts_local": format_ts_local(int(h["ts_ms"])),
                    "resource": h["resource"],
                    "action": h["action"],
                    "outcome": h["outcome"],
                    "detail": h["detail"],
                }
                for h in heal_rows
            ]

            self.send_json({
                "commander": "GooseWatch",
                "module": "FlockWatch",
                "version": "1.0.0",
                "status": overall_status,
                "latest": latest_payload,
                "resources": latest_resources,
                "rollups_24h": {
                    "samples_24h": len(rows_24h),
                    "avg_health_score": round(sum(scores_24h) / len(scores_24h), 1) if scores_24h else score,
                    "min_health_score": min(scores_24h) if scores_24h else score,
                    "max_load_1m": round(max(loads_24h), 2) if loads_24h else 0.0,
                    "min_mem_avail_mb": min(mems_24h) if mems_24h else 0,
                    "max_temp_c": round(max(temps_24h), 1) if temps_24h else 0.0,
                    "max_wal_mb": round(max(wals_24h), 2) if wals_24h else 0.0,
                    "total_heals_24h": int(heals_24h_count or 0),
                    "per_resource": per_resource_rollup,
                },
                "series": series,
                "heals": heals,
            })
        finally:
            conn.close()

    def handle_birdbrain_summary(self) -> None:
        """Return aggregate BirdBrain behavioral baseline & drift KPIs."""
        conn = get_db()
        try:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_profiles,
                    SUM(CASE WHEN baseline_frozen = 0 THEN 1 ELSE 0 END) AS learning_profiles,
                    SUM(CASE WHEN baseline_frozen = 1 THEN 1 ELSE 0 END) AS frozen_profiles,
                    SUM(CASE WHEN suppress_eligible = 1 THEN 1 ELSE 0 END) AS suppress_eligible,
                    SUM(CASE WHEN live_classification IN ('BEHAVIORAL_ANOMALY', 'SEVERE_DEVIATION') THEN 1 ELSE 0 END) AS anomalies_24h,
                    COALESCE(MAX(last_evaluated_ms), 0) AS last_evaluated_ms
                FROM birdbrain_profiles
                """
            ).fetchone()
            pending_drift = conn.execute(
                "SELECT COUNT(*) FROM birdbrain_drift_candidates WHERE status = 'pending'"
            ).fetchone()[0]
            approved_drift = conn.execute(
                "SELECT COUNT(*) FROM birdbrain_drift_candidates WHERE status = 'approved'"
            ).fetchone()[0]
            dismissed_drift = conn.execute(
                "SELECT COUNT(*) FROM birdbrain_drift_candidates WHERE status = 'dismissed'"
            ).fetchone()[0]
            self.send_json({
                "total_profiles": int(row["total_profiles"] or 0),
                "active_24h": int(row["total_profiles"] or 0),
                "learning_profiles": int(row["learning_profiles"] or 0),
                "frozen_profiles": int(row["frozen_profiles"] or 0),
                "suppress_eligible": int(row["suppress_eligible"] or 0),
                "anomalies_24h": int(row["anomalies_24h"] or 0),
                "pending_drift": int(pending_drift or 0),
                "approved_drift": int(approved_drift or 0),
                "dismissed_drift": int(dismissed_drift or 0),
                "last_evaluated_ms": int(row["last_evaluated_ms"] or 0),
                "last_evaluated_local": format_ts_local(int(row["last_evaluated_ms"] or 0)),
            })
        finally:
            conn.close()

    def handle_greenbone_snapshot(self) -> None:
        """Serve the cached read-only Greenbone weekly LAN vulnerability snapshot."""
        self.send_json(read_greenbone_snapshot())

    def handle_birdbrain_profiles(self) -> None:
        """Return all per-host BirdBrain behavioral fingerprints ordered by deviation & activity."""
        conn = get_db()
        try:
            rows = conn.execute(
                """
                SELECT * FROM birdbrain_profiles
                ORDER BY live_deviation_score DESC, live_events_24h DESC, host_ip ASC
                """
            ).fetchall()
            gb_snap = read_greenbone_snapshot()
            gb_hosts = gb_snap.get("hosts", {}) if isinstance(gb_snap, dict) and gb_snap.get("available") else {}
            profiles = []
            for r in rows:
                peers = json.loads(r["baseline_lan_peers_json"] or "[]")
                ports = json.loads(r["baseline_dst_ports_json"] or "[]")
                asns = json.loads(r["baseline_ext_asns_json"] or "[]")
                doms = json.loads(r["baseline_domains_json"] or "[]")
                reasons = json.loads(r["reason_codes_json"] or "[]")
                profiles.append({
                    "host_ip": r["host_ip"],
                    "host_name": r["host_name"],
                    "vlan_or_role": r["vlan_or_role"],
                    "days_observed": int(r["days_observed"] or 1),
                    "maturity": r["maturity"],
                    "baseline_frozen": int(r["baseline_frozen"] or 0),
                    "peer_count": len(peers),
                    "port_count": len(ports),
                    "asn_count": len(asns),
                    "domain_count": len(doms),
                    "baseline_hour_mask": int(r["baseline_hour_mask"] or 0),
                    "baseline_median_events": int(r["baseline_median_events"] or 0),
                    "live_hour_mask": int(r["live_hour_mask"] or 0),
                    "live_events_24h": int(r["live_events_24h"] or 0),
                    "live_deviation_score": int(r["live_deviation_score"] or 0),
                    "live_classification": r["live_classification"],
                    "live_severity": r["live_severity"],
                    "suppress_eligible": int(r["suppress_eligible"] or 0),
                    "greenbone": (
                        {
                            "high": int(gb_hosts[r["host_ip"]].get("high_count") or 0),
                            "medium": int(gb_hosts[r["host_ip"]].get("medium_count") or 0),
                            "max_cvss": float(gb_hosts[r["host_ip"]].get("max_cvss") or 0.0),
                            "open_ports": len(gb_hosts[r["host_ip"]].get("open_ports") or []),
                        }
                        if r["host_ip"] in gb_hosts and isinstance(gb_hosts[r["host_ip"]], dict)
                        else None
                    ),
                    "reason_codes": reasons,
                    "last_evaluated_local": format_ts_local(int(r["last_evaluated_ms"] or 0)),
                })
            self.send_json({"profiles": profiles, "count": len(profiles)})
        finally:
            conn.close()

    def handle_birdbrain_drift(self, qs: dict) -> None:
        """Return BirdBrain drift candidates filtered by status (pending|approved|dismissed|all)."""
        st = (qs.get("status", ["pending"])[0] or "pending").strip().lower()
        if st not in ("pending", "approved", "dismissed", "all"):
            st = "pending"
        conn = get_db()
        try:
            if st == "all":
                rows = conn.execute(
                    "SELECT * FROM birdbrain_drift_candidates ORDER BY last_seen_ms DESC LIMIT 200"
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM birdbrain_drift_candidates WHERE status = ? ORDER BY last_seen_ms DESC LIMIT 200",
                    (st,),
                ).fetchall()
            candidates = [
                {
                    "id": int(r["id"]),
                    "host_ip": r["host_ip"],
                    "host_name": r["host_name"],
                    "drift_type": r["drift_type"],
                    "drift_value": r["drift_value"],
                    "detail": r["detail"],
                    "hit_count": int(r["hit_count"] or 1),
                    "status": r["status"],
                    "first_seen_local": format_ts_local(int(r["first_seen_ms"] or 0)),
                    "last_seen_local": format_ts_local(int(r["last_seen_ms"] or 0)),
                }
                for r in rows
            ]
            self.send_json({"status_filter": st, "candidates": candidates, "count": len(candidates)})
        finally:
            conn.close()

    def handle_birdbrain_check(self, qs: dict) -> None:
        """Fast lookup endpoint for downstream HonkSec sensors (GooseEye/GooseBeacon/GooseChain)."""
        ip = (qs.get("ip", [""])[0] or "").strip()
        if not ip:
            self.send_json({"error": "missing ?ip=<ip> parameter"}, HTTPStatus.BAD_REQUEST)
            return
        conn = get_db()
        try:
            r = conn.execute("SELECT * FROM birdbrain_profiles WHERE host_ip = ?", (ip,)).fetchone()
            if r is None:
                self.send_json({
                    "host_ip": ip,
                    "found": False,
                    "maturity": "UNKNOWN",
                    "baseline_frozen": False,
                    "suppress_eligible": False,
                    "deviation_score": 0,
                    "classification": "UNKNOWN",
                    "days_observed": 0,
                })
                return
            self.send_json({
                "host_ip": r["host_ip"],
                "host_name": r["host_name"],
                "found": True,
                "maturity": r["maturity"],
                "baseline_frozen": bool(r["baseline_frozen"]),
                "suppress_eligible": bool(r["suppress_eligible"]),
                "deviation_score": int(r["live_deviation_score"] or 0),
                "classification": r["live_classification"],
                "days_observed": int(r["days_observed"] or 0),
            })
        finally:
            conn.close()

    def handle_birdbrain_drift_action(self, drift_id: int, action: str) -> None:
        """
        Approve or dismiss a BirdBrain drift candidate.
        Approval atomically promotes the drift value into the host's frozen
        baseline JSON/hour-mask and marks the candidate approved.
        Dismissal marks it dismissed without altering the baseline.
        """
        now_ms = int(time.time() * 1000)
        conn = get_db()
        try:
            cand = conn.execute(
                "SELECT * FROM birdbrain_drift_candidates WHERE id = ?", (drift_id,)
            ).fetchone()
            if cand is None:
                self.send_json({"error": "drift candidate not found"}, HTTPStatus.NOT_FOUND)
                return
            if action == "approve":
                prof = conn.execute(
                    "SELECT * FROM birdbrain_profiles WHERE host_ip = ?", (cand["host_ip"],)
                ).fetchone()
                if prof is not None:
                    dtype = cand["drift_type"]
                    dval = str(cand["drift_value"] or "").strip()
                    if dtype == "lan_peer":
                        arr = sorted(set(json.loads(prof["baseline_lan_peers_json"] or "[]")) | {dval})
                        conn.execute(
                            "UPDATE birdbrain_profiles SET baseline_lan_peers_json = ?, updated_ms = ? WHERE host_ip = ?",
                            (json.dumps(arr), now_ms, cand["host_ip"]),
                        )
                    elif dtype in ("dst_port", "sensitive_port"):
                        arr = sorted(set(int(x) for x in json.loads(prof["baseline_dst_ports_json"] or "[]")) | {int(dval)})
                        conn.execute(
                            "UPDATE birdbrain_profiles SET baseline_dst_ports_json = ?, updated_ms = ? WHERE host_ip = ?",
                            (json.dumps(arr), now_ms, cand["host_ip"]),
                        )
                    elif dtype == "ext_asn":
                        arr = sorted(set(json.loads(prof["baseline_ext_asns_json"] or "[]")) | {dval})
                        conn.execute(
                            "UPDATE birdbrain_profiles SET baseline_ext_asns_json = ?, updated_ms = ? WHERE host_ip = ?",
                            (json.dumps(arr), now_ms, cand["host_ip"]),
                        )
                    elif dtype == "domain":
                        arr = sorted(set(json.loads(prof["baseline_domains_json"] or "[]")) | {dval})
                        conn.execute(
                            "UPDATE birdbrain_profiles SET baseline_domains_json = ?, updated_ms = ? WHERE host_ip = ?",
                            (json.dumps(arr), now_ms, cand["host_ip"]),
                        )
                    elif dtype == "off_hours":
                        hr = int(dval.split(":")[0])
                        if 0 <= hr <= 23:
                            new_mask = (int(prof["baseline_hour_mask"] or 0) | (1 << hr)) & 0xFFFFFF
                            conn.execute(
                                "UPDATE birdbrain_profiles SET baseline_hour_mask = ?, updated_ms = ? WHERE host_ip = ?",
                                (new_mask, now_ms, cand["host_ip"]),
                            )
                    elif dtype == "volume":
                        new_med = max(int(prof["baseline_median_events"] or 1), int(prof["live_events_24h"] or 1))
                        conn.execute(
                            "UPDATE birdbrain_profiles SET baseline_median_events = ?, updated_ms = ? WHERE host_ip = ?",
                            (new_med, now_ms, cand["host_ip"]),
                        )
                conn.execute(
                    "UPDATE birdbrain_drift_candidates SET status = 'approved', resolved_ms = ? WHERE id = ?",
                    (now_ms, drift_id),
                )
            else:
                conn.execute(
                    "UPDATE birdbrain_drift_candidates SET status = 'dismissed', resolved_ms = ? WHERE id = ?",
                    (now_ms, drift_id),
                )
            conn.commit()
            self.send_json({"ok": True, "id": drift_id, "status": "approved" if action == "approve" else "dismissed"})
        finally:
            conn.close()

    def handle_birdbrain_profile_freeze(self, host_ip: str, freeze: bool) -> None:
        """Manually freeze or unfreeze a host's BirdBrain behavioral baseline."""
        now_ms = int(time.time() * 1000)
        conn = get_db()
        try:
            prof = conn.execute(
                "SELECT host_ip, days_observed FROM birdbrain_profiles WHERE host_ip = ?", (host_ip,)
            ).fetchone()
            if prof is None:
                self.send_json({"error": "host profile not found"}, HTTPStatus.NOT_FOUND)
                return
            days = int(prof["days_observed"] or 1)
            if freeze:
                conn.execute(
                    """
                    UPDATE birdbrain_profiles
                    SET baseline_frozen = 1, maturity = 'ESTABLISHED', frozen_at_ms = ?, updated_ms = ?
                    WHERE host_ip = ?
                    """,
                    (now_ms, now_ms, host_ip),
                )
            else:
                mat = "ESTABLISHED" if days >= 7 else "LEARNING"
                conn.execute(
                    """
                    UPDATE birdbrain_profiles
                    SET baseline_frozen = 0, suppress_eligible = 0, maturity = ?, updated_ms = ?
                    WHERE host_ip = ?
                    """,
                    (mat, now_ms, host_ip),
                )
            conn.commit()
            self.send_json({"ok": True, "host_ip": host_ip, "baseline_frozen": freeze})
        finally:
            conn.close()


    def _ensure_bin_on_syspath(self) -> None:
        here = Path(__file__).resolve().parent
        repo_root = here.parent.parent
        for cand in (
            here,
            repo_root / "greenbone-snapshot",
            repo_root / "gooseeggs" / "sensor",
            repo_root / "goosecage",
            repo_root / "pelicancase",
        ):
            s = str(cand)
            if cand.is_dir() and s not in sys.path:
                sys.path.insert(0, s)

    def _read_small_json_body(self, max_bytes: int = 65536) -> dict[str, Any] | None:
        """Read and parse a bounded JSON request body; sends 400/413 on error."""
        try:
            length = self.parse_content_length()
        except ValueError:
            self.send_json({"ok": False, "error": "invalid Content-Length"}, HTTPStatus.BAD_REQUEST)
            return None
        if length > max_bytes:
            self.send_json({"ok": False, "error": "payload too large"}, HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
            return None
        raw = self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else "{}"
        try:
            obj = json.loads(raw or "{}")
            if not isinstance(obj, dict):
                raise ValueError("body must be JSON object")
            return obj
        except Exception:
            self.send_json({"ok": False, "error": "invalid JSON body"}, HTTPStatus.BAD_REQUEST)
            return None

    def handle_greenbone_status_get(self) -> None:
        """GET /api/greenbone/status — read-only Greenbone online/busy readiness & active targeted scans."""
        self._ensure_bin_on_syspath()
        try:
            import greenbone_targeted
            self.send_json(greenbone_targeted.get_greenbone_status())
        except Exception as exc:
            self.log_request_error(exc, HTTPStatus.INTERNAL_SERVER_ERROR)
            self.send_json({"ok": False, "online": False, "error": "greenbone status unavailable"}, HTTPStatus.INTERNAL_SERVER_ERROR)

    def handle_greenbone_targeted_scan_post(self) -> None:
        """POST /api/greenbone/targeted-scan — admin-only, human-confirmed single-host Greenbone scan."""
        body = self._read_small_json_body()
        if body is None:
            return
        actor = f"goosewatch:{self.client_address[0]}"
        self._ensure_bin_on_syspath()
        try:
            import greenbone_targeted
            payload, code = greenbone_targeted.handle_targeted_scan_request(body, requested_by=actor)
            self.send_json(payload, HTTPStatus(code))
        except Exception as exc:
            self.log_request_error(exc, HTTPStatus.INTERNAL_SERVER_ERROR)
            self.send_json({"ok": False, "error": "internal server error"}, HTTPStatus.INTERNAL_SERVER_ERROR)

    def handle_goosecage_status_get(self) -> None:
        """GET /api/goosecage/status — admin-only quarantine audit & blocklist summary."""
        if not admin_ip_allowed(self.client_address[0]):
            self.send_json({"ok": False, "error": "forbidden"}, HTTPStatus.FORBIDDEN)
            return
        self._ensure_bin_on_syspath()
        try:
            import goosecage
            audit_db = Path(goosecage.DEFAULT_AUDIT_DB)
            history = []
            if audit_db.exists():
                conn = sqlite3.connect(f"file:{audit_db}?mode=ro", uri=True, timeout=5)
                conn.row_factory = sqlite3.Row
                try:
                    rows = conn.execute(
                        "SELECT id, ts_ms, actor, action, target, dry_run, ok, message, reason "
                        "FROM goosecage_audit ORDER BY id DESC LIMIT 25"
                    ).fetchall()
                    history = [dict(r) for r in rows]
                finally:
                    conn.close()
            # Phase 1: expose the record-only blocking trial ledger (read-only).
            # Older GooseCage builds without read_trial_ledger simply report an empty ledger.
            trial_ledger = goosecage.read_trial_ledger(limit=25) if hasattr(goosecage, "read_trial_ledger") else []
            self.send_json({
                "ok": True,
                "protected_infra_count": len(goosecage.PROTECTED_INFRA_IPS),
                "protected_mac_count": len(getattr(goosecage, "PROTECTED_INFRA_MACS", ())),
                "protected_container_count": len(goosecage.PROTECTED_CONTAINERS),
                "history": history,
                "trial_ledger": trial_ledger,
                "trial_mode": "RECORD_ONLY_NO_BLOCK",
            })
        except Exception as exc:
            self.log_request_error(exc, HTTPStatus.INTERNAL_SERVER_ERROR)
            self.send_json({"ok": False, "error": "internal server error"}, HTTPStatus.INTERNAL_SERVER_ERROR)

    def handle_goosecage_post(self, release: bool = False) -> None:
        """POST /api/goosecage/{quarantine,release} — guarded containment action."""
        body = self._read_small_json_body()
        if body is None:
            return
        confirm = bool(body.get("confirm", False))
        dry_run = bool(body.get("dry_run", False))
        target_type = str(body.get("target_type") or "").strip().lower()
        target = str(body.get("target") or "").strip()
        target_ip = str(body.get("target_ip") or "").strip()
        reason = str(body.get("reason") or "GooseWatch admin action").strip()[:200]
        duration = str(body.get("duration") or "4h").strip()
        actor = f"goosewatch:{self.client_address[0]}"

        if not confirm:
            self.send_json({"ok": False, "error": "explicit confirm: true is required"}, HTTPStatus.BAD_REQUEST)
            return
        if target_type not in ("unifi_mac", "docker_container", "crowdsec_ip") or not target:
            self.send_json({"ok": False, "error": "invalid target_type or target"}, HTTPStatus.BAD_REQUEST)
            return

        self._ensure_bin_on_syspath()
        try:
            import goosecage
            cage = goosecage.GooseCage()
            if target_type == "unifi_mac":
                res = (
                    cage.unifi_release_mac(target, confirmed=True, dry_run=dry_run, actor=actor, reason=reason)
                    if release
                    else cage.unifi_quarantine_mac(target, ip=target_ip or None, confirmed=True, dry_run=dry_run, actor=actor, reason=reason)
                )
            elif target_type == "docker_container":
                res = (
                    cage.unpause_container(target, confirmed=True, dry_run=dry_run, actor=actor, reason=reason)
                    if release
                    else cage.pause_container(target, confirmed=True, dry_run=dry_run, actor=actor, reason=reason)
                )
            else:
                res = (
                    cage.crowdsec_unban_ip(target, confirmed=True, dry_run=dry_run, actor=actor, reason=reason)
                    if release
                    else cage.crowdsec_ban_ip(target, duration=duration, confirmed=True, dry_run=dry_run, actor=actor, reason=reason)
                )
            self.send_json({
                "ok": bool(res.ok),
                "action": res.action,
                "target": res.target,
                "dry_run": bool(res.dry_run),
                "message": res.message,
            }, HTTPStatus.OK if res.ok else (HTTPStatus.FORBIDDEN if "Refused" in (res.message or "") else HTTPStatus.BAD_REQUEST))
        except Exception as exc:
            cls_name = type(exc).__name__
            if cls_name in ("SafetyBlocklistError", "ValueError"):
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.FORBIDDEN)
                return
            self.log_request_error(exc, HTTPStatus.INTERNAL_SERVER_ERROR)
            self.send_json({"ok": False, "error": "internal server error"}, HTTPStatus.INTERNAL_SERVER_ERROR)

    def handle_pelicancase_list_get(self) -> None:
        """GET /api/pelicancase/list — admin-only listing of captured triage bundles."""
        if not admin_ip_allowed(self.client_address[0]):
            self.send_json({"ok": False, "error": "forbidden"}, HTTPStatus.FORBIDDEN)
            return
        self._ensure_bin_on_syspath()
        try:
            import pelicancase
            out_dir = Path(pelicancase.DEFAULT_OUT_DIR)
            bundles = []
            if out_dir.exists():
                for p in sorted(out_dir.glob("*.json"), key=lambda x: x.stat().st_mtime, reverse=True)[:30]:
                    st = p.stat()
                    sha_file = Path(str(p) + ".sha256")
                    sha_val = ""
                    if sha_file.exists():
                        sha_val = sha_file.read_text(encoding="utf-8", errors="replace").split()[0]
                    bundles.append({
                        "filename": p.name,
                        "size_bytes": st.st_size,
                        "mtime_ms": int(st.st_mtime * 1000),
                        "sha256": sha_val,
                    })
            self.send_json({"ok": True, "bundles": bundles})
        except Exception as exc:
            self.log_request_error(exc, HTTPStatus.INTERNAL_SERVER_ERROR)
            self.send_json({"ok": False, "error": "internal server error"}, HTTPStatus.INTERNAL_SERVER_ERROR)

    def handle_pelicancase_capture_post(self) -> None:
        """POST /api/pelicancase/capture — admin-only read-only forensic triage capture."""
        body = self._read_small_json_body()
        if body is None:
            return
        target_ip = str(body.get("target_ip") or "").strip()[:64]
        target_mac = str(body.get("target_mac") or "").strip()[:32]
        container = str(body.get("container") or "").strip()[:128] or None
        alert_id = str(body.get("alert_id") or "").strip()[:128]
        self._ensure_bin_on_syspath()
        try:
            import pelicancase
            res = pelicancase.collect_triage_bundle(
                target_ip=target_ip,
                target_mac=target_mac,
                container=container or "",
                alert_id=alert_id,
            )
            bundle_path = Path(str(res.get("bundle_path", "")))
            self.send_json({
                "ok": True,
                "filename": bundle_path.name,
                "sha256": res.get("sha256", ""),
                "size_bytes": bundle_path.stat().st_size if bundle_path.exists() else 0,
            })
        except Exception as exc:
            self.log_request_error(exc, HTTPStatus.INTERNAL_SERVER_ERROR)
            self.send_json({"ok": False, "error": "internal server error"}, HTTPStatus.INTERNAL_SERVER_ERROR)

    def handle_pelicancase_download_get(self, qs: dict[str, list[str]]) -> None:
        """GET /api/pelicancase/download?file=... — strict basename-guarded bundle download."""
        if not admin_ip_allowed(self.client_address[0]):
            self.send_json({"ok": False, "error": "forbidden"}, HTTPStatus.FORBIDDEN)
            return
        fname = (qs.get("file") or [""])[0].strip()
        if not re.fullmatch(r"[A-Za-z0-9._-]+\.(json|sha256)", fname):
            self.send_json({"ok": False, "error": "invalid filename"}, HTTPStatus.BAD_REQUEST)
            return
        self._ensure_bin_on_syspath()
        try:
            import pelicancase
            base_dir = Path(pelicancase.DEFAULT_OUT_DIR).resolve()
            target = (base_dir / fname).resolve()
            if base_dir not in target.parents or not target.is_file():
                self.send_json({"ok": False, "error": "not found"}, HTTPStatus.NOT_FOUND)
                return
            data = target.read_bytes()
            ctype = "application/json; charset=utf-8" if fname.endswith(".json") else "text/plain; charset=utf-8"
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except Exception as exc:
            self.log_request_error(exc, HTTPStatus.INTERNAL_SERVER_ERROR)
            self.send_json({"ok": False, "error": "internal server error"}, HTTPStatus.INTERNAL_SERVER_ERROR)

    def handle_feeds(self) -> None:
        '''
        Return all registered HonkSec module feeds. `status` is ONLINE or STALE and depends on
        the heartbeat alone; the health_* fields also know whether the last run worked.
        "contract" is the checked descriptor in which a plugin explains its flags, or null.
        '''
        conn = get_db()
        try:
            now_ms = int(time.time() * 1000)
            live_counts = {
                r["source_tool"]: (int(r["cnt"] or 0), int(r["act_cnt"] or 0), int(r["max_ts"] or 0))
                for r in conn.execute(
                    '''
                    SELECT
                        source_tool,
                        COUNT(*) AS cnt,
                        SUM(CASE WHEN actionable = 1 AND known_noise = 0 THEN 1 ELSE 0 END) AS act_cnt,
                        COALESCE(MAX(ts_ms), 0) AS max_ts
                    FROM events
                    GROUP BY source_tool
                    '''
                ).fetchall()
            }
            rows = conn.execute("SELECT * FROM tool_feeds ORDER BY tool_id ASC").fetchall()
            feeds = []
            seen = set()
            for r in rows:
                tid = r["tool_id"]
                seen.add(tid)
                hb_ms = int(r["last_heartbeat_ms"] or 0)
                window_ms = FEED_WINDOWS_MS.get(tid, FEED_ONLINE_WINDOW_MS)
                is_online = hb_ms > 0 and (now_ms - hb_ms) <= window_ms
                cnt, act_cnt, max_ts = live_counts.get(tid, (int(r["event_count"] or 0), int(r["actionable_count"] or 0), int(r["last_event_ms"] or 0)))
                try:
                    meta = json.loads(r["metadata_json"] or "{}")
                except Exception:
                    meta = {}
                feeds.append({
                    "tool_id": tid,
                    "display_name": r["display_name"] or tid,
                    "version": r["version"] or "",
                    "description": r["description"] or "",
                    "status": "ONLINE" if is_online else "STALE",
                    "last_heartbeat_ms": hb_ms,
                    "last_heartbeat_local": format_ts_local(hb_ms),
                    "last_event_ms": max_ts,
                    "last_event_local": format_ts_local(max_ts),
                    "event_count": cnt,
                    "actionable_count": act_cnt,
                    "metadata": meta,
                    "contract": plugin_contract.clean_descriptor(meta, tid) if plugin_contract else None,
                })
            for tid, (cnt, act_cnt, max_ts) in sorted(live_counts.items()):
                if tid not in seen:
                    feeds.append({
                        "tool_id": tid,
                        "display_name": tid.title(),
                        "version": "",
                        "description": "Unregistered event source",
                        "status": "STALE",
                        "last_heartbeat_ms": 0,
                        "last_heartbeat_local": "never",
                        "last_event_ms": max_ts,
                        "last_event_local": format_ts_local(max_ts),
                        "event_count": cnt,
                        "actionable_count": act_cnt,
                        "metadata": {},
                        "contract": None,
                    })
            health = {}
            if goosewatch_plugin_health is not None:
                health = goosewatch_plugin_health.describe_feeds(
                    feeds, FEED_WINDOWS_MS, FEED_ONLINE_WINDOW_MS, now_ms, format_ts_local)
            activity = feed_activity(conn, now_ms)
            for feed in feeds:
                feed["activity_7d"] = activity.get(feed["tool_id"], [0] * TELEMETRY_BUCKETS)
            self.send_json({
                "commander": "GooseWatch",
                "toolkit": "HonkSec",
                "feeds": feeds,
                **health,
            })
        finally:
            conn.close()

    def handle_ingest(self, body: dict) -> None:
        '''
        Plugin bus ingestion endpoint (POST /api/ingest).
        Accepts a heartbeat + optional batch of events from a HonkSec plugin
        module, enriches missing device metadata from the clients table, applies
        user suppression rules, upserts into events + events_fts, and updates
        tool_feeds atomically.

        The reply's "validation" field lists problems in the payload. Only a payload that
        declares a plugin contract has bad items repaired or left out; see plugin_contract.py.
        '''
        body, review = review_plugin_payload(body)
        tool_id = str(body.get("tool_id") or "").strip().lower()
        if not TOOL_ID_RE.match(tool_id):
            self.send_json({"error": "invalid tool_id (use lowercase alphanumeric, dash, underscore)"}, HTTPStatus.BAD_REQUEST)
            return

        display_name = str(body.get("display_name") or tool_id).strip()[:80]
        version = str(body.get("version") or "").strip()[:32]
        description = str(body.get("description") or "").strip()[:240]
        metadata = body.get("metadata") if isinstance(body.get("metadata"), dict) else {}
        incoming = body.get("events") if isinstance(body.get("events"), list) else []

        now_ms = int(time.time() * 1000)
        now_sec = int(time.time())
        conn = get_db()
        try:
            rules = [dict(r) for r in conn.execute("SELECT * FROM suppression_rules").fetchall()]
            clients_by_mac = {}
            clients_by_ip = {}
            for c in conn.execute("SELECT * FROM clients").fetchall():
                cd = dict(c)
                if cd.get("mac"):
                    clients_by_mac[cd["mac"].lower()] = cd
                if cd.get("ip"):
                    clients_by_ip[cd["ip"]] = cd

            ingested = 0
            suppressed = 0
            # event_id is UNINDEXED in the events_fts FTS5 table, so the previous
            # "DELETE FROM events_fts WHERE event_id = ?" scanned the whole index
            # (cost grows with row count) while holding the write lock, which
            # could starve other writers into "database is locked". Map each
            # event_id to its FTS rowid(s) once per batch (only when the batch has
            # events), then delete by rowid. Same FTS contents: every row with that
            # event_id is removed before the replacement row is inserted.
            fts_rowids: dict[str, list[int]] = {}
            if any(isinstance(e, dict) and (e.get("id") or e.get("event_id")) for e in incoming):
                for fts_rowid, fts_eid in conn.execute("SELECT rowid, event_id FROM events_fts"):
                    fts_rowids.setdefault(fts_eid, []).append(fts_rowid)
            with conn:
                for raw_ev in incoming:
                    if not isinstance(raw_ev, dict):
                        continue
                    ev_id = str(raw_ev.get("id") or raw_ev.get("event_id") or "").strip()
                    if not ev_id:
                        continue
                    ts_ms = int(raw_ev.get("ts_ms") or now_ms)
                    kind = str(raw_ev.get("kind") or "recon").strip().lower()
                    event_key = str(raw_ev.get("event_key") or raw_ev.get("event_code") or "").strip()
                    title = str(raw_ev.get("title") or "").strip()
                    message = str(raw_ev.get("message") or "").strip()
                    src_ip = str(raw_ev.get("src_ip") or "").strip()
                    src_mac = str(raw_ev.get("src_mac") or "").strip().lower()
                    src_name = str(raw_ev.get("src_name") or "").strip()
                    src_hostname = str(raw_ev.get("src_hostname") or "").strip()
                    src_vendor = str(raw_ev.get("src_vendor") or "").strip()
                    src_vlan = int(raw_ev.get("src_vlan") or 0)
                    src_network = str(raw_ev.get("src_network") or "").strip()
                    dst_ip = str(raw_ev.get("dst_ip") or "").strip()
                    dst_port = int(raw_ev.get("dst_port") or 0)
                    dst_vlan = int(raw_ev.get("dst_vlan") or 0)
                    dst_network = str(raw_ev.get("dst_network") or "").strip()
                    proto = str(raw_ev.get("proto") or raw_ev.get("protocol") or "").strip()
                    _RISK_CODE_LABELS = {0: "INFO", 1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}
                    risk_code = max(0, min(4, int(raw_ev.get("risk_code") or 0)))
                    raw_label = str(raw_ev.get("risk_label") or raw_ev.get("severity") or "").strip().upper()
                    risk_label = raw_label if raw_label in ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL") else _RISK_CODE_LABELS.get(risk_code, "INFO")
                    if risk_code >= 2 and risk_label == "INFO":
                        risk_label = _RISK_CODE_LABELS.get(risk_code, "MEDIUM")
                    if review and ev_id in review.guessed_risk:
                        # The plugin sent no readable risk: never let the stand-in lower a stored alert.
                        old = conn.execute("SELECT risk_code FROM events WHERE event_id = ?", (ev_id,)).fetchone()
                        if old and int(old[0] or 0) > risk_code:
                            risk_code = min(4, int(old[0]))
                            risk_label = _RISK_CODE_LABELS[risk_code]
                    flags_mask = max(0, min(255, int(raw_ev.get("flags_mask") or 0)))
                    raw_flags = raw_ev.get("flags_csv")
                    if not raw_flags or str(raw_flags).strip().lower() == "none":
                        raw_flags = raw_ev.get("flags")
                    if isinstance(raw_flags, (list, tuple)):
                        flags_csv = ",".join(str(x).strip() for x in raw_flags if str(x).strip()) or "none"
                    else:
                        flags_csv = str(raw_flags or "none").strip() or "none"
                    src_device = str(raw_ev.get("src_device") or raw_ev.get("container_name") or "").strip()[:160]
                    actionable = 1 if int(raw_ev.get("actionable") or 0) else 0
                    known_noise = 1 if int(raw_ev.get("known_noise") or 0) else 0
                    noise_reason = str(raw_ev.get("noise_reason") or "").strip()
                    raw_json = raw_ev.get("raw_json")
                    if not isinstance(raw_json, str):
                        raw_json = json.dumps(raw_ev)

                    cl = clients_by_mac.get(src_mac) if src_mac else None
                    if not cl and src_ip:
                        cl = clients_by_ip.get(src_ip)
                    if cl:
                        if not src_mac:
                            src_mac = (cl.get("mac") or "").lower()
                        if not src_name:
                            src_name = cl.get("name") or cl.get("hostname") or ""
                        if not src_hostname:
                            src_hostname = cl.get("hostname") or ""
                        if not src_vendor:
                            src_vendor = cl.get("vendor") or ""
                        if not src_vlan:
                            src_vlan = int(cl.get("vlan_id") or 0)
                        if not src_network:
                            src_network = cl.get("network_name") or ""

                    if not known_noise:
                        for rule in rules:
                            if rule.get("src_mac") and rule["src_mac"].lower() != src_mac:
                                continue
                            if rule.get("src_ip") and rule["src_ip"] != src_ip:
                                continue
                            if rule.get("kind") and rule["kind"].lower() != kind:
                                continue
                            if rule.get("dst_port") is not None and int(rule["dst_port"]) != dst_port:
                                continue
                            if rule.get("policy_name") and rule["policy_name"] != event_key:
                                continue
                            known_noise = 1
                            noise_reason = suppression_reason(rule)
                            suppressed += 1
                            break

                    conn.execute(
                        '''
                        INSERT INTO events (
                            event_id, ts_ms, kind, source_api, source_tool, event_code, severity,
                            title, message, signature, policy_name,
                            src_ip, src_mac, src_name, src_hostname, src_vendor, src_vlan, src_network, src_port,
                            dst_ip, dst_mac, dst_name, dst_vlan, dst_network, dst_port,
                            protocol, direction, wan_inbound, unknown_device, port_sweep, ips_high_sev,
                            known_noise, noise_reason, crowdsec_blocked, crowdsec_reason,
                            risk_code, risk_label, flags_mask, flags_csv, actionable, raw_json, ingested_at, src_device
                        ) VALUES (
                            ?, ?, ?, ?, ?, ?, ?,
                            ?, ?, ?, ?,
                            ?, ?, ?, ?, ?, ?, ?, 0,
                            ?, '', '', ?, ?, ?,
                            ?, 'internal', 0, ?, 0, 0,
                            ?, ?, 0, '',
                            ?, ?, ?, ?, ?, ?, ?, ?
                        )
                        ON CONFLICT(event_id) DO UPDATE SET
                            ts_ms = excluded.ts_ms,
                            source_tool = excluded.source_tool,
                            title = excluded.title,
                            message = excluded.message,
                            src_name = excluded.src_name,
                            src_hostname = excluded.src_hostname,
                            src_vendor = excluded.src_vendor,
                            src_vlan = excluded.src_vlan,
                            src_network = excluded.src_network,
                            known_noise = excluded.known_noise,
                            noise_reason = excluded.noise_reason,
                            risk_code = excluded.risk_code,
                            risk_label = excluded.risk_label,
                            flags_mask = excluded.flags_mask,
                            flags_csv = excluded.flags_csv,
                            actionable = excluded.actionable,
                            raw_json = excluded.raw_json,
                            ingested_at = excluded.ingested_at,
                            src_device = excluded.src_device
                        ''',
                        (
                            ev_id, ts_ms, kind, f"ingest:{tool_id}", tool_id, event_key, risk_label,
                            title, message, event_key, event_key,
                            src_ip, src_mac, src_name, src_hostname, src_vendor, src_vlan, src_network,
                            dst_ip, dst_vlan, dst_network, dst_port,
                            proto, 1 if (flags_mask & 64) else 0,
                            known_noise, noise_reason,
                            risk_code, risk_label, flags_mask, flags_csv, actionable, raw_json, now_sec, src_device,
                        ),
                    )
                    for old_rowid in fts_rowids.pop(ev_id, []):
                        conn.execute("DELETE FROM events_fts WHERE rowid = ?", (old_rowid,))
                    fts_cur = conn.execute(
                        '''
                        INSERT INTO events_fts (
                            event_id, src_name, src_hostname, src_vendor, src_ip, src_mac,
                            dst_ip, signature, policy_name, title, message, noise_reason, flags_csv
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ''',
                        (
                            ev_id, src_name, src_hostname, src_vendor, src_ip, src_mac,
                            dst_ip, tool_id, event_key, title, message, noise_reason, flags_csv,
                        ),
                    )
                    # Track the new row so a repeated event_id later in this batch
                    # replaces it by rowid instead of leaving a duplicate.
                    if fts_cur.lastrowid is not None:
                        fts_rowids[ev_id] = [fts_cur.lastrowid]
                    ingested += 1

                st = conn.execute(
                    '''
                    SELECT
                        COUNT(*) AS cnt,
                        SUM(CASE WHEN actionable = 1 AND known_noise = 0 THEN 1 ELSE 0 END) AS act_cnt,
                        COALESCE(MAX(ts_ms), 0) AS max_ts
                    FROM events
                    WHERE source_tool = ?
                    ''',
                    (tool_id,),
                ).fetchone()
                heartbeat_ms = now_ms
                if goosewatch_plugin_health is None:
                    # Nothing here can check these two, so they are not stored.
                    metadata = {k: v for k, v in metadata.items() if k not in ("run_summary", "plugin_settings")}
                else:
                    stored = conn.execute("SELECT metadata_json FROM tool_feeds WHERE tool_id = ?", (tool_id,)).fetchone()
                    metadata, is_heartbeat = goosewatch_plugin_health.prepare_metadata(
                        metadata, stored[0] if stored else None, now_ms)
                    # A plugin that reports a failed run keeps the time of its last completed one.
                    heartbeat_ms = now_ms if is_heartbeat else 0
                conn.execute(
                    '''
                    INSERT INTO tool_feeds (
                        tool_id, display_name, version, description,
                        last_heartbeat_ms, last_event_ms, status,
                        event_count, actionable_count, metadata_json
                    ) VALUES (?, ?, ?, ?, ?, ?, 'ONLINE', ?, ?, ?)
                    ON CONFLICT(tool_id) DO UPDATE SET
                        display_name = excluded.display_name,
                        version = excluded.version,
                        description = excluded.description,
                        last_heartbeat_ms = CASE WHEN excluded.last_heartbeat_ms > 0
                            THEN excluded.last_heartbeat_ms ELSE tool_feeds.last_heartbeat_ms END,
                        last_event_ms = excluded.last_event_ms,
                        status = 'ONLINE',
                        event_count = excluded.event_count,
                        actionable_count = excluded.actionable_count,
                        metadata_json = excluded.metadata_json
                    ''',
                    (
                        tool_id, display_name, version, description,
                        heartbeat_ms, int(st[2] or 0),
                        int(st[0] or 0), int(st[1] or 0), json.dumps(metadata),
                    ),
                )

            reply = {
                "ok": True,
                "tool_id": tool_id,
                "ingested": ingested,
                "suppressed": suppressed,
                "heartbeat_ms": now_ms,
            }
            if review:
                reply["validation"] = review.as_dict()
            self.send_json(reply)
        finally:
            conn.close()

    def handle_summary(self, qs: dict[str, list[str]] | None = None) -> None:
        qs = qs or {}
        source_tool = (qs.get("source_tool") or ["all"])[0].strip().lower()
        t_where = ""
        t_params: list[object] = []
        if source_tool and source_tool != "all":
            t_where = " WHERE source_tool = ?"
            t_params = [source_tool]
        t_and = (" AND source_tool = ?" if t_where else "")

        conn = get_db()
        try:
            state = dict(conn.execute("SELECT key, value FROM sync_state").fetchall())
            # Single-pass aggregate over idx_events_summary_cover (avoids 6 full scans of events)
            agg = conn.execute(
                f"""
                SELECT
                    COUNT(*) AS total,
                    COALESCE(SUM(CASE WHEN kind = 'honeypot' THEN 1 ELSE 0 END), 0) AS hp,
                    COALESCE(SUM(CASE WHEN actionable = 1 AND known_noise = 0 THEN 1 ELSE 0 END), 0) AS act,
                    COALESCE(SUM(CASE WHEN known_noise = 1 THEN 1 ELSE 0 END), 0) AS noise,
                    COALESCE(SUM(CASE WHEN noise_reason = 'greenbone-scan' THEN 1 ELSE 0 END), 0) AS gb_sup,
                    COALESCE(SUM(CASE WHEN crowdsec_blocked = 1 THEN 1 ELSE 0 END), 0) AS cs_hits
                FROM events{t_where}
                """,
                t_params,
            ).fetchone()
            total, hp, act, noise, gb_sup, cs_hits = (
                int(agg["total"]),
                int(agg["hp"]),
                int(agg["act"]),
                int(agg["noise"]),
                int(agg["gb_sup"]),
                int(agg["cs_hits"]),
            )
            scanners = conn.execute(
                f"SELECT COUNT(DISTINCT COALESCE(NULLIF(src_mac, ''), NULLIF(src_ip, ''))) FROM events WHERE known_noise = 0{t_and}",
                t_params,
            ).fetchone()[0]
            vlans = [
                {"vlan_id": r["src_vlan"], "name": r["src_network"]}
                for r in conn.execute(
                    "SELECT src_vlan, MAX(src_network) AS src_network FROM events GROUP BY src_vlan ORDER BY src_vlan ASC"
                ).fetchall()
            ]
            by_tool = {
                r["source_tool"]: {"total": int(r["cnt"] or 0), "actionable": int(r["act_cnt"] or 0)}
                for r in conn.execute(
                    "SELECT source_tool, COUNT(*) AS cnt, SUM(CASE WHEN actionable = 1 AND known_noise = 0 THEN 1 ELSE 0 END) AS act_cnt FROM events GROUP BY source_tool"
                ).fetchall()
            }
            self.send_json({
                "total_events": total,
                "honeypot_hits": hp,
                "actionable_events": act,
                "known_noise_events": noise,
                "greenbone_suppressed": gb_sup,
                "crowdsec_blocked_hits": cs_hits,
                "unique_scanners": scanners,
                "last_sync_display": state.get("last_sync_display", ""),
                "greenbone_running": state.get("greenbone_running") == "1",
                "crowdsec_active_count": int(state.get("crowdsec_active_count") or 0),
                "honeypot_ips": state.get("honeypot_ips", "192.0.2.101, 198.51.100.101"),
                "vlans": vlans,
                "by_tool": by_tool,
            })
        finally:
            conn.close()


    def handle_attention(self, qs: dict[str, list[str]]) -> None:
        """GET /api/attention: open HIGH/CRITICAL alerts grouped by device, compared with its normal."""
        rng = (qs.get("range") or ["7d"])[0].strip().lower()
        source_tool = (qs.get("source_tool") or ["all"])[0].strip().lower()
        conn = get_db()
        try:
            self.send_json(build_attention(conn, range_to_cutoff_ms(rng), source_tool))
        finally:
            conn.close()

    def handle_telemetry(self, qs: dict[str, list[str]]) -> None:
        """GET /api/telemetry: compact numbers for the strip above the event stream."""
        conn = get_db()
        try:
            self.send_json(build_telemetry(conn, (qs.get("source_tool") or ["all"])[0].strip().lower()))
        finally:
            conn.close()

    def handle_entity_get(self, qs: dict[str, list[str]]) -> None:
        """GET /api/entity?q=<ip|mac|container|share|user> — Unified 16-plugin entity view."""
        q = (qs.get("q") or [""])[0].strip()[:160]
        if not q:
            self.send_json({"ok": False, "error": "missing query parameter q"}, HTTPStatus.BAD_REQUEST)
            return
        self._ensure_bin_on_syspath()
        q_lc = q.lower()

        asset_ctx: dict[str, object] = {"known": False, "role": "unknown", "criticality": "low", "vlan_id": 0}
        try:
            import honksec_registry
            reg = honksec_registry.load_registry()
            asset_ctx = reg.context_summary(ip=q, mac=q if ":" in q else "", hostname=q)
        except Exception:
            pass

        match_ip = str(asset_ctx.get("ip") or (q if (q.count(".") == 3 or ":" in q) else ""))
        match_mac = str(asset_ctx.get("mac") or (q_lc if q.count(":") == 5 else ""))

        conn = get_db()
        try:
            rows = conn.execute(
                """
                SELECT event_id, ts_ms, source_tool, kind, event_code, severity,
                       title, message, src_ip, src_mac, src_name, src_hostname,
                       src_vlan, src_device, dst_ip, dst_port, risk_code, risk_label,
                       flags_csv, actionable, known_noise
                FROM events
                WHERE src_ip = ? OR dst_ip = ?
                   OR (? != '' AND lower(src_mac) = ?)
                   OR lower(src_device) = ?
                   OR lower(src_name) = ?
                   OR lower(src_hostname) = ?
                ORDER BY ts_ms DESC
                LIMIT 120
                """,
                (q, q, match_mac, match_mac, q_lc, q_lc, q_lc),
            ).fetchall()

            events_list = []
            by_tool: dict[str, int] = {}
            chain_incidents = []
            for r in rows:
                d = dict(r)
                d["ts_local"] = format_ts_local(int(d.get("ts_ms") or 0))
                tool = str(d.get("source_tool") or "unifi")
                by_tool[tool] = by_tool.get(tool, 0) + 1
                events_list.append(d)
                if tool == "goosechain":
                    chain_incidents.append(d)

            bb_profile = None
            if match_ip:
                try:
                    bb = conn.execute(
                        "SELECT * FROM birdbrain_profiles WHERE host_ip = ? LIMIT 1",
                        (match_ip,),
                    ).fetchone()
                    if bb is not None:
                        bb_profile = dict(bb)
                except sqlite3.OperationalError:
                    pass

            intel_dossier = None
            if match_ip:
                try:
                    dr = conn.execute(
                        "SELECT ip, category, severity, risk_score, asn, org, country, is_tor, blocklist_count, verdict_text FROM intel_dossiers WHERE ip = ? LIMIT 1",
                        (match_ip,),
                    ).fetchone()
                    if dr is not None:
                        intel_dossier = dict(dr)
                except sqlite3.OperationalError:
                    pass
        finally:
            conn.close()

        # Passive outbound intel, HenHouse backup health, Greenbone CVEs, contextual GooseCage suggestion
        outbound_intel = None
        out_path = Path(os.environ.get("GOOSEINTEL_OUTBOUND_PATH", "/var/lib/honksec/gooseintel/outbound_intel.json"))
        if match_ip and out_path.is_file():
            try:
                odata = json.loads(out_path.read_text(encoding="utf-8"))
                outbound_intel = (odata.get("by_client_ip") or {}).get(match_ip)
            except Exception:
                pass

        henhouse_health = {"known": False, "degraded": False, "degraded_targets": []}
        hh_path = Path(os.environ.get("GOOSECHAIN_HENHOUSE_STATE", "/var/lib/honksec/henhouse/state.json"))
        if hh_path.is_file():
            try:
                hdata = json.loads(hh_path.read_text(encoding="utf-8"))
                bh = hdata.get("backup_health") or {}
                henhouse_health = {
                    "known": bool(bh),
                    "degraded": bool(bh.get("degraded", False)),
                    "degraded_targets": list(bh.get("degraded_targets") or []),
                }
            except Exception:
                pass

        gb_host = None
        gb_meta: dict[str, object] = {}
        gb_exposure: dict[str, object] = {"tier": "NONE", "score": 0, "reasons": []}
        gb_path = Path(os.environ.get("GREENBONE_SNAPSHOT_PATH", "/var/lib/honksec/greenbone/latest-vulns.json"))
        if match_ip and gb_path.is_file():
            try:
                gdata = json.loads(gb_path.read_text(encoding="utf-8"))
                gb_host = (gdata.get("hosts") or {}).get(match_ip)
                gb_meta = {
                    "scan_date": gdata.get("scan_date", ""),
                    "report_id": gdata.get("report_id", ""),
                    "task_name": gdata.get("task_name", ""),
                }
                if gb_host:
                    import greenbone_exposure
                    gb_exposure = greenbone_exposure.get_host_exposure(
                        match_ip, gb_host, asset_ctx=asset_ctx
                    )
            except Exception:
                pass

        suggested_cage = None
        try:
            import goosecage
            container_name = q[len("container:"):] if q_lc.startswith("container:") else ""
            suggested_cage = goosecage.build_contextual_suggestion(
                target_ip=match_ip,
                target_mac=match_mac,
                container=container_name,
                reason=f"Entity View review for {q}",
            )
        except Exception:
            pass

        bundles = []
        pc_dir = Path(os.environ.get("PELICANCASE_OUT_DIR", "/var/lib/honksec/pelicancase"))
        if pc_dir.is_dir():
            for fp in sorted(pc_dir.glob("pelicancase-*.json"), reverse=True):
                if q.replace(":", "_") in fp.name or (match_ip and match_ip in fp.name):
                    bundles.append({"filename": fp.name, "size_bytes": fp.stat().st_size})
                if len(bundles) >= 10:
                    break

        self.send_json({
            "ok": True,
            "query": q,
            "asset_registry": asset_ctx,
            "signals_by_tool": by_tool,
            "total_events": len(events_list),
            "goosechain_incidents": chain_incidents[:10],
            "birdbrain_profile": bb_profile,
            "intel_dossier": intel_dossier,
            "outbound_intel": outbound_intel,
            "greenbone_host": gb_host,
            "greenbone_exposure": gb_exposure,
            "greenbone_meta": gb_meta,
            "henhouse_health": henhouse_health,
            "suggested_cage_action": suggested_cage,
            "pelicancase_bundles": bundles,
            "events": events_list[:50],
        })

    def handle_events(self, qs: dict[str, list[str]]) -> None:
        limit = min(500, max(1, int((qs.get("limit") or ["60"])[0])))
        offset = max(0, int((qs.get("offset") or ["0"])[0]))
        conn = get_db()
        try:
            total, folded, rows = select_events(conn, qs, limit, offset)
            events = []
            for r in rows:
                d = dict(r)
                d["ts_local"] = format_ts_local(int(d["ts_ms"] or 0))
                d["ingested_local"] = ingested_local(d["ingested_at"])
                events.append(d)
            reply = {"total": total, "folded_count": folded, "events": events}
            if (qs.get("explain") or ["0"])[0] == "1":
                reply["explain_engine"] = explain_rows(conn, events)
            if (qs.get("trend") or ["0"])[0] == "1":
                rules = context_rules() if goosewatch_context is not None else None
                add_trends(conn, events, [goosewatch_context.event_item(ev, rules) for ev in events] if rules else [])
            self.send_json(reply)
        finally:
            conn.close()

    def handle_events_export(self, qs: dict[str, list[str]]) -> None:
        """GET /api/events/export: the first EXPORT_MAX_EVENTS matching events, sorted, as CSV or JSON."""
        fmt = (qs.get("format") or ["csv"])[0].strip().lower()
        if fmt not in ("csv", "json"):
            self.send_json({"error": "unknown export format; use csv or json"}, HTTPStatus.BAD_REQUEST)
            return
        conn = get_db()
        try:
            # Databases from before the device column existed do not have it.
            present = {row[1] for row in conn.execute("PRAGMA table_info(events)")}
            columns = ", ".join(f"e.{c}" for c in EXPORT_COLUMNS if c in present)
            total, _, rows = select_events(conn, qs, EXPORT_MAX_EVENTS, 0, columns)
        finally:
            conn.close()
        events = []
        for r in rows:
            d = dict(r)
            events.append({"event_id": d.pop("event_id"), "time_local": format_ts_local(int(d["ts_ms"] or 0)), **d})
        if fmt == "json":
            body = json.dumps({
                "total_matching": total, "exported": len(events), "limit": EXPORT_MAX_EVENTS,
                "truncated": total > len(events), "events": events,
            }, indent=1)
        else:
            body = events_to_csv(events)
        stamp = datetime.datetime.now(LOCAL_TZ).strftime("%Y%m%d-%H%M%S")
        self.send_download(body, fmt, f"goosewatch-events-{stamp}.{fmt}", {
            "X-Total-Matching": total, "X-Exported": len(events), "X-Export-Limit": EXPORT_MAX_EVENTS,
        })

    def handle_incidents(self, qs: dict[str, list[str]]) -> None:
        """GET /api/incidents: the event stream's matches grouped into bursts per source."""
        limit = min(200, max(1, int((qs.get("limit") or ["60"])[0])))
        offset = max(0, int((qs.get("offset") or ["0"])[0]))
        conn = get_db()
        try:
            self.send_json(build_incidents(conn, qs, limit, offset))
        finally:
            conn.close()

    def handle_event_detail(self, qs: dict[str, list[str]]) -> None:
        """GET /api/event?id=...: one event, its explanation, and what is known about its source."""
        conn = get_db()
        try:
            row = conn.execute("SELECT * FROM events WHERE event_id = ?", ((qs.get("id") or [""])[0],)).fetchone()
            if row is None:
                self.send_json({"error": "no such event"}, HTTPStatus.NOT_FOUND)
                return
            ev = dict(row)
            ev["ts_local"] = format_ts_local(int(ev["ts_ms"] or 0))
            engine = explain_rows(conn, [ev])
            self.send_json({
                "event": ev,
                "explain_engine": engine,
                "now_ms": int(time.time() * 1000),
                "source": source_context(conn, ev),
            })
        finally:
            conn.close()

    def handle_event_context(self, qs: dict[str, list[str]]) -> None:
        """GET /api/event/context?id=...: how one event relates to what every tool has stored."""
        if goosewatch_context is None:
            self.send_json({"error": "goosewatch_context.py is not installed next to the web server"},
                           HTTPStatus.NOT_IMPLEMENTED)
            return
        conn = get_db()
        try:
            row = conn.execute("SELECT * FROM events WHERE event_id = ?", ((qs.get("id") or [""])[0],)).fetchone()
            if row is None:
                self.send_json({"error": "no such event"}, HTTPStatus.NOT_FOUND)
                return
            self.send_json(goosewatch_context.event_context(
                conn, dict(row), context_rules(), DB_PATH, int(time.time() * 1000)))
        finally:
            conn.close()

    def handle_scanners(self, qs: dict[str, list[str]]) -> None:
        rng = (qs.get("range") or ["7d"])[0].strip().lower()
        source_tool = (qs.get("source_tool") or ["all"])[0].strip().lower()
        hide_noise = (qs.get("hide_noise") or ["1"])[0] == "1"
        cutoff = range_to_cutoff_ms(rng)

        where = ["1=1"]
        params: list[object] = []
        if cutoff > 0:
            where.append("ts_ms >= ?")
            params.append(cutoff)
        if source_tool != "all":
            where.append("source_tool = ?")
            params.append(source_tool)
        if hide_noise:
            where.append("known_noise = 0")
        wsql = " AND ".join(where)

        risk_map = {0: "INFO", 1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}
        conn = get_db()
        try:
            scanner_rows = conn.execute(
                f"""
                SELECT
                    COALESCE(NULLIF(src_mac, ''), src_ip) AS src_key,
                    MAX(src_mac) AS src_mac,
                    MAX(src_ip) AS src_ip,
                    MAX(src_name) AS src_name,
                    MAX(src_hostname) AS src_hostname,
                    MAX(src_vendor) AS src_vendor,
                    MAX(src_vlan) AS src_vlan,
                    MAX(wan_inbound) AS wan_inbound,
                    COUNT(*) AS hits,
                    COUNT(DISTINCT CASE WHEN dst_port > 0 THEN dst_port END) AS distinct_ports,
                    MAX(risk_code) AS max_risk,
                    SUM(crowdsec_blocked) AS crowdsec_hits
                FROM events
                WHERE {wsql} AND COALESCE(NULLIF(src_mac, ''), NULLIF(src_ip, '')) IS NOT NULL
                GROUP BY src_key
                ORDER BY max_risk DESC, hits DESC
                LIMIT 12
                """,
                params,
            ).fetchall()
            scanners = []
            for r in scanner_rows:
                d = dict(r)
                d["max_risk_label"] = risk_map.get(int(d["max_risk"] or 0), "INFO")
                scanners.append(d)

            port_rows = conn.execute(
                f"""
                SELECT
                    dst_port,
                    COUNT(*) AS hits,
                    COUNT(DISTINCT COALESCE(NULLIF(src_mac, ''), src_ip)) AS unique_sources
                FROM events
                WHERE {wsql} AND dst_port > 0
                GROUP BY dst_port
                ORDER BY hits DESC
                LIMIT 12
                """,
                params,
            ).fetchall()
            ports = []
            for r in port_rows:
                p = int(r["dst_port"])
                ports.append({
                    "dst_port": p,
                    "service": PORT_NAMES.get(p, ""),
                    "is_lateral": p in LATERAL_PORTS,
                    "hits": int(r["hits"]),
                    "unique_sources": int(r["unique_sources"]),
                })
            self.send_json({"scanners": scanners, "ports": ports})
        finally:
            conn.close()

    def handle_list_suppressions(self) -> None:
        conn = get_db()
        try:
            rules = [dict(r) for r in conn.execute("SELECT * FROM suppression_rules ORDER BY id DESC").fetchall()]
            self.send_json({"rules": rules})
        finally:
            conn.close()

    def handle_create_suppression(self, body: dict) -> None:
        src_mac = str(body.get("src_mac") or "").lower().strip()
        src_ip = str(body.get("src_ip") or "").strip()
        kind = str(body.get("kind") or "").lower().strip()
        raw_port = body.get("dst_port")
        dst_port = int(raw_port) if (raw_port is not None and str(raw_port).isdigit()) else None
        policy_name = str(body.get("policy_name") or "").strip()
        note = str(body.get("note") or "").strip()[:200]

        if not any([src_mac, src_ip, kind, dst_port is not None, policy_name]):
            self.send_json({"error": "at least one match field is required"}, HTTPStatus.BAD_REQUEST)
            return

        # Match existing events that are not noise yet. Events already tagged as noise
        # (greenbone-scan, another rule, a plugin's own reason) keep that tag, so
        # deleting this rule later cannot un-hide them.
        where = ["known_noise = 0"]
        params: list[object] = []
        if src_mac:
            where.append("LOWER(src_mac) = ?")
            params.append(src_mac)
        if src_ip:
            where.append("src_ip = ?")
            params.append(src_ip)
        if kind:
            where.append("LOWER(kind) = ?")
            params.append(kind)
        if dst_port is not None:
            where.append("dst_port = ?")
            params.append(dst_port)
        if policy_name:
            where.append("LOWER(policy_name) LIKE ?")
            params.append(f"%{policy_name.lower()}%")

        now_s = int(time.time())
        conn = get_db()
        try:
            # One transaction: the rule and its effect on existing events are saved together.
            with conn:
                cur = conn.execute(
                    """
                    INSERT INTO suppression_rules (created_at, src_mac, src_ip, kind, dst_port, policy_name, note)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (now_s, src_mac, src_ip, kind, dst_port, policy_name, note),
                )
                rule_id = cur.lastrowid
                reason = suppression_reason({"id": rule_id, "note": note})
                conn.execute(
                    f"UPDATE events SET known_noise = 1, noise_reason = ? WHERE {' AND '.join(where)}",
                    [reason] + params,
                )
            affected = conn.execute("SELECT * FROM events WHERE noise_reason = ?", (reason,)).fetchall()
            rescored, warning = try_reclassify(conn, affected)
            self.send_json({"id": rule_id, "rescored": rescored, "warning": warning}, HTTPStatus.CREATED)
        finally:
            conn.close()

    def handle_delete_suppression(self, rule_id: int) -> None:
        """Delete a rule and un-hide its events, except those another remaining rule still matches."""
        conn = get_db()
        try:
            with conn:
                rule = conn.execute("SELECT * FROM suppression_rules WHERE id = ?", (rule_id,)).fetchone()
                conn.execute("DELETE FROM suppression_rules WHERE id = ?", (rule_id,))
                remaining = [dict(r) for r in conn.execute("SELECT * FROM suppression_rules ORDER BY id")]

                # Match the id exactly: a bare "rule:1%" would also match rule 10, 11, ...
                where = "noise_reason = ? OR noise_reason LIKE ?"
                params: list[object] = [f"rule:{rule_id}", f"rule:{rule_id} (%"]
                if rule is not None:
                    # Older versions tagged plugin events "user-rule:<note or id>". Rules can
                    # share a note; the re-check below keeps the other rules' events hidden.
                    where += " OR noise_reason = ?"
                    params.append(f"user-rule:{rule['note'] or rule_id}")

                affected = []
                for row in conn.execute(f"SELECT * FROM events WHERE {where}", params).fetchall():
                    ev = dict(row)
                    other = next((r for r in remaining if rule_matches_event(r, ev)), None)
                    ev["known_noise"] = 1 if other else 0
                    ev["noise_reason"] = suppression_reason(other) if other else ""
                    affected.append(ev)
                conn.executemany(
                    "UPDATE events SET known_noise = ?, noise_reason = ? WHERE event_id = ?",
                    [(ev["known_noise"], ev["noise_reason"], ev["event_id"]) for ev in affected],
                )
            # Re-score so risk returns accurately for the events that are visible again.
            rescored, warning = try_reclassify(conn, [ev for ev in affected if not ev["known_noise"]])
            self.send_json({"deleted": rule_id, "rescored": rescored, "warning": warning})
        finally:
            conn.close()


def main() -> int:
    """Parse optional CLI overrides (--bind, --port, --db) and start GooseWatch."""
    global BIND_HOST, BIND_PORT, DB_PATH
    import argparse
    parser = argparse.ArgumentParser(description="GooseWatch HonkSec dashboard")
    parser.add_argument("--bind", default=BIND_HOST, help="Bind address")
    parser.add_argument("--port", type=int, default=BIND_PORT, help="Bind port")
    parser.add_argument("--db", default=DB_PATH, help="SQLite events database path")
    args, _ = parser.parse_known_args()
    BIND_HOST = args.bind
    BIND_PORT = args.port
    DB_PATH = args.db
    # Ensure Commander plugin bus schema is present before accepting traffic
    init_conn = get_db()
    try:
        ensure_commander_schema(init_conn)
    finally:
        init_conn.close()
    server = ThreadingHTTPServer((BIND_HOST, BIND_PORT), HoneypotWebHandler)
    ts = datetime.datetime.now(LOCAL_TZ).strftime("%Y-%m-%d %H:%M:%S %Z")
    print(f"[{ts}] GooseWatch listening on http://{BIND_HOST}:{BIND_PORT}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
