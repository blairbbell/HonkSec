#!/usr/bin/env python3
"""
===============================================================================
File: goosewatch_ops.py
Project: GooseWatch — Operational Dashboard & Triage Library
Purpose:
  Self-contained, standard-library-only library for:
    1. Additive SQLite schema extensions for maintenance, incidents and triage.
    2. Incident grouping with plain-English summaries and event timelines.
    3. Maintenance windows with an audit trail and automatic failover windows.
    4. Daily brief grade/score trends with per-day drivers.
    5. Marking events and incidents as noise, with audit logging and undo.
    6. Merging several device inventories into one device list.

Security:
  Every mutating function assumes the calling web server has already checked
  that the caller is an administrator and rejected cross-origin requests.
===============================================================================
"""

from __future__ import annotations

import datetime
import json
import os
import re
import sqlite3
import time
from pathlib import Path
from typing import Any, Callable
from zoneinfo import ZoneInfo

LOCAL_TZ = ZoneInfo(os.environ.get("GOOSEWATCH_TZ", "UTC"))
DEFAULT_DISCOVERY_CACHE = os.environ.get(
    "GOOSEWATCH_DISCOVERY_CACHE", "./data/discovery-devices.json"
)
DEFAULT_FAILOVER_STATE_DIR = os.environ.get(
    "GOOSEWATCH_FAILOVER_STATE_DIR", "./data/failover-active"
)

RISK_LABELS = {
    0: "INFO",
    1: "LOW",
    2: "MEDIUM",
    3: "HIGH",
    4: "CRITICAL",
}

VALID_INCIDENT_STATUSES = frozenset({"open", "acknowledged", "resolved", "noise"})
INCIDENT_GAP_MS = 30 * 60 * 1000  # 30 minutes quiet starts a new incident
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def now_ms() -> int:
    """Return current epoch time in milliseconds."""
    return int(time.time() * 1000)


def format_ts_local(ts_ms: int) -> str:
    """Format epoch milliseconds into local human-readable timestamp with TZ."""
    if not ts_ms:
        return ""
    try:
        dt = datetime.datetime.fromtimestamp(ts_ms / 1000.0, tz=LOCAL_TZ)
        return dt.strftime("%Y-%m-%d %H:%M:%S %Z")
    except Exception:
        return str(ts_ms)


def _norm_mac(mac: Any) -> str:
    """Normalize a MAC address to lowercase colon-separated form, or ''."""
    s = str(mac or "").strip().lower().replace("-", ":")
    if len(s) == 17 and s.count(":") == 5:
        return s
    return ""


def _safe_json_loads(raw: Any, default: Any) -> Any:
    """Parse JSON safely, returning default on any failure."""
    if not raw:
        return default
    if isinstance(raw, (dict, list)):
        return raw
    try:
        return json.loads(str(raw))
    except Exception:
        return default


# ============================================================================
# 1. Additive, Migration-Safe Schema Extensions
# ============================================================================


def ensure_ops_schema(conn: sqlite3.Connection) -> dict[str, Any]:
    """
    Create additive tables, columns, and indexes required by GooseWatch ops.

    Safe to call repeatedly on an existing database. Never drops or alters
    existing columns or data. Returns a summary of schema elements ensured.
    """
    added_columns: list[str] = []

    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS maintenance_windows (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            start_ms      INTEGER NOT NULL,
            end_ms        INTEGER NOT NULL,
            reason        TEXT NOT NULL DEFAULT '',
            source        TEXT NOT NULL DEFAULT 'manual',
            created_by    TEXT NOT NULL DEFAULT 'admin',
            created_at_ms INTEGER NOT NULL,
            closed_at_ms  INTEGER NOT NULL DEFAULT 0,
            active        INTEGER NOT NULL DEFAULT 1
        );
        CREATE INDEX IF NOT EXISTS idx_maint_windows_active
            ON maintenance_windows(active, start_ms, end_ms);

        CREATE TABLE IF NOT EXISTS maintenance_audit (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            window_id    INTEGER NOT NULL DEFAULT 0,
            action       TEXT NOT NULL,
            actor        TEXT NOT NULL DEFAULT 'admin',
            reason       TEXT NOT NULL DEFAULT '',
            ts_ms        INTEGER NOT NULL,
            details_json TEXT NOT NULL DEFAULT '{}'
        );
        CREATE INDEX IF NOT EXISTS idx_maint_audit_ts
            ON maintenance_audit(ts_ms DESC);

        CREATE TABLE IF NOT EXISTS incident_state (
            incident_key  TEXT PRIMARY KEY,
            status        TEXT NOT NULL DEFAULT 'open',
            note          TEXT NOT NULL DEFAULT '',
            updated_by    TEXT NOT NULL DEFAULT 'admin',
            updated_at_ms INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_incident_state_status
            ON incident_state(status, updated_at_ms DESC);

        CREATE TABLE IF NOT EXISTS triage_audit (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            ts_ms           INTEGER NOT NULL,
            actor           TEXT NOT NULL DEFAULT 'admin',
            target_type     TEXT NOT NULL,
            target_id       TEXT NOT NULL,
            action          TEXT NOT NULL,
            reason          TEXT NOT NULL DEFAULT '',
            prev_state_json TEXT NOT NULL DEFAULT '{}',
            new_state_json  TEXT NOT NULL DEFAULT '{}',
            undone          INTEGER NOT NULL DEFAULT 0,
            undone_at_ms    INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_triage_audit_ts
            ON triage_audit(ts_ms DESC);
        CREATE INDEX IF NOT EXISTS idx_triage_audit_target
            ON triage_audit(target_type, target_id);
        """
    )

    # Additive columns on events (only if events table exists in this DB).
    tables = {
        r[0]
        for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
    }
    if "events" in tables:
        ev_cols = {
            r[1] for r in conn.execute("PRAGMA table_info(events)").fetchall()
        }
        if "maintenance_tag" not in ev_cols:
            conn.execute(
                "ALTER TABLE events ADD COLUMN maintenance_tag INTEGER NOT NULL DEFAULT 0"
            )
            added_columns.append("events.maintenance_tag")
        if "maintenance_window_id" not in ev_cols:
            conn.execute(
                "ALTER TABLE events ADD COLUMN maintenance_window_id INTEGER NOT NULL DEFAULT 0"
            )
            added_columns.append("events.maintenance_window_id")
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_maint ON events(maintenance_tag, ts_ms DESC)"
        )

    conn.commit()
    return {
        "tables": [
            "maintenance_windows",
            "maintenance_audit",
            "incident_state",
            "triage_audit",
        ],
        "added_columns": added_columns,
    }


# ============================================================================
# 2. Maintenance Mode + Failover Switch Integration
# ============================================================================


def is_failover_active(state_dir: str | None = None) -> tuple[bool, dict[str, Any]]:
    """Detect failover: the configured state directory exists while failover is active."""
    path = Path(state_dir or DEFAULT_FAILOVER_STATE_DIR)
    try:
        if path.is_dir():
            info: dict[str, Any] = {"state_dir": str(path)}
            changes = path / "changes.json"
            if changes.is_file():
                try:
                    info["started_ms"] = int(changes.stat().st_mtime * 1000)
                except OSError:
                    pass
            return True, info
    except OSError:
        pass
    return False, {}


def _row_to_window(row: sqlite3.Row) -> dict[str, Any]:
    """Serialize a maintenance_windows row with local formatted timestamps."""
    d = dict(row)
    d["start_local"] = format_ts_local(int(d.get("start_ms") or 0))
    d["end_local"] = format_ts_local(int(d.get("end_ms") or 0))
    d["created_local"] = format_ts_local(int(d.get("created_at_ms") or 0))
    d["closed_local"] = (
        format_ts_local(int(d.get("closed_at_ms") or 0))
        if int(d.get("closed_at_ms") or 0) > 0
        else ""
    )
    return d


def expire_stale_windows(conn: sqlite3.Connection, current_ms: int | None = None) -> int:
    """Mark manual maintenance windows whose end_ms has passed as inactive."""
    cur = int(current_ms if current_ms is not None else now_ms())
    stale = conn.execute(
        """
        SELECT id, reason FROM maintenance_windows
        WHERE active = 1 AND source != 'failover' AND end_ms > 0 AND end_ms <= ?
        """,
        (cur,),
    ).fetchall()
    for row in stale:
        conn.execute(
            "UPDATE maintenance_windows SET active = 0, closed_at_ms = ? WHERE id = ?",
            (cur, row["id"]),
        )
        conn.execute(
            """
            INSERT INTO maintenance_audit(window_id, action, actor, reason, ts_ms, details_json)
            VALUES (?, 'expire', 'system', ?, ?, '{}')
            """,
            (row["id"], row["reason"] or "scheduled end reached", cur),
        )
    if stale:
        conn.commit()
    return len(stale)


def sync_failover_maintenance_window(
    conn: sqlite3.Connection,
    current_ms: int | None = None,
    state_dir: str | None = None,
) -> bool:
    """
    Keep an automatic maintenance window synced with the automatic failover switch.

    Returns True if failover is currently active.
    """
    cur = int(current_ms if current_ms is not None else now_ms())
    active_fo, info = is_failover_active(state_dir)
    open_fo = conn.execute(
        """
        SELECT id, start_ms, end_ms FROM maintenance_windows
        WHERE active = 1 AND source = 'failover'
        ORDER BY id DESC LIMIT 1
        """
    ).fetchone()

    if active_fo and open_fo is None:
        start = int(info.get("started_ms") or cur)
        # Default failover window ceiling: 24h ahead, auto-closed on failback.
        end = max(cur, start) + 24 * 60 * 60 * 1000
        reason = "Automatic maintenance window: failover switch active"
        cur_exec = conn.execute(
            """
            INSERT INTO maintenance_windows
                (start_ms, end_ms, reason, source, created_by, created_at_ms, closed_at_ms, active)
            VALUES (?, ?, ?, 'failover', 'failover-switch', ?, 0, 1)
            """,
            (start, end, reason, cur),
        )
        win_id = int(cur_exec.lastrowid or 0)
        conn.execute(
            """
            INSERT INTO maintenance_audit(window_id, action, actor, reason, ts_ms, details_json)
            VALUES (?, 'auto_failover_open', 'failover-switch', ?, ?, ?)
            """,
            (win_id, reason, cur, json.dumps(info)),
        )
        _retro_tag_events_for_window(conn, win_id, start, end)
        conn.commit()
    elif not active_fo and open_fo is not None:
        win_id = int(open_fo["id"])
        conn.execute(
            """
            UPDATE maintenance_windows
            SET active = 0, end_ms = ?, closed_at_ms = ?
            WHERE id = ?
            """,
            (cur, cur, win_id),
        )
        conn.execute(
            """
            INSERT INTO maintenance_audit(window_id, action, actor, reason, ts_ms, details_json)
            VALUES (?, 'auto_failover_close', 'failover-switch',
                    'automatic failover switch returned to primary host', ?, '{}')
            """,
            (win_id, cur),
        )
        conn.commit()

    return active_fo


def _retro_tag_events_for_window(
    conn: sqlite3.Connection, window_id: int, start_ms: int, end_ms: int
) -> int:
    """Tag existing events whose ts_ms falls inside [start_ms, end_ms]."""
    try:
        cur = conn.execute(
            """
            UPDATE events
            SET maintenance_tag = 1, maintenance_window_id = ?
            WHERE ts_ms >= ? AND ts_ms <= ? AND maintenance_tag = 0
            """,
            (window_id, start_ms, end_ms),
        )
        return int(cur.rowcount or 0)
    except sqlite3.OperationalError:
        return 0


def active_maintenance_window(
    conn: sqlite3.Connection, ts_ms: int | None = None
) -> dict[str, Any] | None:
    """Return the active maintenance window covering ts_ms (default now), or None."""
    t = int(ts_ms if ts_ms is not None else now_ms())
    row = conn.execute(
        """
        SELECT * FROM maintenance_windows
        WHERE active = 1 AND start_ms <= ? AND (end_ms = 0 OR end_ms >= ?)
        ORDER BY id DESC LIMIT 1
        """,
        (t, t),
    ).fetchone()
    return _row_to_window(row) if row else None


def tag_event_if_maintenance(conn: sqlite3.Connection, ts_ms: int) -> tuple[int, int]:
    """
    Check whether an incoming event timestamp falls in any maintenance window.

    Returns (maintenance_tag, maintenance_window_id). Fast indexed lookup.
    """
    try:
        row = conn.execute(
            """
            SELECT id FROM maintenance_windows
            WHERE start_ms <= ? AND (end_ms = 0 OR end_ms >= ?)
              AND (active = 1 OR (closed_at_ms > 0 AND ? <= closed_at_ms))
            ORDER BY id DESC LIMIT 1
            """,
            (ts_ms, ts_ms, ts_ms),
        ).fetchone()
        if row:
            return 1, int(row["id"])
    except sqlite3.OperationalError:
        pass
    return 0, 0


def start_maintenance_window(
    conn: sqlite3.Connection,
    reason: str,
    duration_minutes: int = 120,
    start_ms: int | None = None,
    end_ms: int | None = None,
    actor: str = "admin",
    source: str = "manual",
    current_ms: int | None = None,
) -> dict[str, Any]:
    """Open a new maintenance window, record audit entry, and tag overlapping events."""
    cur = int(current_ms if current_ms is not None else now_ms())
    clean_reason = str(reason or "").strip()[:240]
    if not clean_reason:
        raise ValueError("reason is required to start maintenance mode")

    s_ms = int(start_ms) if start_ms is not None and int(start_ms) > 0 else cur
    if end_ms is not None and int(end_ms) > s_ms:
        e_ms = int(end_ms)
    else:
        dur = max(5, min(24 * 60, int(duration_minutes or 120)))
        e_ms = s_ms + dur * 60 * 1000

    cursor = conn.execute(
        """
        INSERT INTO maintenance_windows
            (start_ms, end_ms, reason, source, created_by, created_at_ms, closed_at_ms, active)
        VALUES (?, ?, ?, ?, ?, ?, 0, 1)
        """,
        (s_ms, e_ms, clean_reason, source, str(actor or "admin")[:64], cur),
    )
    win_id = int(cursor.lastrowid or 0)
    tagged = _retro_tag_events_for_window(conn, win_id, s_ms, e_ms)
    conn.execute(
        """
        INSERT INTO maintenance_audit(window_id, action, actor, reason, ts_ms, details_json)
        VALUES (?, 'open', ?, ?, ?, ?)
        """,
        (
            win_id,
            str(actor or "admin")[:64],
            clean_reason,
            cur,
            json.dumps({"start_ms": s_ms, "end_ms": e_ms, "retro_tagged": tagged}),
        ),
    )
    conn.commit()
    row = conn.execute(
        "SELECT * FROM maintenance_windows WHERE id = ?", (win_id,)
    ).fetchone()
    return {
        "ok": True,
        "window": _row_to_window(row),
        "retro_tagged_events": tagged,
    }


def stop_maintenance_window(
    conn: sqlite3.Connection,
    window_id: int | None = None,
    reason: str = "ended manually",
    actor: str = "admin",
    current_ms: int | None = None,
) -> dict[str, Any]:
    """Close one active maintenance window (or all active windows if window_id is None)."""
    cur = int(current_ms if current_ms is not None else now_ms())
    clean_reason = str(reason or "ended manually").strip()[:240]
    if window_id is not None and int(window_id) > 0:
        rows = conn.execute(
            "SELECT id, start_ms FROM maintenance_windows WHERE id = ? AND active = 1",
            (int(window_id),),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT id, start_ms FROM maintenance_windows WHERE active = 1"
        ).fetchall()

    closed_ids: list[int] = []
    for r in rows:
        wid = int(r["id"])
        new_end = max(int(r["start_ms"]), cur)
        conn.execute(
            """
            UPDATE maintenance_windows
            SET active = 0, end_ms = ?, closed_at_ms = ?
            WHERE id = ?
            """,
            (new_end, cur, wid),
        )
        conn.execute(
            """
            INSERT INTO maintenance_audit(window_id, action, actor, reason, ts_ms, details_json)
            VALUES (?, 'close', ?, ?, ?, '{}')
            """,
            (wid, str(actor or "admin")[:64], clean_reason, cur),
        )
        closed_ids.append(wid)
    conn.commit()
    return {"ok": True, "closed_ids": closed_ids, "closed_count": len(closed_ids)}


def get_maintenance_status(
    conn: sqlite3.Connection,
    current_ms: int | None = None,
    state_dir: str | None = None,
) -> dict[str, Any]:
    """Return current maintenance mode state, failover flag, recent windows, and audit log."""
    cur = int(current_ms if current_ms is not None else now_ms())
    expire_stale_windows(conn, cur)
    failover_on = sync_failover_maintenance_window(conn, cur, state_dir=state_dir)
    active_win = active_maintenance_window(conn, cur)

    recent_rows = conn.execute(
        "SELECT * FROM maintenance_windows ORDER BY id DESC LIMIT 20"
    ).fetchall()
    audit_rows = conn.execute(
        "SELECT * FROM maintenance_audit ORDER BY id DESC LIMIT 30"
    ).fetchall()

    maint_24h = 0
    try:
        maint_24h = int(
            conn.execute(
                "SELECT COUNT(*) FROM events WHERE maintenance_tag = 1 AND ts_ms >= ?",
                (cur - 24 * 60 * 60 * 1000,),
            ).fetchone()[0]
        )
    except sqlite3.OperationalError:
        pass

    return {
        "active": active_win is not None,
        "failover_active": failover_on,
        "active_window": active_win,
        "maintenance_events_24h": maint_24h,
        "recent_windows": [_row_to_window(r) for r in recent_rows],
        "audit": [
            {
                **dict(a),
                "ts_local": format_ts_local(int(a["ts_ms"] or 0)),
            }
            for a in audit_rows
        ],
    }


# ============================================================================
# 3. Rich Incident Grouping, Plain-English Summaries & Drill-Down Timelines
# ============================================================================


def _extract_correlated_ip(row: sqlite3.Row) -> str:
    """
    For GooseChain correlated alerts, extract the primary subject IP so the
    correlation alert groups together with the underlying host's sensor events.
    """
    src_ip = str(row["src_ip"] or "").strip()
    if src_ip:
        return src_ip
    raw = _safe_json_loads(row["raw_json"], {})
    if isinstance(raw, dict):
        for k in ("host_ip", "target_ip", "src_ip", "subject_ip", "host"):
            val = str(raw.get(k) or "").strip()
            if _IPV4_RE.fullmatch(val):
                return val
    # Fall back to first IPv4 in title/message for correlation records
    text = f"{row['title'] or ''} {row['message'] or ''}"
    m = _IPV4_RE.search(text)
    return m.group(0) if m else ""


def _incident_source_key(row: sqlite3.Row) -> tuple[str, str]:
    """Determine the grouping key (column, value) for an event."""
    mac = _norm_mac(row["src_mac"])
    ip = str(row["src_ip"] or "").strip()
    # Internet sources go by IP, because a MAC seen on that side belongs to
    # network gear. This matches the grouping the dashboard uses when an
    # incident is opened, so the events listed for an incident are exactly
    # the ones it counted.
    wan = bool(row["wan_inbound"]) if "wan_inbound" in row.keys() else False
    if mac and not (wan and ip):
        return "src_mac", mac
    if ip:
        return "src_ip", ip
    if str(row["source_tool"] or "") == "goosechain":
        corr_ip = _extract_correlated_ip(row)
        if corr_ip:
            return "src_ip", corr_ip
    dev = str(row["src_device"] or "").strip()
    if dev:
        return "src_device", dev
    return "source_tool", str(row["source_tool"] or "unknown")


def _format_span(first_ms: int, last_ms: int) -> str:
    """Human-readable duration string for an incident burst."""
    sec = max(0, (last_ms - first_ms) // 1000)
    if sec < 60:
        return f"{sec}s" if sec > 0 else "instant"
    mins = sec // 60
    if mins < 60:
        return f"{mins}m"
    hrs = mins // 60
    rem = mins % 60
    return f"{hrs}h {rem}m" if rem else f"{hrs}h"


def make_incident_summary(g: dict[str, Any]) -> str:
    """Build a concise plain-English summary sentence for a grouped incident."""
    hits = int(g.get("hits") or 0)
    who = g.get("name") or g.get("src_ip") or g.get("group", "Unknown source")
    if g.get("name") and g.get("src_ip") and g["src_ip"] not in g["name"]:
        who = f"{g['name']} ({g['src_ip']})"
    tools = sorted(g.get("tools") or [])
    tool_str = ", ".join(tools[:3]) + (f" +{len(tools) - 3}" if len(tools) > 3 else "")
    span = _format_span(int(g.get("first_ms") or 0), int(g.get("last_ms") or 0))
    sev = RISK_LABELS.get(int(g.get("max_risk") or 0), "INFO")
    top_title = str(g.get("title") or "").strip()
    if len(top_title) > 90:
        top_title = top_title[:87] + "..."
    noun = "alert" if hits == 1 else "alerts"
    prefix = "[Maintenance] " if g.get("maintenance") else ""
    parts = [f"{prefix}{hits} {noun} from {who}"]
    if tool_str:
        parts.append(f"via {tool_str}")
    if span != "instant":
        parts.append(f"over {span}")
    base = " ".join(parts)
    if top_title:
        return f"{base} — highest {sev}: {top_title}"
    return f"{base} — highest {sev}"


def collect_rich_incidents(rows: Any) -> list[dict[str, Any]]:
    """
    Group newest-first event rows into rich incidents.

    Events from the same source (or GooseChain correlations pointing at the same
    host IP) within INCIDENT_GAP_MS merge into one incident with timeline preview,
    constituent event IDs, maintenance ratio, and tool correlation metadata.
    """
    groups: list[dict[str, Any]] = []
    current: dict[tuple[str, str], dict[str, Any]] = {}

    for r in rows:
        ts = int(r["ts_ms"] or 0)
        risk = int(r["risk_code"] or 0)
        key = _incident_source_key(r)
        g = current.get(key)
        if g is None or (g["first_ms"] - ts) > INCIDENT_GAP_MS:
            g = current[key] = {
                "group": "=".join(key),
                "group_col": key[0],
                "group_val": key[1],
                "first_ms": ts,
                "last_ms": ts,
                "hits": 0,
                "max_risk": -1,
                "flags": 0,
                "title": "",
                "name": "",
                "src_ip": "",
                "src_mac": "",
                "src_vlan": 0,
                "wan": False,
                "ports": set(),
                "targets": set(),
                "tools": set(),
                "maint_hits": 0,
                "noise_hits": 0,
                "event_ids": [],
                "timeline_preview": [],
            }
            groups.append(g)

        g["first_ms"] = ts
        g["hits"] += 1
        tool = str(r["source_tool"] or "unifi")
        g["tools"].add(tool)
        if risk > g["max_risk"]:
            g["max_risk"] = risk
            g["title"] = str(r["title"] or "")
        if tool == "unifi":
            g["flags"] |= int(r["flags_mask"] or 0)
        g["wan"] = g["wan"] or bool(r["wan_inbound"])
        g["name"] = (
            g["name"]
            or str(r["src_name"] or "")
            or str(r["src_hostname"] or "")
            or str(r["src_device"] or "")
        )
        g["src_ip"] = g["src_ip"] or str(r["src_ip"] or "")
        g["src_mac"] = g["src_mac"] or _norm_mac(r["src_mac"])
        g["src_vlan"] = g["src_vlan"] or int(r["src_vlan"] or 0)
        if r["dst_port"]:
            g["ports"].add(int(r["dst_port"]))
        if r["dst_ip"]:
            g["targets"].add(str(r["dst_ip"]))
        if "maintenance_tag" in r.keys() and int(r["maintenance_tag"] or 0):
            g["maint_hits"] += 1
        if int(r["known_noise"] or 0):
            g["noise_hits"] += 1
        if len(g["event_ids"]) < 250:
            g["event_ids"].append(str(r["event_id"]))
        if len(g["timeline_preview"]) < 5:
            g["timeline_preview"].append(
                {
                    "event_id": str(r["event_id"]),
                    "ts_ms": ts,
                    "ts_local": format_ts_local(ts),
                    "source_tool": tool,
                    "risk_code": risk,
                    "risk_label": RISK_LABELS.get(risk, "INFO"),
                    "title": str(r["title"] or ""),
                    "known_noise": int(r["known_noise"] or 0),
                    "maintenance_tag": int(r["maintenance_tag"] or 0)
                    if "maintenance_tag" in r.keys()
                    else 0,
                }
            )

    for g in groups:
        # Stable key based on source + start timestamp (bucketed to 1m for stability)
        bucket = (int(g["first_ms"]) // 60000) * 60000
        g["incident_key"] = f"{g['group']}@{bucket}"
        g["maintenance"] = g["hits"] > 0 and g["maint_hits"] >= (g["hits"] / 2)
        g["all_noise"] = g["hits"] > 0 and g["noise_hits"] == g["hits"]
        g["severity"] = RISK_LABELS.get(int(g["max_risk"]), "INFO")
        g["summary"] = make_incident_summary(g)

    return groups


def attach_incident_states(
    conn: sqlite3.Connection, groups: list[dict[str, Any]]
) -> None:
    """Attach persisted status & note from incident_state onto each incident dict."""
    if not groups:
        return
    keys = [g["incident_key"] for g in groups]
    states: dict[str, dict[str, Any]] = {}
    try:
        for i in range(0, len(keys), 200):
            chunk = keys[i : i + 200]
            ph = ",".join("?" for _ in chunk)
            rows = conn.execute(
                f"SELECT incident_key, status, note, updated_by, updated_at_ms FROM incident_state WHERE incident_key IN ({ph})",
                chunk,
            ).fetchall()
            for r in rows:
                states[r["incident_key"]] = dict(r)
    except sqlite3.OperationalError:
        pass

    for g in groups:
        st = states.get(g["incident_key"])
        if st:
            g["status"] = st["status"]
            g["status_note"] = st["note"]
            g["status_updated_local"] = format_ts_local(int(st["updated_at_ms"] or 0))
        else:
            g["status"] = "noise" if g.get("all_noise") else "open"
            g["status_note"] = ""
            g["status_updated_local"] = ""


def get_incident_timeline(
    conn: sqlite3.Connection,
    group_str: str,
    first_ms: int,
    last_ms: int,
    incident_key: str = "",
    limit: int = 200,
) -> dict[str, Any]:
    """Return full chronological raw-event timeline + audit history for one incident."""
    if "=" not in group_str:
        raise ValueError("invalid group parameter (expected col=val)")
    col, val = group_str.split("=", 1)
    if col not in ("src_mac", "src_ip", "src_device", "source_tool"):
        raise ValueError(f"unsupported group column: {col}")

    pad = 60 * 1000  # 1m padding around burst boundaries
    rows = conn.execute(
        f"""
        SELECT event_id, ts_ms, source_tool, kind, severity, risk_code, risk_label,
               title, message, src_ip, src_mac, src_name, src_hostname, src_device,
               dst_ip, dst_port, protocol, known_noise, noise_reason, actionable,
               COALESCE(maintenance_tag, 0) AS maintenance_tag
        FROM events
        WHERE {col} = ? AND ts_ms >= ? AND ts_ms <= ?
        ORDER BY ts_ms ASC
        LIMIT ?
        """,
        (val, max(0, int(first_ms) - pad), int(last_ms) + pad, max(1, min(500, int(limit)))),
    ).fetchall()

    events = []
    for r in rows:
        d = dict(r)
        d["ts_local"] = format_ts_local(int(d["ts_ms"] or 0))
        events.append(d)

    state_row = None
    audit_rows: list[sqlite3.Row] = []
    if incident_key:
        try:
            state_row = conn.execute(
                "SELECT * FROM incident_state WHERE incident_key = ?", (incident_key,)
            ).fetchone()
            audit_rows = conn.execute(
                """
                SELECT * FROM triage_audit
                WHERE target_type = 'incident' AND target_id = ?
                ORDER BY id DESC LIMIT 20
                """,
                (incident_key,),
            ).fetchall()
        except sqlite3.OperationalError:
            pass

    return {
        "incident_key": incident_key,
        "group": group_str,
        "count": len(events),
        "state": dict(state_row) if state_row else {"status": "open", "note": ""},
        "timeline": events,
        "audit": [
            {**dict(a), "ts_local": format_ts_local(int(a["ts_ms"] or 0))}
            for a in audit_rows
        ],
    }


def update_incident_status(
    conn: sqlite3.Connection,
    incident_key: str,
    status: str,
    reason: str = "",
    actor: str = "admin",
    event_ids: list[str] | None = None,
    current_ms: int | None = None,
) -> dict[str, Any]:
    """
    Update an incident's triage status (open/acknowledged/resolved/noise).

    When status is 'noise', constituent events (if provided) are also marked
    known_noise=1 with full previous state recorded in triage_audit for undo.
    """
    clean_status = str(status or "").strip().lower()
    if clean_status not in VALID_INCIDENT_STATUSES:
        raise ValueError(f"status must be one of {sorted(VALID_INCIDENT_STATUSES)}")
    clean_key = str(incident_key or "").strip()
    if not clean_key:
        raise ValueError("incident_key is required")

    if clean_status == "noise":
        return mark_noise(
            conn,
            target_type="incident",
            target_id=clean_key,
            reason=reason or "marked as noise from incident view",
            actor=actor,
            event_ids=event_ids or [],
            current_ms=current_ms,
        )

    cur = int(current_ms if current_ms is not None else now_ms())
    clean_reason = str(reason or "").strip()[:240]
    prev_row = conn.execute(
        "SELECT status, note FROM incident_state WHERE incident_key = ?", (clean_key,)
    ).fetchone()
    prev_state = dict(prev_row) if prev_row else {"status": "open", "note": ""}

    conn.execute(
        """
        INSERT INTO incident_state(incident_key, status, note, updated_by, updated_at_ms)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(incident_key) DO UPDATE SET
            status = excluded.status,
            note = excluded.note,
            updated_by = excluded.updated_by,
            updated_at_ms = excluded.updated_at_ms
        """,
        (clean_key, clean_status, clean_reason, str(actor or "admin")[:64], cur),
    )
    audit_cur = conn.execute(
        """
        INSERT INTO triage_audit
            (ts_ms, actor, target_type, target_id, action, reason, prev_state_json, new_state_json)
        VALUES (?, ?, 'incident', ?, 'status_change', ?, ?, ?)
        """,
        (
            cur,
            str(actor or "admin")[:64],
            clean_key,
            clean_reason,
            json.dumps(prev_state),
            json.dumps({"status": clean_status, "note": clean_reason}),
        ),
    )
    conn.commit()
    return {
        "ok": True,
        "incident_key": clean_key,
        "status": clean_status,
        "audit_id": int(audit_cur.lastrowid or 0),
    }


# ============================================================================
# 4. 30-Day PelicanBrief Grade Trend with Top Drivers
# ============================================================================


def _extract_brief_drivers(report: dict[str, Any], summary_text: str) -> list[str]:
    """Pull up to 3 plain-English score drivers from a PelicanBrief report_json."""
    drivers: list[str] = []
    if not isinstance(report, dict):
        return drivers

    verdict = report.get("verdict") if isinstance(report.get("verdict"), dict) else {}
    primary = str(verdict.get("primary_driver") or report.get("primary_driver") or "").strip()
    if primary and primary.lower() not in ("none", "clean", "all_clear"):
        drivers.append(primary)

    reasons = verdict.get("reasons") or report.get("reasons") or []
    if isinstance(reasons, list):
        for r in reasons:
            s = str(r).strip()
            if s and s not in drivers:
                drivers.append(s)
            if len(drivers) >= 3:
                break

    # Check tool breakdown or kill chains if still fewer than 3 drivers
    if len(drivers) < 3:
        chains = report.get("kill_chains") or report.get("recent_kill_chains") or []
        if isinstance(chains, list) and chains:
            drivers.append(f"{len(chains)} correlated chain(s)")

    if len(drivers) < 3:
        tools = report.get("tool_breakdown") or report.get("tools") or []
        if isinstance(tools, list):
            ranked = sorted(
                [t for t in tools if isinstance(t, dict)],
                key=lambda t: (
                    int(t.get("crit") or 0) * 10
                    + int(t.get("high") or 0) * 3
                    + int(t.get("med") or 0)
                ),
                reverse=True,
            )
            for t in ranked[:2]:
                c = int(t.get("crit") or 0)
                h = int(t.get("high") or 0)
                m = int(t.get("med") or 0)
                if c + h + m > 0:
                    name = str(t.get("tool_id") or t.get("name") or "sensor")
                    parts = []
                    if c:
                        parts.append(f"{c} crit")
                    if h:
                        parts.append(f"{h} high")
                    if m:
                        parts.append(f"{m} med")
                    label = f"{name}: {', '.join(parts)}"
                    if label not in drivers:
                        drivers.append(label)
                if len(drivers) >= 3:
                    break

    if not drivers and summary_text:
        first_line = summary_text.strip().splitlines()[0][:120]
        if first_line:
            drivers.append(first_line)

    return drivers[:3]


def build_brief_trend(conn: sqlite3.Connection, days: int = 30) -> dict[str, Any]:
    """Return a chronological N-day PelicanBrief grade/score trend with top drivers."""
    lim = max(1, min(90, int(days or 30)))
    rows = conn.execute(
        """
        SELECT brief_date, generated_ms, posture_grade, posture_status,
               threat_score, summary_text, report_json
        FROM pelican_briefs
        ORDER BY brief_date DESC
        LIMIT ?
        """,
        (lim,),
    ).fetchall()

    points = []
    for r in reversed(rows):
        rep = _safe_json_loads(r["report_json"], {})
        drivers = _extract_brief_drivers(rep, str(r["summary_text"] or ""))
        verdict = rep.get("verdict") if isinstance(rep, dict) and isinstance(rep.get("verdict"), dict) else {}
        points.append(
            {
                "brief_date": str(r["brief_date"]),
                "posture_grade": str(r["posture_grade"] or "A+"),
                "posture_status": str(r["posture_status"] or "GREEN"),
                "threat_score": int(r["threat_score"] or 0),
                "primary_driver": str(verdict.get("primary_driver") or (drivers[0] if drivers else "clean")),
                "drivers": drivers,
                "summary_text": str(r["summary_text"] or "")[:240],
            }
        )

    latest = points[-1] if points else None
    avg_score = round(sum(p["threat_score"] for p in points) / len(points), 1) if points else 0.0
    return {
        "days": lim,
        "count": len(points),
        "latest": latest,
        "avg_threat_score": avg_score,
        "points": points,
    }


# ============================================================================
# 5. One-Tap "Mark as Noise" Triage + Exact-State Undo
# ============================================================================


def mark_noise(
    conn: sqlite3.Connection,
    target_type: str,
    target_id: str,
    reason: str,
    actor: str = "admin",
    event_ids: list[str] | None = None,
    current_ms: int | None = None,
) -> dict[str, Any]:
    """
    Mark an event or incident as known_noise=1 with an audit record that can be undone.
    """
    ttype = str(target_type or "").strip().lower()
    tid = str(target_id or "").strip()
    clean_reason = str(reason or "").strip()[:240]
    if ttype not in ("event", "incident"):
        raise ValueError("target_type must be 'event' or 'incident'")
    if not tid:
        raise ValueError("target_id is required")
    if not clean_reason:
        raise ValueError("reason is required to mark as noise")

    cur = int(current_ms if current_ms is not None else now_ms())
    ids_to_mark = [tid] if ttype == "event" else [str(x).strip() for x in (event_ids or []) if str(x).strip()]

    prev_events: list[dict[str, Any]] = []
    if ids_to_mark:
        for i in range(0, len(ids_to_mark), 200):
            chunk = ids_to_mark[i : i + 200]
            ph = ",".join("?" for _ in chunk)
            rows = conn.execute(
                f"SELECT event_id, known_noise, noise_reason, actionable FROM events WHERE event_id IN ({ph})",
                chunk,
            ).fetchall()
            for r in rows:
                prev_events.append(dict(r))

    if ttype == "event" and not prev_events:
        raise LookupError(f"event not found: {tid}")

    # Update events
    for ev in prev_events:
        conn.execute(
            """
            UPDATE events
            SET known_noise = 1, noise_reason = ?, actionable = 0
            WHERE event_id = ?
            """,
            (clean_reason, ev["event_id"]),
        )

    prev_inc = None
    if ttype == "incident":
        inc_row = conn.execute(
            "SELECT status, note FROM incident_state WHERE incident_key = ?", (tid,)
        ).fetchone()
        prev_inc = dict(inc_row) if inc_row else {"status": "open", "note": ""}
        conn.execute(
            """
            INSERT INTO incident_state(incident_key, status, note, updated_by, updated_at_ms)
            VALUES (?, 'noise', ?, ?, ?)
            ON CONFLICT(incident_key) DO UPDATE SET
                status = 'noise',
                note = excluded.note,
                updated_by = excluded.updated_by,
                updated_at_ms = excluded.updated_at_ms
            """,
            (tid, clean_reason, str(actor or "admin")[:64], cur),
        )

    prev_state = {"events": prev_events, "incident": prev_inc}
    new_state = {
        "known_noise": 1,
        "noise_reason": clean_reason,
        "affected_count": len(prev_events),
        "status": "noise" if ttype == "incident" else None,
    }
    audit_cur = conn.execute(
        """
        INSERT INTO triage_audit
            (ts_ms, actor, target_type, target_id, action, reason, prev_state_json, new_state_json)
        VALUES (?, ?, ?, ?, 'mark_noise', ?, ?, ?)
        """,
        (
            cur,
            str(actor or "admin")[:64],
            ttype,
            tid,
            clean_reason,
            json.dumps(prev_state),
            json.dumps(new_state),
        ),
    )
    conn.commit()
    return {
        "ok": True,
        "audit_id": int(audit_cur.lastrowid or 0),
        "target_type": ttype,
        "target_id": tid,
        "affected_events": len(prev_events),
        "reason": clean_reason,
    }


def undo_triage(
    conn: sqlite3.Connection,
    audit_id: int,
    actor: str = "admin",
    current_ms: int | None = None,
) -> dict[str, Any]:
    """Undo a previous mark_noise or status_change audit entry, restoring exact prior state."""
    cur = int(current_ms if current_ms is not None else now_ms())
    row = conn.execute(
        "SELECT * FROM triage_audit WHERE id = ?", (int(audit_id),)
    ).fetchone()
    if row is None:
        raise LookupError(f"audit entry not found: {audit_id}")
    if int(row["undone"] or 0):
        raise ValueError("audit entry was already undone")

    prev = _safe_json_loads(row["prev_state_json"], {})
    restored_events = 0

    if row["action"] == "mark_noise":
        for ev in prev.get("events") or []:
            conn.execute(
                """
                UPDATE events
                SET known_noise = ?, noise_reason = ?, actionable = ?
                WHERE event_id = ?
                """,
                (
                    int(ev.get("known_noise") or 0),
                    str(ev.get("noise_reason") or ""),
                    int(ev.get("actionable") or 0),
                    str(ev["event_id"]),
                ),
            )
            restored_events += 1
        if row["target_type"] == "incident" and isinstance(prev.get("incident"), dict):
            pi = prev["incident"]
            conn.execute(
                """
                INSERT INTO incident_state(incident_key, status, note, updated_by, updated_at_ms)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(incident_key) DO UPDATE SET
                    status = excluded.status,
                    note = excluded.note,
                    updated_by = excluded.updated_by,
                    updated_at_ms = excluded.updated_at_ms
                """,
                (
                    row["target_id"],
                    str(pi.get("status") or "open"),
                    str(pi.get("note") or ""),
                    str(actor or "admin")[:64],
                    cur,
                ),
            )
    elif row["action"] == "status_change" and row["target_type"] == "incident":
        conn.execute(
            """
            INSERT INTO incident_state(incident_key, status, note, updated_by, updated_at_ms)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(incident_key) DO UPDATE SET
                status = excluded.status,
                note = excluded.note,
                updated_by = excluded.updated_by,
                updated_at_ms = excluded.updated_at_ms
            """,
            (
                row["target_id"],
                str(prev.get("status") or "open"),
                str(prev.get("note") or ""),
                str(actor or "admin")[:64],
                cur,
            ),
        )
    else:
        raise ValueError(f"action '{row['action']}' cannot be undone")

    conn.execute(
        "UPDATE triage_audit SET undone = 1, undone_at_ms = ? WHERE id = ?",
        (cur, int(audit_id)),
    )
    conn.execute(
        """
        INSERT INTO triage_audit
            (ts_ms, actor, target_type, target_id, action, reason, prev_state_json, new_state_json)
        VALUES (?, ?, ?, ?, 'undo_noise', ?, '{}', ?)
        """,
        (
            cur,
            str(actor or "admin")[:64],
            row["target_type"],
            row["target_id"],
            f"Undo audit #{audit_id}: {row['reason']}",
            json.dumps({"undone_audit_id": int(audit_id), "restored_events": restored_events}),
        ),
    )
    conn.commit()
    return {
        "ok": True,
        "undone_audit_id": int(audit_id),
        "target_type": row["target_type"],
        "target_id": row["target_id"],
        "restored_events": restored_events,
    }


def list_triage_audit(conn: sqlite3.Connection, limit: int = 40) -> list[dict[str, Any]]:
    """Return recent triage audit log entries with formatted timestamps."""
    rows = conn.execute(
        """
        SELECT id, ts_ms, actor, target_type, target_id, action, reason,
               new_state_json, undone, undone_at_ms
        FROM triage_audit
        ORDER BY id DESC
        LIMIT ?
        """,
        (max(1, min(200, int(limit or 40))),),
    ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["ts_local"] = format_ts_local(int(d["ts_ms"] or 0))
        d["undone_local"] = (
            format_ts_local(int(d["undone_at_ms"] or 0))
            if int(d["undone_at_ms"] or 0) > 0
            else ""
        )
        d["can_undo"] = (
            int(d["undone"] or 0) == 0
            and d["action"] in ("mark_noise", "status_change")
        )
        d["details"] = _safe_json_loads(d.pop("new_state_json", "{}"), {})
        out.append(d)
    return out


# ============================================================================
# 6. Unified Device Inventory Merge (BirdBrain + network controller clients + device discovery)
# ============================================================================


def load_discovery_cache(cache_path: str | None = None) -> dict[str, Any]:
    """Read the cached device discovery device JSON file (read-only, never raises)."""
    p = Path(cache_path or DEFAULT_DISCOVERY_CACHE)
    try:
        if p.is_file():
            data = json.loads(p.read_text(encoding="utf-8") or "{}")
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {"by_mac": {}, "by_ip": {}, "status": "unavailable"}


def build_merged_devices(
    conn: sqlite3.Connection,
    canonical_mac_fn: Callable[[str], str] | None = None,
    gb_hosts: dict[str, Any] | None = None,
    discovery_cache_path: str | None = None,
    current_ms: int | None = None,
) -> dict[str, Any]:
    """
    Merge device records across BirdBrain profiles, network controller clients table,
    device discovery cached inventory, and recent 7-day events into one unified list.
    """
    cur = int(current_ms if current_ms is not None else now_ms())
    cutoff_24h = cur - 24 * 60 * 60 * 1000
    cutoff_7d = cur - 7 * 24 * 60 * 60 * 1000
    canon = canonical_mac_fn or _norm_mac
    gb = gb_hosts if isinstance(gb_hosts, dict) else {}

    devices_by_key: dict[str, dict[str, Any]] = {}
    ip_to_key: dict[str, str] = {}

    def _get_or_create(mac: str, ip: str) -> dict[str, Any]:
        cmac = canon(_norm_mac(mac)) if mac else ""
        cip = str(ip or "").strip()
        key = f"mac:{cmac}" if cmac else (ip_to_key.get(cip) or (f"ip:{cip}" if cip else ""))
        if not key:
            key = "unknown"
        # If we previously created an ip: entry and now know its MAC, upgrade it.
        if cmac and cip and f"ip:{cip}" in devices_by_key and key not in devices_by_key:
            dev = devices_by_key.pop(f"ip:{cip}")
            dev["device_key"] = key
            dev["mac"] = cmac
            devices_by_key[key] = dev
        if key not in devices_by_key:
            devices_by_key[key] = {
                "device_key": key,
                "mac": cmac,
                "ip": cip,
                "name": "",
                "hostname": "",
                "vendor": "",
                "vlan": 0,
                "network": "",
                "is_wired": False,
                "present": None,
                "sources": [],
                "risk_score": 0,
                "risk_label": "INFO",
                "classification": "UNPROFILED",
                "maturity": "",
                "days_observed": 0,
                "baseline_frozen": False,
                "approval_status": "unprofiled",
                "pending_drift_count": 0,
                "pending_drift_ids": [],
                "alerts_24h": 0,
                "alerts_7d": 0,
                "max_risk_7d": 0,
                "last_alert_title": "",
                "last_alert_ms": 0,
                "top_peers": [],
                "baseline_peers": [],
                "vulnscan": None,
                "last_seen_ms": 0,
            }
        dev = devices_by_key[key]
        if cmac and not dev["mac"]:
            dev["mac"] = cmac
        if cip and not dev["ip"]:
            dev["ip"] = cip
        if cip:
            ip_to_key[cip] = key
        return dev

    def _add_source(dev: dict[str, Any], src: str) -> None:
        if src not in dev["sources"]:
            dev["sources"].append(src)

    # 1. network controller clients table
    try:
        for r in conn.execute("SELECT * FROM clients").fetchall():
            dev = _get_or_create(r["mac"], r["ip"])
            _add_source(dev, "unifi")
            dev["name"] = dev["name"] or str(r["name"] or "")
            dev["hostname"] = dev["hostname"] or str(r["hostname"] or "")
            dev["vendor"] = dev["vendor"] or str(r["vendor"] or "")
            dev["vlan"] = dev["vlan"] or int(r["vlan_id"] or 0)
            dev["network"] = dev["network"] or str(r["network_name"] or "")
            dev["is_wired"] = bool(r["is_wired"])
            ls = int(r["last_seen"] or 0)
            if ls > 0 and ls < 10_000_000_000:
                ls *= 1000
            dev["last_seen_ms"] = max(dev["last_seen_ms"], ls, int(r["updated_at"] or 0))
    except sqlite3.OperationalError:
        pass

    # 2. device discovery read-only cache (supports both 'rows' cache format and 'by_mac'/'by_ip' dicts)
    nx = load_discovery_cache(discovery_cache_path)
    nx_entries = list(nx.get("rows") or [])
    if not nx_entries:
        nx_entries = list((nx.get("by_mac") or {}).values())
    if not nx_entries:
        nx_entries = list((nx.get("by_ip") or {}).values())
    for e in nx_entries:
        if not isinstance(e, dict) or int(e.get("archived") or 0):
            continue
        dev = _get_or_create(e.get("mac", ""), e.get("ip", ""))
        _add_source(dev, "discovery")
        nx_name = str(e.get("name") or "").strip()
        if not dev["name"] and nx_name and nx_name.lower() != "(name not found)":
            dev["name"] = nx_name
        nx_vendor = str(e.get("vendor") or "").strip()
        if not dev["vendor"] and nx_vendor and not nx_vendor.lower().startswith("(unknown"):
            dev["vendor"] = nx_vendor
        dev["present"] = bool(e.get("present"))

    # 3. BirdBrain profiles
    try:
        for r in conn.execute("SELECT * FROM birdbrain_profiles").fetchall():
            cols = r.keys()
            mac = r["host_mac"] if "host_mac" in cols else ""
            ip = str(r["host_ip"] or "")
            dev = _get_or_create(mac, ip)
            _add_source(dev, "birdbrain")
            if r["host_name"] and (not dev["name"] or dev["name"] == ip):
                dev["name"] = str(r["host_name"])
            if not dev["network"] and r["vlan_or_role"]:
                dev["network"] = str(r["vlan_or_role"])
            dev["risk_score"] = int(r["live_deviation_score"] or 0)
            dev["classification"] = str(r["live_classification"] or "LEARNING")
            dev["risk_label"] = str(r["live_severity"] or "INFO")
            dev["maturity"] = str(r["maturity"] or "")
            dev["days_observed"] = int(r["days_observed"] or 0)
            dev["baseline_frozen"] = bool(r["baseline_frozen"])
            dev["baseline_peers"] = _safe_json_loads(r["baseline_lan_peers_json"], [])[:8]
            dev["last_seen_ms"] = max(dev["last_seen_ms"], int(r["updated_ms"] or 0))
    except sqlite3.OperationalError:
        pass

    # 4. Pending BirdBrain drift candidates
    try:
        for r in conn.execute(
            "SELECT id, host_ip FROM birdbrain_drift_candidates WHERE status = 'pending'"
        ).fetchall():
            ip = str(r["host_ip"] or "").strip()
            if ip:
                dev = _get_or_create("", ip)
                dev["pending_drift_count"] += 1
                dev["pending_drift_ids"].append(int(r["id"]))
    except sqlite3.OperationalError:
        pass

    # 5. Recent 7d alerts & top peers from events (excluding known_noise & maintenance)
    peers_map: dict[str, dict[str, int]] = {}
    try:
        ev_rows = conn.execute(
            """
            SELECT src_ip, src_mac, src_name, dst_ip, risk_code, ts_ms, title
            FROM events
            WHERE ts_ms >= ? AND known_noise = 0 AND COALESCE(maintenance_tag, 0) = 0
              AND (src_ip != '' OR src_mac != '')
            ORDER BY ts_ms DESC
            LIMIT 15000
            """,
            (cutoff_7d,),
        ).fetchall()
        for r in ev_rows:
            cmac = canon(_norm_mac(r["src_mac"])) if r["src_mac"] else ""
            cip = str(r["src_ip"] or "").strip()
            k = (f"mac:{cmac}" if cmac and f"mac:{cmac}" in devices_by_key else ip_to_key.get(cip, ""))
            if not k or k not in devices_by_key:
                continue
            dev = devices_by_key[k]
            ts = int(r["ts_ms"] or 0)
            rc = int(r["risk_code"] or 0)
            if not dev["name"] and r["src_name"]:
                dev["name"] = str(r["src_name"])
            if rc >= 2:
                dev["alerts_7d"] += 1
                if ts >= cutoff_24h:
                    dev["alerts_24h"] += 1
                if rc > dev["max_risk_7d"]:
                    dev["max_risk_7d"] = rc
                if ts > dev["last_alert_ms"]:
                    dev["last_alert_ms"] = ts
                    dev["last_alert_title"] = str(r["title"] or "")[:120]
            dst = str(r["dst_ip"] or "").strip()
            if dst and dst != dev["ip"]:
                pm = peers_map.setdefault(k, {})
                pm[dst] = pm.get(dst, 0) + 1
    except sqlite3.OperationalError:
        pass

    # Finalize approval status, peers, vulnerability scan, and sort
    devices = []
    for key, dev in devices_by_key.items():
        if key == "unknown":
            continue
        pm = peers_map.get(key, {})
        if pm:
            dev["top_peers"] = [
                {"ip": p, "count": c}
                for p, c in sorted(pm.items(), key=lambda x: -x[1])[:6]
            ]
        elif dev["baseline_peers"]:
            dev["top_peers"] = [{"ip": str(p), "count": 0} for p in dev["baseline_peers"][:6]]

        if dev["ip"] and dev["ip"] in gb and isinstance(gb[dev["ip"]], dict):
            g = gb[dev["ip"]]
            dev["vulnscan"] = {
                "high": int(g.get("high_count") or 0),
                "medium": int(g.get("medium_count") or 0),
                "max_cvss": float(g.get("max_cvss") or 0.0),
            }

        if dev["pending_drift_count"] > 0:
            dev["approval_status"] = "drift_pending"
        elif dev["baseline_frozen"]:
            dev["approval_status"] = "frozen"
        elif dev["maturity"] in ("MATURE", "ESTABLISHED") or dev["classification"] == "NORMAL":
            dev["approval_status"] = "approved"
        elif "birdbrain" in dev["sources"]:
            dev["approval_status"] = "learning"
        else:
            dev["approval_status"] = "unprofiled"

        if dev["risk_label"] == "INFO" and dev["max_risk_7d"] >= 2:
            dev["risk_label"] = RISK_LABELS.get(dev["max_risk_7d"], "INFO")

        dev["display_name"] = dev["name"] or dev["hostname"] or dev["ip"] or dev["mac"]
        dev["last_seen_local"] = format_ts_local(dev["last_seen_ms"])
        dev["last_alert_local"] = format_ts_local(dev["last_alert_ms"])
        devices.append(dev)

    devices.sort(
        key=lambda d: (
            -int(d["pending_drift_count"] > 0),
            -int(d["max_risk_7d"]),
            -int(d["risk_score"]),
            -int(d["alerts_24h"]),
            d["display_name"].lower(),
        )
    )
    return {
        "count": len(devices),
        "discovery_status": str(nx.get("status") or "ok" if nx_entries else "unavailable"),
        "pending_approvals": sum(1 for d in devices if d["pending_drift_count"] > 0),
        "high_risk_count": sum(1 for d in devices if d["max_risk_7d"] >= 3 or d["risk_score"] >= 50),
        "devices": devices,
    }


def approve_device(
    conn: sqlite3.Connection,
    host_ip: str = "",
    mac: str = "",
    actor: str = "admin",
    note: str = "",
    current_ms: int | None = None,
) -> dict[str, Any]:
    """
    Safely approve all pending BirdBrain drift candidates for a device.

    Updates birdbrain_drift_candidates status to 'approved' and merges the
    approved item into the host's BirdBrain baseline JSON columns, then logs
    an entry in triage_audit.
    """
    ip = str(host_ip or "").strip()
    cmac = _norm_mac(mac)
    if not ip and cmac:
        row = conn.execute(
            "SELECT ip FROM clients WHERE lower(mac) = ? LIMIT 1", (cmac,)
        ).fetchone()
        if row and row["ip"]:
            ip = str(row["ip"])
    if not ip:
        raise ValueError("host_ip (or known mac) is required to approve device")

    cur = int(current_ms if current_ms is not None else now_ms())
    pending = conn.execute(
        """
        SELECT id, host_ip, item_kind, item_value
        FROM birdbrain_drift_candidates
        WHERE host_ip = ? AND status = 'pending'
        """,
        (ip,),
    ).fetchall()

    col_map = {
        "lan_peer": "baseline_lan_peers_json",
        "dst_port": "baseline_dst_ports_json",
        "ext_asn": "baseline_ext_asns_json",
        "domain": "baseline_domains_json",
    }

    approved_ids: list[int] = []
    if pending:
        prof = conn.execute(
            "SELECT * FROM birdbrain_profiles WHERE host_ip = ?", (ip,)
        ).fetchone()
        for cand in pending:
            cid = int(cand["id"])
            conn.execute(
                "UPDATE birdbrain_drift_candidates SET status = 'approved', resolved_ms = ? WHERE id = ?",
                (cur, cid),
            )
            approved_ids.append(cid)
            col = col_map.get(str(cand["item_kind"] or ""))
            if prof is not None and col:
                cur_list = _safe_json_loads(prof[col], [])
                val = cand["item_value"]
                if col == "baseline_dst_ports_json":
                    try:
                        val = int(val)
                    except (TypeError, ValueError):
                        pass
                if val not in cur_list:
                    cur_list.append(val)
                    conn.execute(
                        f"UPDATE birdbrain_profiles SET {col} = ?, updated_ms = ? WHERE host_ip = ?",
                        (json.dumps(cur_list), cur, ip),
                    )
                    prof = conn.execute(
                        "SELECT * FROM birdbrain_profiles WHERE host_ip = ?", (ip,)
                    ).fetchone()

    conn.execute(
        """
        INSERT INTO triage_audit
            (ts_ms, actor, target_type, target_id, action, reason, prev_state_json, new_state_json)
        VALUES (?, ?, 'device', ?, 'approve_device', ?, '{}', ?)
        """,
        (
            cur,
            str(actor or "admin")[:64],
            ip,
            str(note or f"Approved {len(approved_ids)} BirdBrain drift item(s)")[:240],
            json.dumps({"host_ip": ip, "mac": cmac, "approved_drift_ids": approved_ids}),
        ),
    )
    conn.commit()
    return {
        "ok": True,
        "host_ip": ip,
        "approved_count": len(approved_ids),
        "approved_drift_ids": approved_ids,
    }
