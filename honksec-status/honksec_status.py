#!/usr/bin/env python3
"""
===============================================================================
File: honksec_status.py
Project: HonkSec (homelab security toolkit)

Purpose:
  Writes a small status.json that a homelab dashboard such as Homepage can
  show: overall health, active alerts by severity, when each sensor last ran,
  and how much was blocked recently. It reads the GooseWatch SQLite archive and
  runs once per call, so schedule it with cron or a container loop.

Configuration (CLI flag overrides environment variable overrides default):
  GOOSEWATCH_DB_PATH          --db            GooseWatch archive
                                              (default: /var/lib/honksec/honeypot-audit/events.db)
  HONKSEC_STATUS_OUTPUT       --output        File to write, or "-" for stdout
                                              (default: /var/lib/honksec/status/status.json)
  HONKSEC_STATUS_WINDOW_HOURS --window-hours  How far back alerts and blocks
                                              are counted (default: 24)
  HONKSEC_STATUS_IGNORE_TOOLS --ignore-tools  Comma-separated tool ids left out
                                              of the sensor list, for sensors
                                              you no longer run (default: none)
  --homepage                                  Write the flat Homepage tile view instead:
                                              health, latest PelicanBrief grade, 24h
                                              critical and high counts, stale sensors,
                                              last non-noise CRITICAL, updated time.
                                              The full document also gains a brief object with
                                              the latest grade and the last CRITICAL time.

Exit status:
  0 = status written, 1 = status written but the archive could not be read
  (health is "unknown"), 2 = bad arguments or the status file could not be written.

Security & Safety Invariants:
  - The archive is only ever opened read-only, and no network call is made.
  - The output holds only counts, timestamps, tool ids, and fixed words. Text
    from events (addresses, device names, messages, raw JSON, sensor metadata)
    is never selected from the archive, so it cannot leak into the file.
  - The file is replaced in one step, so a reader never sees half of it.
===============================================================================
"""

from __future__ import annotations

import argparse
import contextlib
import datetime
import json
import os
import re
import sqlite3
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
DEFAULT_DB = "/var/lib/honksec/honeypot-audit/events.db"
DEFAULT_OUTPUT = "/var/lib/honksec/status/status.json"
DEFAULT_WINDOW_HOURS = 24
MAX_WINDOW_HOURS = 24 * 90
HOUR_MS = 3600 * 1000
MINUTE_MS = 60 * 1000
READ_ATTEMPTS = 3

# How long after its last run a sensor still counts as online. These match the
# GooseWatch dashboard (handle_feeds in goosewatch-web.py); a unit test compares them.
DEFAULT_FRESH_MS = 15 * MINUTE_MS


def _load_future_skew_ms() -> int:
    """
    Return honksec_common.clock_skew.FUTURE_SKEW_MS, the shared limit for how far
    a timestamp may be in the future and still be trusted (the same 60 seconds
    GooseWatch's Rattle core allows). Falls back to 60000 when the shared package
    is not installed next to this script, so the check still applies.
    """
    here = os.path.dirname(os.path.abspath(__file__))
    for root in (here, os.path.dirname(here), os.path.dirname(os.path.dirname(here))):
        if os.path.isdir(os.path.join(root, "honksec_common")) and root not in sys.path:
            sys.path.append(root)
    try:
        from honksec_common.clock_skew import FUTURE_SKEW_MS
        return int(FUTURE_SKEW_MS)
    except Exception:
        return 60_000


FUTURE_SKEW_MS = _load_future_skew_ms()
FRESH_MS = {
    "pelicanbrief": 26 * HOUR_MS,
    "birdbrain": 45 * MINUTE_MS,
    "gooseeggs": 20 * MINUTE_MS,
    "henhouse": 20 * MINUTE_MS,
    "gooseverify": 20 * MINUTE_MS,
    "goosesupply": 20 * MINUTE_MS,
    "gooseedge": 20 * MINUTE_MS,
}
TOOL_ID_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,47}")  # same rule as POST /api/ingest


# ---------------------------------------------------------------------------
# Reading the archive
# ---------------------------------------------------------------------------
def _connect(db: Path, options: str) -> sqlite3.Connection:
    """Open the archive read-only and start one consistent snapshot."""
    conn = sqlite3.connect(f"file:{urllib.parse.quote(str(db))}?{options}", uri=True, timeout=15)
    try:
        conn.execute("BEGIN")
        conn.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
    except sqlite3.Error:
        conn.close()
        raise
    return conn


def _fingerprint(db: Path) -> tuple[int, int, int]:
    """Identify the current contents of the main database file."""
    st = db.stat()
    return st.st_ino, st.st_size, st.st_mtime_ns


def read_archive(db: Path, now_ms: int, window_hours: int, ignore: set[str]) -> dict[str, Any]:
    """
    Return the counts for the status file.

    SQLite cannot open a write-ahead-log archive from a read-only mount while no
    other program has it open, because it may not create its helper files there.
    All data is then in the main file, so it is read with immutable=1, and read
    again if the file changed meanwhile.
    """
    db = db.absolute()
    for _ in range(READ_ATTEMPTS):
        before = _fingerprint(db)
        try:
            conn = _connect(db, "mode=ro")
            immutable = False
        except sqlite3.OperationalError:
            wal = Path(f"{db}-wal")
            if wal.exists() and wal.stat().st_size:
                raise  # recent data is in the log, so the main file alone would be out of date
            conn = _connect(db, "mode=ro&immutable=1")
            immutable = True
        with contextlib.closing(conn):
            counts = collect(conn, now_ms, window_hours, ignore)
            counts["brief"] = read_brief_and_critical(conn)
        if not immutable or _fingerprint(db) == before:
            return counts
    raise sqlite3.OperationalError("the archive kept changing while it was read")


def _tables(conn: sqlite3.Connection) -> set[str]:
    """Names of the tables in the archive."""
    return {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}


def collect(conn: sqlite3.Connection, now_ms: int, window_hours: int, ignore: set[str]) -> dict[str, Any]:
    """Count alerts, sensor runs, and blocks. Only numbers and tool ids are selected."""
    tables = _tables(conn)
    cutoff = now_ms - window_hours * HOUR_MS
    return {
        "alerts": count_alerts(conn, cutoff),
        "sensors": read_sensors(conn, now_ms, ignore) if "tool_feeds" in tables else summarize_sensors({}),
        "blocks": count_blocks(conn, cutoff, "sync_state" in tables),
    }


def count_alerts(conn: sqlite3.Connection, cutoff_ms: int) -> dict[str, int]:
    """
    Count active alerts by severity, leaving out known noise and suppressed events.
    HIGH and CRITICAL must also be actionable, as in the dashboard's Needs Attention panel.
    """
    row = conn.execute(
        """
        SELECT COALESCE(SUM(risk_code >= 4 AND actionable = 1), 0),
               COALESCE(SUM(risk_code = 3 AND actionable = 1), 0),
               COALESCE(SUM(risk_code = 2), 0),
               COALESCE(SUM(risk_code = 1), 0)
        FROM events WHERE ts_ms >= ? AND known_noise = 0
        """,
        (cutoff_ms,),
    ).fetchone()
    return dict(zip(("critical", "high", "medium", "low"), map(int, row)))


def count_blocks(conn: sqlite3.Connection, cutoff_ms: int, has_sync_state: bool) -> dict[str, int | None]:
    """
    Count what the gateway blocked. Blocked traffic is counted even when it is
    known noise, because being blocked is often why it is noise.
    """
    row = conn.execute(
        """
        SELECT COALESCE(SUM(kind IN ('firewall', 'flow')), 0),
               COALESCE(SUM(event_code IN ('THREAT_BLOCKED', 'IPS_FLOW_BLOCKED')), 0),
               COALESCE(SUM(event_code = 'HONEYPOT_FLOW_HIT'), 0),
               COALESCE(SUM(crowdsec_blocked = 1), 0)
        FROM events WHERE ts_ms >= ? AND source_api IN ('system-log', 'traffic-flows')
        """,
        (cutoff_ms,),
    ).fetchone()
    firewall, ips, honeypot, crowdsec = map(int, row)
    decisions = None
    if has_sync_state:
        found = conn.execute("SELECT value FROM sync_state WHERE key = 'crowdsec_active_count'").fetchone()
        if found and str(found[0]).isdecimal():
            decisions = int(found[0])
    return {
        "total": firewall + ips + honeypot,
        "firewall": firewall,
        "ips": ips,
        "honeypot": honeypot,
        "from_crowdsec_banned": crowdsec,
        "crowdsec_active_decisions": decisions,
    }


def read_sensors(conn: sqlite3.Connection, now_ms: int, ignore: set[str]) -> dict[str, Any]:
    """List each registered sensor with its last run and whether that run is recent."""
    tools = {}
    for tool_id, heartbeat in conn.execute("SELECT tool_id, last_heartbeat_ms FROM tool_feeds ORDER BY tool_id"):
        if tool_id in ignore or not TOOL_ID_RE.fullmatch(str(tool_id)):
            continue
        last_run = iso_utc(heartbeat)
        online = last_run is not None and now_ms - heartbeat <= FRESH_MS.get(tool_id, DEFAULT_FRESH_MS)
        # A heartbeat more than FUTURE_SKEW_MS ahead of now cannot be trusted:
        # its age is unknown, so the sensor is not reported online. Up to that
        # much clock skew is allowed, as in GooseWatch's Rattle plugin health.
        if online and heartbeat - now_ms > FUTURE_SKEW_MS:
            online = False
        tools[tool_id] = {"status": "online" if online else "stale", "last_run": last_run}
    return summarize_sensors(tools)


def summarize_sensors(tools: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Add the totals to a sensor list."""
    online = sum(1 for t in tools.values() if t["status"] == "online")
    return {"total": len(tools), "online": online, "stale": len(tools) - online, "tools": tools}


# ---------------------------------------------------------------------------
# Building the status
# ---------------------------------------------------------------------------
def iso_utc(ts_ms: Any) -> str | None:
    """Format epoch milliseconds as UTC, or None when the value is missing or unusable."""
    if not isinstance(ts_ms, int) or ts_ms <= 0:
        return None
    try:
        when = datetime.datetime.fromtimestamp(ts_ms // 1000, tz=datetime.timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def read_brief_and_critical(conn: sqlite3.Connection) -> dict[str, Any]:
    """
    Latest PelicanBrief grade and the time of the last CRITICAL event that is not known noise.
    Only the grade, status and timestamps are selected; brief text is never read.
    """
    out: dict[str, Any] = {"grade": None, "posture": None, "brief_date": None, "last_critical": None}
    tables = _tables(conn)
    if "pelican_briefs" in tables:
        row = conn.execute(
            "SELECT brief_date, posture_grade, posture_status FROM pelican_briefs ORDER BY brief_date DESC LIMIT 1"
        ).fetchone()
        if row:
            grade = str(row[1] or "")
            out["brief_date"] = str(row[0] or "") or None
            out["grade"] = grade if re.fullmatch(r"[A-F][+-]?", grade) else None
            posture = str(row[2] or "").upper()
            out["posture"] = posture if posture in ("GREEN", "YELLOW", "ORANGE", "RED") else None
    row = conn.execute(
        "SELECT MAX(ts_ms) FROM events WHERE risk_code >= 4 AND known_noise = 0"
    ).fetchone()
    if row and row[0]:
        out["last_critical"] = iso_utc(int(row[0]))
    return out


def local_time(iso: str | None) -> str:
    """Show a UTC ISO time in local time for the dashboard, or 'none'."""
    if not iso:
        return "none"
    try:
        when = datetime.datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return "unknown"
    return when.astimezone().strftime("%a %H:%M")


def homepage_view(status: dict[str, Any]) -> dict[str, Any]:
    """
    Flat fields for a Homepage customapi widget. Values are short fixed words,
    numbers or times, so the tile stays readable and carries no event text.
    """
    alerts = status.get("alerts") or {}
    sensors = status.get("sensors") or {}
    brief = status.get("brief") or {}

    def num(value: Any) -> Any:
        return "unknown" if value is None else value

    grade = brief.get("grade") or "unknown"
    if brief.get("brief_date"):
        grade = f"{grade} ({brief['brief_date']})"
    stale = sensors.get("stale")
    total = sensors.get("total")
    return {
        "health": str(status.get("health") or "unknown"),
        "grade": grade,
        "critical_24h": num(alerts.get("critical")),
        "high_24h": num(alerts.get("high")),
        "stale_sensors": "unknown" if stale is None else f"{stale} of {total}",
        "last_critical": local_time(brief.get("last_critical")),
        "updated": datetime.datetime.now().strftime("%a %H:%M"),
    }


def judge_health(counts: dict[str, Any] | None) -> tuple[str, list[str]]:
    """Return the overall health and the fixed reason codes behind it."""
    if counts is None:
        return "unknown", ["archive_unavailable"]
    reasons = []
    if counts["alerts"]["critical"]:
        reasons.append("critical_alerts")
    if counts["alerts"]["high"]:
        reasons.append("high_alerts")
    if counts["sensors"]["stale"]:
        reasons.append("stale_sensors")
    if not counts["sensors"]["total"]:
        reasons.append("no_sensors")
    if "critical_alerts" in reasons:
        return "critical", reasons
    if "no_sensors" in reasons:
        return "unknown", reasons
    return ("warning" if reasons else "ok"), reasons


def build_status(counts: dict[str, Any] | None, now_ms: int, window_hours: int) -> dict[str, Any]:
    """Assemble the status document. Without counts, every number is null instead of a false zero."""
    health, reasons = judge_health(counts)
    if counts is None:
        counts = {
            "alerts": dict.fromkeys(("critical", "high", "medium", "low")),
            "sensors": {"total": None, "online": None, "stale": None, "tools": {}},
            "blocks": dict.fromkeys(
                ("total", "firewall", "ips", "honeypot", "from_crowdsec_banned", "crowdsec_active_decisions")
            ),
        }
    status = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": iso_utc(now_ms),
        "window_hours": window_hours,
        "health": health,
        "health_reasons": reasons,
        **counts,
    }
    status.setdefault("brief", {"grade": None, "posture": None, "brief_date": None, "last_critical": None})
    return status


def write_status(status: dict[str, Any], output: str) -> None:
    """Write the status to stdout, or replace the output file in one step."""
    text = json.dumps(status, indent=2) + "\n"
    if output == "-":
        sys.stdout.write(text)
        return
    path = Path(output).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(tmp, 0o644)  # the dashboard usually runs as another user
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------
def window_hours_arg(value: str) -> int:
    """Parse the window, limited to a sensible range."""
    hours = int(value)
    if not 1 <= hours <= MAX_WINDOW_HOURS:
        raise argparse.ArgumentTypeError(f"must be between 1 and {MAX_WINDOW_HOURS}")
    return hours


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Resolve settings from flags, then environment variables, then defaults."""
    env = os.environ.get
    parser = argparse.ArgumentParser(description="Write a HonkSec status.json for homelab dashboards")
    parser.add_argument("--db", default=env("GOOSEWATCH_DB_PATH") or DEFAULT_DB,
                        help="GooseWatch archive (GOOSEWATCH_DB_PATH)")
    parser.add_argument("--output", default=env("HONKSEC_STATUS_OUTPUT") or DEFAULT_OUTPUT,
                        help='file to write, or "-" for stdout (HONKSEC_STATUS_OUTPUT)')
    parser.add_argument("--window-hours", type=window_hours_arg,
                        default=env("HONKSEC_STATUS_WINDOW_HOURS") or str(DEFAULT_WINDOW_HOURS),
                        help="hours of alerts and blocks to count (HONKSEC_STATUS_WINDOW_HOURS)")
    parser.add_argument("--ignore-tools", default=env("HONKSEC_STATUS_IGNORE_TOOLS", ""),
                        help="comma-separated tool ids to leave out (HONKSEC_STATUS_IGNORE_TOOLS)")
    parser.add_argument("--homepage", action="store_true",
                        help="write the flat Homepage tile fields instead of the full status document")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Read the archive once and write the status file."""
    args = parse_args(argv)
    ignore = {t.strip().lower() for t in args.ignore_tools.split(",") if t.strip()}
    now_ms = int(time.time() * 1000)
    counts = None
    try:
        counts = read_archive(Path(args.db).expanduser(), now_ms, args.window_hours, ignore)
    except (sqlite3.Error, OSError) as exc:
        print(f"honksec-status: cannot read the archive: {exc}", file=sys.stderr)
    try:
        status = build_status(counts, now_ms, args.window_hours)
        write_status(homepage_view(status) if args.homepage else status, args.output)
    except OSError as exc:
        print(f"honksec-status: cannot write the status file: {exc}", file=sys.stderr)
        return 2
    return 0 if counts is not None else 1


if __name__ == "__main__":
    sys.exit(main())
