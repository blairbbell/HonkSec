#!/usr/bin/env python3
"""
================================================================================
File: goosewatch/web/goosewatch_plugin_health.py
Project: GooseWatch (part of HonkSec)
Purpose:
  Works out how each plugin is really doing, for the plugin cards of the dashboard.
  A recent heartbeat only proves that a plugin reached GooseWatch. This module adds
  whether its last run worked, and says in plain words what to do if it did not.

Where the facts come from:
  - tool_feeds:       when each plugin last sent a heartbeat (kept by goosewatch-web.py).
  - run summary:      an optional part of a plugin's metadata, so it also works for a
                      plugin on another machine. See honksec_common/run_report.py.
  - health database:  honksec_common/sensor_health.py, for plugins on this machine. It
                      also hears from a plugin that could not reach GooseWatch.
  The newest report wins. If two are from the same second, the worse one wins.

How it works:
  - The state itself comes from the verified scorer (`honeypot-audit --health`), through
    goosewatch_explain.plugin_states(): one process for all plugins, with a Python fallback.
  - Whatever a plugin sends is checked and cleaned on arrival, and again when it is shown.
  - The health database is only read. It is never created or changed here.
  - This file is optional, and so is honksec_common. Without honksec_common, run summaries
    and settings are dropped, and the state is based on heartbeats alone.

Standard library only. No network access and no file writes.
================================================================================
"""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path
from typing import Any, NamedTuple, Optional

import goosewatch_explain

# honksec_common is next to the goosewatch/ folder in the repository, or next to this file
# when the tools are installed in one flat folder.
for _folder in list(Path(__file__).resolve().parents)[:3]:
    if (_folder / "honksec_common" / "sensor_health.py").is_file():
        if str(_folder) not in sys.path:
            sys.path.append(str(_folder))
        break
try:
    from honksec_common import plugin_settings, sensor_health
except ImportError as _exc:
    plugin_settings = sensor_health = None  # type: ignore[assignment]
    print(f"[goosewatch] run results and plugin settings are off: {_exc}", file=sys.stderr, flush=True)

SUMMARY_KEY = "run_summary"
SETTINGS_KEY = "plugin_settings"

# A plugin may declare how often it runs (metadata.plugin_contract.heartbeat_interval_sec).
MIN_INTERVAL_SEC = 30
MAX_INTERVAL_SEC = 7 * 86400
_SEVERITY = {"ok": 0, "degraded": 1, "error": 2}


class LocalHealth(NamedTuple):
    """What the health database on this machine says."""

    status: str  # "ok", "missing", "unreadable" or "off" (honksec_common is not installed)
    detail: str  # why it could not be read, or ""
    runs: dict[str, dict[str, Any]]


# -----------------------------------------------------------------------------
# Ingest: what a plugin sent
# -----------------------------------------------------------------------------
def split_metadata(metadata: Any) -> tuple[dict[str, Any], Optional[dict[str, Any]], list[dict[str, Any]]]:
    """Split a plugin's metadata into (other keys, checked run summary or None, checked settings)."""
    if not isinstance(metadata, dict):
        return {}, None, []
    rest = {key: value for key, value in metadata.items() if key not in (SUMMARY_KEY, SETTINGS_KEY)}
    if sensor_health is None:
        return rest, None, []
    raw = metadata.get(SUMMARY_KEY)
    run = sensor_health.clean_run_summary(raw)
    if run is not None:
        # GooseWatch adds these two itself when the report arrives.
        for key in ("received_ms", "last_ok_ms"):
            run[key] = _whole(raw.get(key))
    return rest, run, plugin_settings.clean_settings(metadata.get(SETTINGS_KEY))


def _whole(value: Any) -> int:
    """Return a stored time in ms, or 0 when it is missing or damaged (a year after 2100 cannot be right)."""
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 < value < 4_102_444_800_000 else 0


def prepare_metadata(metadata: dict[str, Any], stored_json: Optional[str], now_ms: int) -> tuple[dict[str, Any], bool]:
    """
    Return (metadata to store, whether this is a heartbeat).

    A report of a failed run is not a heartbeat: everything that only looks at heartbeats,
    such as honksec-status and FlockWatch, still sees that the plugin stopped working. The
    other metadata of the last completed run then stays as it was.
    """
    rest, run, settings = split_metadata(metadata)
    try:
        old_rest, old_run, old_settings = split_metadata(json.loads(stored_json or "{}"))
    except ValueError:
        old_rest, old_run, old_settings = {}, None, []
    is_heartbeat = True
    if run is not None:
        is_heartbeat = run["status"] != "error"
        run["received_ms"] = now_ms
        run["last_ok_ms"] = now_ms if run["status"] == "ok" else (old_run or {}).get("last_ok_ms", 0)
        rest = {**({} if is_heartbeat else old_rest), **rest, SUMMARY_KEY: run}
        settings = settings or ([] if is_heartbeat else old_settings)
    if settings:
        rest[SETTINGS_KEY] = settings
    return rest, is_heartbeat


# -----------------------------------------------------------------------------
# The health database on this machine
# -----------------------------------------------------------------------------
def read_local_health(now_ms: int) -> LocalHealth:
    """Read the health database, if there is one. No database is normal."""
    if sensor_health is None:
        return LocalHealth("off", "honksec_common is not installed next to GooseWatch", {})
    try:
        # stat() first: some Python versions report a forbidden folder as "no such file".
        sensor_health._path(None).stat()
        rows = sensor_health.get_all_health(now=now_ms / 1000)
        runs = {}
        for row in rows:
            run = sensor_health.clean_run_summary({**row, "error": row["last_error"]})
            if run is not None:
                run["received_ms"] = _whole(row["last_run_ts"] * 1000)
                run["last_ok_ms"] = _whole((row["last_ok_ts"] or 0) * 1000)
                runs[str(row["plugin_name"])] = run
        return LocalHealth("ok", "", runs)
    except (FileNotFoundError, NotADirectoryError):
        return LocalHealth("missing", "", {})
    except PermissionError:
        return LocalHealth("unreadable", "GooseWatch is not allowed to read it", {})
    except (sqlite3.Error, OSError, KeyError, TypeError, ValueError) as exc:
        reason = "it is locked by another program" if "locked" in str(exc) else "it is damaged or cannot be opened"
        return LocalHealth("unreadable", reason, {})


# -----------------------------------------------------------------------------
# Putting it together
# -----------------------------------------------------------------------------
def declared_interval_sec(metadata: dict[str, Any]) -> Optional[int]:
    """Return how often a plugin says that it runs, or None if it does not say or the value is out of range."""
    contract = metadata.get("plugin_contract")
    value = contract.get("heartbeat_interval_sec") if isinstance(contract, dict) else None
    if isinstance(value, bool) or not isinstance(value, int) or not MIN_INTERVAL_SEC <= value <= MAX_INTERVAL_SEC:
        return None
    return value


def allowed_age_ms(interval_sec: int) -> int:
    """
    Return how old a report may get for a declared interval: half an interval extra, but at
    least 10 minutes and at most 2 hours. For 5 minutes, half an hour and a day this gives the
    same 15 minutes, 45 minutes and 26 hours as GooseWatch's own windows.
    """
    return (interval_sec + min(max(interval_sec // 2, 600), 7200)) * 1000


def newest_run(sent: Optional[dict[str, Any]], local: Optional[dict[str, Any]], now_ms: int) -> tuple[str, Optional[dict[str, Any]]]:
    """
    Choose between the report sent to GooseWatch and the one in the health database.
    Returns (where it came from, the report). A time in the future cannot be compared, so such
    a report is only used when there is no other.
    """
    found = [(where, run) for where, run in (("goosewatch", sent), ("local", local)) if run and run["received_ms"]]
    if not found:
        return "", None
    slack = goosewatch_explain.CLOCK_SLACK_MS

    def rank(item: tuple[str, dict[str, Any]]) -> tuple[bool, int, int]:
        # The health database stores whole seconds.
        return item[1]["received_ms"] - now_ms <= slack, item[1]["received_ms"] // 1000, _SEVERITY[item[1]["status"]]

    return max(found, key=rank)


def span_text(ms: int) -> str:
    """Write a length of time the way a person would say it."""
    minutes = max(0, ms) // 60000
    for size, word in ((1440, "day"), (60, "hour"), (1, "minute")):
        # "90 minutes" and "26 hours" say more than "1 hour" and "1 day".
        if minutes >= 2 * size or minutes == size:
            return f"{minutes // size} {word}{'' if minutes == size else 's'}"
    return "less than a minute"


def _wording(answer: dict[str, Any], run: Optional[dict[str, Any]], where: str, beat_ms: int, limit_ms: int,
             now_ms: int, local: LocalHealth) -> tuple[str, str]:  # fmt: skip
    """Return (why a plugin has its state, what to do next) in plain words."""
    state, beat, run_seen = answer["health"], answer["heartbeat"], answer["run"]
    newest = max(beat_ms if beat != "future" else 0, run["received_ms"] if run and run_seen != "future" else 0)
    ago = span_text(now_ms - newest) + " ago"
    if state == "ERROR":
        return (f"The latest run failed {ago}.",
                "Read the error, fix its cause, then run the plugin once by hand to confirm.")
    if state == "DEGRADED" and run and run["status"] == "degraded":
        return (f"The latest run finished {ago}, but a part of it did not work.",
                "Read the note about the run. Until it is fixed, this plugin may miss things.")
    if state == "DEGRADED":
        return (f"The plugin runs on this machine, but GooseWatch last heard from it {span_text(now_ms - beat_ms)} ago.",
                "Check the GooseWatch address the plugin uses, and that its own address is in INGEST_ALLOWED_IPS.")
    if state == "STALE":
        return (f"GooseWatch expects a report at least every {span_text(limit_ms)}, and the last one came {ago}.",
                "Check that its cron job or container still runs, look at its log, then run it once by hand.")
    if state == "ONLINE":
        reason = f"The last report came {ago}. GooseWatch expects one at least every {span_text(limit_ms)}."
        if run is None or run_seen != "fresh":
            reason += " The plugin does not say whether its run worked."
        return reason, ""
    # UNKNOWN
    if "future" in (beat, run_seen) and beat != "fresh":
        return ("The last report carries a time in the future, so its age is not known.",
                "Check the clock of the machine that runs the plugin, and the clock of this one.")
    if beat == "fresh" and local.status == "unreadable":
        return (f"The last report came {ago}, but whether the run worked is not known: the health database could not "
                f"be read ({local.detail}).",
                "Let the account that runs GooseWatch read the health database, or remove the file if it is damaged.")
    return ("This source has events but has never reported in, so its health is not known.",
            "If it is a plugin, let it send a heartbeat to POST /api/ingest. If you removed it, ignore this.")


def describe_feeds(feeds: list[dict[str, Any]], windows: dict[str, int], default_window_ms: int, now_ms: int,
                   format_time: Any) -> dict[str, Any]:  # fmt: skip
    """
    Add the health fields to every feed of GET /api/feeds, and a feed for each plugin that only
    the health database knows. Changes `feeds` in place and returns the fields for the whole reply.

    windows holds the allowed age in ms by tool id, for plugins that do not declare an interval.
    """
    local = read_local_health(now_ms)
    known = {feed["tool_id"] for feed in feeds}
    for tool_id in sorted(set(local.runs) - known):
        feeds.append({
            "tool_id": tool_id, "display_name": tool_id.title(), "version": "",
            "description": "Known only from the health database on this machine", "status": "STALE",
            "last_heartbeat_ms": 0, "last_heartbeat_local": "never", "last_event_ms": 0, "last_event_local": "never",
            "event_count": 0, "actionable_count": 0, "metadata": {},
        })  # fmt: skip

    questions, facts = [], []
    for feed in feeds:
        tool_id, beat_ms = feed["tool_id"], feed["last_heartbeat_ms"]
        feed["metadata"], sent, settings = split_metadata(feed["metadata"])
        if sent and not sent["received_ms"]:
            # Stored by a GooseWatch without this file, which counted every report as a heartbeat.
            sent["received_ms"] = _whole(beat_ms)
            sent["last_ok_ms"] = sent["received_ms"] if sent["status"] == "ok" else 0
        interval = declared_interval_sec(feed["metadata"])
        limit_ms = allowed_age_ms(interval) if interval else windows.get(tool_id, default_window_ms)
        where, run = newest_run(sent, local.runs.get(tool_id), now_ms)
        result = run["status"] if run else ("unreadable" if local.status == "unreadable" else "none")
        questions.append({
            "plugin_id": tool_id,
            "heartbeat_age_ms": now_ms - beat_ms if beat_ms > 0 else None,
            "run": result,
            "run_age_ms": now_ms - run["received_ms"] if run else None,
            "allowed_age_ms": limit_ms,
        })
        last_ok = max((r["last_ok_ms"] for r in (sent, local.runs.get(tool_id))
                       if r and r["last_ok_ms"] <= now_ms + goosewatch_explain.CLOCK_SLACK_MS), default=0)
        facts.append((settings, interval, limit_ms, where, run, last_ok))

    batch = goosewatch_explain.plugin_states(questions)
    for feed, answer, (settings, interval, limit_ms, where, run, last_ok) in zip(feeds, batch.results, facts):
        if answer is None:  # not expected: every number above is in range
            answer = {"health": "UNKNOWN", "heartbeat": "never", "run": "never"}
        reason, next_step = _wording(answer, run, where, feed["last_heartbeat_ms"], limit_ms, now_ms, local)
        duration = run["duration_ms"] if run else feed["metadata"].get("duration_ms")
        feed.update(
            health_state=answer["health"],
            health_reason=reason,
            health_next_step=next_step,
            declared_interval_sec=interval,
            allowed_age_sec=limit_ms // 1000,
            health_source=where or ("heartbeat" if feed["last_heartbeat_ms"] else "none"),
            last_run={
                "status": run["status"] if run else "",
                "reported_ms": run["received_ms"] if run else 0,
                "reported_local": format_time(run["received_ms"]) if run else "",
                "is_current": answer["run"] == "fresh",
                "last_ok_ms": last_ok,
                "last_ok_local": format_time(last_ok) if last_ok else "",
                "engine": run["engine"] if run else "",
                "rows_processed": run["rows_processed"] if run else None,
                "duration_ms": duration if isinstance(duration, int) and not isinstance(duration, bool) else None,
                "error": run["error"] if run else "",
            },
            plugin_settings=settings,
        )
    return {
        "health_engine": batch.engine,
        "health_db": {"status": local.status, "detail": local.detail},
    }
