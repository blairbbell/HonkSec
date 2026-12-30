"""
===============================================================================
File: honksec_common/sensor_health.py
Project: HonkSec (homelab security toolkit)
Purpose:
  One small SQLite file that says how each plugin's last run went. A plugin
  calls record_heartbeat() at the end of a run. A dashboard, report or status
  exporter calls get_all_health() and gets every plugin in one query.

  GooseWatch's tool_feeds table already knows when each plugin last reported.
  This store adds what that table cannot say: whether the run worked, what went
  wrong, which engine scored it and how long it took. It also hears from a
  plugin that failed before it could send anything to GooseWatch.

Configuration:
  HONKSEC_HEALTH_DB   Path of the health database
                      (default: /var/lib/honksec/health/sensor_health.db)

Things to know:
  - It is a separate file, so the GooseWatch archive and its schema are untouched.
  - It is a local file: a plugin on another machine needs its own.
  - The file is never readable by every user. The umask decides whether the
    group may read or write it.
  - Error text is cleaned of passwords, tokens and keys before it is stored.
    That is a safety net, not a reason to pass secrets in.
  - A plugin on another machine sends the same facts to GooseWatch as a run summary
    in its metadata. clean_run_summary() defines and checks that format.
===============================================================================
"""

from __future__ import annotations

import contextlib
import os
import re
import sqlite3
import sys
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Optional, Union

from . import _shared

DEFAULT_HEALTH_DB = "/var/lib/honksec/health/sensor_health.db"
STATUSES = ("ok", "degraded", "error")
ENGINES = ("rattle", "fallback", "python")
DEFAULT_STALE_SEC = 900  # GooseWatch's limit for a plugin that runs every few minutes
MAX_ERROR_CHARS = 300
WRITE_TIMEOUT_SEC = 5
CLOCK_SLACK_SEC = 60  # a run may be this far in the future before it counts as stale

_NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,47}")  # same rule as tool_id in POST /api/ingest

# Times are whole seconds since 1970, UTC. last_ok_ts stays NULL until a run works.
_SCHEMA = """
CREATE TABLE IF NOT EXISTS sensor_health (
    plugin_name    TEXT PRIMARY KEY,
    last_run_ts    INTEGER NOT NULL,
    last_ok_ts     INTEGER,
    status         TEXT NOT NULL CHECK (status IN ('ok', 'degraded', 'error')),
    engine         TEXT NOT NULL CHECK (engine IN ('rattle', 'fallback', 'python')),
    rows_processed INTEGER NOT NULL DEFAULT 0,
    duration_ms    INTEGER NOT NULL DEFAULT 0,
    last_error     TEXT NOT NULL DEFAULT ''
)
"""

# ---------------------------------------------------------------------------
# Cleaning error text
# ---------------------------------------------------------------------------
_SECRET_WORDS = (
    r"pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|auth|credential|session|cookie"
)
_REDACTIONS = (
    # Key files, also when the end is missing.
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S), "[REDACTED]"),
    # Whole header lines, such as "Authorization: Basic ..." and "Set-Cookie: ...".
    (re.compile(r"(?i)\b((?:proxy-)?authorization|(?:set-)?cookie)([\"']?\s*[:=]\s*)[^\r\n]+"), r"\1\2[REDACTED]"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 [REDACTED]"),
    # https://user:password@host
    (re.compile(r"://[^\s/]*@"), "://[REDACTED]@"),
    # name=value, name: value and "name": "value"
    (
        re.compile(
            rf"(?i)(?<![\w.-])([\w.-]*(?:{_SECRET_WORDS})[\w.-]*[\"']?\s*[=:]\s*)"
            r"(\"(?:\\.|[^\"\\])*(?:\"|\Z)|'(?:\\.|[^'\\])*(?:'|\Z)|[^\s,;&]+)"
        ),
        r"\1[REDACTED]",
    ),
    # --password value
    (re.compile(rf"(?i)(?<!\S)(--?[\w-]*(?:{_SECRET_WORDS})[\w-]*\s+)\S+"), r"\1[REDACTED]"),
    # Any other long run of letters and digits, such as a bare API key or hash.
    (re.compile(r"(?<![\w+-])(?=[A-Za-z_+-]*\d)[\w+-]{32,}={0,2}"), "[REDACTED]"),
)


def redact(text: Any, limit: int = MAX_ERROR_CHARS) -> str:
    """Return text on one line, without anything that looks like a secret, at most `limit` characters long."""
    cleaned = str(text or "")[:8192]  # bounds the work; far more than is kept
    for pattern, replacement in _REDACTIONS:
        cleaned = pattern.sub(replacement, cleaned)
    cleaned = " ".join("".join(char if char.isprintable() else " " for char in cleaned).split())
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 1] + "…"


# ---------------------------------------------------------------------------
# Run summary: the same facts, sent to GooseWatch inside a plugin's metadata
# ---------------------------------------------------------------------------
def _count(value: Any) -> Optional[int]:
    """Return a whole number of 0 or more, or None when the value is something else."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if 0 <= value < 2**53 else None


def clean_run_summary(value: Any) -> Optional[dict[str, Any]]:
    """
    Return the known fields of a run summary with cleaned error text, or None if there is none.

    Used on both ends: a plugin's summary goes through it before it is sent, and GooseWatch
    does not trust what arrives. A status that is not in STATUSES becomes "degraded", so that
    a plugin with a newer or misspelled word for a failure does not look healthy.
    """
    if not isinstance(value, Mapping):
        return None
    status, engine, error = value.get("status"), value.get("engine"), value.get("error")
    if status not in STATUSES:
        status, error = "degraded", "the plugin reported a status that is not known here"
    return {
        "status": status,
        "engine": engine if engine in ENGINES else "",
        "rows_processed": _count(value.get("rows_processed")),
        "duration_ms": _count(value.get("duration_ms")),
        "error": "" if status == "ok" else redact(error),
    }


# ---------------------------------------------------------------------------
# Writing and reading
# ---------------------------------------------------------------------------
def _path(db_path: Optional[_shared.PathLike]) -> Path:
    """Resolve the database path from the argument, the environment or the default."""
    return Path(db_path or _shared.setting("HONKSEC_HEALTH_DB", DEFAULT_HEALTH_DB)).expanduser()


def _write(path: Path, values: tuple[Any, ...]) -> None:
    """Insert or replace one plugin's row, creating the database if needed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    # Create the file here, because SQLite would let every user read it.
    os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o660))
    with contextlib.closing(sqlite3.connect(path, timeout=WRITE_TIMEOUT_SEC)) as conn, conn:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute(_SCHEMA)
        conn.execute(
            """
            INSERT INTO sensor_health (plugin_name, last_run_ts, last_ok_ts, status, engine,
                                       rows_processed, duration_ms, last_error)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(plugin_name) DO UPDATE SET
                last_run_ts    = excluded.last_run_ts,
                last_ok_ts     = COALESCE(excluded.last_ok_ts, last_ok_ts),
                status         = excluded.status,
                engine         = excluded.engine,
                rows_processed = excluded.rows_processed,
                duration_ms    = excluded.duration_ms,
                last_error     = excluded.last_error
            """,
            values,
        )


def record_heartbeat(
    plugin_name: str,
    status: str = "ok",
    *,
    engine: str = "python",
    rows_processed: int = 0,
    duration_ms: int = 0,
    error: Any = "",
    db_path: Optional[_shared.PathLike] = None,
    now: Optional[float] = None,
) -> bool:
    """
    Store the result of a plugin's run, replacing the previous one.

    status  "ok", "degraded" (it ran, but something was missing) or "error".
    engine  "rattle", "fallback" (Python instead of the scorer) or "python" (the
            plugin has no scorer).
    error   Text or an exception. Ignored when status is "ok", so an old error never
            stands next to a good run.

    Returns False, with a line on stderr, when the store cannot be written: a health
    note must not stop a sensor. Raises ValueError for a wrong name, status or engine.
    """
    if not _NAME_RE.fullmatch(plugin_name):
        raise ValueError(f"invalid plugin name {plugin_name!r} (use the tool_id sent to GooseWatch)")
    if status not in STATUSES:
        raise ValueError(f"status must be one of {', '.join(STATUSES)}")
    if engine not in ENGINES:
        raise ValueError(f"engine must be one of {', '.join(ENGINES)}")
    ran_at = int(time.time() if now is None else now)
    values = (
        plugin_name,
        ran_at,
        ran_at if status == "ok" else None,
        status,
        engine,
        max(0, int(rows_processed)),
        max(0, int(duration_ms)),
        "" if status == "ok" else redact(error),
    )
    path = _path(db_path)
    deadline = time.monotonic() + WRITE_TIMEOUT_SEC
    while True:
        try:
            _write(path, values)
            return True
        except (sqlite3.Error, OSError) as exc:
            # SQLite does not wait when two plugins switch a new file to WAL at once, so wait here.
            if isinstance(exc, sqlite3.OperationalError) and "locked" in str(exc) and time.monotonic() < deadline:
                time.sleep(0.05)
                continue
            print(f"[{plugin_name}] warn: could not record sensor health: {exc}", file=sys.stderr)
            return False


def get_all_health(
    stale_after_sec: Union[int, Mapping[str, int]] = DEFAULT_STALE_SEC,
    *,
    db_path: Optional[_shared.PathLike] = None,
    now: Optional[float] = None,
) -> list[dict[str, Any]]:
    """
    Return the last run of every plugin, sorted by name.

    Each entry has the table's columns plus `age_sec` and `stale`. stale_after_sec is one
    limit for all, or limits by plugin name, such as {"pelicanbrief": 93600} for a daily
    plugin; a plugin that is not listed gets the default of 15 minutes. `stale` is separate
    from `status`: a plugin that stopped an hour ago still has its last status.

    No database yet gives an empty list. Raises sqlite3.Error or OSError when there is one
    but it cannot be read; show that as "unknown", not as "no plugins".
    """
    path = _path(db_path)
    if not path.is_file():
        return []
    current = int(time.time() if now is None else now)
    entries = _shared.query(path, "SELECT * FROM sensor_health ORDER BY plugin_name")
    for entry in entries:
        limit = stale_after_sec
        if isinstance(limit, Mapping):
            limit = limit.get(entry["plugin_name"], DEFAULT_STALE_SEC)
        age = current - entry["last_run_ts"]
        entry["age_sec"] = max(0, age)
        entry["stale"] = not -CLOCK_SLACK_SEC <= age <= limit
    return entries
