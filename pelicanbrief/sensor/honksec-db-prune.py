#!/usr/bin/env python3
"""
===============================================================================
File: honksec-db-prune.py
Location: pelicanbrief/sensor/honksec-db-prune.py
          
Project: HonkSec / GooseWatch — 30-Day Low-Severity SQLite Retention Pruner

Purpose:
  Keeps GooseWatch's SQLite database (/var/lib/goosewatch/events.db)
  fast, compact, and SD-card friendly over multi-month runs by pruning ONLY
  low-severity (INFO/LOW, risk_code <= 1) 'flow' and 'firewall' rows older
  than 30 days (configurable via --days).

  Strictly preserves ALL high-signal findings long-term:
    - honeypot, chain, trap, intel, sentinel, supply, edge, flock, brief,
      recon, beacon, and ips events of ANY severity.
    - ANY event with MEDIUM, HIGH, or CRITICAL severity (risk_code >= 2).
    - All pelican_briefs, intel_dossiers, tool_feeds, and suppression_rules.

Safety & Invariants:
  - 100% Python 3 stdlib only, single-instance fcntl.flock.
  - Bounded batch deletion (5,000 rows/tx) so GooseWatch UI never stalls.
  - Keeps events_fts synchronized with events and runs WAL TRUNCATE checkpoint.
===============================================================================
"""

from __future__ import annotations

import argparse
import datetime
import fcntl
import os
import sqlite3
import sys
import time
from zoneinfo import ZoneInfo

LOCAL_TZ = ZoneInfo(os.environ.get("HONKSEC_TZ", "UTC"))
DB_PATH = os.environ.get("GOOSEWATCH_DB_PATH", "/var/lib/goosewatch/events.db")
LOCK_PATH = "/tmp/honksec-db-prune.lock"
PRUNE_KINDS = ("flow", "firewall")
MAX_PRUNE_RISK_CODE = 1  # Only INFO (0) and LOW (1)
BATCH_SIZE = 5000


def log(msg: str) -> None:
    """Emit a timestamped log line in local timezone."""
    ts = datetime.datetime.now(LOCAL_TZ).strftime("%Y-%m-%d %H:%M:%S %Z")
    print(f"[{ts}] [honksec-db-prune] {msg}", flush=True)


def file_mb(path: str) -> float:
    """Return file size in MiB, or 0.0 if missing."""
    try:
        return os.path.getsize(path) / (1024.0 * 1024.0)
    except OSError:
        return 0.0


def main() -> int:
    """Parse CLI args, acquire lock, prune eligible old rows, and checkpoint WAL."""
    parser = argparse.ArgumentParser(description="Prune old low-severity flow/firewall rows from GooseWatch SQLite.")
    parser.add_argument("--days", type=int, default=30, help="Retention window in days (default: 30)")
    parser.add_argument("--dry-run", action="store_true", help="Count eligible rows without deleting")
    parser.add_argument("--db", default=DB_PATH, help="Path to GooseWatch events.db")
    args = parser.parse_args()

    if args.days < 1:
        log("Error: --days must be >= 1")
        return 2

    lock_fd = os.open(LOCK_PATH, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log("Another honksec-db-prune.py instance is running; skipping.")
        os.close(lock_fd)
        return 0

    try:
        cutoff_ms = int((time.time() - args.days * 86400) * 1000)
        db_before = file_mb(args.db)
        wal_before = file_mb(args.db + "-wal")

        conn = sqlite3.connect(args.db, timeout=30.0)
        try:
            conn.execute("PRAGMA busy_timeout = 30000")
            conn.execute("PRAGMA synchronous = NORMAL")

            total_before = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            eligible = conn.execute(
                """
                SELECT COUNT(*)
                FROM events
                WHERE ts_ms < ?
                  AND kind IN ('flow', 'firewall')
                  AND risk_code <= ?
                """,
                (cutoff_ms, MAX_PRUNE_RISK_CODE),
            ).fetchone()[0]

            if args.dry_run:
                log(
                    f"DRY-RUN: total_events={total_before} eligible_to_prune={eligible} "
                    f"(older than {args.days}d, kind in flow/firewall, risk_code<={MAX_PRUNE_RISK_CODE}) "
                    f"db={db_before:.2f}MiB wal={wal_before:.2f}MiB"
                )
                return 0

            deleted = 0
            while True:
                batch = [
                    r[0]
                    for r in conn.execute(
                        """
                        SELECT event_id
                        FROM events
                        WHERE ts_ms < ?
                          AND kind IN ('flow', 'firewall')
                          AND risk_code <= ?
                        LIMIT ?
                        """,
                        (cutoff_ms, MAX_PRUNE_RISK_CODE, BATCH_SIZE),
                    ).fetchall()
                ]
                if not batch:
                    break
                placeholders = ",".join("?" for _ in batch)
                with conn:
                    conn.execute(f"DELETE FROM events_fts WHERE event_id IN ({placeholders})", batch)
                    conn.execute(f"DELETE FROM events WHERE event_id IN ({placeholders})", batch)
                deleted += len(batch)

            if deleted > 0:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")

            total_after = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            db_after = file_mb(args.db)
            wal_after = file_mb(args.db + "-wal")
            log(
                f"Complete: deleted={deleted} total_before={total_before} total_after={total_after} "
                f"retention_days={args.days} db={db_before:.2f}->{db_after:.2f}MiB wal={wal_before:.2f}->{wal_after:.2f}MiB"
            )
            return 0
        finally:
            conn.close()
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)


if __name__ == "__main__":
    sys.exit(main())
