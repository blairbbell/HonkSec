"""
===============================================================================
File: honksec_common/_shared.py
Project: HonkSec (homelab security toolkit)
Purpose:
  Small internals used by more than one helper in this package: read-only
  SQLite queries, and one spelling for MAC and IP addresses. Not meant to be
  imported by plugins.
===============================================================================
"""

from __future__ import annotations

import contextlib
import ipaddress
import os
import re
import sqlite3
import urllib.parse
from pathlib import Path
from typing import Any, Iterable, Union

PathLike = Union[str, "os.PathLike[str]"]

DEFAULT_EVENTS_DB = "/var/lib/honksec/honeypot-audit/events.db"
READ_TIMEOUT_SEC = 5
READ_ATTEMPTS = 3
_MAC_RE = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")


def setting(name: str, default: str) -> str:
    """Return an environment variable, or the default when it is unset or empty."""
    return os.environ.get(name) or default


def norm_mac(value: Any) -> str:
    """Return a MAC address as aa:bb:cc:dd:ee:ff, or "" when it is not one."""
    mac = str(value or "").strip().lower().replace("-", ":")
    return mac if _MAC_RE.fullmatch(mac) else ""


def norm_ip(value: Any) -> str:
    """Return an IP address in its usual spelling, or "" when it is not one."""
    try:
        address = ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        return ""
    return str(getattr(address, "ipv4_mapped", None) or address)


def _connect(path: Path, options: str) -> sqlite3.Connection:
    """Open a database and read from it once, because SQLite opens files lazily."""
    uri = f"file:{urllib.parse.quote(str(path))}?{options}"
    conn = sqlite3.connect(uri, uri=True, timeout=READ_TIMEOUT_SEC)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
    except sqlite3.Error:
        conn.close()
        raise
    return conn


def _fingerprint(path: Path) -> tuple[int, int, int]:
    """Identify the current contents of a file."""
    info = path.stat()
    return info.st_ino, info.st_size, info.st_mtime_ns


def query(path: PathLike, sql: str, params: Iterable[Any] = ()) -> list[dict[str, Any]]:
    """
    Run one SELECT on a database that is opened read-only.

    A missing table gives no rows. Raises sqlite3.Error or OSError when the
    database cannot be read, so a caller can tell "empty" from "unknown".

    SQLite cannot open a write-ahead-log database from a read-only folder while no
    other program has it open. All data is then in the main file, so it is read with
    immutable=1, and read again if the file changed meanwhile. honksec-status does
    the same.
    """
    db = Path(path).expanduser().absolute()
    for _ in range(READ_ATTEMPTS):
        before = _fingerprint(db)
        immutable = False
        try:
            conn = _connect(db, "mode=ro")
        except sqlite3.OperationalError as exc:
            wal = Path(f"{db}-wal")
            if "locked" in str(exc) or (wal.exists() and wal.stat().st_size):
                raise  # the main file alone would be incomplete
            conn = _connect(db, "mode=ro&immutable=1")
            immutable = True
        with contextlib.closing(conn):
            try:
                rows = [dict(row) for row in conn.execute(sql, tuple(params))]
            except sqlite3.OperationalError as exc:
                if "no such table" not in str(exc):
                    raise
                rows = []
        if not immutable or _fingerprint(db) == before:
            return rows
    raise sqlite3.OperationalError("the database kept changing while it was read")
