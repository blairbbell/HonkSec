#!/usr/bin/env python3
"""
===============================================================================
File: honksec_archive.py
Project: HonkSec / GooseWatch - searchable compressed event archive

Purpose:
  Copies older rows of GooseWatch's SQLite `events` table into compressed files
  that stay searchable, so the live database can be pruned without losing
  history. Works as a command and as an importable library.

Archive layout (one pair of files per UTC day):
  events-2026-01-31.manifest.json           row count, checksums, summary
  events-2026-01-31.<checksum>.jsonl.gz     one JSON object per event, sorted by
                                            (ts_ms, event_id)

  The manifest names the data file and is replaced last, so an interrupted
  export leaves the previous version of that day in place.

Safety:
  - The live database is opened read-only. This tool never deletes events.
  - `check-prune` is the gate for whatever does delete them: it passes only if
    every live row older than the cutoff is in the archive, value for value, and
    the files it relied on match their checksums.
  - Everything is streamed one row at a time, so memory use does not grow with
    the size of the database or the archive.
  - The archive holds private network data: files are created 0600, a new
    archive folder 0700.

Usage:
  honksec_archive.py export       [--older-than-days 7]
  honksec_archive.py verify
  honksec_archive.py check-prune  [--older-than-days 29]
  honksec_archive.py search       [--from D] [--to D] [--severity HIGH,CRITICAL]
                                  [--src-ip IP_OR_CIDR] [--tool ID] [--json]
  honksec_archive.py test-restore [--from D] [--to D] [--keep NEW.db]

Exit status: 0 = success, 1 = a check failed, 2 = the command could not run.
Python 3 standard library only.
===============================================================================
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import datetime
import fcntl
import gzip
import hashlib
import ipaddress
import json
import os
import re
import sqlite3
import sys
import tempfile
import time
import urllib.parse
import zlib
from collections import Counter
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any, NamedTuple

DB_PATH = os.environ.get("GOOSEWATCH_DB_PATH", "/var/lib/goosewatch/events.db")
ARCHIVE_DIR = os.environ.get("HONKSEC_ARCHIVE_DIR", "/var/lib/goosewatch/archive")

FORMAT = "honksec-archive"
FORMAT_VERSION = 1
DAY_MS = 86_400_000
EPOCH = datetime.date(1970, 1, 1)
SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")  # index = risk_code

MANIFEST_RE = re.compile(r"^events-(\d{4}-\d{2}-\d{2})\.manifest\.json$")
DATA_RE = re.compile(r"^events-(\d{4}-\d{2}-\d{2})\.[0-9a-f]{16}\.jsonl\.gz$")
COLUMN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
COLUMN_TYPE_RE = re.compile(r"^[A-Za-z ]{0,32}$")
# Event text can come from an attacker, so control characters never reach the terminal.
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028-\u202e\u2066-\u2069]+")


class ArchiveError(Exception):
    """An archive file is missing, damaged, or does not match its manifest."""


class Row(NamedTuple):
    """One event: its sort key, its exact archived line, and its decoded values."""

    key: tuple[int, str]
    line: bytes
    values: dict[str, Any]


# ---------------------------------------------------------------------------
# Encoding and day arithmetic
# ---------------------------------------------------------------------------
def make_row(values: dict[str, Any]) -> Row:
    """Encode one event. The same values always give the same bytes."""
    key = (values["ts_ms"], values["event_id"])
    if not isinstance(key[0], (int, float)) or not isinstance(key[1], str):
        raise ArchiveError(f"event has an unusable ts_ms or event_id: {key!r}")
    encoded = {k: {"$base64": base64.b64encode(v).decode()} if isinstance(v, bytes) else v for k, v in values.items()}
    text = json.dumps(encoded, ensure_ascii=False, separators=(",", ":"))
    return Row(key, text.encode("utf-8") + b"\n", values)


def parse_row(line: bytes) -> Row:
    """Decode one archived line."""
    values = json.loads(line)
    for name, value in values.items():
        if isinstance(value, dict):
            values[name] = base64.b64decode(value["$base64"], validate=True)
    return Row((values["ts_ms"], values["event_id"]), line, values)


def day_name(day: int) -> str:
    """ISO date of a day number counted from 1970-01-01 UTC."""
    try:
        return (EPOCH + datetime.timedelta(days=day)).isoformat()
    except OverflowError:
        raise ArchiveError(f"an event has an impossible ts_ms (day {day} from 1970)") from None


def day_number(name: str) -> int:
    """Inverse of day_name()."""
    return (datetime.date.fromisoformat(name) - EPOCH).days


def cutoff_ms(older_than_days: int, now: float | None = None) -> int:
    """Timestamp `older_than_days` before now, in milliseconds."""
    return int(((time.time() if now is None else now) - older_than_days * 86400) * 1000)


# ---------------------------------------------------------------------------
# Live database (read-only)
# ---------------------------------------------------------------------------
def open_live(db_path: str | os.PathLike) -> sqlite3.Connection:
    """Open the GooseWatch database read-only."""
    uri = "file:" + urllib.parse.quote(os.path.abspath(db_path)) + "?mode=ro"
    return sqlite3.connect(uri, uri=True, timeout=30.0)


def table_columns(conn: sqlite3.Connection) -> dict[str, str]:
    """Column names and declared types of the events table."""
    columns = {row[1]: row[2] for row in conn.execute("PRAGMA table_info(events)")}
    if not {"event_id", "ts_ms"} <= columns.keys():
        raise ArchiveError("the database has no events table with event_id and ts_ms")
    return columns


def live_days(conn: sqlite3.Connection, before_ms: int) -> Iterator[int]:
    """Day numbers that have live events older than `before_ms`, oldest first."""
    sql = "SELECT MIN(ts_ms) FROM events WHERE ts_ms < ?"
    first = conn.execute(sql, (before_ms,)).fetchone()[0]
    while first is not None:
        day = int(first // DAY_MS)
        yield day
        first = conn.execute(sql + " AND ts_ms >= ?", (before_ms, (day + 1) * DAY_MS)).fetchone()[0]


def live_rows(conn: sqlite3.Connection, day: int, before_ms: int) -> Iterator[Row]:
    """Stream one day's live events older than `before_ms`, in archive order."""
    cursor = conn.execute(
        "SELECT * FROM events WHERE ts_ms >= ? AND ts_ms < ? ORDER BY ts_ms, event_id",
        (day * DAY_MS, min((day + 1) * DAY_MS, before_ms)),
    )
    names = [column[0] for column in cursor.description]
    for record in cursor:
        yield make_row(dict(zip(names, record)))


# ---------------------------------------------------------------------------
# Archive files
# ---------------------------------------------------------------------------
class Summary:
    """Running totals over a day's rows: what the manifest records and verify recomputes."""

    def __init__(self) -> None:
        self.rows = 0
        self.first: int | None = None
        self.last: int | None = None
        self.last_key: tuple | None = None
        self.digest = hashlib.sha256()
        self.risk: Counter[str] = Counter()
        self.tools: Counter[str] = Counter()

    def add(self, row: Row) -> None:
        """Count one row. Rows must arrive in strictly increasing key order."""
        if self.last_key is not None and row.key <= self.last_key:
            raise ArchiveError(f"rows are duplicated or out of order at {row.key!r}")
        self.last_key = row.key
        self.rows += 1
        self.first = row.key[0] if self.first is None else self.first
        self.last = row.key[0]
        self.digest.update(row.line)
        self.risk[str(row.values.get("risk_code"))] += 1
        self.tools[str(row.values.get("source_tool"))] += 1

    def as_dict(self) -> dict[str, Any]:
        """The manifest fields that describe the rows."""
        return {
            "rows": self.rows,
            "content_sha256": self.digest.hexdigest(),
            "first_ts_ms": self.first,
            "last_ts_ms": self.last,
            "risk_counts": dict(sorted(self.risk.items())),
            "tool_counts": dict(sorted(self.tools.items())),
        }


class _HashingReader:
    """File wrapper that hashes the compressed bytes as gzip reads them."""

    def __init__(self, raw: Any) -> None:
        self.raw = raw
        self.digest = hashlib.sha256()

    def read(self, size: int = -1) -> bytes:
        data = self.raw.read(size)
        self.digest.update(data)
        return data


class Archive:
    """A folder of daily archive files."""

    def __init__(self, folder: str | os.PathLike) -> None:
        self.folder = Path(folder)

    def days(self) -> list[int]:
        """Archived day numbers, oldest first."""
        if not self.folder.is_dir():
            raise ArchiveError(f"archive folder not found: {self.folder}")
        matches = (MANIFEST_RE.match(name) for name in os.listdir(self.folder))
        return sorted(day_number(m.group(1)) for m in matches if m)

    def manifest_path(self, day: int) -> Path:
        """Path of one day's manifest."""
        return self.folder / f"events-{day_name(day)}.manifest.json"

    def manifest(self, day: int) -> dict[str, Any] | None:
        """Load one day's manifest, or None when that day is not archived."""
        path = self.manifest_path(day)
        try:
            manifest = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except ValueError as exc:
            raise ArchiveError(f"{path.name}: unreadable manifest ({exc})") from exc
        if not isinstance(manifest, dict) or manifest.get("format") != FORMAT:
            raise ArchiveError(f"{path.name}: not a {FORMAT} manifest")
        if manifest.get("version") != FORMAT_VERSION:
            raise ArchiveError(f"{path.name}: unsupported version {manifest.get('version')!r}")
        # The name is checked so that an edited manifest cannot point outside the folder.
        data = DATA_RE.match(str(manifest.get("file")))
        if manifest.get("day") != day_name(day) or not data or data.group(1) != day_name(day):
            raise ArchiveError(f"{path.name}: does not describe {day_name(day)}")
        if not isinstance(manifest.get("rows"), int) or not all(
            isinstance(manifest.get(field), dict) for field in ("risk_counts", "tool_counts", "columns")
        ):
            raise ArchiveError(f"{path.name}: incomplete manifest")
        return manifest

    def rows(self, manifest: dict[str, Any]) -> Iterator[Row]:
        """
        Stream a day's rows and check them on the way.

        Raises ArchiveError at the end if the checksums, row count or summary
        differ from the manifest, so rows are proven good only once the iterator
        is exhausted.
        """
        name = manifest["file"]
        summary = Summary()
        try:
            with open(self.folder / name, "rb") as raw:
                reader = _HashingReader(raw)
                with gzip.GzipFile(fileobj=reader, mode="rb") as lines:
                    for line in lines:
                        row = parse_row(line)
                        summary.add(row)
                        yield row
                if reader.digest.hexdigest() != manifest.get("file_sha256"):
                    raise ArchiveError("file checksum does not match the manifest")
        except ArchiveError as exc:
            raise ArchiveError(f"{name}: {exc}") from exc
        except FileNotFoundError as exc:
            raise ArchiveError(f"{name}: missing data file") from exc
        except (EOFError, zlib.error, gzip.BadGzipFile, ValueError, KeyError, TypeError, AttributeError) as exc:
            raise ArchiveError(f"{name}: damaged data ({type(exc).__name__}: {exc})") from exc
        for field, value in summary.as_dict().items():
            if manifest.get(field) != value:
                raise ArchiveError(f"{name}: {field} does not match the manifest")

    def write_day(self, day: int, rows: Iterable[Row], columns: dict[str, str]) -> dict[str, Any]:
        """Write a day, read it back from disk to verify it, then make it current."""
        previous = self.manifest(day)
        summary = Summary()
        fd, temp = tempfile.mkstemp(prefix=".tmp-", dir=self.folder)  # created 0600
        try:
            with os.fdopen(fd, "wb") as raw:
                with gzip.GzipFile(filename="", fileobj=raw, mode="wb", compresslevel=6, mtime=0) as out:
                    for row in rows:
                        summary.add(row)
                        out.write(row.line)
                raw.flush()
                os.fsync(raw.fileno())
            with open(temp, "rb") as raw:
                file_digest = hashlib.sha256()
                for block in iter(lambda: raw.read(1 << 16), b""):
                    file_digest.update(block)
            described = summary.as_dict()
            manifest = {
                "format": FORMAT,
                "version": FORMAT_VERSION,
                "day": day_name(day),
                "file": f"events-{day_name(day)}.{described['content_sha256'][:16]}.jsonl.gz",
                "file_sha256": file_digest.hexdigest(),
                **described,
                "columns": {**(previous["columns"] if previous else {}), **columns},
                "written_at_ms": int(time.time() * 1000),
            }
            final = self.folder / manifest["file"]
            os.replace(temp, final)
            temp = final  # from here on, a failure removes the renamed file
            for _ in self.rows(manifest):
                pass
            self._replace_manifest(day, manifest)
        except BaseException:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(temp)
            raise
        if previous and previous["file"] != manifest["file"]:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(self.folder / previous["file"])
        return manifest

    def _replace_manifest(self, day: int, manifest: dict[str, Any]) -> None:
        """Atomically publish a manifest and flush the folder entry."""
        fd, temp = tempfile.mkstemp(prefix=".tmp-", dir=self.folder)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as out:
                json.dump(manifest, out, indent=2)
                out.write("\n")
                out.flush()
                os.fsync(out.fileno())
            os.replace(temp, self.manifest_path(day))
        except BaseException:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(temp)
            raise
        folder_fd = os.open(self.folder, os.O_RDONLY)
        try:
            os.fsync(folder_fd)
        finally:
            os.close(folder_fd)

    @contextlib.contextmanager
    def lock(self) -> Iterator[None]:
        """Allow one writer at a time, and clear temporary files a crash left behind."""
        self.folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(self.folder / ".honksec-archive.lock", os.O_CREAT | os.O_RDWR, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ArchiveError("another export is already running") from None
            for stale in self.folder.glob(".tmp-*"):
                stale.unlink()
            yield
        finally:
            os.close(fd)


# ---------------------------------------------------------------------------
# Operations
# ---------------------------------------------------------------------------
def merge(archived: Iterable[Row], live: Iterable[Row]) -> Iterator[tuple[str, Row]]:
    """
    Join two sorted streams by key, holding one row of each in memory.

    Yields ("archived", row) for rows only in the archive, ("new", row) for rows
    only in the live database, ("same", row) when both agree, and
    ("changed", live row) when the values differ. The live row wins because
    GooseWatch edits events in place, for example when a suppression rule is added.
    """
    archived, live = iter(archived), iter(live)
    old, new = next(archived, None), next(live, None)
    while old is not None or new is not None:
        if new is None or (old is not None and old.key < new.key):
            yield "archived", old
            old = next(archived, None)
        elif old is None or new.key < old.key:
            yield "new", new
            new = next(live, None)
        else:
            yield ("same" if old.line == new.line else "changed"), new
            old, new = next(archived, None), next(live, None)


def compare_day(archive: Archive, conn: sqlite3.Connection, day: int, before_ms: int) -> Counter[str]:
    """Compare one day's live rows with its archive file, verifying the file as well."""
    manifest = archive.manifest(day)
    archived = archive.rows(manifest) if manifest else ()
    return Counter(status for status, _ in merge(archived, live_rows(conn, day, before_ms)))


def export(conn: sqlite3.Connection, archive: Archive, before_ms: int) -> Counter[str]:
    """
    Archive every complete UTC day before `before_ms`.

    Safe to repeat: unchanged days are left alone, and late or edited events are
    merged into their day without dropping archived rows that were pruned from
    the live database. A damaged day is never overwritten; it raises ArchiveError.
    """
    before_ms = before_ms // DAY_MS * DAY_MS
    totals: Counter[str] = Counter()
    columns = table_columns(conn)
    with archive.lock():
        for day in live_days(conn, before_ms):
            found = compare_day(archive, conn, day, before_ms)
            if found["new"] or found["changed"]:
                manifest = archive.manifest(day)
                archived = archive.rows(manifest) if manifest else ()
                archive.write_day(day, (row for _, row in merge(archived, live_rows(conn, day, before_ms))), columns)
                totals["days_written"] += 1
            totals.update({key: found[key] for key in ("new", "changed", "same")})
    return totals


def verify(archive: Archive) -> tuple[Counter[str], list[str]]:
    """Check every file against its manifest. Returns totals and a list of problems."""
    totals: Counter[str] = Counter()
    problems: list[str] = []
    named = set()
    for day in archive.days():
        try:
            manifest = archive.manifest(day)
            named.add(manifest["file"])
            for _ in archive.rows(manifest):
                pass
            totals["days"] += 1
            totals["rows"] += manifest["rows"]
        except ArchiveError as exc:
            problems.append(str(exc))
    for name in sorted(os.listdir(archive.folder)):
        if DATA_RE.match(name) and name not in named:
            problems.append(f"{name}: no valid manifest names this data file")
    return totals, problems


def check_prune(conn: sqlite3.Connection, archive: Archive, before_ms: int) -> tuple[Counter[str], list[str]]:
    """
    Decide whether live rows older than `before_ms` may be deleted.

    They may only if the returned list of problems is empty. A caller that
    deletes in the same program can pass its own connection after BEGIN
    IMMEDIATE, so that no row changes between this check and the delete.
    """
    totals: Counter[str] = Counter()
    problems: list[str] = []
    table_columns(conn)
    for day in live_days(conn, before_ms):
        try:
            found = compare_day(archive, conn, day, before_ms)
        except ArchiveError as exc:
            problems.append(str(exc))
            continue
        totals["rows"] += found["same"]
        if found["new"] or found["changed"]:
            problems.append(
                f"{day_name(day)}: {found['new']} rows not archived, {found['changed']} changed since archiving"
            )
    return totals, problems


def search(
    archive: Archive,
    start_ms: int | None = None,
    end_ms: int | None = None,
    risk_codes: set[int] | None = None,
    src_net: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None,
    tools: set[str] | None = None,
    problems: list[str] | None = None,
) -> Iterator[Row]:
    """
    Stream matching events, oldest first. `end_ms` is exclusive.

    Days whose manifest rules out a match are not opened. A damaged day raises
    ArchiveError, or is added to `problems` and skipped when a list is given.
    """
    for day in archive.days():
        if (start_ms is not None and (day + 1) * DAY_MS <= start_ms) or (end_ms is not None and day * DAY_MS >= end_ms):
            continue
        try:
            manifest = archive.manifest(day)
            if risk_codes is not None and not any(str(code) in manifest["risk_counts"] for code in risk_codes):
                continue
            if tools is not None and tools.isdisjoint(manifest["tool_counts"]):
                continue
            for row in archive.rows(manifest):
                values = row.values
                if (
                    (start_ms is None or row.key[0] >= start_ms)
                    and (end_ms is None or row.key[0] < end_ms)
                    and (risk_codes is None or values.get("risk_code") in risk_codes)
                    and (tools is None or values.get("source_tool") in tools)
                    and (src_net is None or _in_network(values.get("src_ip"), src_net))
                ):
                    yield row
        except ArchiveError as exc:
            if problems is None:
                raise
            problems.append(str(exc))


def _in_network(address: Any, network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    """True when `address` is a valid IP inside `network`."""
    try:
        return ipaddress.ip_address(address) in network
    except ValueError:
        return False


def test_restore(
    archive: Archive, start_ms: int | None = None, end_ms: int | None = None, keep: str | None = None
) -> Counter[str]:
    """
    Load archived days into a new SQLite database and compare every value read back.

    Works on whole days that overlap the range. The database is temporary unless
    `keep` names a new file. Raises ArchiveError on any difference.
    """
    if keep and os.path.exists(keep):
        raise ArchiveError(f"{keep} already exists")
    totals: Counter[str] = Counter()
    parent = os.path.dirname(os.path.abspath(keep)) if keep else None  # same disk, so the final rename works
    with tempfile.TemporaryDirectory(prefix="honksec-restore-", dir=parent) as work:
        path = os.path.join(work, "restored.db")
        with contextlib.closing(sqlite3.connect(path)) as conn:
            conn.execute("PRAGMA journal_mode = OFF")
            conn.execute('CREATE TABLE events ("event_id" TEXT, "ts_ms" INTEGER, PRIMARY KEY (ts_ms, event_id))')
            for day in archive.days():
                if (start_ms is not None and (day + 1) * DAY_MS <= start_ms) or (
                    end_ms is not None and day * DAY_MS >= end_ms
                ):
                    continue
                totals["rows"] += _restore_day(archive, archive.manifest(day), conn)
                totals["days"] += 1
                if not keep:
                    conn.execute("DELETE FROM events")
                    conn.commit()
        if not totals["days"]:
            raise ArchiveError("nothing is archived in that range")
        if keep:
            os.chmod(path, 0o600)
            os.rename(path, keep)
    return totals


def _restore_day(archive: Archive, manifest: dict[str, Any], conn: sqlite3.Connection) -> int:
    """Insert one day, then read it back and compare it with the archive file."""
    present = table_columns(conn)
    for name, kind in manifest["columns"].items():
        if not COLUMN_RE.match(name) or not COLUMN_TYPE_RE.match(kind):
            raise ArchiveError(f"{manifest['file']}: unexpected column {name!r} {kind!r}")
        if name not in present:
            conn.execute(f'ALTER TABLE events ADD COLUMN "{name}" {kind}')
    names = list(table_columns(conn))
    slots = ",".join("?" * len(names))
    conn.executemany(
        f"INSERT INTO events VALUES ({slots})",
        ([row.values.get(name) for name in names] for row in archive.rows(manifest)),
    )
    conn.commit()

    day = day_number(manifest["day"])
    restored = live_rows(conn, day, (day + 1) * DAY_MS)
    count = 0
    for row in archive.rows(manifest):
        # Columns added to GooseWatch after this event was archived come back as NULL.
        expected = {name: row.values.get(name) for name in names}
        actual = next(restored, None)
        if actual is None or actual.values != expected or not row.values.keys() <= expected.keys():
            raise ArchiveError(f"{manifest['file']}: restored event {row.key!r} differs from the archive")
        count += 1
    if next(restored, None) is not None:
        raise ArchiveError(f"{manifest['file']}: the restored database has extra events")
    return count


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------
def parse_when(text: str, end: bool = False) -> int:
    """Parse a UTC date or date-time to milliseconds. As an end, a plain date includes that day."""
    try:
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
            return (day_number(text) + (1 if end else 0)) * DAY_MS
        when = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a date (2026-01-31) or date-time (2026-01-31T18:00): {text!r}") from None
    if when.tzinfo is None:
        when = when.replace(tzinfo=datetime.timezone.utc)
    return int(when.timestamp() * 1000)


def parse_end(text: str) -> int:
    """parse_when() for the end of a range."""
    return parse_when(text, end=True)


def parse_severities(text: str) -> set[int]:
    """Parse a comma-separated list of severity names to risk codes."""
    try:
        return {SEVERITIES.index(name.strip().upper()) for name in text.split(",")}
    except ValueError:
        raise argparse.ArgumentTypeError(f"choose from {', '.join(SEVERITIES)}") from None


def parse_network(text: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """Parse an IP address or CIDR range."""
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def positive_int(text: str) -> int:
    """Parse a whole number of at least 1."""
    if not text.isdecimal() or int(text) < 1:
        raise argparse.ArgumentTypeError("must be a whole number of at least 1")
    return int(text)


def format_row(values: dict[str, Any]) -> str:
    """One readable line for an event."""
    when = datetime.datetime.fromtimestamp(values["ts_ms"] / 1000, datetime.timezone.utc)
    risk = values.get("risk_code")
    label = SEVERITIES[risk] if isinstance(risk, int) and 0 <= risk < len(SEVERITIES) else str(risk)
    target = f"{values.get('dst_ip') or '-'}:{values.get('dst_port') or '-'}"
    line = (
        f"{when:%Y-%m-%dT%H:%M:%SZ}  {label:<8}  {values.get('source_tool') or '-':<14}  "
        f"{values.get('src_ip') or '-'} -> {target}  {values.get('title') or values.get('message') or ''}"
    )
    return CONTROL_RE.sub(" ", line)


def build_parser() -> argparse.ArgumentParser:
    """Define the command line."""
    parser = argparse.ArgumentParser(description="Searchable compressed archive of GooseWatch events. Dates are UTC.")
    parser.add_argument("--archive-dir", default=ARCHIVE_DIR, help="archive folder (default: %(default)s)")
    parser.add_argument("--db", default=DB_PATH, help="GooseWatch events.db, opened read-only (default: %(default)s)")
    commands = parser.add_subparsers(dest="command", required=True)

    sub = commands.add_parser("export", help="archive complete days older than the given age")
    sub.add_argument("--older-than-days", type=positive_int, default=7, help="default: %(default)s")
    commands.add_parser("verify", help="check every archive file against its manifest")
    sub = commands.add_parser("check-prune", help="succeed only if older live rows are safe to delete")
    sub.add_argument("--older-than-days", type=positive_int, default=29, help="default: %(default)s")

    sub = commands.add_parser("search", help="find archived events")
    restore = commands.add_parser("test-restore", help="restore into a new database and compare every value")
    for command in (sub, restore):
        command.add_argument("--from", dest="start", type=parse_when, metavar="DATE", help="first date or date-time")
        command.add_argument("--to", dest="end", type=parse_end, metavar="DATE", help="last date (inclusive) or time")
    restore.add_argument("--keep", metavar="NEW.db", help="keep the restored database as this new file")
    sub.add_argument("--severity", type=parse_severities, metavar="LIST", help="for example HIGH,CRITICAL")
    sub.add_argument("--src-ip", type=parse_network, metavar="IP", help="source address or CIDR range")
    sub.add_argument("--tool", action="append", metavar="ID", help="sensor id such as gooseeye; may be repeated")
    sub.add_argument("--limit", type=positive_int, help="stop after this many events")
    sub.add_argument("--json", action="store_true", help="print whole events as JSON lines")
    return parser


def run(args: argparse.Namespace) -> int:
    """Run one command and return its exit status."""
    archive = Archive(args.archive_dir)
    if args.command == "export":
        with contextlib.closing(open_live(args.db)) as conn:
            totals = export(conn, archive, cutoff_ms(args.older_than_days))
        print(
            f"Archived: {totals['new']} new and {totals['changed']} changed rows in {totals['days_written']} days; "
            f"{totals['same']} rows were already archived"
        )
        return 0

    if args.command == "search":
        found = 0
        problems: list[str] = []
        tools = set(args.tool) if args.tool else None
        for row in search(archive, args.start, args.end, args.severity, args.src_ip, tools, problems):
            print(row.line.decode("utf-8").rstrip("\n") if args.json else format_row(row.values))
            found += 1
            if found == args.limit:
                break
        for problem in problems:
            print(f"{problem} (results from this day are incomplete)", file=sys.stderr)
        print(f"{found} events", file=sys.stderr)
        return 1 if problems else 0

    if args.command == "test-restore":
        totals = test_restore(archive, args.start, args.end, args.keep)
        print(f"Restored and compared {totals['rows']} rows in {totals['days']} days: all match")
        return 0

    if args.command == "verify":
        totals, problems = verify(archive)
        good = f"OK: {totals['rows']} rows in {totals['days']} days match their checksums"
        bad = "FAILED: the archive has problems"
    else:
        with contextlib.closing(open_live(args.db)) as conn:
            totals, problems = check_prune(conn, archive, cutoff_ms(args.older_than_days))
        good = f"SAFE TO PRUNE: all {totals['rows']} rows older than {args.older_than_days} days are archived"
        bad = "DO NOT PRUNE: the archive does not cover every older row"
    for problem in problems:
        print(problem, file=sys.stderr)
    print(bad if problems else good)
    return 1 if problems else 0


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point."""
    args = build_parser().parse_args(argv)
    try:
        status = run(args)
        sys.stdout.flush()
        return status
    except ArchiveError as exc:
        print(f"honksec-archive: {exc}", file=sys.stderr)
        return 1
    except BrokenPipeError:  # for example `search | head`
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0
    except (sqlite3.Error, OSError) as exc:
        print(f"honksec-archive: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
