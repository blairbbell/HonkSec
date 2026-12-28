#!/usr/bin/env python3
"""
===============================================================================
File: test_honksec_archive.py
Project: HonkSec / event archive tests
Purpose:
  - export: daily files, row counts, repeat runs, late and edited events;
  - verify and check-prune: damage, gaps and edits all block pruning;
  - search: date, severity, source IP and tool filters;
  - test-restore: every value survives the round trip.
  Offline: a temporary database built from flightschool/schema.sql and invented
  events that use RFC 5737 documentation addresses only.

Usage:
  python3 honksec-archive/tests/test_honksec_archive.py
===============================================================================
"""
from __future__ import annotations

import contextlib
import gzip
import importlib.util
import io
import json
import os
import sqlite3
import sys
import tempfile
import tracemalloc
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("honksec_archive", ROOT / "honksec-archive" / "honksec_archive.py")
ha = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = ha
spec.loader.exec_module(ha)

DAY = ha.DAY_MS
D1 = ha.day_number("2026-01-10") * DAY
D2, D3 = D1 + DAY, D1 + 2 * DAY
CUTOFF = D1 + 3 * DAY


class ArchiveTestCase(unittest.TestCase):
    """A live database with five events on three days, and an empty archive folder."""

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)
        self.db = self.dir / "events.db"
        self.conn = sqlite3.connect(self.db)
        self.addCleanup(self.conn.close)
        self.conn.executescript((ROOT / "flightschool" / "schema.sql").read_text(encoding="utf-8"))
        self.add("a", D1 + 5, risk=0, tool="unifi", src="192.0.2.10")
        self.add("b", D1 + 5, risk=3, tool="gooseeye", src="192.0.2.11")
        self.add("c", D2, risk=4, tool="goosetrap", src="198.51.100.7")
        self.add("d", D3 - 1, risk=1, tool="unifi", src="2001:db8::5")
        self.add("e", D3 + 9, risk=3, tool="unifi", src="192.0.2.10")
        self.archive = ha.Archive(self.dir / "archive")

    def add(self, event_id: str, ts_ms: int, risk: int = 0, tool: str = "unifi", src: str = "", **extra) -> None:
        """Insert one live event."""
        row = {
            "event_id": event_id, "ts_ms": ts_ms, "kind": "flow", "source_api": "test", "src_ip": src,
            "title": f"event {event_id}", "risk_code": risk, "risk_label": ha.SEVERITIES[risk], "flags_mask": 0,
            "flags_csv": "", "actionable": 0, "raw_json": "{}", "ingested_at": ts_ms, "source_tool": tool, **extra,
        }  # fmt: skip
        self.conn.execute(f"INSERT INTO events ({','.join(row)}) VALUES ({','.join('?' * len(row))})", [*row.values()])
        self.conn.commit()

    def sql(self, statement: str, *values: object) -> None:
        """Run and commit one statement on the live database."""
        self.conn.execute(statement, values)
        self.conn.commit()

    def export(self, before_ms: int = CUTOFF) -> dict[str, int]:
        """Export through a read-only connection, as the command does."""
        with contextlib.closing(ha.open_live(self.db)) as conn:
            return ha.export(conn, self.archive, before_ms)

    def check(self, before_ms: int = CUTOFF) -> list[str]:
        """Problems that block pruning."""
        with contextlib.closing(ha.open_live(self.db)) as conn:
            return ha.check_prune(conn, self.archive, before_ms)[1]

    def ids(self, **filters: object) -> list[str]:
        """Event ids found by a search."""
        return [row.values["event_id"] for row in ha.search(self.archive, **filters)]

    def data_file(self, name: str) -> Path:
        """The current data file of one day."""
        return self.archive.folder / self.archive.manifest(ha.day_number(name))["file"]

    def cli(self, *args: str) -> tuple[int, str, str]:
        """Run the command line and capture its output."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = ha.main(["--db", str(self.db), "--archive-dir", str(self.archive.folder), *args])
        return status, out.getvalue(), err.getvalue()


class ExportTests(ArchiveTestCase):
    def test_one_file_per_day_with_counts(self) -> None:
        totals = self.export()
        self.assertEqual((totals["new"], totals["days_written"]), (5, 3))
        manifest = self.archive.manifest(D1 // DAY)
        self.assertEqual(manifest["rows"], 2)
        self.assertEqual(manifest["risk_counts"], {"0": 1, "3": 1})
        self.assertEqual(manifest["tool_counts"], {"gooseeye": 1, "unifi": 1})
        with gzip.open(self.data_file("2026-01-10"), "rt", encoding="utf-8") as lines:
            self.assertEqual([json.loads(line)["event_id"] for line in lines], ["a", "b"])

    def test_day_that_is_not_complete_waits(self) -> None:
        self.export(before_ms=D3 + DAY // 2)
        self.assertEqual(self.ids(), ["a", "b", "c", "d"])

    def test_live_database_is_untouched(self) -> None:
        before = self.conn.execute("SELECT * FROM events").fetchall()
        self.export()
        self.assertEqual(self.conn.execute("SELECT * FROM events").fetchall(), before)
        with contextlib.closing(ha.open_live(self.db)) as conn, self.assertRaises(sqlite3.OperationalError):
            conn.execute("DELETE FROM events")

    def test_repeat_run_writes_nothing(self) -> None:
        self.export()
        before = {path.name: path.stat().st_mtime_ns for path in self.archive.folder.glob("events-*")}
        totals = self.export()
        self.assertEqual((totals["days_written"], totals["same"]), (0, 5))
        self.assertEqual({p.name: p.stat().st_mtime_ns for p in self.archive.folder.glob("events-*")}, before)

    def test_late_and_edited_events_merge_with_pruned_ones(self) -> None:
        self.export()
        self.sql("DELETE FROM events WHERE event_id = 'a'")
        self.sql("UPDATE events SET known_noise = 1 WHERE event_id = 'b'")
        self.add("late", D1 + 7)
        totals = self.export()
        self.assertEqual((totals["new"], totals["changed"], totals["days_written"]), (1, 1, 1))
        rows = {row.values["event_id"]: row.values for row in ha.search(self.archive, end_ms=D2)}
        self.assertEqual(sorted(rows), ["a", "b", "late"])
        self.assertEqual(rows["b"]["known_noise"], 1)
        self.assertEqual(ha.verify(self.archive)[1], [])  # and the replaced file is gone

    def test_failed_write_keeps_the_previous_version(self) -> None:
        self.export()
        self.add("late", D1 + 7)
        for broken in ("fsync", "replace"):
            with self.subTest(broken), mock.patch.object(ha.os, broken, side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    self.export()
            self.assertEqual(self.ids(end_ms=D2), ["a", "b"])
            self.assertEqual(ha.verify(self.archive)[1], [])
        self.assertEqual(list(self.archive.folder.glob(".tmp-*")), [])

    def test_damaged_day_is_not_overwritten(self) -> None:
        self.export()
        path = self.data_file("2026-01-10")
        path.write_bytes(path.read_bytes()[:-12])
        self.add("late", D1 + 7)
        with self.assertRaises(ha.ArchiveError):
            self.export()
        self.assertTrue(path.exists())

    def test_files_are_private(self) -> None:
        self.export()
        self.assertEqual(self.archive.folder.stat().st_mode & 0o777, 0o700)
        for path in self.archive.folder.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600, path.name)

    def test_second_export_at_once_is_refused(self) -> None:
        with self.archive.lock(), self.assertRaisesRegex(ha.ArchiveError, "already running"):
            self.export()


class VerifyTests(ArchiveTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.export()

    def test_clean_archive(self) -> None:
        totals, problems = ha.verify(self.archive)
        self.assertEqual((totals["rows"], totals["days"], problems), (5, 3, []))

    def rewrite(self, change) -> None:
        """Replace the first day's data with valid gzip holding altered lines."""
        path = self.data_file("2026-01-10")
        lines = gzip.decompress(path.read_bytes()).splitlines(keepends=True)
        path.write_bytes(gzip.compress(b"".join(change(lines))))

    def test_every_kind_of_damage_is_found(self) -> None:
        path = self.data_file("2026-01-10")
        good = path.read_bytes()
        damage = {
            "flipped byte": lambda: path.write_bytes(good[:40] + bytes([good[40] ^ 1]) + good[41:]),
            "cut short": lambda: path.write_bytes(good[: len(good) // 2]),
            "trailing data": lambda: path.write_bytes(good + b"x"),
            "empty": lambda: path.write_bytes(b""),
            "missing row": lambda: self.rewrite(lambda lines: lines[1:]),
            "repeated row": lambda: self.rewrite(lambda lines: lines + lines[-1:]),
            "edited row": lambda: self.rewrite(lambda lines: [lines[0].replace(b"event a", b"event z"), lines[1]]),
            "not JSON": lambda: self.rewrite(lambda lines: [b"[1]\n", b"oops\n"]),
            "missing file": path.unlink,
        }
        for name, apply in damage.items():
            with self.subTest(name):
                apply()
                self.assertEqual(len(ha.verify(self.archive)[1]), 1)
                self.assertTrue(self.check())
                path.write_bytes(good)
        self.assertEqual(self.check(), [])

    def test_bad_manifests_are_found(self) -> None:
        path = self.archive.manifest_path(D1 // DAY)
        good = json.loads(path.read_text())
        for change in ({"rows": 9}, {"risk_counts": {}}, {"version": 2}, {"file": "../x.db"}, {"day": "2026-01-11"}):
            with self.subTest(change):
                path.write_text(json.dumps({**good, **change}))
                self.assertTrue(ha.verify(self.archive)[1])
                self.assertTrue(self.check())
        path.write_text("{")
        self.assertTrue(ha.verify(self.archive)[1])

    def test_data_file_without_manifest_is_reported(self) -> None:
        self.archive.manifest_path(D1 // DAY).unlink()
        self.assertIn("no valid manifest", ha.verify(self.archive)[1][0])


class CheckPruneTests(ArchiveTestCase):
    def test_no_archive_blocks(self) -> None:
        self.assertEqual(len(self.check()), 3)

    def test_complete_archive_passes_even_after_pruning(self) -> None:
        self.export()
        self.assertEqual(self.check(), [])
        self.sql("DELETE FROM events WHERE risk_code <= 1")
        self.assertEqual(self.check(), [])

    def test_new_or_edited_row_blocks_until_exported(self) -> None:
        self.export()
        for statement in (
            "UPDATE events SET title = 'edited' WHERE event_id = 'c'",
            "UPDATE events SET event_id = 'c2' WHERE event_id = 'c'",
            "UPDATE events SET dst_ip = NULL WHERE event_id = 'c2'",
        ):
            with self.subTest(statement):
                self.sql(statement)
                self.assertEqual(len(self.check()), 1)
                self.export()
                self.assertEqual(self.check(), [])

    def test_cutoff_inside_an_unarchived_day_blocks(self) -> None:
        self.export(before_ms=D3)
        self.assertEqual(self.check(before_ms=D3), [])
        self.assertEqual(len(self.check(before_ms=D3 + 10)), 1)

    def test_caller_can_check_and_delete_in_one_transaction(self) -> None:
        self.export()
        self.conn.execute("BEGIN IMMEDIATE")
        totals, problems = ha.check_prune(self.conn, self.archive, CUTOFF)
        self.assertEqual((totals["rows"], problems), (5, []))
        self.assertEqual(self.conn.execute("DELETE FROM events WHERE ts_ms < ?", (CUTOFF,)).rowcount, 5)
        self.conn.commit()


class SearchTests(ArchiveTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.export()

    def test_filters(self) -> None:
        net = ha.parse_network
        for filters, expected in (
            ({}, ["a", "b", "c", "d", "e"]),
            ({"start_ms": D2, "end_ms": D3}, ["c", "d"]),
            ({"start_ms": D2 + 1}, ["d", "e"]),
            ({"risk_codes": {3, 4}}, ["b", "c", "e"]),
            ({"src_net": net("192.0.2.10")}, ["a", "e"]),
            ({"src_net": net("192.0.2.0/24")}, ["a", "b", "e"]),
            ({"src_net": net("2001:DB8:0::5")}, ["d"]),
            ({"tools": {"gooseeye", "goosetrap"}}, ["b", "c"]),
            ({"tools": {"unifi"}, "risk_codes": {3}, "src_net": net("192.0.2.10")}, ["e"]),
            ({"tools": {"absent"}}, []),
        ):
            with self.subTest(filters):
                self.assertEqual(self.ids(**filters), expected)

    def test_days_that_cannot_match_are_not_opened(self) -> None:
        self.data_file("2026-01-10").unlink()
        self.assertEqual(self.ids(risk_codes={4}), ["c"])
        self.assertEqual(self.ids(start_ms=D2), ["c", "d", "e"])

    def test_damaged_day_does_not_hide_the_others(self) -> None:
        self.data_file("2026-01-10").unlink()
        status, out, err = self.cli("search")
        self.assertEqual((status, len(out.splitlines())), (1, 3))
        self.assertIn("2026-01-10", err)

    def test_command_line(self) -> None:
        args = ("search", "--from", "2026-01-11", "--to", "2026-01-12", "--severity", "high,critical")
        status, out, _ = self.cli(*args)
        self.assertEqual((status, len(out.splitlines())), (0, 2))
        self.assertIn("CRITICAL", out)
        _, out, _ = self.cli(*args, "--json", "--limit", "1")
        self.assertEqual(json.loads(out)["event_id"], "c")

    def test_terminal_control_characters_are_removed(self) -> None:
        self.add("evil", D1 + 8, title="x\x1b[2J\r\ny\u202ez")
        self.export()
        _, out, _ = self.cli("search", "--to", "2026-01-10")
        self.assertEqual(len(out.splitlines()), 3)
        self.assertNotRegex(out, "[\x1b\r\u202e]")


class RestoreTests(ArchiveTestCase):
    def test_every_value_survives(self) -> None:
        self.add("odd", D2 + 3, message=None, title='" \\ \n \u2028 \U0001fabf', raw_json=b"\0\xff", src_port=2**62)
        self.export()
        keep = self.dir / "restored.db"
        totals = ha.test_restore(self.archive, keep=str(keep))
        self.assertEqual((totals["rows"], totals["days"]), (6, 3))
        columns = ",".join(ha.table_columns(self.conn))
        query = f"SELECT {columns} FROM events ORDER BY ts_ms, event_id"
        with contextlib.closing(sqlite3.connect(keep)) as restored:
            self.assertEqual(restored.execute(query).fetchall(), self.conn.execute(query).fetchall())
        self.assertEqual(keep.stat().st_mode & 0o777, 0o600)

    def test_column_added_between_exports(self) -> None:
        self.export()
        self.sql("DELETE FROM events WHERE event_id = 'a'")
        self.sql("ALTER TABLE events ADD COLUMN src_device TEXT DEFAULT 'x'")
        self.export()
        self.assertEqual(ha.test_restore(self.archive)["rows"], 5)

    def test_a_value_lost_in_the_restore_is_caught(self) -> None:
        self.export()
        real = ha.live_rows

        def lossy(*args):
            for row in real(*args):
                yield ha.make_row({**row.values, "title": ""})

        with mock.patch.object(ha, "live_rows", lossy), self.assertRaisesRegex(ha.ArchiveError, "differs"):
            ha.test_restore(self.archive)

    def test_existing_file_and_empty_range_are_refused(self) -> None:
        self.export()
        status, _, err = self.cli("test-restore", "--keep", str(self.db))
        self.assertEqual(status, 1)
        self.assertIn("already exists", err)
        new = self.dir / "new.db"
        self.assertEqual(self.cli("test-restore", "--from", "2027-01-01", "--keep", str(new))[0], 1)
        self.assertFalse(new.exists())


class CommandTests(ArchiveTestCase):
    def test_export_verify_check_restore(self) -> None:
        self.assertEqual(self.cli("check-prune")[0], 1)
        for command in ("export", "verify", "check-prune", "test-restore"):
            with self.subTest(command):
                self.assertEqual(self.cli(command)[0], 0)

    def test_missing_database(self) -> None:
        self.db = self.dir / "absent.db"
        self.assertEqual(self.cli("export")[0], 2)
        self.assertEqual(self.cli("check-prune")[0], 2)
        self.assertFalse(os.path.exists(self.db))

    def test_memory_does_not_grow_with_rows(self) -> None:
        body = json.dumps({"payload": "x" * 2000})
        self.conn.executemany(
            "INSERT INTO events (event_id, ts_ms, kind, source_api, risk_code, risk_label, flags_mask, flags_csv,"
            " actionable, raw_json, ingested_at) VALUES (?, ?, 'flow', 't', 0, 'INFO', 0, '', 0, ?, 0)",
            ((f"bulk{n}", D1 + n, body) for n in range(5000)),  # about 10 MB in one day
        )
        self.conn.commit()
        tracemalloc.start()
        self.addCleanup(tracemalloc.stop)
        self.export()
        self.assertEqual(self.check(), [])
        self.assertEqual(len(self.ids(risk_codes={4})), 1)
        self.assertLess(tracemalloc.get_traced_memory()[1], 3_000_000)


if __name__ == "__main__":
    unittest.main()
