#!/usr/bin/env python3
"""
===============================================================================
File: test_rattle_runner.py
Project: HonkSec / shared helper tests
Purpose:
  rattle_runner: one process per batch, answers in input order, strict columns,
  and an explicit fallback. A small Python script stands in for a compiled scorer.
  Offline.

Usage:
  python3 honksec_common/tests/test_rattle_runner.py
===============================================================================
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from honksec_common import rattle_runner as rr  # noqa: E402

# Doubles column 1 when column 2 is 1. Answers in reverse order, because the order must
# not matter. Special values of column 1 trigger the failures that the tests need.
SCORER = """#!{python}
import sys, time
out = []
for line in sys.stdin.buffer.read().decode().splitlines():
    key, number, double = line.split("\\t")
    if number == "901": time.sleep(30)
    if number == "902": sys.exit("bad things happened")
    if number == "903": continue
    if number == "904": out.append(key + "\\tHIGH"); continue
    if number == "905": out.append("77\\t1\\tLOW")
    if number == "906": out.append(key + "\\t1\\tLOW")
    if number == "907": sys.stdout.buffer.write(b"\\xff\\n")
    value = int(number) * (2 if double == "1" else 1)
    out.append("\\t".join([key, str(value), "HIGH" if value > 10 else "LOW"]))
print("\\n".join(reversed(out)))
"""

WRITE = rr.columns(rr.whole_number(0, 999), rr.flag)
READ = rr.columns(rr.whole_number(), rr.one_of("LOW", "HIGH"))


def python_version(row):
    """The stand-in scorer's rule in Python."""
    value = row[0] * (2 if row[1] else 1)
    return value, "HIGH" if value > 10 else "LOW"


class RattleRunner(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.scorer = self.script("scorer", SCORER.replace("{python}", sys.executable))

    def script(self, name: str, text: str) -> str:
        """Write an executable stand-in."""
        path = self.folder / name
        path.write_text(text, encoding="utf-8")
        path.chmod(0o755)
        return str(path)

    def run_batch(self, items, command=None, **options):
        options = {"write": WRITE, "read": READ, **options}
        return rr.run_batch(self.scorer if command is None else command, items, **options)

    def test_one_process_answers_the_batch_in_input_order(self) -> None:
        items = [(n, n % 2 == 0) for n in range(500)]
        with mock.patch.object(rr.subprocess, "run", side_effect=subprocess.run) as run:
            result = self.run_batch(items)
        self.assertEqual(run.call_count, 1)
        self.assertEqual(result.rows, [python_version(item) for item in items])
        self.assertEqual((result.engine, result.error, result.rejected), ("rattle", "", []))
        self.assertEqual((result.rows_in, result.rows_out), (500, 500))
        self.assertGreaterEqual(result.duration_ms, 0)

    def test_fallback_gives_the_same_answers_and_says_so(self) -> None:
        items = [(3, 0), (6, 1), ("bad", 1), (12, 0)]
        verified = self.run_batch(items)
        fallback = self.run_batch(items, command="/nonexistent/scorer", fallback=python_version)
        self.assertEqual(fallback.rows, verified.rows)
        self.assertEqual(fallback.rejected, verified.rejected)
        self.assertEqual(fallback.engine, "fallback")
        self.assertIn("not found", fallback.error)

    def test_missing_scorer_without_fallback_is_an_error_even_without_rows(self) -> None:
        for command in ("", [], "/nonexistent/scorer"):
            for items in ([], [(1, 0)]):
                with self.subTest(command=command, items=items), self.assertRaises(rr.ScorerUnavailable):
                    self.run_batch(items, command=command)

    def test_no_valid_rows_start_no_process(self) -> None:
        with mock.patch.object(rr.subprocess, "run") as run:
            empty, invalid = self.run_batch([]), self.run_batch([("x", 0)])
        run.assert_not_called()
        self.assertEqual((empty.rows, empty.engine), ([], "rattle"))
        self.assertEqual((invalid.rows, invalid.rows_out), ([None], 0))

    def test_malformed_input_rows_are_rejected_alone(self) -> None:
        items = [(1, 0), (1,), (5000, 0), (1.5, 0), (1, "maybe"), None, (2, 1)]
        result = self.run_batch(items)
        self.assertEqual(result.rows, [(1, "LOW"), None, None, None, None, None, (4, "LOW")])
        self.assertEqual([r.row for r in result.rejected], [1, 2, 3, 4, 5])
        self.assertIn("1 columns instead of 2", result.rejected[0].reason)
        self.assertEqual((result.rows_in, result.rows_out), (7, 2))

    def test_text_that_would_break_the_format_is_rejected(self) -> None:
        for text in ("a\tb", "a\nb", "a\rb", "\ud800"):
            with self.subTest(text=text):
                result = self.run_batch([text], write=lambda t: (t, 0))
                self.assertEqual((result.rows, len(result.rejected)), ([None], 1))

    def test_missing_or_malformed_answers_are_rejected_alone(self) -> None:
        result = self.run_batch([(1, 0), (903, 0), (904, 0)], fallback=python_version)
        self.assertEqual(result.rows, [(1, "LOW"), None, None])
        self.assertEqual(result.engine, "rattle")
        self.assertIn("no answer", result.rejected[0].reason)
        self.assertIn("unexpected answer", result.rejected[1].reason)

    def test_all_or_nothing_uses_the_fallback_for_the_whole_batch(self) -> None:
        items = [(1, 0), (904, 0)]
        result = self.run_batch(items, fallback=python_version, all_or_nothing=True)
        self.assertEqual((result.rows, result.engine), ([(1, "LOW"), (904, "HIGH")], "fallback"))
        with self.assertRaises(rr.ScorerUnavailable):
            self.run_batch(items, all_or_nothing=True)

    def test_failures_of_the_scorer_reach_the_fallback(self) -> None:
        cases = {
            901: "longer than 0.5 s",
            902: "exit code 1: bad things happened",
            903: "answered no row",
            905: "not sent",
            906: "twice",
            907: "not UTF-8",
        }
        for number, message in cases.items():
            with self.subTest(message):
                timeout = 0.5 if number == 901 else 30
                result = self.run_batch([(number, 0)], fallback=python_version, timeout_sec=timeout)
                self.assertEqual((result.rows, result.engine), ([(number, "HIGH")], "fallback"))
                self.assertIn(message, result.error)
                with self.assertRaisesRegex(rr.ScorerUnavailable, message):
                    self.run_batch([(number, 0)], timeout_sec=timeout)

    def test_a_file_that_cannot_be_run_reaches_the_fallback(self) -> None:
        broken = self.script("broken", "#!/nonexistent/interpreter\n")
        result = self.run_batch([(1, 0)], command=broken, fallback=python_version)
        self.assertEqual((result.rows, result.engine), ([(1, "LOW")], "fallback"))
        self.assertIn("could not be run", result.error)

    def test_fallback_can_reject_a_row(self) -> None:
        def picky(row):
            if row[0] == 2:
                raise ValueError("no rule for 2")
            return python_version(row)

        result = self.run_batch([(1, 0), (2, 0)], command="", fallback=picky)
        self.assertEqual(result.rows, [(1, "LOW"), None])
        self.assertIn("no rule for 2", result.rejected[0].reason)

    def test_command_with_arguments_is_not_run_by_a_shell(self) -> None:
        echo = self.script(
            "echo", f"#!{sys.executable}\nimport sys\nfor n in sys.stdin: print(n.split()[0], *sys.argv[1:], sep='\\t')\n"
        )
        result = self.run_batch([(1, 0)], command=[echo, "--classify", "$(id); x"], read=tuple)
        self.assertEqual(result.rows, [("--classify", "$(id); x")])

    def test_scorer_without_an_id_column(self) -> None:
        total = self.script("total", f"#!{sys.executable}\nimport sys\nfor n in sys.stdin: print(sum(map(int, n.split())))\n")
        result = self.run_batch([(4, 1), (7, 0)], command=total, read=rr.columns(int), number_rows=False)
        self.assertEqual(result.rows, [(5,), (7,)])
        with self.assertRaisesRegex(rr.ScorerUnavailable, "1 answers for 2 rows"):
            one = self.script("one", f"#!{sys.executable}\nimport sys\nsys.stdin.read()\nprint(1)\n")
            self.run_batch([(4, 1), (7, 0)], command=one, read=rr.columns(int), number_rows=False)


if __name__ == "__main__":
    unittest.main()
