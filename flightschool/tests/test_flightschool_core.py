#!/usr/bin/env python3
"""
===============================================================================
File: test_flightschool_core.py
Project: HonkSec / FlightSchool - tests of the slot admission rule
Purpose:
  The rule exists twice: in the shell runner (fs_admission_code in slots.sh)
  and in the verified Rattle core. These tests keep the two the same.
  1. Static check: fails if the exact postcondition in core/src/lib.rt is
     removed or weakened, if the specification stops using one of its inputs, or
     if an axiom or sorry appears. The proof itself is checked by
     `bazel build //:flightschool-audit`.
  2. The shell function is compared with a third, independent statement of the
     rule on every combination of flags and of below / equal / above.
  3. If FLIGHTSCHOOL_RATTLE_BIN names the compiled binary, it must give the
     same answers. FlightSchool has no Rattle toolchain, so there this part is
     skipped.
Run:
  FLIGHTSCHOOL_RATTLE_BIN=/path/to/flightschool-audit \\
    python3 flightschool/tests/test_flightschool_core.py
===============================================================================
"""
import itertools
import os
import re
import subprocess
import unittest
from pathlib import Path

FS = Path(__file__).resolve().parent.parent
CORE = FS / "rattle" / "core"
BINARY = os.environ.get("FLIGHTSCHOOL_RATTLE_BIN", "")
PARAMS = ("slot readable load_x100 max_load_x100 mem_mb need_mb free_mb floor_mb used_pct guard_pct "
          "settled on_battery busy")


def expected(slot, readable, load, max_load, mem, need, free, floor, used, guard, settled, on_battery, busy):
    """The rule as a list of objections, first one wins."""
    if slot == 1:
        return 0
    objections = [(on_battery, 2), (not readable, 1), (load >= max_load, 3), (mem < need, 4), (free < floor, 5),
                  (used >= guard, 6), (not settled, 7), (busy, 8)]
    return next((code for applies, code in objections if applies), 0)


def rows():
    """Every combination of slot, flags and of a reading just below, at or just above its limit."""
    near = [(limit + d, limit) for limit in (85,) for d in (-1, 0, 1)]
    for slot, flags in itertools.product((1, 2, 3), itertools.product((0, 1), repeat=4)):
        readable, settled, battery, busy = flags
        for load, mem, free, used in itertools.product(near, repeat=4):
            yield (slot, readable, *load, *mem, *free, *used, settled, battery, busy)


class AdmissionRule(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = list(rows())
        cls.want = [expected(*row) for row in cls.rows]
        cls.text = "".join(" ".join(map(str, row)) + "\n" for row in cls.rows)

    def test_shell_runner_follows_the_rule(self):
        script = '. "$1"; while read -ra row; do fs_admission_code "${row[@]}"; done'
        proc = subprocess.run(["bash", "-c", script, "_", str(FS / "slots.sh")], input=self.text,
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.stderr, "")
        self.assertEqual([int(x) for x in proc.stdout.split()], self.want)

    def test_what_the_rule_guarantees(self):
        self.assertEqual({w for r, w in zip(self.rows, self.want) if r[0] == 1}, {0}, "slot 1 never waits")
        self.assertEqual({w for r, w in zip(self.rows, self.want) if r[0] != 1 and r[11]}, {2}, "never on battery")
        self.assertEqual(set(self.want), set(range(9)), "every reason occurs")

    @unittest.skipUnless(BINARY, "FLIGHTSCHOOL_RATTLE_BIN is not set")
    def test_compiled_core_gives_the_same_answers(self):
        proc = subprocess.run([BINARY], input=self.text, capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual([int(x) for x in proc.stdout.split()], self.want)

    @unittest.skipUnless(BINARY, "FLIGHTSCHOOL_RATTLE_BIN is not set")
    def test_compiled_core_refuses_bad_rows(self):
        good = "2 1 0 8 9 8 9 8 1 85 1 0 0"
        for bad in ("", good + " 0", good[:-2], good[:-1] + "2", good.replace("85", "-1"), good.replace("85", "x")):
            with self.subTest(row=bad):
                proc = subprocess.run([BINARY], input=f"{good}\n{bad}\n", capture_output=True, text=True, timeout=20)
                self.assertEqual(proc.returncode, 2)


class ExactContract(unittest.TestCase):
    """The proof only means something while the contract stays exact."""

    @classmethod
    def setUpClass(cls):
        cls.lib = (CORE / "src" / "lib.rt").read_text(encoding="utf-8")
        cls.specs = (CORE / "specs" / "Lib.antt").read_text(encoding="utf-8")
        cls.proofs = (CORE / "proofs" / "Lib.antt").read_text(encoding="utf-8")

    def test_exact_postcondition(self):
        m = re.search(r"\npub fn admission_code\((.*?)\) -> u8\n(.*?)\n\{\n", self.lib, re.S)
        self.assertIsNotNone(m)
        self.assertEqual(re.findall(r"(\w+):", m.group(1)), PARAMS.split())
        self.assertIn(f"ensures {{ result ≡ specs.admission_code {PARAMS} }}", " ".join(m.group(2).split()))
        self.assertNotIn("requires", m.group(2), "every input must be covered")
        self.assertEqual(re.findall(r"^\s*(?:pub )?(?:const )?fn (\w+)", self.lib, re.M), ["admission_code"])

    def test_specification_uses_every_input(self):
        m = re.search(rf"^admission_code {PARAMS} =\s(.*)\Z", self.specs, re.M | re.S)
        self.assertIsNotNone(m)
        for param in PARAMS.split():
            self.assertRegex(m.group(1), rf"\b{param}\b")

    def test_total_without_axioms(self):
        self.assertIn("\n#![total]\n", self.lib)
        for text in (self.lib, self.specs, self.proofs):
            code = re.sub(r"(--|//).*", "", text)
            self.assertNotRegex(code, r"\b(axiom|sorry|admit|assume|trusted|unsafe)\b")


if __name__ == "__main__":
    unittest.main(verbosity=2)
