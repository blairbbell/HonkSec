#!/usr/bin/env python3
"""
===============================================================================
File: test_goosefence_core.py
Project: HonkSec / GooseFence - tests of the verified decision core
Purpose:
  1. Static check, modelled on birdbrain/tests/test_birdbrain_exact_specs.py:
     fails if an exact postcondition in core/src/lib.rt is removed or weakened,
     if a specification stops using one of its inputs, or if an axiom or sorry
     appears. It reads text only; the proofs themselves are checked by
     `bazel build //:goosefence-audit`.
  2. Safety properties of the decision table over all 32,768 flag combinations.
  3. If GOOSEFENCE_RATTLE_BIN names the compiled binary: all combinations are
     compared with it, and bad rows must be refused. FlightSchool has no Rattle
     toolchain, so there this part is skipped.
Run:
  GOOSEFENCE_RATTLE_BIN=/path/to/goosefence-audit \\
    python3 goosefence/tests/test_goosefence_core.py
===============================================================================
"""
import itertools
import json
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import reference as ref  # noqa: E402

CORE = HERE.parent / "rattle" / "core"
BINARY = os.environ.get("GOOSEFENCE_RATTLE_BIN", "")

# function -> its parameters, in the order its specification takes them
EXACT = {
    "is_new_to_baseline": "learning baseline_frozen in_baseline",
    "is_likely_reply": "mirror_allow_match mirror_deny_match sensitive_port unprivileged_port",
    "classify_flow": ("addresses_known endpoints_mapped same_vlan service_known deny_match allow_match default_deny "
                      "mirror_allow_match mirror_deny_match sensitive_port unprivileged_port learning "
                      "baseline_frozen in_baseline"),
    "evaluate_severity": "verdict restricted_source sensitive_port",
    "is_alert": "verdict",
    "deviates_from_baseline": "verdict learning baseline_frozen in_baseline",
    "may_learn": "verdict learning",
}


class ExactContracts(unittest.TestCase):
    """The proofs only mean something while the contracts stay exact."""

    @classmethod
    def setUpClass(cls):
        cls.lib = (CORE / "src" / "lib.rt").read_text(encoding="utf-8")
        cls.specs = (CORE / "specs" / "Lib.antt").read_text(encoding="utf-8")
        cls.proofs = (CORE / "proofs" / "Lib.antt").read_text(encoding="utf-8")

    def contract(self, name):
        """Text between a function's parameter list and its body, on one line."""
        m = re.search(r"\npub fn " + name + r"\((.*?)\) -> \w+\n(.*?)\n\{\n", self.lib, re.S)
        self.assertIsNotNone(m, f"{name} not found")
        return re.findall(r"(\w+):", m.group(1)), " ".join(m.group(2).split())

    def test_every_public_function_is_covered(self):
        self.assertEqual(set(re.findall(r"^\s*(?:pub )?(?:const )?fn (\w+)", self.lib, re.M)), set(EXACT))

    def test_exact_postconditions(self):
        for name, params in EXACT.items():
            with self.subTest(function=name):
                declared, contract = self.contract(name)
                self.assertEqual(declared, params.split())
                self.assertIn(f"ensures {{ result ≡ specs.{name} {params} }}", contract)
                self.assertNotIn("requires", contract, "every input must be covered")

    def test_specifications_use_every_input(self):
        for name, params in EXACT.items():
            with self.subTest(spec=name):
                m = re.search(rf"^abbrev pub {name} : .*\n{name} {params} =\s(.*?)(?=\n\n|\Z)", self.specs, re.M | re.S)
                self.assertIsNotNone(m, f"specs.{name} not found")
                for param in params.split():
                    self.assertRegex(m.group(1), rf"\b{param}\b")

    def test_total_without_axioms(self):
        self.assertIn("\n#![total]\n", self.lib)
        for text in (self.lib, self.specs, self.proofs):
            code = re.sub(r"(--|//).*", "", text)
            self.assertNotRegex(code, r"\b(axiom|sorry|admit|assume|trusted|unsafe)\b")


class DecisionTable(unittest.TestCase):
    """What the table must guarantee, checked over every combination."""

    @classmethod
    def setUpClass(cls):
        cls.rows = [dict(zip(ref.FLAGS, bits)) for bits in itertools.product((0, 1), repeat=len(ref.FLAGS))]
        cls.answers = [ref.decide(**row) for row in cls.rows]

    def test_deny_always_wins_between_vlans(self):
        for f, a in zip(self.rows, self.answers):
            if f["deny_match"] and f["addresses_known"] and f["endpoints_mapped"] and not f["same_vlan"]:
                self.assertEqual(a["verdict"], ref.DENY)
                self.assertEqual(a["severity"], 4 if f["restricted_source"] and f["sensitive_port"] else 3)
                self.assertTrue(a["alert"])
                self.assertFalse(a["learn"])

    def test_learning_and_baseline_only_separate_allowed_from_new(self):
        merge = {ref.NEW: ref.ALLOWED}
        plain = {}
        for f, a in zip(self.rows, self.answers):
            rest = tuple(v for k, v in f.items() if k not in ("learning", "baseline_frozen", "in_baseline"))
            verdict = merge.get(a["verdict"], a["verdict"])
            self.assertEqual(plain.setdefault(rest, verdict), verdict)

    def test_unmatched_flows_are_never_allowed_under_default_deny(self):
        for f, a in zip(self.rows, self.answers):
            if f["default_deny"] and not f["allow_match"]:
                self.assertNotIn(a["verdict"], (ref.ALLOWED, ref.NEW))

    @unittest.skipUnless(BINARY, "GOOSEFENCE_RATTLE_BIN is not set")
    def test_compiled_binary_matches_every_combination(self):
        lines = ["\t".join([f"k{i}", *map(str, f.values())]) for i, f in enumerate(self.rows)]
        proc = subprocess.run([BINARY], input="\n".join(lines) + "\n", capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        got = [json.loads(line) for line in proc.stdout.splitlines()]
        self.assertEqual(len(got), 2 ** 15)
        self.assertEqual(got, [{"key": f"k{i}", **a} for i, a in enumerate(self.answers)])

    @unittest.skipUnless(BINARY, "GOOSEFENCE_RATTLE_BIN is not set")
    def test_compiled_binary_refuses_bad_rows(self):
        good = "k\t" + "\t".join("0" * 15)
        for bad in ("", "k", good + "\t0", good[:-2], good[:-1] + "2", good[:-1] + " 1", good[:-1] + "true",
                    good[:-1], good[1:], "# comment"):
            with self.subTest(row=bad):
                proc = subprocess.run([BINARY], input=f"{good}\n{bad}\n{good}\n", capture_output=True, text=True,
                                      timeout=20)
                self.assertEqual(proc.returncode, 2)
        self.assertEqual(subprocess.run([BINARY, "--nope"], capture_output=True, timeout=20).returncode, 2)


if __name__ == "__main__":
    unittest.main()
