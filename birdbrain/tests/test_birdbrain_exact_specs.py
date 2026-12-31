#!/usr/bin/env python3
# =============================================================================
# File: birdbrain/tests/test_birdbrain_exact_specs.py
# Project: BirdBrain (HonkSec / BirdBrain Behavioral Fingerprinter)
# Purpose:
#   Regression check for issue #32. Three BirdBrain core functions used to
#   promise only an upper bound (result <= 100 or result <= 4), so a stub that
#   always returned 0 would still verify. They now promise an exact result:
#
#     add_score_clamped  == specs.add_score_clamped  (min(100, cur + delta))
#     classify_host      == specs.classify_host      (first-match rule order)
#     evaluate_severity  == specs.evaluate_severity  (first-match rule order)
#
#   This test reads the Rattle source and its AnTT specs as text and fails if
#   any of those exact postconditions is removed or weakened back to a bound,
#   or if the matching spec definition disappears. It needs no Rattle
#   toolchain, so it also runs in the FlightSchool sandbox. It does not run the
#   prover itself: the proofs are checked when birdbrain-audit is built with
#   Bazel, and the always-0 mutants were confirmed to fail that build.
#
# Run:
#   python3 birdbrain/tests/test_birdbrain_exact_specs.py
# =============================================================================

import re
import unittest
from pathlib import Path

CORE = Path(__file__).resolve().parents[1] / "rattle" / "core"
LIB_RT = CORE / "src" / "lib.rt"
SPECS = CORE / "specs" / "Lib.antt"

# function name -> (exact spec call expected in its ensures clause, parameter names)
EXACT = {
    "add_score_clamped": ("specs.add_score_clamped cur delta", ["cur", "delta"]),
    "classify_host": (
        "specs.classify_host days_observed baseline_frozen sensitive_port_probes deviation_score",
        ["days_observed", "baseline_frozen", "sensitive_port_probes", "deviation_score"],
    ),
    "evaluate_severity": (
        "specs.evaluate_severity classification deviation_score sensitive_port_probes",
        ["classification", "deviation_score", "sensitive_port_probes"],
    ),
}


def function_contract(source: str, name: str) -> str:
    """Return the text between a function's signature and its opening brace,
    which is where its requires/ensures clauses live."""
    m = re.search(r"pub fn " + re.escape(name) + r"\s*\(", source)
    if not m:
        raise AssertionError(f"{name} not found in {LIB_RT.name}")
    start = m.end()
    # Ensures clauses use braces too, so the body starts at the first "{"
    # that sits alone on its own line.
    brace = re.compile(r"\n\{\s*\n").search(source, start).start()
    return source[start:brace]


def ensures_clauses(contract: str) -> list[str]:
    """Split a contract into its ensures clauses (named or unnamed)."""
    parts = re.split(r"\bensures\b", contract)[1:]
    return [" ".join(p.split()) for p in parts]


class ExactSpecRegression(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lib = LIB_RT.read_text(encoding="utf-8")
        cls.specs = SPECS.read_text(encoding="utf-8")

    def test_each_function_promises_its_exact_spec(self):
        for name, (call, _params) in EXACT.items():
            with self.subTest(function=name):
                clauses = ensures_clauses(function_contract(self.lib, name))
                exact = [c for c in clauses if re.fullmatch(r"(?:\w+\s*)?\{\s*result ≡ " + re.escape(call) + r"\s*\}", c)]
                self.assertTrue(
                    exact,
                    f"{name} must ensure result ≡ {call}; found ensures clauses: {clauses}",
                )

    def test_no_function_relies_on_a_bound_alone(self):
        # A clause that only says result ≤ N is the weak form from issue #32.
        for name in EXACT:
            with self.subTest(function=name):
                clauses = ensures_clauses(function_contract(self.lib, name))
                self.assertTrue(
                    any("≡" in c for c in clauses),
                    f"{name} only has bound-style ensures clauses: {clauses}",
                )

    def test_upper_bounds_are_kept(self):
        # The original range bounds stay as extra named clauses.
        bounds = {"add_score_clamped": "100", "classify_host": "4", "evaluate_severity": "4"}
        for name, bound in bounds.items():
            with self.subTest(function=name):
                clauses = ensures_clauses(function_contract(self.lib, name))
                self.assertTrue(
                    any(re.search(r"result ≤ " + bound + r"\b", c) for c in clauses),
                    f"{name} lost its result ≤ {bound} bound; clauses: {clauses}",
                )

    def test_spec_definitions_exist(self):
        for name, (_call, params) in EXACT.items():
            with self.subTest(spec=name):
                pattern = r"abbrev pub " + re.escape(name) + r"\s*:"
                self.assertRegex(self.specs, pattern, f"specs.{name} is not defined in {SPECS.name}")
                # The definition body must mention every parameter, so it cannot
                # be a constant stub that ignores its inputs.
                body = self.specs[re.search(pattern, self.specs).end():]
                body = body[: body.find("\nabbrev")] if "\nabbrev" in body else body
                for p in params:
                    self.assertIn(p, body, f"specs.{name} does not use {p}")

    def test_clamped_add_spec_is_min_of_100_and_sum(self):
        self.assertRegex(
            self.specs,
            r"add_score_clamped cur delta\s*=\s*min 100 \(cur \+ delta\)",
            "specs.add_score_clamped should be min 100 (cur + delta)",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
