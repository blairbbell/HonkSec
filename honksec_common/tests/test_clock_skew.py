#!/usr/bin/env python3
"""
===============================================================================
File: test_clock_skew.py
Project: HonkSec / honksec_common tests
Purpose:
  Parity checks for time constants that exist in more than one place:
    - the future clock-skew limit (60 s) in honksec_common.clock_skew, in
      GooseWatch's Rattle core (freshness), and in the copies honksec-status
      and BirdBrain's verdict reader load;
    - BirdBrain's 7-day maturity window in birdbrain.py and in its Rattle core.

Usage:
  python3 honksec_common/tests/test_clock_skew.py
===============================================================================
"""
from __future__ import annotations

import importlib.util
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from honksec_common.clock_skew import FUTURE_SKEW_MS  # noqa: E402


def load(name: str, rel: str):
    """Import a script by path."""
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class ClockSkewParity(unittest.TestCase):
    def test_rattle_future_limit_matches_shared_constant(self) -> None:
        src = (ROOT / "goosewatch" / "rattle" / "core" / "src" / "lib.rt").read_text(encoding="utf-8")
        limits = re.findall(r"ahead_ms > (\d+)", src)
        self.assertEqual(limits, [str(FUTURE_SKEW_MS)])

    def test_status_and_birdbrain_use_shared_constant(self) -> None:
        status = load("honksec_status", "honksec-status/honksec_status.py")
        verdict = load("birdbrain_verdict", "birdbrain/sensor/birdbrain_verdict.py")
        self.assertEqual(status.FUTURE_SKEW_MS, FUTURE_SKEW_MS)
        self.assertEqual(verdict.FUTURE_SKEW_MS, FUTURE_SKEW_MS)

    def test_birdbrain_maturity_days_match_rattle(self) -> None:
        birdbrain = load("birdbrain_sensor", "birdbrain/sensor/birdbrain.py")
        src = (ROOT / "birdbrain" / "rattle" / "core" / "src" / "lib.rt").read_text(encoding="utf-8")
        found = re.findall(r"pub const MIN_MATURITY_DAYS: u32 = (\d+);", src)
        self.assertEqual(found, [str(birdbrain.MIN_MATURITY_DAYS)])
        self.assertEqual(birdbrain.MIN_MATURITY_DAYS, 7)


if __name__ == "__main__":
    unittest.main()
