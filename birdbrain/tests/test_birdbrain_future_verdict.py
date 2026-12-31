#!/usr/bin/env python3
"""
===============================================================================
File: test_birdbrain_future_verdict.py
Project: HonkSec / BirdBrain tests
Purpose:
  A BirdBrain verdict whose evaluation time lies in the future used to get age
  0, so it counted as fresh and a frozen NOMINAL verdict could quiet alerts.
  Now the verdict reader follows GooseWatch's Rattle rule: up to 60 seconds of
  clock skew is still fresh, anything further ahead is stale, with confidence 0
  and no baseline behavior match, so it can never quiet anything.
  Offline, with invented data only.

Usage:
  python3 birdbrain/tests/test_birdbrain_future_verdict.py
===============================================================================
"""
from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def load(name: str, rel: str):
    """Import a sensor script by path."""
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


verdicts = load("birdbrain_verdict", "birdbrain/sensor/birdbrain_verdict.py")
NOW = 1_780_000_000_000
DEVICE = "192.0.2.142"


def row(offset_ms: int) -> dict:
    """A frozen NOMINAL profile evaluated offset_ms from NOW (positive = future)."""
    return {
        "profile_key": DEVICE, "host_ip": DEVICE, "days_observed": 9, "maturity": "ESTABLISHED",
        "baseline_frozen": 1, "live_classification": "NOMINAL", "last_evaluated_ms": NOW + offset_ms,
        "baseline_dst_ports_json": "[443]",
    }


class FutureVerdict(unittest.TestCase):
    def lookup(self, offset_ms: int):
        doc = verdicts.build_verdicts_document([row(offset_ms)], now_ms=NOW)
        store = verdicts.VerdictStore(doc=doc, now_ms=NOW)
        return store.lookup(ip=DEVICE, behavior_type="dst_port", behavior_value="443")

    def test_current_verdict_is_fresh(self) -> None:
        v = self.lookup(-60_000)
        self.assertFalse(v.stale)
        self.assertGreater(v.confidence, 0)

    def test_small_future_skew_is_still_fresh(self) -> None:
        for ahead in (30_000, 60_000):
            v = self.lookup(ahead)
            self.assertFalse(v.stale, ahead)
            self.assertEqual(v.age_sec, 0)
            self.assertGreater(v.confidence, 0)

    def test_far_future_verdict_is_stale_and_cannot_quiet(self) -> None:
        for ahead in (60_001, 3600_000, 30 * 24 * 3600_000):
            v = self.lookup(ahead)
            self.assertTrue(v.stale, ahead)
            self.assertEqual(v.confidence, 0)
            self.assertIsNone(v.behavior_known)

    def test_published_record_of_far_future_verdict_has_no_confidence(self) -> None:
        rec = verdicts.compute_verdict_record(row(3600_000), NOW)
        self.assertEqual(rec["confidence"], 0)
        self.assertGreater(verdicts.compute_verdict_record(row(30_000), NOW)["confidence"], 0)

    def test_old_verdict_is_still_stale(self) -> None:
        self.assertTrue(self.lookup(-7 * 3600_000).stale)


if __name__ == "__main__":
    unittest.main()
