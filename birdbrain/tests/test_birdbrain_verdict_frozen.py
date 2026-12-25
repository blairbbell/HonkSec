#!/usr/bin/env python3
"""
===============================================================================
File: test_birdbrain_verdict_frozen.py
Project: HonkSec / BirdBrain tests
Purpose:
  A profile stored the way birdbrain.py and GooseWatch store it (ESTABLISHED,
  baseline_frozen = 1) is published as frozen, and an unfrozen one is not. One
  device never gets the verdict of another that used the same address.
  Offline, with temporary databases and invented data only.

Usage:
  python3 birdbrain/tests/test_birdbrain_verdict_frozen.py
===============================================================================
"""
from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent


def load(name: str, rel: str):
    """Import a sensor script by path."""
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


verdicts = load("birdbrain_verdict", "birdbrain/sensor/birdbrain_verdict.py")

NOW = 1_780_000_000_000  # fixed invented time (ms)
DEVICE = "192.0.2.142"


class FrozenBaseline(unittest.TestCase):
    def lookup(self, maturity: str, frozen: int, cls: str):
        row = {
            "profile_key": DEVICE, "host_ip": DEVICE, "days_observed": 9, "maturity": maturity,
            "baseline_frozen": frozen, "live_classification": cls, "last_evaluated_ms": NOW,
        }
        doc = verdicts.build_verdicts_document([row], now_ms=NOW)
        return verdicts.VerdictStore(doc=doc, now_ms=NOW).lookup(ip=DEVICE)

    def test_established_baseline_counts_as_frozen(self) -> None:
        verdict = self.lookup("ESTABLISHED", 1, "NOMINAL")
        self.assertEqual((verdict.verdict, verdict.baseline_frozen), ("nominal", True))
        self.assertEqual(self.lookup("ESTABLISHED", 1, "BEHAVIORAL_ANOMALY").verdict, "drift")

    def test_unfrozen_profiles_stay_learning(self) -> None:
        for maturity in ("LEARNING", "ESTABLISHED"):
            verdict = self.lookup(maturity, 0, "NOMINAL")
            self.assertEqual((verdict.verdict, verdict.baseline_frozen), ("learning", False), maturity)

    def test_reused_address_does_not_borrow_a_verdict(self) -> None:
        def row(mac: str, seen: list[str]) -> dict:
            return {
                "profile_key": mac, "host_mac": mac, "host_ip": seen[0], "observed_ips": seen,
                "days_observed": 9, "maturity": "ESTABLISHED", "baseline_frozen": 1,
                "live_classification": "NOMINAL", "last_evaluated_ms": NOW,
            }

        first, second, other = "02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03"
        doc = verdicts.build_verdicts_document(
            [row(first, ["192.0.2.1", "192.0.2.9"]), row(second, ["192.0.2.2", "192.0.2.9"])], now_ms=NOW
        )
        store = verdicts.VerdictStore(doc=doc, now_ms=NOW)
        self.assertEqual(store.lookup(ip="192.0.2.9").verdict, "unknown")
        self.assertEqual(store.lookup(ip="192.0.2.9", mac=second).profile_key, second)
        self.assertEqual(store.lookup(ip="192.0.2.1").profile_key, first)
        self.assertEqual(store.lookup(ip="192.0.2.1", mac=other, entity="192.0.2.1").verdict, "unknown")


if __name__ == "__main__":
    unittest.main(verbosity=2)
