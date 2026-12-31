#!/usr/bin/env python3
"""
===============================================================================
File: test_quarantine_action_call.py
Project: HonkSec / GooseWatch tests
Purpose:
  Regression test verifying that GooseWatch's dashboard containment endpoint
  calls GooseCage.unifi_quarantine_mac() with the valid 'ip=' keyword argument
  (instead of the nonexistent 'target_ip=' keyword that caused TypeError before
  blocking), while preserving GooseCage's confirm/dry-run/safety-blocklist
  checks untouched.

Usage:
  python3 goosewatch/tests/test_quarantine_action_call.py
===============================================================================
"""
from __future__ import annotations

import importlib.util
import inspect
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


cage_mod = _load("goosecage_quar_test", "goosecage/goosecage.py")


class QuarantineActionCallTest(unittest.TestCase):
    """Verify GooseWatch -> GooseCage.unifi_quarantine_mac signature parity and safety."""

    def test_goosewatch_web_passes_ip_keyword_not_target_ip(self) -> None:
        src = (ROOT / "goosewatch" / "web" / "goosewatch-web.py").read_text(encoding="utf-8")
        self.assertNotIn("unifi_quarantine_mac(target, target_ip=", src)
        self.assertIn("unifi_quarantine_mac(target, ip=", src)

    def test_goosecage_unifi_quarantine_mac_accepts_ip_and_enforces_safety(self) -> None:
        sig = inspect.signature(cage_mod.GooseCage.unifi_quarantine_mac)
        self.assertIn("ip", sig.parameters)
        self.assertNotIn("target_ip", sig.parameters)

        with tempfile.TemporaryDirectory(prefix="goosecage-quar-") as td:
            cage = cage_mod.GooseCage(audit_db=Path(td) / "audit.db")
            # Unconfirmed call must still be refused (safety check untouched)
            res_unconf = cage.unifi_quarantine_mac(
                "02:00:00:00:00:42",
                ip="192.0.2.42",
                confirmed=False,
                dry_run=True,
                actor="test",
                reason="unit test",
            )
            self.assertFalse(res_unconf.ok)

            # Confirmed dry-run with ip= must succeed without TypeError
            res_dry = cage.unifi_quarantine_mac(
                "02:00:00:00:00:42",
                ip="192.0.2.42",
                confirmed=True,
                dry_run=True,
                actor="test",
                reason="unit test",
            )
            self.assertTrue(res_dry.ok)
            self.assertTrue(res_dry.dry_run)


if __name__ == "__main__":
    unittest.main(verbosity=2)
