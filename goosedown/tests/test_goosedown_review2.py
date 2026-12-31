#!/usr/bin/env python3
"""
===============================================================================
File: goosedown/tests/test_goosedown_review2.py
Project: HonkSec - GooseDown second review fixes
Purpose:
  Regression tests for the second review's first "Fix before merge" item: a
  RETURN that matches only some traffic in a kill-switch chain was ignored, so
  exceptions that fall back to an ACCEPT policy passed as default-deny.

  The cases are the reviewer's reproductions, plus the safe variants that must
  stay "ok" so the fix does not turn every RETURN into an alert.

  Names are made up and addresses use documentation ranges.
===============================================================================
"""
from __future__ import annotations

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SENSOR_DIR = os.path.join(HERE, "..", "sensor")
sys.path.insert(0, SENSOR_DIR)
sys.path.insert(0, HERE)

import test_goosedown_round2 as fx  # noqa: E402  (fixture helpers)
import test_goosedown_review as rv  # noqa: E402  (kill-switch and snapshot helpers)

gd, r2 = fx.gd, fx.r2
killswitch = rv.killswitch
with_lines = rv.with_lines


class ReturnInKillSwitchChainTests(unittest.TestCase):
    def test_partial_return_in_jumped_chain_with_accept_policy_alerts(self):
        # Reviewer reproduction: UDP to port 9999 returns from KS and meets the ACCEPT policy.
        k = killswitch(["-P OUTPUT ACCEPT", "-N KS", "-A OUTPUT -j KS",
                        "-A KS -o eth0 -p udp -m udp --dport 9999 -j RETURN", "-A KS -j DROP"])
        self.assertEqual(k["state"], "alert", k["reason"])

    def test_partial_return_directly_in_output_with_accept_policy_alerts(self):
        k = killswitch(["-P OUTPUT ACCEPT", "-A OUTPUT -p udp -m udp --dport 9999 -j RETURN",
                        "-A OUTPUT -j DROP"])
        self.assertEqual(k["state"], "alert", k["reason"])

    def test_unconditional_return_in_jumped_chain_with_accept_policy_alerts(self):
        k = killswitch(["-P OUTPUT ACCEPT", "-N KS", "-A OUTPUT -j KS", "-A KS -j RETURN", "-A KS -j DROP"])
        self.assertEqual(k["state"], "alert", k["reason"])

    def test_partial_return_with_drop_policy_is_still_default_deny(self):
        # Returned packets meet the DROP policy, so the kill switch still holds.
        k = killswitch(["-P OUTPUT DROP", "-N KS", "-A OUTPUT -j KS",
                        "-A KS -o eth0 -p udp -m udp --dport 9999 -j RETURN", "-A KS -j DROP"])
        self.assertEqual(k["state"], "ok", k["reason"])

    def test_partial_return_from_jumped_chain_caught_by_later_drop_is_ok(self):
        # A jump returns to the caller, where the following DROP catches the returned packets.
        k = killswitch(["-P OUTPUT ACCEPT", "-N KS", "-A OUTPUT -j KS",
                        "-A KS -p udp -j RETURN", "-A KS -j DROP", "-A OUTPUT -j DROP"])
        self.assertEqual(k["state"], "ok", k["reason"])

    def test_return_for_established_traffic_only_is_ok(self):
        # RETURN limited to replies of established connections cannot match new egress.
        k = killswitch(["-P OUTPUT DROP", "-N KS", "-A OUTPUT -j KS",
                        "-A KS -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN", "-A KS -j DROP"])
        self.assertEqual(k["state"], "ok", k["reason"])


if __name__ == "__main__":
    unittest.main()
