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

import json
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


class GotoAndReturnInOutputTests(unittest.TestCase):
    def test_goto_chain_without_final_drop_and_accept_policy_alerts(self):
        # Reviewer reproduction: KS ends without a verdict; a goto does not come back,
        # so the ACCEPT policy of OUTPUT decides.
        k = killswitch(["-P OUTPUT ACCEPT", "-A OUTPUT -g KS", "-N KS", "-A KS -o tun0 -j ACCEPT"])
        self.assertEqual(k["state"], "alert", k["reason"])

    def test_bare_return_in_output_with_accept_policy_alerts(self):
        # Reviewer reproduction: RETURN in a built-in chain applies its policy.
        k = killswitch(["-P OUTPUT ACCEPT", "-A OUTPUT -j RETURN", "-A OUTPUT -j DROP"])
        self.assertEqual(k["state"], "alert", k["reason"])

    def test_partial_goto_to_chain_that_falls_through_with_accept_policy_alerts(self):
        # UDP packets goto KS, which falls through; they get the OUTPUT policy, not the later DROP.
        k = killswitch(["-P OUTPUT ACCEPT", "-N KS", "-A OUTPUT -p udp -g KS",
                        "-A KS -o tun0 -j ACCEPT", "-A OUTPUT -j DROP"])
        self.assertEqual(k["state"], "alert", k["reason"])

    def test_goto_inside_jumped_chain_falls_back_to_accept_policy_alerts(self):
        # OUTPUT jumps to A; A gotos B; B returns, which leaves A (goto), and A was
        # entered by a jump, so the packet is back in OUTPUT and meets its ACCEPT policy.
        k = killswitch(["-P OUTPUT ACCEPT", "-N A", "-N B", "-A OUTPUT -j A", "-A A -g B",
                        "-A B -j RETURN", "-A A -j DROP"])
        self.assertEqual(k["state"], "alert", k["reason"])

    def test_goto_chain_without_final_drop_and_drop_policy_is_ok(self):
        k = killswitch(["-P OUTPUT DROP", "-A OUTPUT -g KS", "-N KS", "-A KS -o tun0 -j ACCEPT"])
        self.assertEqual(k["state"], "ok", k["reason"])

    def test_bare_return_in_output_with_drop_policy_is_ok(self):
        k = killswitch(["-P OUTPUT DROP", "-A OUTPUT -j RETURN", "-A OUTPUT -o eth0 -j ACCEPT"])
        self.assertEqual(k["state"], "ok", k["reason"])

    def test_jump_chain_without_final_drop_caught_by_later_drop_is_ok(self):
        # Unlike goto, a jump comes back to the next rule of the caller.
        k = killswitch(["-P OUTPUT ACCEPT", "-N KS", "-A OUTPUT -j KS", "-A KS -o tun0 -j ACCEPT",
                        "-A OUTPUT -j DROP"])
        self.assertEqual(k["state"], "ok", k["reason"])

    def test_chain_loop_is_not_ok(self):
        k = killswitch(["-P OUTPUT DROP", "-N A", "-N B", "-A OUTPUT -j A", "-A A -j B", "-A B -j A"])
        self.assertNotEqual(k["state"], "ok", k["reason"])


if __name__ == "__main__":
    unittest.main()
