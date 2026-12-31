#!/usr/bin/env python3
"""
===============================================================================
File: test_pelicanbrief_presentation.py
Project: HonkSec / PelicanBrief tests
Purpose:
  Verifies PelicanBrief presentation & operator-actionability fixes:
    - Brief date & stale-brief warning when age exceeds threshold (30h).
    - Concern wording uses 'Blocked or routine events' instead of
      'Blocked perimeter noise'.
    - CrowdSec + UniFi bouncer recommendation lists the specific high-risk
      external IPs (RFC 5737) rather than generic advice.

Usage:
  python3 pelicanbrief/tests/test_pelicanbrief_presentation.py
===============================================================================
"""
from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent


def _load_pb():
    spec = importlib.util.spec_from_file_location(
        "pelicanbrief_pres_test",
        ROOT / "pelicanbrief" / "sensor" / "pelicanbrief.py",
    )
    mod = importlib.util.module_from_spec(spec)
    sys.modules["pelicanbrief_pres_test"] = mod
    spec.loader.exec_module(mod)
    return mod


pb = _load_pb()


class PelicanBriefPresentationTest(unittest.TestCase):
    """Verify date/staleness, wording rename, and IP-specific bouncer actions."""

    def test_staleness_warning_includes_brief_date_when_old(self) -> None:
        now_ms = 1_780_200_000_000
        fresh = pb.format_brief_staleness("2026-12-30", now_ms - 4 * 3_600_000, now_ms=now_ms)
        self.assertFalse(fresh["is_stale"])
        self.assertEqual(fresh["brief_date"], "2026-12-30")
        self.assertEqual(fresh["warning"], "")

        stale = pb.format_brief_staleness("2026-12-28", now_ms - 48 * 3_600_000, now_ms=now_ms)
        self.assertTrue(stale["is_stale"])
        self.assertEqual(stale["brief_date"], "2026-12-28")
        self.assertIn("2026-12-28", stale["warning"])
        self.assertIn("STALE BRIEF", stale["warning"])

    def test_blocked_or_routine_events_label_and_ip_specific_bouncer_action(self) -> None:
        metrics = {
            "blocked_perimeter_noise": {"total": 42},
            "canary_hits": 0,
            "kill_chain_crit": 0,
            "kill_chain_high": 0,
            "priv_esc_hits": 0,
            "high_risk_external_ips": 2,
            "high_signal_findings": [{"src_ip": "203.0.113.44"}],
            "flockwatch_hung": 0,
            "flockwatch_retry_loops": 0,
            "flockwatch_score": 100,
        }
        intel_summary = {
            "top_dossiers": [
                {
                    "ip": "203.0.113.44",
                    "risk_score": 88,
                    "reached_lan": True,
                    "actionable": True,
                    "target_ports": ["443/HTTPS", "22/SSH"],
                },
                {
                    "ip": "198.51.100.77",
                    "risk_score": 74,
                    "reached_lan": False,
                    "actionable": True,
                    "target_ports": ["8080/HTTP-Alt"],
                },
                # Blocked-only low-risk scanner must NOT appear in bouncer action
                {
                    "ip": "192.0.2.99",
                    "risk_score": 34,
                    "reached_lan": False,
                    "actionable": False,
                    "target_ports": ["23/Telnet"],
                },
            ]
        }
        concerns, actions = pb.build_concerns_and_actions(metrics, {}, intel_summary, {})
        joined_concerns = " ".join(concerns)
        joined_actions = " ".join(actions)

        self.assertIn("Blocked or routine events:", joined_concerns)
        self.assertNotIn("Blocked perimeter noise", joined_concerns)
        self.assertIn("203.0.113.44", joined_actions)
        self.assertIn("198.51.100.77", joined_actions)
        self.assertNotIn("192.0.2.99", joined_actions)


if __name__ == "__main__":
    unittest.main(verbosity=2)
