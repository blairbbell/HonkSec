#!/usr/bin/env python3
"""
test_failover_windows.py - offline tests for failover maintenance classification.
Uses synthetic events only; run with: python3 goosechain/tests/test_failover_windows.py
"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sensor"))
import failover_windows as fw  # noqa: E402

M = fw.MINUTE_MS
START = 1_000 * M
END = START + 120 * M
POLICY = fw.Policy(primary_host="primary", standby_hosts=frozenset({"standby"}))
WINDOWS = [fw.FailoverWindow(START, END)]


def check(tool, code="", message="", host="standby", ts=START + 5 * M, **extra):
    """Classify one synthetic event against the standard test window."""
    event = dict(ts_ms=ts, source_tool=tool, event_code=code, message=message, src_ip=host, **extra)
    return fw.classify(event, WINDOWS, POLICY, now=END + 300 * M)


class FailoverWindows(unittest.TestCase):
    """Verify that only recognized host-move events inside a window are quieted."""

    def test_window_boundaries(self):
        # The lead-in and settle margins are inclusive.
        self.assertTrue(check("goosesupply", "supply_image_drift", ts=START - 10 * M))
        self.assertFalse(check("goosesupply", "supply_image_drift", ts=START - 11 * M))
        self.assertTrue(check("goosesupply", "supply_image_drift", ts=END + 120 * M))
        self.assertFalse(check("goosesupply", "supply_image_drift", ts=END + 121 * M))
        with self.assertRaises(ValueError):
            fw.FailoverWindow(END, START)

    def test_active_window(self):
        # An active window extends to the current time.
        e = dict(ts_ms=START + M, source_tool="goosesupply", event_code="supply_image_drift", src_ip="standby")
        self.assertTrue(fw.classify(e, [fw.FailoverWindow(START)], POLICY, now=START + 2 * M))

    def test_authentication_stays_visible(self):
        for code in ("AUTH_BRUTE_FORCE_SUCCEEDED", "AUTH_FAILED", "SSH_LOGIN"):
            self.assertFalse(check("goosetrap", code))
            self.assertFalse(check("goosesentinel", code))

    def test_decoys(self):
        code = "canary_tripwire_triggered"
        self.assertTrue(check("goosetrap", code, "Decoy tripped: decoy file missing/deleted"))
        self.assertTrue(check("goosetrap", code, "Decoy tripped: decoy file recreated after deletion", host="primary"))
        self.assertFalse(check("goosetrap", code, "Decoy tripped: decoy file missing/deleted; decoy accessed"))
        self.assertFalse(check("goosetrap", code, "Decoy tripped: metadata/content modified"))
        self.assertFalse(check("goosetrap", code, "Decoy tripped: decoy file missing/deleted", host="other"))
        self.assertFalse(check("goosetrap", code, "Decoy tripped: decoy file missing/deleted",
                               raw_json=json.dumps({"canary_accessed": True})))

    def test_baseline_and_rediscovery(self):
        self.assertFalse(check("goosesentinel", "GOOSESENTINEL_PERSISTENCE_TAMPER", "unexpected content"))
        self.assertFalse(check("goosesupply", "unknown_event"))
        self.assertTrue(check("goosesupply", "supply_container_added", host="primary", ts=END + M))
        self.assertFalse(check("goosesupply", "supply_container_added", host="primary", ts=START + M))
        self.assertFalse(check("goosesupply", "supply_image_drift", host="primary", ts=END + M))

    def test_feeds_and_backups(self):
        self.assertTrue(check("flockwatch", message="Resource classified as feed_stale", host=""))
        self.assertFalse(check("flockwatch", message="Resource classified as process_hung", host=""))
        info = {"failure": "target_unreachable", "failed_at_ms": START + M}
        late = END + 300 * M
        # Backup reports made later are judged by the original failure time.
        e = dict(ts_ms=END + 10 * M, source_tool="henhouse", event_code="backup_integrity:example",
                 message="", raw_json=json.dumps(info))
        self.assertTrue(fw.classify(e, WINDOWS, POLICY, now=late))
        e["raw_json"] = json.dumps({"failure": "dump_failed", "failed_at_ms": START + M})
        self.assertFalse(fw.classify(e, WINDOWS, POLICY, now=late))
        e["raw_json"] = json.dumps(info)
        e["message"] = "ransom_ext=3"
        self.assertFalse(fw.classify(e, WINDOWS, POLICY, now=late))

    def test_correlations(self):
        self.assertTrue(check("goosechain", "GOOSECHAIN_KILL_CHAIN_ACTIVE",
                              "Tactic sources: Exec: 10:00 supply_image_drift(goosesupply) | Count by tool: x"))
        self.assertFalse(check("goosechain", "GOOSECHAIN_KILL_CHAIN_ACTIVE",
                               "Tactic sources: InitAccess: 10:00 AUTH_BRUTE_FORCE_SUCCEEDED(goosetrap)"))
        self.assertFalse(check("goosechain", "GOOSECHAIN_KILL_CHAIN_ACTIVE",
                               "Tactic sources: C2: 10:00 GOOSEBEACON_HIGH(goosebeacon)"))

    def test_no_window_or_configuration(self):
        e = dict(ts_ms=START + M, source_tool="goosesupply", event_code="supply_image_drift", src_ip="standby")
        self.assertFalse(fw.classify(e, [], POLICY, now=END))
        self.assertFalse(fw.classify(e, WINDOWS, fw.Policy(), now=END))


if __name__ == "__main__":
    unittest.main(verbosity=2)
