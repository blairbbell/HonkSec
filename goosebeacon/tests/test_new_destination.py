#!/usr/bin/env python3
"""
===============================================================================
File: test_new_destination.py
Project: HonkSec / GooseBeacon tests
Purpose:
  Opening a new site or streaming from it is MEDIUM, while sustained, large,
  raw-IP and odd-port traffic to a new destination stays HIGH.
  Offline, with temporary databases and invented data only.

Usage:
  python3 goosebeacon/tests/test_new_destination.py
===============================================================================
"""
from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent.parent


def load(name: str, rel: str):
    """Import a sensor script by path."""
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


beacon = load("goosebeacon", "goosebeacon/sensor/goosebeacon.py")

DEVICE = "192.0.2.142"
PUBLIC_IP = "198.51.100.7"  # is_public_ip is patched: Python treats documentation ranges as private


class NewDestination(unittest.TestCase):
    """GooseBeacon scans with invented flows; the clock is real, so times are relative."""

    def setUp(self) -> None:
        self.state = {"runs": 5, "seen": {}}

    def scan(self, minutes_ago: list[float], dest: str = "new.example", port: int = 443, tx: int = 0, rx: int = 0) -> list:
        def flows(signals, since_ms, now_ms):
            sig = beacon.DestBeaconSignals(src_ip=DEVICE, dest=dest, tx_bytes=tx, rx_bytes=rx)
            # Slots are aligned to the clock, so anchor the flows to a slot start.
            anchor = (now_ms // 1000) // 300 * 300
            sig.flow_timestamps = [anchor - m * 60 for m in minutes_ago]
            sig.flow_count = len(minutes_ago)
            sig.flow_ports = {port}
            signals[(DEVICE, dest)] = sig
            return {"flows_scanned": 0, "outbound_flows": 0}

        sent: list = []
        with mock.patch.multiple(
            beacon,
            load_state=lambda: self.state, save_state=lambda s: None, load_goosewatch_clients=dict,
            collect_pihole_dns_signals=lambda s, t: {"local_rows": 0, "server_rows": 0},
            collect_unifi_flow_signals=flows, is_public_ip=lambda ip: ip == PUBLIC_IP, classify_with_rattle=lambda rows: {}, log=lambda m: None,
            push_to_goosewatch=lambda events, meta: sent.extend(events),
        ), mock.patch.dict(sys.modules, {"honksec_dedup": None}):  # skip repeat grouping
            beacon.run_scan()
        return [(e["event_code"], e["risk_code"]) for e in sent]

    WEB = ("GOOSEBEACON_NEW_WEB_DEST", 2)
    SUSTAINED = ("GOOSEBEACON_NEW_SUSTAINED_EGRESS", 3)

    def test_opening_a_website_is_medium_once(self) -> None:
        self.assertEqual(self.scan([1] * 25), [self.WEB])
        self.assertEqual(self.scan([1] * 25), [])

    def test_sustained_traffic_is_high(self) -> None:
        self.assertEqual(self.scan([1, 6, 11, 16, 21] * 5), [self.SUSTAINED])

    def test_burst_that_continues_becomes_high(self) -> None:
        self.scan([1] * 25)
        # Later scan: the pair is no longer new in the window.
        self.state["seen"][f"{DEVICE}|new.example"]["first"] -= 7200
        self.assertEqual(self.scan([1, 6, 11, 16, 21] * 5), [self.SUSTAINED])

    def test_streaming_is_medium_but_uploads_are_high(self) -> None:
        mib, steady = 1024 * 1024, [1, 6, 11, 16, 21] * 5
        self.assertEqual(self.scan(steady, rx=200 * mib, tx=2 * mib), [self.WEB])
        # Same destination later uploads as much as it downloads.
        self.assertEqual(self.scan(steady, rx=30 * mib, tx=30 * mib), [self.SUSTAINED])

    def test_streaming_past_the_limit_becomes_high_once(self) -> None:
        mib, steady, pair = 1024 * 1024, [1, 6, 11, 16, 21] * 5, f"{DEVICE}|new.example"
        stream = {"rx": 200 * mib, "tx": 2 * mib}
        self.assertEqual(self.scan(steady, **stream), [self.WEB])
        self.state["seen"][pair]["first"] -= 7 * 3600
        rated = self.state["egress_web"][pair]
        self.state["egress_web"][pair] = rated - 5 * 3600000
        self.assertEqual(self.scan(steady, **stream), [])
        self.state["egress_web"][pair] = rated - 7 * 3600000
        self.assertEqual(self.scan([1] * 25, **stream), [])  # a short visit is still web use
        self.assertEqual(self.scan(steady, **stream), [self.SUSTAINED])
        self.assertEqual(self.scan(steady, **stream), [])

    def test_risky_bursts_stay_high(self) -> None:
        for kw in ({"dest": PUBLIC_IP}, {"port": 4444}, {"tx": 60 * 1024 * 1024}, {"tx": 10 * 1024 * 1024}):
            self.state = {"runs": 5, "seen": {}}
            self.assertEqual(self.scan([1] * 25, **kw), [self.SUSTAINED], kw)


if __name__ == "__main__":
    unittest.main(verbosity=2)
