#!/usr/bin/env python3
"""
===============================================================================
File: test_blocked_wan_sweep.py
Project: HonkSec / GooseWatch collector tests
Purpose:
  A blocked port sweep from the Internet is known noise. LAN sweeps, honeypot
  hits and IPS events are not.
  Offline, with temporary databases and invented data only.

Usage:
  python3 goosewatch/tests/test_blocked_wan_sweep.py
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


collector = load("goosewatch_collector", "goosewatch/collector/goosewatch-collector.py")

NOW = 1_780_000_000_000  # fixed invented time (ms)
DEVICE = "192.0.2.142"
PUBLIC_IP = "198.51.100.7"  # is_private_ip is patched: Python treats documentation ranges as private


class CollectorSweeps(unittest.TestCase):
    def noise(self, **kw) -> tuple[int, str]:
        ev = {"event_code": "FLOW_BLOCKED", "kind": "flow", "port_sweep": 1, "wan_inbound": 1,
              "src_ip": PUBLIC_IP, "ts_ms": NOW, **kw}
        with mock.patch.object(collector, "is_private_ip", lambda ip: ip != PUBLIC_IP):
            return collector.evaluate_noise(ev, [], False, NOW)

    def test_only_blocked_internet_sweeps_are_noise(self) -> None:
        self.assertEqual(self.noise(), (1, "blocked-wan-sweep"))
        for kw in (
            {"src_ip": DEVICE},
            {"src_ip": DEVICE, "wan_inbound": 0},
            {"wan_inbound": 0},
            {"src_ip": ""},
            {"kind": "honeypot", "event_code": "HONEYPOT_FLOW_HIT"},
            {"kind": "ips", "event_code": "IPS_FLOW_BLOCKED"},
        ):
            self.assertEqual(self.noise(**kw), (0, ""), kw)


if __name__ == "__main__":
    unittest.main(verbosity=2)
