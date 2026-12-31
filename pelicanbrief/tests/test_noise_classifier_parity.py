#!/usr/bin/env python3
"""
===============================================================================
File: test_noise_classifier_parity.py
Project: HonkSec / PelicanBrief tests
Purpose:
  GooseChain's classify_noise_event() and PelicanBrief's
  classify_perimeter_noise() decide which events are routine noise. They had
  drifted apart. PelicanBrief now follows GooseChain's stricter rules for:
    - GooseSentinel host drift: noise only below HIGH (it used to include HIGH);
    - SSH auth anomalies: noise only when a login was accepted and none failed;
    - UniFi "network accessed" audit events: only the audit event code;
    - CrowdSec block-list updates: only UniFi "made changes" audit events.
  The test also lists the differences that remain on purpose or await a
  decision, so a new drift shows up as a failure.
  Offline, with invented data only.

Usage:
  python3 pelicanbrief/tests/test_noise_classifier_parity.py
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


gc = load("goosechain", "goosechain/sensor/goosechain.py")
pb = load("pelicanbrief", "pelicanbrief/sensor/pelicanbrief.py")


def both(ev: dict) -> tuple[bool, bool]:
    """Return (GooseChain says noise, PelicanBrief says noise)."""
    return bool(gc.classify_noise_event(dict(ev))), bool(pb.classify_perimeter_noise(dict(ev)))


class AlignedRules(unittest.TestCase):
    def assert_agree(self, ev: dict, noise: bool) -> None:
        self.assertEqual(both(ev), (noise, noise), ev)

    def test_host_drift_is_noise_only_below_high(self) -> None:
        for rc, label, noise in ((0, "INFO", True), (1, "LOW", True), (2, "MEDIUM", True),
                                 (3, "HIGH", False), (4, "CRITICAL", False), (3, "", False)):
            with self.subTest(rc=rc, label=label):
                self.assert_agree({"source_tool": "goosesentinel", "event_code": "host_drift",
                                   "risk_code": rc, "risk_label": label}, noise)

    def test_host_drift_high_in_either_field_is_not_noise_for_pelicanbrief(self) -> None:
        # Label HIGH with a lower code: PelicanBrief keeps it visible (stricter).
        ev = {"source_tool": "goosesentinel", "event_code": "host_drift", "risk_code": 2, "risk_label": "HIGH"}
        self.assertEqual(pb.classify_perimeter_noise(ev), "")
        ev = {"source_tool": "goosesentinel", "event_code": "host_drift", "risk_code": 3, "risk_label": "MEDIUM"}
        self.assertEqual(pb.classify_perimeter_noise(ev), "")

    def test_ssh_anomaly_needs_an_accepted_login(self) -> None:
        self.assert_agree({"source_tool": "goosesentinel", "event_code": "ssh_auth_anomaly",
                           "message": "accepted=2 failed=0"}, True)
        self.assert_agree({"source_tool": "goosesentinel", "event_code": "ssh_auth_anomaly",
                           "message": "failed=0"}, False)

    def test_network_accessed_only_for_the_unifi_audit_event(self) -> None:
        self.assert_agree({"source_tool": "goosesentinel", "event_code": "unifi_audit_network_accessed"}, True)
        self.assert_agree({"source_tool": "goosesentinel", "event_code": "other", "title": "Network accessed"}, True)
        self.assert_agree({"source_tool": "goosesentinel", "event_code": "vpn_network_accessed_x"}, False)

    def test_crowdsec_blocklist_only_for_made_changes_audit(self) -> None:
        self.assert_agree({"source_tool": "goosesentinel", "event_code": "unifi_audit_made_changes",
                           "message": "crowdsec-block update"}, True)
        self.assert_agree({"source_tool": "goosesentinel", "event_code": "something",
                           "message": "crowdsec-block update"}, False)


class KnownRemainingDifferences(unittest.TestCase):
    """Differences left as they are and flagged for a decision (see the PR)."""

    def test_remaining_differences_are_the_known_ones(self) -> None:
        known = {
            # GooseEye LAN DNS / cross-VLAN from 172.16/12 or IPv6 ULA: GooseChain noise, PelicanBrief not.
            "gooseeye 172.20": ({"source_tool": "gooseeye", "event_code": "nxdomain", "src_ip": "172.20.1.1"}, (True, False)),
            # UniFi title "Threat detected and blocked": GooseChain noise, PelicanBrief not.
            "unifi threat title": ({"source_tool": "unifi", "title": "Threat detected and blocked"}, (True, False)),
            # GooseEdge baseline records: GooseChain noise, PelicanBrief not.
            "gooseedge baseline": ({"source_tool": "gooseedge", "event_code": "baseline_record"}, (True, False)),
            # GooseBeacon CDN list: GooseChain also treats fastly.net as CDN chatter.
            "beacon fastly": ({"source_tool": "goosebeacon", "flags_csv": "dns-tunnel-label", "dst_ip": "x.fastly.net"}, (True, False)),
            # GooseBeacon: PelicanBrief also accepts a plain dns-tunnel flag.
            "beacon dns-tunnel flag": ({"source_tool": "goosebeacon", "flags_csv": "dns-tunnel", "dst_ip": "x.fbcdn.net"}, (False, True)),
            # GooseBeacon HIGH IoT cloud chatter: PelicanBrief-only brief rule.
            "beacon iot chatter": ({"source_tool": "goosebeacon", "flags_csv": "iot-raw-ip-egress",
                                    "risk_code": 3, "risk_label": "HIGH"}, (False, True)),
            # GooseIntel dossiers and GooseChain incidents: PelicanBrief-only brief context.
            "intel": ({"source_tool": "gooseintel"}, (False, True)),
            "chain": ({"source_tool": "goosechain"}, (False, True)),
            # Planned maintenance persistence: PelicanBrief brief rule; GooseChain uses receipts instead.
            "maintenance": ({"source_tool": "goosesentinel", "event_code": "maintenance_drift"}, (False, True)),
        }
        for name, (ev, expected) in known.items():
            with self.subTest(name):
                self.assertEqual(both(ev), expected)


if __name__ == "__main__":
    unittest.main()
