#!/usr/bin/env python3
"""
===============================================================================
File: test_quieting.py
Project: HonkSec / honksec-dedup tests
Purpose:
  Events on a nominal device are quieted but still sent once as known noise;
  new behavior, HIGH, drifting, learning and protected events alert; GooseBeacon repeats are
  grouped by destination, not by sample address.
  Offline, with temporary databases and invented data only.

Usage:
  python3 honksec-dedup/tests/test_quieting.py
===============================================================================
"""
from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
TMP = Path(tempfile.mkdtemp(prefix="hs-dedup-"))
os.environ.setdefault("HONKSEC_DEDUP_LOCAL_ONLY", "1")


def load(name: str, rel: str):
    """Import a sensor script by path."""
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


verdicts = load("birdbrain_verdict", "birdbrain/sensor/birdbrain_verdict.py")
dedup = load("honksec_dedup", "honksec-dedup/sensor/honksec_dedup.py")

NOW = int(time.time() * 1000)
DEVICE = "192.0.2.142"
MAC = "aa:00:00:00:00:2a"


def profile(frozen: int = 1, cls: str = "NOMINAL") -> dict:
    """A BirdBrain profile row for DEVICE."""
    return {
        "profile_key": MAC, "host_mac": MAC, "host_ip": DEVICE, "days_observed": 9,
        "maturity": "FROZEN" if frozen else "LEARNING", "baseline_frozen": frozen,
        "live_classification": cls, "last_evaluated_ms": NOW,
        "baseline_lan_peers_json": '["192.0.2.10"]', "baseline_dst_ports_json": "[443]",
        "baseline_domains_json": '["known.example"]',
    }


def store(**kw):
    doc = verdicts.build_verdicts_document([profile(**kw)], now_ms=NOW)
    return verdicts.VerdictStore(doc=doc, now_ms=NOW)



class NominalQuieting(unittest.TestCase):
    def setUp(self) -> None:
        self.db = str(Path(tempfile.mkdtemp(dir=TMP)) / "repeats.db")

    def group(self, tool: str, *events: dict, **kw):
        base = {"ts_ms": NOW, "src_ip": DEVICE, "dst_ip": "192.0.2.10", "risk_code": 2, "event_code": "X"}
        return dedup.group_events(tool, [{**base, **e} for e in events], repeats_db=self.db, verdict_store=store(**kw))

    def test_quieted_once_as_known_noise(self) -> None:
        kept, stats = self.group("gooseeye", {"event_id": "a"}, {"event_id": "b", "ts_ms": NOW + 1})
        self.assertEqual([(e["event_id"], e["known_noise"], e["noise_reason"]) for e in kept],
                         [("a", 1, "birdbrain-nominal")])
        self.assertEqual(stats, {"kept": 0, "grouped": 0, "quieted_nominal": 2})

    def test_drift_after_quieting_alerts(self) -> None:
        self.group("gooseeye", {"event_id": "a"})
        kept, _ = self.group("gooseeye", {"event_id": "b", "ts_ms": NOW + 1}, cls="BEHAVIORAL_ANOMALY")
        self.assertNotIn("known_noise", kept[0])

    def test_only_behavior_in_the_baseline_is_quieted(self) -> None:
        def site(dest: str) -> dict:
            return {"raw_json": json.dumps({"dest": dest}), "dst_port": 53}

        for tool, event, alerts in (
            ("gooseeye", {"dst_ip": "192.0.2.10", "dst_port": 443}, 0),
            ("gooseeye", {"dst_ip": "192.0.2.11", "dst_port": 443}, 1),
            ("gooseeye", {"dst_ip": "192.0.2.10", "dst_port": 22}, 1),
            ("goosebeacon", site("known.example"), 0),
            ("goosebeacon", site("new.example"), 1),
            # Nothing to check against the baseline.
            ("gooseeye", {"dst_ip": "", "dst_port": 0}, 1),
            ("gooselane", {"dst_ip": None}, 1),
            ("goosebeacon", {"dst_port": 443}, 1),
        ):
            _, stats = self.group(tool, {"event_id": "a", **event})
            self.assertEqual(stats["kept"], alerts, (tool, event))

    def test_high_learning_and_protected_tools_alert(self) -> None:
        for tool, event, kw in (
            ("gooseeye", {"risk_code": 3}, {}),
            ("gooseeye", {}, {"frozen": 0, "cls": "LEARNING"}),
            ("goosesentinel", {}, {}),  # its events carry no source_tool of their own
        ):
            kept, stats = self.group(tool, {"event_id": tool, **event}, **kw)
            self.assertEqual(stats["kept"], 1, (tool, event, kw))
            self.assertNotIn("known_noise", kept[0])


class SshAuthRepeats(unittest.TestCase):
    def test_grouped_by_auth_kind(self) -> None:
        def ev(eid: int, failed: int, accepted: int) -> dict:
            return {"event_id": str(eid), "ts_ms": NOW + eid, "src_ip": DEVICE, "dst_ip": "192.0.2.10", "risk_code": 2,
                    "event_key": "GOOSESENTINEL_SSH_AUTH_ANOMALY", "message": f"failed={failed}, accepted={accepted}"}

        kept, _ = dedup.group_events(
            "goosesentinel", [ev(1, 2, 0), ev(2, 4, 0), ev(3, 2, 1), ev(4, 1, 2), ev(5, 0, 1), ev(6, 0, 3)],
            repeats_db=str(TMP / "ssh-repeats.db"), enable_phase2=False,
        )
        self.assertEqual([e["event_id"] for e in kept], ["1", "3", "5"])


class BeaconRepeats(unittest.TestCase):
    def test_grouped_by_destination_not_sample_ip(self) -> None:
        def ev(eid: str, dest: str, ip: str) -> dict:
            return {"event_id": eid, "ts_ms": NOW, "src_ip": DEVICE, "dst_ip": ip, "dst_port": 443,
                    "risk_code": 2, "event_code": "GOOSEBEACON_MEDIUM", "raw_json": json.dumps({"dest": dest})}

        kept, _ = dedup.group_events(
            "goosebeacon",
            [ev("1", "app.example", "192.0.2.1"), ev("2", "app.example", "192.0.2.2"), ev("3", "other.example", "192.0.2.2")],
            repeats_db=str(TMP / "beacon-repeats.db"), enable_phase2=False,
        )
        self.assertEqual([e["event_id"] for e in kept], ["1", "3"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
