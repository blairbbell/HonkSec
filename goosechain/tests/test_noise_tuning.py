#!/usr/bin/env python3
"""
===============================================================================
File: test_noise_tuning.py
Project: HonkSec / GooseChain tests
Purpose:
  Events quieted as birdbrain-nominal are still correlated, other known noise
  (such as events of concurrent FlightSchool runs) is not, and an incident
  alerts again only for new activity, not when old evidence ages out.
  Offline, with temporary databases and invented data only.

Usage:
  python3 goosechain/tests/test_noise_tuning.py
===============================================================================
"""
from __future__ import annotations

import importlib.util
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent.parent
TMP = Path(tempfile.mkdtemp(prefix="goosechain-noise-"))
os.environ["GOOSECHAIN_LOCK_PATH"] = str(TMP / "goosechain.lock")
os.environ["GOOSECHAIN_STATE_DIR"] = str(TMP / "goosechain")


def load(name: str, rel: str):
    """Import a sensor script by path."""
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


chain = load("goosechain", "goosechain/sensor/goosechain.py")

NOW = int(time.time() * 1000)
DEVICE = "192.0.2.142"


class NominalEvents(unittest.TestCase):
    def test_goosechain_still_reads_quieted_events(self) -> None:
        path = TMP / "events.db"
        conn = sqlite3.connect(path)
        conn.executescript((ROOT / "flightschool" / "schema.sql").read_text(encoding="utf-8"))
        cols = "event_id, ts_ms, kind, source_api, event_code, title, message, raw_json, ingested_at, source_tool, risk_code, risk_label, flags_mask, flags_csv, actionable, known_noise, noise_reason"
        for eid, noise, reason in (("loud", 0, ""), ("nominal", 1, "birdbrain-nominal"), ("other", 1, "greenbone-scan"),
                                   ("test-run-1", 1, "registered-flightschool-test-run"),
                                   ("test-run-2", 1, "registered-flightschool-test-run")):
            conn.execute(f"INSERT INTO events ({cols}) VALUES (?,?,'recon','','','','','{{}}',0,'gooseeye',2,'MEDIUM',0,'',0,?,?)",
                         (eid, NOW, noise, reason))
        conn.commit()
        conn.close()
        with mock.patch.object(chain, "EVENTS_DB_PATH", path):
            self.assertEqual({e["event_id"] for e in chain.read_24h_events(24)}, {"loud", "nominal"})


class GooseChainExpiry(unittest.TestCase):
    """Runs GooseChain's main() with an invented verdict and checks what it posts."""

    def run_main(self, mask: int, ids: list[str], severity: str = "HIGH") -> int:
        verdict = {
            "entity": DEVICE, "phase_mask": mask, "phase_count": 2, "mitre_tactics": "t", "severity": severity,
            "classification": "multi_stage_suspect", "confidence_score": 50, "recommended_action": "x",
        }
        rec = {
            "tools": {"gooseeye"}, "event_count": 1, "crowdsec_banned": False, "greenbone_high_cves": 0,
            "source_event_ids": ids, "evidence": [{"event_id": i, "phases": ["recon"], "ts_ms": NOW, "tool": "gooseeye", "label": i} for i in ids],
            **{k: "" for k in ("src_mac", "src_name", "src_hostname", "src_vendor", "src_vlan", "src_network")},
        }
        sent: list = []
        with mock.patch.multiple(
            chain,
            read_24h_events=lambda h: [], fetch_crowdsec_banned_ips=lambda: (set(), ""),
            load_greenbone_high_cves=lambda: ({}, ""), aggregate_entities=lambda *a: {DEVICE: rec},
            _load_birdbrain_verdicts=lambda **k: None, run_rattle_correlator=lambda *a, **k: [verdict],
            apply_linkage_policy=lambda v, e: v, log=lambda m: None,
            post_to_goosewatch=lambda events, meta: sent.extend(events),
        ):
            self.assertEqual(chain.main(), 0)
        return len(sent)

    def test_only_new_activity_realerts(self) -> None:
        self.assertEqual(self.run_main(0b111, ["a", "b", "c"]), 1)
        self.assertEqual(self.run_main(0b011, ["a", "b"]), 0, "a tactic aged out, nothing new")
        self.assertEqual(self.run_main(0b001, ["a", "new"]), 1, "new event")
        self.assertEqual(self.run_main(0b101, ["a", "new"]), 1, "new tactic")
        self.assertEqual(self.run_main(0b101, ["a", "new"], "CRITICAL"), 1, "higher severity")


if __name__ == "__main__":
    unittest.main(verbosity=2)
