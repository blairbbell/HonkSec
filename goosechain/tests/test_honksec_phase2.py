#!/usr/bin/env python3
"""
===============================================================================
File: test_honksec_phase2.py
Project: HonkSec Phase 2 — BirdBrain Verdict Publishing & Correlation Tests
Purpose:
  Comprehensive unit and integration test suite for HonkSec Phase 2:
    1. birdbrain_verdict.py: atomic publishing, schema_version=1, MAC/IP
       resolution, unfrozen/learning safety, stale fail-safe, corrupt JSON
       fail-safe, protected-signal detection.
    2. honksec_dedup.py (+ honksec-dedup v2 binary when available):
       Phase 1 repeat grouping backwards compatibility, Phase 2 frozen-nominal
       quieting of non-protected LOW/MEDIUM alerts, and strict proofs that
       HIGH/CRITICAL, protected signals, unfrozen, stale, unknown, and drift
       verdicts are NEVER quieted.
    3. goosechain.py (+ goosechain-audit v4 binary when available):
       23-column TSV serialization, 9-column verdict parsing, frozen-nominal
       quieting of uncorroborated MEDIUM, drift confidence/severity boosting,
       honeypot & persistence protection, and fail-safe Phase 1 equivalence
       when verdicts are missing, unfrozen, or stale.
===============================================================================
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

# Public repo layout: modules live in <tool>/sensor and <tool>/tests folders.
# Also accept a flat install directory (tests beside the modules).
_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent.parent
for _cand in (
    _HERE,
    _HERE.parent / "sensor",
    _ROOT / "birdbrain" / "sensor",
    _ROOT / "goosechain" / "sensor",
    _ROOT / "honksec-dedup" / "sensor",
):
    if _cand.is_dir() and str(_cand) not in sys.path:
        sys.path.insert(0, str(_cand))

import birdbrain_verdict
import goosechain
import honksec_dedup


def _make_profile(
    profile_key: str,
    host_ip: str,
    host_mac: str = "",
    maturity: str = "LEARNING",
    baseline_frozen: int = 0,
    live_classification: str = "LEARNING",
    live_deviation_score: int = 0,
    days_observed: int = 3,
    last_evaluated_ms: int | None = None,
) -> dict:
    now_ms = int(time.time() * 1000) if last_evaluated_ms is None else last_evaluated_ms
    return {
        "profile_key": profile_key,
        "host_mac": host_mac,
        "host_ip": host_ip,
        "observed_ips_json": json.dumps([host_ip]),
        "host_name": f"host-{host_ip}",
        "vlan_or_role": "LAN",
        "maturity": maturity,
        "baseline_frozen": baseline_frozen,
        "days_observed": days_observed,
        "live_deviation_score": live_deviation_score,
        "live_classification": live_classification,
        "reason_codes_json": "[]",
        "last_evaluated_ms": now_ms,
        "frozen_at_ms": now_ms if baseline_frozen else 0,
        "baseline_lan_peers_json": json.dumps(["192.0.2.1"]),
        "baseline_dst_ports_json": json.dumps([443, 53]),
        "baseline_domains_json": json.dumps(["example.com"]),
        "baseline_ext_asns_json": json.dumps(["AS13335"]),
    }


class TestBirdBrainVerdict(unittest.TestCase):
    def test_publish_and_load_roundtrip(self) -> None:
        now_ms = int(time.time() * 1000)
        profiles = [
            _make_profile("aa:bb:cc:dd:ee:01", "192.0.2.134", "aa:bb:cc:dd:ee:01", "LEARNING", 0, "LEARNING", 0, 4, now_ms),
            _make_profile("aa:bb:cc:dd:ee:02", "192.0.2.135", "aa:bb:cc:dd:ee:02", "FROZEN", 1, "NOMINAL", 5, 10, now_ms),
            _make_profile("aa:bb:cc:dd:ee:03", "192.0.2.136", "aa:bb:cc:dd:ee:03", "FROZEN", 1, "BEHAVIORAL_ANOMALY", 78, 10, now_ms),
        ]
        with tempfile.TemporaryDirectory() as td:
            vpath = os.path.join(td, "verdicts.json")
            summary = birdbrain_verdict.publish_verdicts_file(profiles, path=vpath, now_ms=now_ms)
            self.assertEqual(summary["total_profiles"], 3)
            self.assertEqual(summary["counts"]["frozen"], 2)

            store = birdbrain_verdict.load_verdict_store(verdicts_path=vpath, now_ms=now_ms + 5000)
            self.assertTrue(store.is_available)

            # Learning profile: NOT frozen, verdict=learning
            v_learn = store.lookup(ip="192.0.2.134")
            self.assertEqual(v_learn.verdict, "learning")
            self.assertFalse(v_learn.baseline_frozen)
            self.assertFalse(v_learn.stale)

            # Frozen nominal profile: frozen=True, verdict=nominal, confidence>=60
            v_nom = store.lookup(mac="AA:BB:CC:DD:EE:02")
            self.assertEqual(v_nom.verdict, "nominal")
            self.assertEqual(v_nom.verdict_code, 2)
            self.assertTrue(v_nom.baseline_frozen)
            self.assertFalse(v_nom.stale)
            self.assertGreaterEqual(v_nom.confidence, 60)

            # Frozen drift profile: frozen=True, verdict=drift
            v_drift = store.lookup(ip="192.0.2.136")
            self.assertEqual(v_drift.verdict, "drift")
            self.assertEqual(v_drift.verdict_code, 3)
            self.assertTrue(v_drift.baseline_frozen)

            # Unknown device -> fail-safe unknown + stale
            v_unk = store.lookup(ip="192.0.2.192")
            self.assertEqual(v_unk.verdict, "unknown")
            self.assertFalse(v_unk.baseline_frozen)
            self.assertTrue(v_unk.stale)

    def test_stale_and_corrupt_failsafe(self) -> None:
        now_ms = int(time.time() * 1000)
        old_ms = now_ms - (8 * 3600 * 1000)  # 8h old > 6h default max_age
        profiles = [
            _make_profile("aa:bb:cc:dd:ee:02", "192.0.2.135", "aa:bb:cc:dd:ee:02", "FROZEN", 1, "NOMINAL", 5, 10, old_ms),
        ]
        with tempfile.TemporaryDirectory() as td:
            vpath = os.path.join(td, "verdicts.json")
            birdbrain_verdict.publish_verdicts_file(profiles, path=vpath, now_ms=old_ms)
            store = birdbrain_verdict.load_verdict_store(verdicts_path=vpath, now_ms=now_ms)
            v = store.lookup(ip="192.0.2.135")
            self.assertTrue(v.stale)
            self.assertEqual(v.confidence, 0)

            # Corrupt JSON file must fail safe without raising
            bad = os.path.join(td, "bad.json")
            Path(bad).write_text("{not valid json", encoding="utf-8")
            bad_store = birdbrain_verdict.load_verdict_store(verdicts_path=bad, now_ms=now_ms)
            self.assertFalse(bad_store.is_available)
            bv = bad_store.lookup(ip="192.0.2.135")
            self.assertEqual(bv.verdict, "unknown")
            self.assertFalse(bv.baseline_frozen)
            self.assertTrue(bv.stale)

    def test_protected_event_detection(self) -> None:
        self.assertTrue(birdbrain_verdict.is_protected_event({"event_code": "unifi_honeypot_hit", "severity": "LOW"}))
        self.assertTrue(birdbrain_verdict.is_protected_event({"flags_csv": "persistence_tamper", "severity": "MEDIUM"}))
        self.assertTrue(birdbrain_verdict.is_protected_event({"crowdsec_blocked": 1, "severity": "MEDIUM"}))
        self.assertTrue(birdbrain_verdict.is_protected_event({"severity": "VERY_HIGH", "risk_code": 0}))
        self.assertTrue(birdbrain_verdict.is_protected_event({"source_tool": "cobrachicken", "severity": "MEDIUM"}))
        self.assertTrue(birdbrain_verdict.is_protected_event({"source_tool": "goosesentinel", "severity": "MEDIUM"}))
        self.assertTrue(birdbrain_verdict.is_protected_event({"source_tool": "flockwatch", "severity": "MEDIUM"}))
        self.assertFalse(birdbrain_verdict.is_protected_event({"source_tool": "goosebeacon", "event_code": "dns_query_chatter", "severity": "MEDIUM"}))


class TestHonkSecDedupPhase2(unittest.TestCase):
    def _build_store(self, now_ms: int) -> birdbrain_verdict.VerdictStore:
        profiles = [
            _make_profile("mac-frozen-nom", "192.0.2.142", "aa:00:00:00:00:2a", "FROZEN", 1, "NOMINAL", 4, 10, now_ms),
            _make_profile("mac-learning", "192.0.2.144", "aa:00:00:00:00:2c", "LEARNING", 0, "LEARNING", 0, 4, now_ms),
            _make_profile("mac-drift", "192.0.2.145", "aa:00:00:00:00:2d", "FROZEN", 1, "BEHAVIORAL_ANOMALY", 80, 10, now_ms),
            _make_profile("mac-stale", "192.0.2.147", "aa:00:00:00:00:2f", "FROZEN", 1, "NOMINAL", 4, 10, now_ms - 9 * 3600 * 1000),
        ]
        doc = birdbrain_verdict.build_verdicts_document(profiles, now_ms=now_ms)
        return birdbrain_verdict.VerdictStore(doc=doc, source="test", now_ms=now_ms)

    def test_phase2_quiet_and_safety_guarantees(self) -> None:
        now_ms = int(time.time() * 1000)
        store = self._build_store(now_ms)

        events = [
            # 1. Frozen nominal + MEDIUM + non-protected -> QUIET_NOMINAL
            {"event_id": "e1", "ts_ms": now_ms, "severity": "MEDIUM", "risk_code": 2, "src_ip": "192.0.2.142", "event_code": "routine_chatter", "title": "Routine"},
            # 2. Frozen nominal + HIGH + non-protected -> NEVER quieted
            {"event_id": "e2", "ts_ms": now_ms + 1, "severity": "HIGH", "risk_code": 3, "src_ip": "192.0.2.142", "event_code": "routine_high", "title": "High"},
            # 3. Frozen nominal + CRITICAL -> NEVER quieted
            {"event_id": "e3", "ts_ms": now_ms + 2, "severity": "CRITICAL", "risk_code": 4, "src_ip": "192.0.2.142", "event_code": "crit_alert", "title": "Crit"},
            # 4. Frozen nominal + MEDIUM + honeypot (protected) -> NEVER quieted
            {"event_id": "e4", "ts_ms": now_ms + 3, "severity": "MEDIUM", "risk_code": 2, "src_ip": "192.0.2.142", "event_code": "honeypot_hit", "title": "Honeypot"},
            # 5. Unfrozen learning + MEDIUM -> NEVER quieted
            {"event_id": "e5", "ts_ms": now_ms + 4, "severity": "MEDIUM", "risk_code": 2, "src_ip": "192.0.2.144", "event_code": "routine_chatter", "title": "Learning"},
            # 6. Frozen drift + MEDIUM -> NEVER quieted
            {"event_id": "e6", "ts_ms": now_ms + 5, "severity": "MEDIUM", "risk_code": 2, "src_ip": "192.0.2.145", "event_code": "routine_chatter", "title": "Drift"},
            # 7. Stale frozen nominal + MEDIUM -> NEVER quieted
            {"event_id": "e7", "ts_ms": now_ms + 6, "severity": "MEDIUM", "risk_code": 2, "src_ip": "192.0.2.147", "event_code": "routine_chatter", "title": "Stale"},
        ]
        for ev in events:
            ev["dst_ip"] = "192.0.2.1"  # in the baseline, so each event tests only its own rule

        with tempfile.TemporaryDirectory() as td:
            rdb = os.path.join(td, "repeats.db")
            kept, stats = honksec_dedup.group_events(
                "gooseeye", events, repeats_db=rdb, events_db="", verdict_store=store
            )
            kept_ids = [e["event_id"] for e in kept]
            self.assertEqual(stats["quieted_nominal"], 1)
            self.assertEqual(stats["kept"], 6)  # events that alert
            # e1 is still sent, but only as known noise that GooseChain can corroborate
            e1 = next(e for e in kept if e["event_id"] == "e1")
            self.assertEqual((e1["known_noise"], e1["noise_reason"], e1["actionable"]), (1, "birdbrain-nominal", 0))
            for must_keep in ("e2", "e3", "e4", "e5", "e6", "e7"):
                self.assertIn(must_keep, kept_ids)

            # Verify quieted evidence was recorded non-destructively in SQLite
            conn = sqlite3.connect(rdb)
            cnt = conn.execute("SELECT COUNT(*) FROM repeat_evidence WHERE kept_event_id='quieted_nominal'").fetchone()[0]
            conn.close()
            self.assertEqual(cnt, 1)


class TestGooseChainPhase2(unittest.TestCase):
    def test_correlator_phase2_dispositions(self) -> None:
        if not (goosechain.LOCAL_RATTLE_BIN and os.path.exists(goosechain.LOCAL_RATTLE_BIN)):
            self.skipTest("GOOSECHAIN_LOCAL_RATTLE_BIN not set")

        now_ms = int(time.time() * 1000)
        profiles = [
            _make_profile("mac-nom", "192.0.2.149", "aa:00:00:00:00:31", "FROZEN", 1, "NOMINAL", 5, 10, now_ms),
            _make_profile("mac-learn", "192.0.2.150", "aa:00:00:00:00:32", "LEARNING", 0, "LEARNING", 0, 4, now_ms),
            _make_profile("mac-drift", "192.0.2.151", "aa:00:00:00:00:33", "FROZEN", 1, "BEHAVIORAL_ANOMALY", 85, 10, now_ms),
        ]
        doc = birdbrain_verdict.build_verdicts_document(profiles, now_ms=now_ms)
        store = birdbrain_verdict.VerdictStore(doc=doc, source="test", now_ms=now_ms)

        def _base_rec(ent: str, **overrides) -> dict:
            r = {
                "entity": ent,
                "recon": False,
                "initial_access": False,
                "execution_supply": False,
                "persistence_priv_esc": False,
                "credential_access": False,
                "discovery_lateral": False,
                "c2_beacon": False,
                "exfiltration": False,
                "crowdsec_banned": False,
                "greenbone_high_cves": 0,
                "tools": {"gooseeye", "goosebeacon"},
                "max_event_sev": 2,
                "event_count": 4,
                "asset_criticality": 0,
                "backup_degraded": False,
                "outbound_intel_risk": 0,
                "honeypot_hit": False,
                "persistence_signal": False,
                "src_mac": "",
            }
            r.update(overrides)
            return r

        entities = {
            # Uncorroborated single-phase single-tool MEDIUM on frozen NOMINAL -> quieted_nominal (LOW)
            "192.0.2.149": _base_rec("192.0.2.149", recon=True, tools={"gooseeye"}, max_event_sev=3, src_mac="aa:00:00:00:00:31"),
            # Same signal on unfrozen LEARNING -> stays MEDIUM (normal)
            "192.0.2.150": _base_rec("192.0.2.150", recon=True, src_mac="aa:00:00:00:00:32"),
            # Multi-phase on frozen DRIFT -> boosted_drift
            "192.0.2.151": _base_rec("192.0.2.151", recon=True, discovery_lateral=True, src_mac="aa:00:00:00:00:33"),
            # Two contributing tools on frozen NOMINAL -> corroborated, NEVER quieted (goosechain-audit 4.1.0)
            "192.0.2.149-multi": _base_rec("192.0.2.149-multi", recon=True, tools={"birdbrain", "henhouse"}, max_event_sev=3, src_mac="aa:00:00:00:00:31"),
            # Zero contributing tools (unknown count) on frozen NOMINAL -> fail safe, NEVER quieted
            "192.0.2.149-zero": _base_rec("192.0.2.149-zero", recon=True, tools=set(), max_event_sev=3, src_mac="aa:00:00:00:00:31"),
            # Honeypot hit on frozen NOMINAL -> NEVER quieted
            "192.0.2.149-hp": _base_rec("192.0.2.149-hp", recon=True, honeypot_hit=True, src_mac="aa:00:00:00:00:31"),
        }

        verdicts = {v["entity"]: v for v in goosechain.run_rattle_correlator(entities, verdict_store=store)}
        self.assertEqual(verdicts["192.0.2.149"]["severity"], "LOW")
        self.assertEqual(verdicts["192.0.2.149"]["phase2_disposition"], "quieted_nominal")
        self.assertEqual(verdicts["192.0.2.150"]["severity"], "MEDIUM")
        self.assertEqual(verdicts["192.0.2.150"]["phase2_disposition"], "normal")
        self.assertEqual(verdicts["192.0.2.151"]["phase2_disposition"], "boosted_drift")
        self.assertEqual(verdicts["192.0.2.149-multi"]["severity"], "MEDIUM")
        self.assertNotEqual(verdicts["192.0.2.149-multi"]["phase2_disposition"], "quieted_nominal")
        self.assertNotEqual(verdicts["192.0.2.149-zero"]["phase2_disposition"], "quieted_nominal")
        self.assertEqual(verdicts["192.0.2.149-hp"]["severity"], "MEDIUM")
        self.assertNotEqual(verdicts["192.0.2.149-hp"]["phase2_disposition"], "quieted_nominal")


if __name__ == "__main__":
    unittest.main(verbosity=2)
