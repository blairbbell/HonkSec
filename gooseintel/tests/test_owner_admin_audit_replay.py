#!/usr/bin/env python3
"""
===============================================================================
File: test_owner_admin_audit_replay.py
Project: HonkSec / GooseIntel tests
Purpose:
  FlightSchool replay verifying that successful owner UniFi/GooseSentinel
  admin-audit access events ("Network Accessed" from mobile, web/cloud, or
  cellular public IPs) never count as reached-LAN or attack evidence and are
  never floored to HIGH/CRITICAL by GooseIntel guardrails, while failed/mutating
  admin events and genuine post-perimeter intrusions still score HIGH/CRITICAL.

  Offline, with temporary SQLite databases and RFC 5737 documentation IPs only.

Usage:
  python3 gooseintel/tests/test_owner_admin_audit_replay.py
===============================================================================
"""
from __future__ import annotations

import importlib.util
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent.parent
SCHEMA = ROOT / "flightschool" / "schema.sql"


def _load_gooseintel():
    """Import gooseintel.py by file path."""
    spec = importlib.util.spec_from_file_location(
        "gooseintel_admin_replay",
        ROOT / "gooseintel" / "sensor" / "gooseintel.py",
    )
    mod = importlib.util.module_from_spec(spec)
    sys.modules["gooseintel_admin_replay"] = mod
    spec.loader.exec_module(mod)
    return mod


gi = _load_gooseintel()


def _seed_db(db_path: Path, now_ms: int) -> None:
    """Create a FlightSchool-schema SQLite DB with replay events."""
    conn = sqlite3.connect(db_path)
    conn.executescript(SCHEMA.read_text(encoding="utf-8"))

    # intel_dossiers is defined by flightschool/schema.sql.

    # Three RFC 5737 owner login IPs (mobile app over satellite, web via cloud, cellular)
    owner_mobile_ip = "198.51.100.11"
    owner_cloud_ip = "198.51.100.12"
    owner_cell_ip = "198.51.100.13"

    # Real intrusion attacker IP + mixed IP (admin audit + real canary hit)
    attacker_ip = "203.0.113.44"
    failed_admin_ip = "203.0.113.55"
    policy_mut_ip = "203.0.113.66"

    # Pretend owner_cloud_ip previously had a stale dossier (e.g. from pre-fix bug)
    conn.execute(
        """
        INSERT INTO intel_dossiers (ip, first_seen_ms, last_enriched_ms, severity, risk_score, actionable)
        VALUES (?, ?, ?, 'CRITICAL', 90, 1)
        """,
        (owner_cloud_ip, now_ms - 86_400_000, now_ms - 3_600_000),
    )

    def _insert_event(
        event_id: str,
        source_tool: str,
        kind: str,
        src_ip: str,
        dst_ip: str = "192.0.2.1",
        dst_port: int = 443,
        event_code: str = "",
        title: str = "",
        message: str = "",
        policy_name: str = "",
        severity: str = "LOW",
        risk_code: int = 1,
        risk_label: str = "LOW",
        known_noise: int = 0,
        noise_reason: str = "",
        crowdsec_blocked: int = 0,
        actionable: int = 0,
    ) -> None:
        conn.execute(
            """
            INSERT INTO events (
                event_id, ts_ms, kind, source_api, source_tool, event_code,
                severity, title, message, policy_name, src_ip, dst_ip, dst_port,
                known_noise, noise_reason, crowdsec_blocked, risk_code, risk_label,
                flags_mask, flags_csv, actionable, raw_json, ingested_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '', ?, '{}', ?)
            """,
            (
                event_id, now_ms - 60_000, kind, source_tool, source_tool, event_code,
                severity, title, message, policy_name, src_ip, dst_ip, dst_port,
                known_noise, noise_reason, crowdsec_blocked, risk_code, risk_label,
                actionable, now_ms,
            ),
        )

    # 1. Owner UniFi admin logins ("Network Accessed") + stale GooseChain row on cloud IP
    _insert_event(
        "ev-owner-mobile", "goosesentinel", "sentinel", owner_mobile_ip,
        event_code="UNIFI_AUDIT_NETWORK_ACCESSED",
        title="UniFi Audit: Network Accessed",
        message="Owner accessed Network via UniFi mobile app",
        severity="LOW", risk_code=1, risk_label="LOW",
    )
    _insert_event(
        "ev-owner-cloud", "goosesentinel", "sentinel", owner_cloud_ip,
        event_code="UNIFI_AUDIT_NETWORK_ACCESSED",
        title="UniFi Audit: Network Accessed",
        message="Owner accessed Network via web console",
        severity="LOW", risk_code=1, risk_label="LOW",
    )
    _insert_event(
        "ev-owner-cloud-chain", "goosechain", "chain", owner_cloud_ip,
        event_code="KILL_CHAIN",
        title="Stale kill chain from pre-fix run",
        severity="CRITICAL", risk_code=4, risk_label="CRITICAL", actionable=1,
    )
    _insert_event(
        "ev-owner-cell", "unifi", "audit", owner_cell_ip,
        event_code="UNIFI_AUDIT_NETWORK_ACCESSED",
        title="Network Accessed",
        message="Admin accessed Network via mobile client",
        severity="INFO", risk_code=0, risk_label="INFO",
    )

    # 2. Real intrusion: external IP hits internal canary + UniFi IPS + GooseChain
    _insert_event(
        "ev-attack-canary", "goosetrap", "canary", attacker_ip,
        dst_ip="10.0.0.50", dst_port=22,
        event_code="CANARY_TRIGGERED",
        title="Canary file accessed from external host",
        message="Unauthorized access to decoy credential file",
        severity="HIGH", risk_code=3, risk_label="HIGH", actionable=1,
    )
    _insert_event(
        "ev-attack-ips", "unifi", "ips", attacker_ip,
        dst_ip="10.0.0.50", dst_port=443,
        event_code="IPS_ALERT",
        title="ET EXPLOIT Attempted Web Shell Upload",
        policy_name="Allow Exposed HTTPS",
        severity="HIGH", risk_code=3, risk_label="HIGH", actionable=1,
    )
    _insert_event(
        "ev-attack-chain", "goosechain", "chain", attacker_ip,
        event_code="KILL_CHAIN",
        title="Multi-stage intrusion detected",
        severity="CRITICAL", risk_code=4, risk_label="CRITICAL", actionable=1,
    )

    # 3. Failed admin login must NOT be treated as benign owner login
    _insert_event(
        "ev-failed-admin", "goosesentinel", "sentinel", failed_admin_ip,
        event_code="UNIFI_AUDIT_NETWORK_ACCESSED_FAILED",
        title="UniFi Audit: Network Accessed Failed",
        message="Failed admin login attempt (invalid credentials)",
        severity="HIGH", risk_code=3, risk_label="HIGH", actionable=1,
    )

    # 4. Firewall/policy modification audit must NOT be treated as benign login
    _insert_event(
        "ev-policy-mut", "goosesentinel", "sentinel", policy_mut_ip,
        event_code="UNIFI_AUDIT_FIREWALL_CHANGED",
        title="UniFi Audit: Firewall Policy Modified",
        message="Admin modified firewall port_forward rule",
        severity="HIGH", risk_code=3, risk_label="HIGH", actionable=1,
    )

    conn.commit()
    conn.close()


class OwnerAdminAuditReplayTest(unittest.TestCase):
    """Replay owner UniFi logins alongside real intrusions through GooseIntel."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="gooseintel-admin-replay-")
        self.addCleanup(self._tmp.cleanup)
        self.db_path = Path(self._tmp.name) / "events.db"
        self.now_ms = int(time.time() * 1000)
        _seed_db(self.db_path, self.now_ms)

        real_pub = gi.is_public_routable_ip
        for p in (
            mock.patch.object(gi, "DB_PATH", str(self.db_path)),
            mock.patch.object(
                gi,
                "is_public_routable_ip",
                lambda ip: ip.startswith(("198.51.100.", "203.0.113.")) or real_pub(ip),
            ),
        ):
            p.start()
            self.addCleanup(p.stop)

    def test_unit_helpers_distinguish_owner_logins_from_attacks(self) -> None:
        owner_row = {
            "source_tool": "goosesentinel",
            "kind": "sentinel",
            "event_code": "UNIFI_AUDIT_NETWORK_ACCESSED",
            "title": "UniFi Audit: Network Accessed",
            "message": "Owner accessed Network via UniFi iOS App",
            "dst_ip": "10.0.0.1",
            "policy_name": "",
            "crowdsec_blocked": 0,
        }
        self.assertTrue(gi._is_event_owner_admin_audit(owner_row))
        self.assertFalse(gi._is_event_reached_lan(owner_row, False))

        failed_row = dict(owner_row, title="UniFi Audit: Failed Login", message="invalid password")
        self.assertFalse(gi._is_event_owner_admin_audit(failed_row))
        self.assertTrue(gi._is_event_reached_lan(failed_row, False))

        mut_row = dict(owner_row, event_code="UNIFI_AUDIT_FIREWALL", title="Firewall rule added")
        self.assertFalse(gi._is_event_owner_admin_audit(mut_row))
        self.assertTrue(gi._is_event_reached_lan(mut_row, False))

    def test_replay_owner_logins_never_floor_to_70_and_real_intrusion_scores_high(self) -> None:
        profiles = gi.scan_external_ips_with_profiles()

        # Pure owner-login IPs with no stale dossier are not even attacker candidates
        self.assertNotIn("198.51.100.11", profiles)
        self.assertNotIn("198.51.100.13", profiles)

        # Owner IP with a pre-existing stale dossier & stale chain row gets refreshed
        # down to non-reached, non-actionable, score capped well below 70.
        self.assertIn("198.51.100.12", profiles)
        cloud_prof = profiles["198.51.100.12"]
        self.assertFalse(cloud_prof["reached_lan"])
        self.assertEqual(cloud_prof["allowed_count_24h"], 0)
        self.assertFalse(cloud_prof["real_internal_kill_chain"])

        raw_verdict = {
            "category": "TARGETED_CLOUD_VPS",
            "severity": "HIGH",
            "risk_score": 65,
            "actionable": True,
            "attribution_note": "cloud provider IP",
        }
        guarded_owner = gi.apply_v11_scoring_guardrails(cloud_prof, raw_verdict)
        self.assertFalse(guarded_owner["actionable"])
        self.assertLessEqual(guarded_owner["risk_score"], 49)
        self.assertNotIn(guarded_owner["severity"], ("HIGH", "CRITICAL"))

        # Real intrusion IP must reach LAN, trigger real kill chain, and score >= 70
        self.assertIn("203.0.113.44", profiles)
        atk_prof = profiles["203.0.113.44"]
        self.assertTrue(atk_prof["reached_lan"])
        self.assertGreaterEqual(atk_prof["allowed_count_24h"], 2)
        self.assertTrue(atk_prof["real_internal_kill_chain"])

        guarded_atk = gi.apply_v11_scoring_guardrails(
            atk_prof,
            {
                "category": "TARGETED_CLOUD_VPS",
                "severity": "MEDIUM",
                "risk_score": 55,
                "actionable": False,
                "attribution_note": "cloud attacker",
            },
        )
        self.assertTrue(guarded_atk["actionable"])
        self.assertGreaterEqual(guarded_atk["risk_score"], 70)
        self.assertIn(guarded_atk["severity"], ("HIGH", "CRITICAL"))

        # Failed admin login & firewall policy change still reach LAN & score >= 70
        for bad_ip in ("203.0.113.55", "203.0.113.66"):
            self.assertIn(bad_ip, profiles)
            self.assertTrue(profiles[bad_ip]["reached_lan"])
            g = gi.apply_v11_scoring_guardrails(
                profiles[bad_ip],
                {"category": "EXTERNAL_UNKNOWN", "severity": "LOW", "risk_score": 25, "actionable": False},
            )
            self.assertTrue(g["actionable"])
            self.assertGreaterEqual(g["risk_score"], 70)


if __name__ == "__main__":
    unittest.main(verbosity=2)
