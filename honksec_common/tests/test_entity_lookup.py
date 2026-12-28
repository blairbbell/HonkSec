#!/usr/bin/env python3
"""
===============================================================================
File: test_entity_lookup.py
Project: HonkSec / shared helper tests
Purpose:
  entity_lookup: complete answers, answers with some or all plugins missing,
  unreadable files, and the cache. The databases are made with the repository's own
  schema and GooseIntel's own cache class, so a changed format fails here.
  Offline, with invented data that uses documentation addresses only.

Usage:
  python3 honksec_common/tests/test_entity_lookup.py
===============================================================================
"""

from __future__ import annotations

import contextlib
import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "gooseintel" / "sensor")]
import gooseintel_osint  # noqa: E402

from honksec_common import _shared, entity_lookup  # noqa: E402

MAC, OTHER_MAC = "02:00:00:00:00:01", "02:00:00:00:00:02"
DEVICE_IP, HOST_IP, WAN_IP = "192.0.2.101", "192.0.2.34", "203.0.113.9"
NOW = int(time.time())
DAY = 86400


class EntityLookupTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.db = self.folder / "events.db"
        # Nothing may come from the settings or default paths of the machine that runs the tests.
        env = mock.patch.dict(os.environ, {}, clear=True)
        env.start()
        self.addCleanup(env.stop)

    # -- Building the other plugins' files --------------------------------------
    def make_db(self) -> None:
        with contextlib.closing(sqlite3.connect(self.db)) as conn:
            conn.executescript((ROOT / "flightschool" / "schema.sql").read_text(encoding="utf-8"))

    def insert(self, table: str, **values) -> None:
        with contextlib.closing(sqlite3.connect(self.db)) as conn, conn:
            conn.execute(
                f"INSERT INTO {table} ({', '.join(values)}) VALUES ({', '.join('?' * len(values))})",
                tuple(values.values()),
            )

    def write(self, name: str, data) -> Path:
        path = self.folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
        return path

    def add_client(self, mac: str = MAC, **values) -> None:
        self.insert("clients", **{"mac": mac, "ip": DEVICE_IP, "name": "Test Cam", "vendor": "ExampleCorp", "vlan_id": 20,
                                  "network_name": "Lab", "last_seen": NOW, "updated_at": NOW, **values})  # fmt: skip

    def add_assets(self, **assets) -> None:
        self.write("eggs.json", {"assets": assets})

    def add_container(self, name: str = "web", **values) -> None:
        container = {"image_ref": "example/web:1", "image_id": "sha256:aa", "running": True,
                     "exposed_ports": ["80/tcp->8080"], **values}  # fmt: skip
        self.write("supply.json", {"containers": {name: container}})

    def add_forward(self, port: str = "8080") -> None:
        self.write("edge.json", {"port_forwards": {"f": {"fwd_ip": HOST_IP, "fwd_port": port, "proto": "tcp", "dst_port": "443"}}})

    def add_report(self, *severities: str, image_id: str = "sha256:aa") -> None:
        vulnerabilities = [
            {"VulnerabilityID": f"CVE-2026-{n}", "Severity": severity, "PkgName": "demo", "CVSS": {"nvd": {"V3Score": 5 + n}}}
            for n, severity in enumerate(severities, 1)
        ]
        self.write("trivy/web.json", {
            "ArtifactName": "example/web:1", "ArtifactType": "container_image", "CreatedAt": "2026-01-02T03:04:05Z",
            "Metadata": {"ImageID": image_id}, "Results": [{"Vulnerabilities": vulnerabilities}],
        })  # fmt: skip

    def lookup(self, **options) -> entity_lookup.EntityLookup:
        return entity_lookup.EntityLookup(**{
            "events_db": self.db, "gooseeggs_state": self.folder / "eggs.json",
            "goosesupply_state": self.folder / "supply.json", "gooseedge_state": self.folder / "edge.json",
            "gooseintel_dir": self.folder / "intel", "trivy_reports": [str(self.folder / "trivy")],
            "docker_host_ips": [HOST_IP], "exposed_containers": [], **options,
        })  # fmt: skip

    # -- Devices ----------------------------------------------------------------
    def test_device_from_both_plugins(self) -> None:
        self.make_db()
        self.add_client()
        self.add_assets(**{MAC: {"ip": "192.0.2.50", "role": "iot", "criticality": "medium",
                                 "first_seen_ms": (NOW - 2 * DAY) * 1000}})  # fmt: skip
        expected = {
            "known": True, "mac": MAC, "ip": DEVICE_IP, "name": "Test Cam", "vendor": "ExampleCorp", "vlan_id": 20,
            "network_name": "Lab", "role": "iot", "criticality": "medium",
            "first_seen_ms": (NOW - 2 * DAY) * 1000, "is_new_mac": False,
        }  # fmt: skip
        lookup = self.lookup()
        self.assertEqual(lookup.get_device(mac="02-00-00-00-00-01"), expected)
        self.assertEqual(lookup.get_device(ip=DEVICE_IP), expected)
        self.assertEqual(lookup.warnings, [])

    def test_device_from_one_plugin(self) -> None:
        self.add_assets(**{MAC: {"ip": DEVICE_IP, "hostname": "cam", "role": "iot", "first_seen_ms": NOW * 1000}})
        device = self.lookup().get_device(ip=DEVICE_IP)
        self.assertEqual((device["name"], device["role"], device["is_new_mac"]), ("cam", "iot", True))
        (self.folder / "eggs.json").unlink()
        self.make_db()
        self.add_client()
        device = self.lookup().get_device(ip=DEVICE_IP)
        self.assertEqual((device["name"], device["role"], device["is_new_mac"]), ("Test Cam", None, None))

    def test_ip_belongs_to_the_device_that_used_it_last(self) -> None:
        self.make_db()
        self.add_client(OTHER_MAC, name="Current", last_seen=NOW)
        self.add_client(MAC, name="Former", last_seen=NOW - DAY)
        self.assertEqual(self.lookup().get_device(ip=DEVICE_IP)["name"], "Current")
        self.db.unlink()
        self.add_assets(**{MAC: {"ip": DEVICE_IP, "last_seen": 1}, OTHER_MAC: {"ip": DEVICE_IP, "last_seen": 2}})
        self.assertEqual(self.lookup().get_device(ip=DEVICE_IP)["mac"], OTHER_MAC)

    def test_unknown_mac_does_not_inherit_a_known_address(self) -> None:
        self.make_db()
        self.add_client()
        lookup = self.lookup()
        self.assertIsNone(lookup.get_device(mac=OTHER_MAC, ip=DEVICE_IP))
        self.assertIsNone(lookup.get_device(mac="not a mac", ip=DEVICE_IP))
        self.assertIsNone(lookup.get_device())

    # -- Containers -------------------------------------------------------------
    def test_container_with_everything_installed(self) -> None:
        self.add_container()
        self.add_forward()
        self.add_report("CRITICAL", "LOW", "LOW")
        container = self.lookup().get_container("/web")
        self.assertEqual((container["image"], container["running"]), ("example/web:1", True))
        self.assertIs(container["exposed_to_wan"], True)
        self.assertEqual(container["exposure_reasons"], ["WAN port forward 443"])
        self.assertEqual(container["cves"], {
            "critical": 1, "high": 0, "medium": 0, "low": 2, "max_cvss": 8.0,
            "scanned_at": 1767323045, "image_changed": False,
        })  # fmt: skip

    def test_container_exposure_is_none_when_it_cannot_be_told(self) -> None:
        self.add_container()
        self.assertIsNone(self.lookup().get_container("web")["exposed_to_wan"], "no GooseEdge state")
        self.assertIs(self.lookup(exposed_containers=["we*"]).get_container("web")["exposed_to_wan"], True)
        self.add_forward(port="9999")
        self.assertIs(self.lookup().get_container("web")["exposed_to_wan"], False)
        unset = self.lookup(docker_host_ips=["127.0.0.1"])
        self.assertIsNone(unset.get_container("web")["exposed_to_wan"], "the host's address is not set")

    def test_container_cves(self) -> None:
        self.add_container(image_id="sha256:bb")
        self.assertIsNone(self.lookup().get_container("web")["cves"], "no report")
        self.add_report()
        cves = self.lookup().get_container("web")["cves"]
        self.assertEqual((cves["critical"], cves["max_cvss"], cves["image_changed"]), (0, None, True))

    def test_container_without_goosesupply_trivy(self) -> None:
        self.add_container()
        self.add_forward()
        with mock.patch.object(entity_lookup, "_load_prioritizer", return_value=None):
            container = self.lookup().get_container("web")
        self.assertEqual((container["image"], container["exposed_to_wan"], container["cves"]), ("example/web:1", None, None))

    def test_container_survives_an_unexpected_state_format(self) -> None:
        self.add_container(exposed_ports=5)
        self.add_forward()
        lookup = self.lookup()
        self.assertIsNone(lookup.get_container("web")["exposed_to_wan"])
        self.assertEqual(len(lookup.warnings), 1)

    # -- Internet addresses -----------------------------------------------------
    def add_dossier(self) -> None:
        self.insert("intel_dossiers", ip=WAN_IP, first_seen_ms=1, last_enriched_ms=NOW * 1000, category="scanner",
                    severity="LOW", risk_score=20, asn="AS64500", org="Example Net", country="ZZ",
                    blocklist_hits_json='["example_list"]')  # fmt: skip

    def add_greynoise(self) -> None:
        cache = gooseintel_osint.OsintCache(self.folder / "intel" / "osint_cache.sqlite3")
        cache.put("greynoise", WAN_IP, NOW - 60, "ok", {"classification": "malicious", "name": "Example Scanner"})
        cache.close()

    def test_dossier_with_everything_installed(self) -> None:
        self.make_db()
        self.add_dossier()
        self.add_greynoise()
        self.write("intel/dossier_cache.json", {WAN_IP: {"enriched_at": NOW - 3600, "is_tor": True, "ptr_host": "x.example"}})
        self.assertEqual(self.lookup().get_ip_dossier(WAN_IP), {
            "ip": WAN_IP, "asn": "AS64500", "org": "Example Net", "country": "ZZ", "network_cidr": "",
            "ptr_host": "x.example", "category": "scanner", "severity": "LOW", "risk_score": 20, "is_tor": True,
            "is_scanner": False, "crowdsec_banned": False, "blocklists": ["example_list"], "cached_at": NOW - 3600,
            "greynoise": {"status": "ok", "classification": "malicious", "name": "Example Scanner", "cached_at": NOW - 60},
        })  # fmt: skip

    def test_dossier_from_each_source_alone(self) -> None:
        self.add_greynoise()
        dossier = self.lookup().get_ip_dossier(WAN_IP)
        self.assertEqual((dossier["greynoise"]["classification"], dossier["cached_at"]), ("malicious", None))
        self.assertEqual((dossier["is_tor"], dossier["blocklists"]), (None, None), "not looked up is not 'no'")
        (self.folder / "intel" / "osint_cache.sqlite3").unlink()
        self.make_db()
        self.add_dossier()
        dossier = self.lookup().get_ip_dossier(f"::ffff:{WAN_IP}")
        self.assertEqual((dossier["org"], dossier["cached_at"], dossier["greynoise"]), ("Example Net", NOW, None))

    # -- Missing and broken files -----------------------------------------------
    def test_nothing_installed(self) -> None:
        lookup = self.lookup()
        self.assertIsNone(lookup.get_device(mac=MAC))
        self.assertIsNone(lookup.get_container("web"))
        self.assertIsNone(lookup.get_ip_dossier(WAN_IP))
        self.assertIsNone(lookup.get_ip_dossier("not an address"))
        self.assertEqual(lookup.warnings, [])
        self.assertEqual(list(self.folder.iterdir()), [], "a lookup must not create files")

    def test_broken_files_are_reported_not_raised(self) -> None:
        self.write("events.db", "not a database " * 100)
        self.write("eggs.json", "{broken")
        self.write("supply.json", "[]")
        lookup = self.lookup()
        self.assertIsNone(lookup.get_device(mac=MAC))
        self.assertIsNone(lookup.get_container("web"))
        self.assertIsNone(lookup.get_ip_dossier(WAN_IP))
        self.assertEqual(len(lookup.warnings), 3, lookup.warnings)

    def test_database_without_the_tables(self) -> None:
        sqlite3.connect(self.db).close()
        lookup = self.lookup()
        self.assertIsNone(lookup.get_device(mac=MAC))
        self.assertEqual(lookup.warnings, [])

    def test_paths_from_the_environment(self) -> None:
        self.write("state.json", {"port_forwards": {}})
        env = {"GOOSEEDGE_STATE_DIR": str(self.folder), "GOOSESUPPLY_HOST_IP": "192.0.2.1, 192.0.2.2"}
        with mock.patch.dict(os.environ, env):
            lookup = entity_lookup.EntityLookup()
        self.assertEqual(lookup.gooseedge_state, self.folder / "state.json")
        self.assertEqual(lookup.docker_host_ips, {"192.0.2.1", "192.0.2.2"})

    # -- Cache ------------------------------------------------------------------
    def test_each_entity_is_read_once(self) -> None:
        self.make_db()
        self.add_client()
        lookup = self.lookup()
        with mock.patch.object(_shared, "query", side_effect=_shared.query) as query:
            for _ in range(50):
                lookup.get_device(mac=MAC)
                lookup.get_device(mac=MAC.upper())
                lookup.get_device(mac=OTHER_MAC)  # unknown devices are remembered too
        self.assertEqual(query.call_count, 2)
        self.assertEqual((lookup.cache.hits, lookup.cache.misses), (148, 2))

    def test_threads_share_one_read(self) -> None:
        self.make_db()
        lookup = self.lookup()
        with mock.patch.object(_shared, "query", side_effect=_shared.query) as query:
            threads = [threading.Thread(target=lookup.get_device, kwargs={"mac": MAC}) for _ in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        self.assertEqual(query.call_count, 1)

    def test_answers_expire(self) -> None:
        self.make_db()
        lookup = self.lookup(ttl_sec=60)
        with mock.patch.object(entity_lookup.time, "monotonic", return_value=1000.0) as clock:
            self.assertIsNone(lookup.get_device(mac=MAC))
            self.add_client()
            clock.return_value = 1059.0
            self.assertIsNone(lookup.get_device(mac=MAC))
            clock.return_value = 1061.0
            self.assertIsNotNone(lookup.get_device(mac=MAC))

    def test_changing_an_answer_does_not_change_the_cache(self) -> None:
        self.make_db()
        self.add_client()
        lookup = self.lookup()
        lookup.get_device(mac=MAC)["name"] = "changed"
        self.assertEqual(lookup.get_device(mac=MAC)["name"], "Test Cam")

    def test_cache_size_is_limited(self) -> None:
        cache = entity_lookup.TtlCache(60, max_entries=3)
        for key in range(10):
            cache.get(key, lambda: None)
        cache.get(9, self.fail)
        cache.get(0, lambda: 0)
        self.assertEqual((cache.hits, cache.misses), (1, 11))


if __name__ == "__main__":
    unittest.main()
