#!/usr/bin/env python3
"""
===============================================================================
File: test_adopted_plugins.py
Project: HonkSec / shared helper tests
Purpose:
  GooseEye, GooseTrap and FlockWatch: the payload each one really builds passes the
  validator and reaches GooseWatch, every flag its scorer can emit is described, and
  none of them needs honksec_common to run. Scorers, collectors and GooseWatch are
  stand-ins. Offline, with invented data that uses documentation addresses only.

Usage:
  python3 honksec_common/tests/test_adopted_plugins.py
===============================================================================
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import re
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from honksec_common import plugin_contract as pc, sensor_health  # noqa: E402
from honksec_common.plugin_testing import Capture, GooseWatch  # noqa: E402

PLUGINS = ("gooseeye", "goosetrap", "flockwatch")


def load(name: str):
    """Import a plugin's script by path."""
    spec = importlib.util.spec_from_file_location(name, ROOT / name / "sensor" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # dataclasses look their module up here
    spec.loader.exec_module(module)
    return module


eye, trap, flock = (load(name) for name in PLUGINS)


def scorer_source(name: str) -> str:
    """Source of a plugin's Rattle command line, which holds the flag names."""
    return (ROOT / name / "rattle" / "src" / "main.rt").read_text(encoding="utf-8")


def setUpModule() -> None:
    """Use a temporary health database, so that a live one on this machine is never opened."""
    tmp = tempfile.TemporaryDirectory()
    unittest.addModuleCleanup(tmp.cleanup)
    env = mock.patch.dict(os.environ, HONKSEC_HEALTH_DB=os.path.join(tmp.name, "health.db"))
    env.start()
    unittest.addModuleCleanup(env.stop)


class AdoptedPlugins(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def deliver(self, tool: str, run) -> dict:
        """Run plugin code against GooseWatch's ingest. Returns the stored events."""
        with GooseWatch() as gw, Capture(lambda p: gw.ingest(p) if "tool_id" in p else {"ok": True}) as sent, \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertIn(run(), (0, None))
            self.assertEqual(sent.blocked, [])
            recorded = {r["plugin_name"] for r in sensor_health.get_all_health(db_path=os.environ["HONKSEC_HEALTH_DB"])}
            self.assertIn(tool, recorded, "the run belongs in the temporary health database")
            report = pc.validate_payload(sent.payloads[-1])
            self.assertEqual((report["contract_version"], report["errors"], report["warnings"]), (1, [], []))
            self.assertEqual(gw.feeds()[tool]["contract"]["tool_id"], tool)
            return gw.events()

    def test_every_scorer_flag_is_described(self) -> None:
        for name, plugin in (("gooseeye", eye), ("goosetrap", trap)):
            emitted = set(re.findall(r'parts\.push\("(\w+)"\)', scorer_source(name)))
            self.assertEqual(len(emitted), 8, name)
            self.assertLessEqual(emitted, set(plugin.PLUGIN_CONTRACT["flags"]), name)
        source = scorer_source("flockwatch")
        labels = set()
        for function in ("classification_label", "action_label"):
            body = re.search(rf"fn {function}\(.*?\n\}}", source, re.S)
            self.assertIsNotNone(body, function)
            labels |= set(re.findall(r'=> "(\w+)"', body.group(0)))
        self.assertEqual(set(flock.PLUGIN_CONTRACT["flags"]), labels | {"flockwatch"})

    def test_descriptors_are_valid(self) -> None:
        for name, plugin in zip(PLUGINS, (eye, trap, flock)):
            report = pc.validate_payload({"tool_id": name, "metadata": {pc.CONTRACT_KEY: plugin.PLUGIN_CONTRACT}})
            self.assertEqual((report["errors"], report["warnings"]), ([], []), name)

    def test_gooseeye_payload(self) -> None:
        def collect(signals, _since):
            for i in range(20):
                signals["192.0.2.77"].nxdomain_targets.add(f"host{i}.example.com")
            return {"local_rows": 1, "server_rows": 0}

        def classify(rows):
            return {r["id"]: (3, "HIGH", 66, "nxdomain_burst,new_or_unknown_dev", 1, 1) for r in rows}

        strong = [eye._high_signal_event(f"gooseeye:hs:{i}", 1767225600000, code, "Demo", "Demo", "192.0.2.77",
                                         "192.0.2.101", 22, None, 4) for i, code in enumerate(
            ("GOOSEEYE_UNKNOWN_DEVICE_HONEYPOT", "GOOSEEYE_UNKNOWN_DEVICE_ADMIN_PROBE", "GOOSEEYE_EAST_WEST_ADMIN_ACCESS"))]
        dedup = types.SimpleNamespace(group_events=lambda _tool, events: (events, {"kept": len(events), "grouped": 0}))
        with mock.patch.multiple(
                eye, load_goosewatch_context=lambda: ({}, {}, False), collect_pihole_dns_recon=collect,
                collect_arp_neighbor_churn=lambda s: {"local_recent_failed": 0, "server_recent_failed": 0},
                collect_goosewatch_flow_recon=lambda s, since: 0, classify_with_rattle=classify,
                detect_unknown_device_probes=lambda *a: strong, detect_east_west_admin_access=lambda *a: [],
                EYE_STATE_PATH=str(self.tmp / "eye" / "state.json")), mock.patch.dict(sys.modules, honksec_dedup=dedup):
            events = self.deliver("gooseeye", eye.run_scan)
        self.assertEqual(len(events), 4)
        self.assertEqual({e["risk_label"] for e in events.values()}, {"HIGH", "CRITICAL"})

    def test_goosetrap_payload(self) -> None:
        def classify(candidates):
            return {c["id"]: (4, "CRITICAL", 72, "cred_stuffing_burst,post_fail_success", 2, True) for c in candidates}

        def ssh(buckets):
            for ok in [True] * 12 + [False]:
                trap._record_auth_event(buckets, "local-ssh", "192.0.2.77", "demo", ok)
            return 13

        with mock.patch.multiple(
                trap, STATE_DIR=self.tmp, STATE_FILE=self.tmp / "state.json", LOCAL_DECOY_DIR=self.tmp / "decoys",
                stat_remote_decoys=lambda prev, first: ({}, False), collect_local_ssh_auth=ssh, classify_via_rattle=classify):
            events = self.deliver("goosetrap", trap.main)
        self.assertEqual({e["event_code"] for e in events.values()}, {"trap_baseline_armed", "AUTH_BRUTE_FORCE_SUCCEEDED"})
        self.assertTrue(all(e["risk_code"] == 4 and e["actionable"] for e in events.values()))

    def test_flockwatch_payload(self) -> None:
        verdict = {"resource": "gooseeye", "kind": "sensor", "severity": "HIGH", "classification": "feed_stale",
                   "recommended_action": "no_action", "actionable": True, "penalty": 18}
        with mock.patch.multiple(
                flock, LOCK_PATH=self.tmp / "flockwatch.lock", STATE_DIR=self.tmp, STATE_PATH=self.tmp / "state.json",
                collect_local_host_vitals=lambda: {"load_1m": 0.1, "mem_avail_mb": 900, "temp_c": 40.0},
                collect_sqlite_vitals=lambda: {"db_size_mb": 1.0, "wal_size_mb": 0.0},
                collect_goosewatch_service=lambda n: {"active": True, "http_ok": True, "rss_kb": 1, "rss_mb": 1, "cpu_pct": 0.0},
                scan_active_honksec_procs=dict, read_registered_feeds=dict, execute_bounded_heals=lambda **kw: [],
                run_rattle_audit=lambda tsv: ([verdict], {"health_score": 82, "health_grade": "B"})):
            events = self.deliver("flockwatch", flock.main)
        event, = events.values()
        self.assertEqual((event["risk_code"], event["risk_label"], event["flags_csv"]), (3, "HIGH", "flockwatch,feed_stale,no_action"))

    def test_plugins_load_without_the_shared_package(self) -> None:
        """Import each plugin in a process where honksec_common can't be found."""
        code = ("import importlib.util, json, sys; sys.modules['honksec_common'] = None; "
                "s = importlib.util.spec_from_file_location('plugin', sys.argv[1]); m = importlib.util.module_from_spec(s); "
                "sys.modules['plugin'] = m; s.loader.exec_module(m); print(json.dumps(m.PLUGIN_CONTRACT['tool_id']))")
        for name in PLUGINS:
            script = ROOT / name / "sensor" / f"{name}.py"
            self.assertNotIn("honksec_common import", script.read_text(encoding="utf-8"))
            done = subprocess.run([sys.executable, "-c", code, str(script)], cwd=self.tmp, capture_output=True, text=True)
            self.assertEqual((done.returncode, done.stdout.strip()), (0, f'"{name}"'), done.stderr)


if __name__ == "__main__":
    unittest.main()
