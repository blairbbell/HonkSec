#!/usr/bin/env python3
"""
===============================================================================
File: test_maintenance_receipts.py
Project: HonkSec / GooseChain - tests for planned-maintenance receipts
Purpose:
  Verifies offline that a maintenance receipt keeps a planned change out of the
  kill chain, and that it cannot hide anything else: another host, another time,
  an unlisted file, a second change, auth files, accounts, container privileges,
  or real attack signals in the same window.

  Changes are produced by the real GooseSentinel and GooseSupply comparison code,
  so a change to their wording that breaks matching fails here. No compiled
  scorer is needed: the tests check the signals GooseChain sends to it.

  All data is invented; addresses are from the documentation range 192.0.2.0/24.

Usage:
  python3 goosechain/tests/test_maintenance_receipts.py
===============================================================================
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TMP = tempfile.TemporaryDirectory(prefix="gc-maint-")
os.environ["GOOSECHAIN_COBRACHICKEN_DB"] = ""
os.environ["GOOSECHAIN_CONTAINER_SNAPSHOT"] = ""


def load(name: str, rel: str):
    """Import a sensor from its file."""
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


gc = load("goosechain", "goosechain/sensor/goosechain.py")
maint = load("honksec_maint", "goosechain/sensor/honksec_maint.py")
sentinel = load("goosesentinel", "goosesentinel/sensor/goosesentinel.py")
supply = load("goosesupply", "goosesupply/sensor/goosesupply.py")

T0 = 1_780_000_000_000  # fixed invented time (ms)
MIN = 60_000
HOST = "192.0.2.34"
LABEL = "example-server"
CRON = "/etc/cron.d/example-backup"
OTHER = "/etc/cron.d/example-other"


def host_change(pers=(CRON,), auth=(), uid0=(), groups=None, content=None, ts=T0, host=HOST) -> dict:
    """A GooseSentinel host change as GooseWatch stores it."""
    before = {"persistence_hashes": {k: "old" for k in pers}, "auth_files": {k: "old" for k in auth}}
    after = {
        "persistence_hashes": {k: "new" for k in pers}, "auth_files": {k: "new" for k in auth},
        "priv_info": {"uid0": list(uid0), "priv_groups": groups or {}},
        "maintenance_content": content or {},
    }
    found: list[dict] = []
    sentinel.diff_host_layer(LABEL, host, before, after, ts, ts // (5 * MIN), found)
    assert len(found) == 1
    c = found[0]
    sent = {**{k: c[k] for k in ("id", "ts_ms", "kind", "event_key", "title", "message", "src_ip", "src_name")},
            "details": json.dumps({"changed_items": c["changed_items"]})}
    return stored(sent, "goosesentinel", 4, "persistence_tamper", json.dumps(sent))


def container_change(ts=T0, flags="digest-changed", **changed) -> dict:
    """A GooseSupply container change as GooseWatch stores it."""
    old = {"image_ref": "example/web:1", "image_id": "sha256:old", "entrypoint": [], "cmd": [], "exposed_ports": [],
           "env_keys_sha256": "x", "env_keys": [], "registry": "docker.io", "repo": "example/web",
           "is_root_user": False, "user": "app", "unpinned_latest": False}
    new = {**old, "image_id": "sha256:new", **changed}
    c = supply.build_drift_candidates({"example-web": old}, {"example-web": new}, ts, False, HOST, {"docker.io"})[0]
    return stored(c, "goosesupply", 3, flags, json.dumps(c["details"]))


def stored(c: dict, tool: str, risk: int, flags: str, raw: str) -> dict:
    """The columns GooseChain reads for one event."""
    return {"event_id": c["id"], "ts_ms": c["ts_ms"], "source_tool": tool, "kind": c["kind"],
            "event_code": c["event_key"], "title": c["title"], "message": c["message"], "src_ip": c["src_ip"],
            "src_name": c["src_name"], "risk_code": risk, "flags_csv": flags, "raw_json": raw}


def canary(ts=T0) -> dict:
    """A decoy file read on the same host: a real attack signal."""
    return {"event_id": f"trap-{ts}", "ts_ms": ts, "source_tool": "goosetrap", "kind": "trap",
            "event_code": "canary_touch", "title": "canary touched", "message": "", "src_ip": HOST,
            "risk_code": 4, "flags_csv": "canary", "raw_json": "{}"}


class ReceiptTests(unittest.TestCase):
    """Each test writes its own receipts file."""

    def setUp(self) -> None:
        self.path = Path(TMP.name) / f"{self.id()}.jsonl"
        maint.DEFAULT_RECEIPTS_PATH = str(self.path)

    def receipt(self, files=(CRON,), containers=(), host=HOST, ts=T0 - MIN, window=15) -> None:
        maint.record_receipt("example-job", host, list(files), list(containers), window_minutes=window,
                             ts_ms=ts, receipts_path=str(self.path))

    def run_chain(self, *events: dict, **kw) -> dict:
        """Entity records, with the log kept in self.log."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            ents = gc.aggregate_entities(list(events), kw.get("banned", set()), {})
        self.log = out.getvalue()
        return ents

    def assert_counts(self, *events: dict) -> None:
        """The events still set the persistence or execution step."""
        rec = self.run_chain(*events).get(HOST) or {}
        self.assertTrue(rec.get("persistence_priv_esc") or rec.get("execution_supply"), rec)

    # Planned changes -------------------------------------------------------
    def test_planned_file_change_left_out(self) -> None:
        self.assert_counts(host_change())
        for host in (HOST, LABEL.upper()):
            self.path.unlink(missing_ok=True)
            self.receipt(host=host)
            self.assertEqual(self.run_chain(host_change()), {})
            self.assertIn("1 planned change(s) matched", self.log)

    def test_planned_container_update_left_out(self) -> None:
        self.assert_counts(container_change())
        self.receipt(files=(), containers=("example-web",))
        self.assertEqual(self.run_chain(container_change()), {})

    def test_same_job_seen_by_both_sensors(self) -> None:
        self.receipt(containers=("example-web",))
        self.assertEqual(self.run_chain(host_change(), container_change()), {})

    # Attacks during maintenance ---------------------------------------------
    def test_attack_in_window_still_counts(self) -> None:
        self.receipt()
        alone = self.run_chain(canary())[HOST]
        rec = self.run_chain(host_change(), canary(T0 + MIN))[HOST]
        self.assertTrue(rec["credential_access"])
        self.assertFalse(rec["persistence_priv_esc"] or rec["persistence_signal"] or rec["high_signal"])
        self.assertEqual((rec["tools"], rec["max_event_sev"]), (alone["tools"], alone["max_event_sev"]))
        self.assertEqual(rec["maintenance_labeled"][0]["matched_artifacts"], [CRON])
        self.assertIn("1 planned change(s) left out", gc.build_tactic_sources_text(rec))

    def test_unplanned_change_in_window_links_with_attack(self) -> None:
        self.receipt()
        rec = self.run_chain(host_change(), host_change((OTHER,), ts=T0 + 5 * MIN), canary())[HOST]
        self.assertTrue(rec["persistence_priv_esc"] and rec["credential_access"])
        self.assertEqual(rec["tools"], {"goosesentinel", "goosetrap"})
        self.assertEqual(sorted(p for e in rec["evidence"] for p in e["phases"]),
                         ["credential_access", "persistence_priv_esc"])

    def test_unlisted_file_in_same_event_counts(self) -> None:
        self.receipt()
        self.assert_counts(host_change((CRON, OTHER)))

    def test_files_split_over_two_receipts_count(self) -> None:
        self.receipt((CRON,))
        self.receipt((OTHER,))
        self.assert_counts(host_change((CRON, OTHER)))

    def test_second_change_to_same_file_counts(self) -> None:
        self.receipt()
        # Newest first: the oldest change is the one the receipt explains.
        rec = self.run_chain(host_change(ts=T0 + 5 * MIN), host_change())[HOST]
        self.assertTrue(rec["persistence_priv_esc"])
        self.assertEqual(rec["event_count"], 1)

    def test_similar_names_count(self) -> None:
        self.receipt()
        for name in ("/tmp/example-backup", CRON + "2", CRON.upper()):
            self.assert_counts(host_change((name,)))

    def test_file_names_that_imitate_the_message_count(self) -> None:
        self.receipt((CRON, OTHER, "example-extra"))
        self.assert_counts(host_change((CRON + ", example-extra",)))
        self.assert_counts(host_change((CRON + "; content_review=clean",)))

    def test_auth_and_account_changes_always_count(self) -> None:
        self.receipt((CRON, "/etc/ssh/sshd_config", "root2"))
        self.assert_counts(host_change((), auth=("/etc/ssh/sshd_config",)))
        self.assert_counts(host_change(auth=("/etc/ssh/sshd_config",)))
        self.assert_counts(host_change(uid0=("root2",)))
        self.assert_counts(host_change(groups={"sudo": ["root2"]}))

    def test_unexpected_content_counts(self) -> None:
        self.receipt(("crontab:local",))
        # No readable content, so GooseSentinel marks it content_review=unexpected.
        ev = host_change(("crontab:local",))
        self.assertIn("content_review=unexpected", ev["message"])
        self.assert_counts(ev)

    def test_container_origin_root_and_privileges_count(self) -> None:
        self.receipt((), ("example-web",))
        self.assert_counts(container_change(flags="digest-changed,registry-origin-drift", registry="203.0.113.9"))
        self.assert_counts(container_change(flags="digest-changed,root-user-drift", is_root_user=True))
        found: list[dict] = []
        sentinel.diff_docker_layer({"example-web": {"docker_sock": False}},
                                   {"example-web": {"docker_sock": False, "privileged": True}}, T0, 1, found)
        ev = stored({**found[0], "src_ip": HOST}, "goosesentinel", 4, "container-priv-drift", "{}")
        self.assert_counts(ev)

    def test_wrong_host_or_time_counts(self) -> None:
        self.receipt(host="192.0.2.33")
        self.receipt(ts=T0 - 16 * MIN)
        self.receipt(ts=T0 - 61 * MIN, window=600)  # capped at 60 minutes
        self.receipt(ts=T0 + 16 * MIN)
        self.assert_counts(host_change())

    def test_banned_host_still_scored(self) -> None:
        self.receipt()
        rec = self.run_chain(host_change(), banned={HOST})[HOST]
        self.assertTrue(rec["initial_access"])
        self.assertEqual((rec["tools"], rec["max_event_sev"]), ({"goosesentinel"}, 4))

    # Bad or missing input ----------------------------------------------------
    def test_unusable_receipts_are_ignored_and_logged(self) -> None:
        good = {"ts_ms": T0, "host": HOST, "files": [CRON]}
        bad = [{**good, "host": ""}, {**good, "files": CRON}, {**good, "files": []}, {**good, "ts_ms": "soon"},
               {**good, "window_minutes": []}, [good], "text"]
        lines = [json.dumps(b) for b in bad] + ["{broken"]
        self.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.assert_counts(host_change())
        self.assertIn("ignored 8 unusable", self.log)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(good) + "\n")
        self.assertEqual(self.run_chain(host_change()), {})

    def test_unreadable_file_is_logged_not_hidden(self) -> None:
        self.path.mkdir()
        self.assert_counts(host_change())
        self.assertIn("maintenance receipts not used", self.log)


if __name__ == "__main__":
    unittest.main()
