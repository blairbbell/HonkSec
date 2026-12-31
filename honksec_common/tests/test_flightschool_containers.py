#!/usr/bin/env python3
"""
===============================================================================
File: test_flightschool_containers.py
Project: HonkSec / shared code tests
Purpose:
  GooseSentinel and GooseSupply leave the containers of registered FlightSchool
  runs out, several at once, and keep alerting on everything else:
    - a container that only looks like a test container;
    - a registered container with host-level access;
    - any container once the run's record has expired or without records.
  Test containers never enter a baseline either.
  Offline, with invented containers. Docker, the classifiers and GooseWatch are
  stand-ins.

Usage:
  python3 honksec_common/tests/test_flightschool_containers.py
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
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


def load(name: str):
    """Import a sensor script by path."""
    spec = importlib.util.spec_from_file_location(name, ROOT / name / "sensor" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


sentinel, supply = load("goosesentinel"), load("goosesupply")


def inspected(name: str, cid: str, **host_config) -> dict:
    """One object of `docker inspect` output."""
    return {"Id": cid, "Name": f"/{name}", "Image": "sha256:" + "0" * 64, "State": {"Running": True},
            "Config": {"Image": "flightschool:latest", "User": "flightschool",
                       "Labels": {"honksec.flightschool.run": "20261230-230001-abcdef1-123451"}},
            "HostConfig": {"NetworkMode": "none", **host_config}, "Mounts": []}


class RegisteredContainers(unittest.TestCase):
    def setUp(self) -> None:
        """Two runs are going at the same time."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.records = self.tmp / "records"
        self.records.mkdir()
        self.now = int(time.time() * 1000)
        self.runs = [self.register(1), self.register(2)]
        env = mock.patch.dict(os.environ, {"HONKSEC_FLIGHTSCHOOL_RECORDS_DIR": str(self.records)})
        env.start()
        self.addCleanup(env.stop)

    def register(self, slot: int, expires_in: int = 60_000) -> tuple[str, str]:
        """Write record and marker of one run and return its container's name and ID."""
        run_id, cid = f"20261230-23000{slot}-abcdef{slot}-12345{slot}", str(slot) * 64
        name = f"flightschool-test-{run_id}-s{slot}"
        (self.records / f"{run_id}.json").write_text(json.dumps(
            {"run_id": run_id, "slot": slot, "container_name": name, "started_ms": self.now - 60_000,
             "expires_ms": self.now + expires_in}))
        (self.records / f"{run_id}.cid").write_text(cid)
        return name, cid

    def sentinel_alerts(self, *objects: dict) -> tuple[list[str], set[str]]:
        """Names GooseSentinel would alert on, and the names that enter its baseline."""
        out = "===DOCKER_INSPECT===\n" + json.dumps(list(objects)) + "\n===END===\n"
        with mock.patch.object(sentinel, "ssh_server", return_value=(0, out, "")):
            containers = sentinel.collect_server_snapshot()["containers"]
        sentinel.skip_flightschool_containers(containers)
        found: list[dict] = []
        sentinel.diff_docker_layer({}, containers, self.now, 0, found)
        return [c["src_name"] for c in found], set(containers)

    def supply_run(self, *objects: dict) -> tuple[list[str], dict]:
        """Containers GooseSupply reports, and its new baseline."""
        sent: list[dict] = []
        out = "===IMAGES_DIGESTS===\n===CONTAINERS_INSPECT===\n" + json.dumps(list(objects)) + "\n===END===\n"
        state = self.tmp / "supply.json"
        with mock.patch.multiple(
            supply, run_on_docker_host=lambda *a, **k: (0, out, ""),
            classify_via_rattle=lambda cands, *_: {c["id"]: (3, "HIGH", 1, "x", 1, 1) for c in cands},
            push_to_goosewatch=lambda url, events, metadata: sent.extend(events) or {"ok": True},
        ), mock.patch.object(sys, "argv", ["goosesupply.py", "--state-path", str(state)]), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(supply.main(), 0)
        return [e["src_name"] for e in sent], json.loads(state.read_text())["containers"]

    def test_goosesentinel(self) -> None:
        caps = {"CapAdd": ["NET_ADMIN"]}
        runs = [inspected(name, cid, **caps) for name, cid in self.runs]
        self.assertEqual(self.sentinel_alerts(*runs), ([], set()))
        # Same name and labels, but Docker gave it another ID.
        name = self.runs[0][0]
        self.assertEqual(self.sentinel_alerts(runs[1], inspected(name, "a" * 64, **caps)), ([name], {name}))

    def test_goosesentinel_still_reports_host_level_access(self) -> None:
        name, cid = self.runs[0]
        for access in ({"Privileged": True}, {"PidMode": "host"}, {"NetworkMode": "host"}):
            with self.subTest(access=access):
                self.assertEqual(self.sentinel_alerts(inspected(name, cid, **access)), ([name], {name}))

    def test_goosesupply(self) -> None:
        web = inspected("web", "c" * 64)
        self.supply_run(web)  # first run: baseline
        runs = [inspected(name, cid) for name, cid in self.runs]
        reported, baseline = self.supply_run(web, *runs)
        self.assertEqual((reported, set(baseline)), ([], {"web"}))
        name = self.runs[0][0]
        reported, _ = self.supply_run(web, runs[1], inspected(name, "a" * 64))
        self.assertEqual(reported, [name])

    def test_expired_or_missing_records_hide_nothing(self) -> None:
        name, cid = self.register(1, expires_in=-1)
        container = inspected(name, cid, CapAdd=["SYS_ADMIN"])
        self.assertEqual(self.sentinel_alerts(container)[0], [name])
        self.register(1)
        self.assertEqual(self.sentinel_alerts(container)[0], [], "the record is read again after it changed")
        with mock.patch.dict(os.environ, {"HONKSEC_FLIGHTSCHOOL_RECORDS_DIR": ""}):
            self.assertEqual(self.sentinel_alerts(container)[0], [name])


if __name__ == "__main__":
    unittest.main(verbosity=2)
