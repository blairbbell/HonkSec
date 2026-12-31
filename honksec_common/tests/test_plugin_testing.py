#!/usr/bin/env python3
"""
===============================================================================
File: test_plugin_testing.py
Project: HonkSec / shared helper tests
Purpose:
  plugin_testing: the payload builders, what Capture keeps and blocks, and the
  fixtures. Offline, with invented data that uses documentation addresses only.

Usage:
  python3 honksec_common/tests/test_plugin_testing.py
===============================================================================
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from honksec_common import plugin_contract as pc  # noqa: E402
from honksec_common.plugin_testing import (  # noqa: E402
    REMOVE, Blocked, Capture, GooseWatch, build_descriptor, build_event, build_heartbeat, load_fixture)

URL = "http://192.0.2.33:8095/api/ingest"


def post(payload: dict, url: str = URL) -> dict:
    """Post JSON the way HonkSec plugins do."""
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), method="POST")
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def setUpModule() -> None:
    """Use a temporary health database, so that a live one on this machine is never opened."""
    tmp = tempfile.TemporaryDirectory()
    unittest.addModuleCleanup(tmp.cleanup)
    env = mock.patch.dict(os.environ, HONKSEC_HEALTH_DB=os.path.join(tmp.name, "health.db"))
    env.start()
    unittest.addModuleCleanup(env.stop)


class Builders(unittest.TestCase):
    def test_defaults_are_valid(self) -> None:
        for payload in (build_heartbeat(), build_heartbeat(build_event()),
                        build_heartbeat(build_event(), descriptor=build_descriptor())):
            report = pc.validate_payload(payload)
            self.assertEqual((report["error_count"], report["warning_count"]), (0, 0), report)

    def test_overrides_and_remove(self) -> None:
        event = build_event(title="Other", dst_port=REMOVE)
        self.assertEqual(event["title"], "Other")
        self.assertNotIn("dst_port", event)
        self.assertIn("dst_port", build_event())

    def test_payloads_do_not_share_data(self) -> None:
        descriptor = build_descriptor()
        descriptor["flags"].clear()
        self.assertTrue(build_descriptor()["flags"])

    def test_fixtures(self) -> None:
        for name in ("heartbeat_no_events", "event_batch", "container_only", "legacy"):
            report = pc.validate_payload(load_fixture(name))
            self.assertEqual((report["error_count"], report["warning_count"]), (0, 0), name)
        for name in ("invalid_contract", "invalid_legacy"):
            self.assertGreater(pc.validate_payload(load_fixture(name))["error_count"], 0, name)


class Capturing(unittest.TestCase):
    def test_keeps_payloads_and_answers(self) -> None:
        with Capture() as sent:
            self.assertEqual(post(build_heartbeat()), {"ok": True})
            post({"sample": 1}, URL.replace("ingest", "flockwatch/sample"))
        self.assertEqual([p["tool_id"] for p in sent.payloads], ["demo"])
        self.assertEqual((len(sent.requests), sent.blocked), (2, []))

    def test_blocks_network_and_programs(self) -> None:
        def udp() -> None:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.sendto(b"x", ("192.0.2.1", 9))

        def tcp() -> None:
            with socket.socket() as sock:
                sock.connect(("192.0.2.1", 9))

        attempts = [udp, tcp, lambda: socket.create_connection(("192.0.2.1", 9)), lambda: subprocess.run(["true"]),
                    lambda: os.system("true"), lambda: os.popen("true"), lambda: urllib.request.urlopen("http://192.0.2.1/")]
        with Capture() as sent:
            for attempt in attempts:
                with self.assertRaises(Blocked):
                    attempt()
        self.assertEqual(len(sent.blocked), len(attempts))

    def test_everything_is_restored_afterwards(self) -> None:
        before = (urllib.request.urlopen, subprocess.Popen, os.system, socket.socket.connect, socket.create_connection)
        with self.assertRaises(ZeroDivisionError), Capture():
            raise ZeroDivisionError
        after = (urllib.request.urlopen, subprocess.Popen, os.system, socket.socket.connect, socket.create_connection)
        self.assertEqual(before, after)

    def test_feeds_can_be_read_inside_capture_with_a_scorer_installed(self) -> None:
        """An installed scorer is not started, and the setting is back afterwards."""
        with mock.patch.dict(os.environ, GOOSEWATCH_RATTLE_BIN=sys.executable):
            with GooseWatch() as gw, Capture(reply=gw.ingest) as sent:
                post(build_heartbeat())
                self.assertEqual(gw.feeds()["demo"]["health_state"], "ONLINE")
            self.assertEqual(sent.blocked, [])
            self.assertEqual(os.environ["GOOSEWATCH_RATTLE_BIN"], sys.executable)

    def test_captured_payload_can_go_into_goosewatch(self) -> None:
        with GooseWatch() as gw, Capture(reply=gw.ingest) as sent:
            reply = post(load_fixture("event_batch"))
            self.assertEqual((reply["ingested"], reply["validation"]["error_count"]), (3, 0))
            self.assertEqual(len(gw.events()), 3)
            self.assertEqual(gw.feeds()["demo"]["contract"], build_descriptor())
        self.assertEqual(sent.blocked, [])

    def test_goosewatch_refusal_is_an_error(self) -> None:
        with GooseWatch() as gw, self.assertRaises(ValueError):
            gw.ingest(load_fixture("invalid_legacy"))


if __name__ == "__main__":
    unittest.main()
