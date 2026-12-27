#!/usr/bin/env python3
"""
===============================================================================
File: test_listener_baseline.py
Project: HonkSec / GooseEdge tests
Purpose:
  A new listener on the sensor host alerts once and then joins the baseline,
  also when the remote host has no wildcard listeners. A remote host that
  suddenly returns none still keeps its old baseline.
  Offline, with temporary state and invented data only.

Usage:
  python3 gooseedge/tests/test_listener_baseline.py
===============================================================================
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent.parent


def load(name: str, rel: str):
    """Import a sensor script by path."""
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


edge = load("gooseedge", "gooseedge/sensor/gooseedge.py")


def listeners(host: str, *ports: int) -> dict:
    """Listener map as the real parser builds it from `ss -tulpn` output."""
    rows = [f"tcp LISTEN 0 128 0.0.0.0:{p} 0.0.0.0:*" for p in ports]
    out = edge.parse_ss_listeners("\n".join(rows), host_label=host)
    assert len(out) == len(ports), out
    return out


class ListenerBaseline(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        for name, value in (
            ("STATE_DIR", base),
            ("STATE_FILE", base / "state.json"),
            ("LOCK_FILE", base / "gooseedge.lock"),
            ("collect_unifi_perimeter", lambda: ({}, {}, False)),
            ("collect_local_tailscale", dict),
            ("classify_via_rattle", lambda cs: {c["id"]: (2, "MEDIUM", 32, "host_listener_new", 1, False) for c in cs}),
        ):
            patcher = mock.patch.object(edge, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def run_sensor(self, local: dict, remote: dict) -> list[str]:
        """One full sensor run; returns the event keys it sends."""
        sent: list[dict] = []
        remote_data = {
            "reachable": True, "listeners": remote, "tailscale_endpoints": {}, "caddy_routes": {}, "certs": [],
        }
        with (
            mock.patch.object(edge, "collect_local_listeners", lambda: local),
            mock.patch.object(edge, "collect_remote_perimeter", lambda: remote_data),
            mock.patch.object(edge, "push_to_goosewatch", lambda events, metadata: sent.extend(events) or {}),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(edge.main(), 0)
        return [e["event_key"] for e in sent]

    def test_new_sensor_listener_alerts_once_without_remote_listeners(self) -> None:
        self.run_sensor(listeners("sensor", 22), {})  # first run: baseline only
        now = listeners("sensor", 22, 8080)
        self.assertEqual(self.run_sensor(now, {}), ["gooseedge:listener:sensor:tcp:0.0.0.0:8080"])
        self.assertEqual(self.run_sensor(now, {}), [])

    def test_empty_remote_answer_keeps_remote_baseline(self) -> None:
        local, remote = listeners("sensor", 22), listeners("remote", 443)
        self.run_sensor(local, remote)  # first run: baseline only
        self.assertEqual(self.run_sensor(local, {}), [])
        self.assertEqual(self.run_sensor(local, remote), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
