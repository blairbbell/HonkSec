"""
===============================================================================
File: honksec_common/plugin_testing.py
Project: HonkSec (homelab security toolkit)
Purpose:
  Test a plugin without a running GooseWatch and without a network:
    build_descriptor(), build_event(), build_heartbeat()   valid data, with overrides
    Capture         run plugin code and keep what it would have posted
    GooseWatch      feed a payload to GooseWatch's real ingest code on a temporary database
    load_fixture()  the synthetic payloads in tests/fixtures/

  For tests only; no plugin needs this file to run. README.md has an example.

Safety:
  Inside Capture, the current process can't open a network connection or start a
  program, so no scan or containment action can run. A plugin that needs a
  program's output has to have that function replaced in the test. GooseWatch
  calls the ingest handler directly and never opens a port.
===============================================================================
"""

from __future__ import annotations

import copy
import importlib.util
import json
import os
import socket
import sqlite3
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any, Callable, Optional
from unittest import mock

from .plugin_contract import CONTRACT_KEY, CONTRACT_VERSION

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).resolve().parent / "tests" / "fixtures"
REMOVE = object()  # as an override: leave this field out


class Blocked(RuntimeError):
    """Plugin code tried to use the network or start a program inside Capture."""


# ---------------------------------------------------------------------------
# Building payloads
# ---------------------------------------------------------------------------
def _override(base: dict[str, Any], overrides: dict[str, Any]) -> dict[str, Any]:
    """Apply overrides to a new object, dropping fields set to REMOVE."""
    return {key: copy.deepcopy(value) for key, value in {**base, **overrides}.items() if value is not REMOVE}


def build_descriptor(**overrides: Any) -> dict[str, Any]:
    """A valid plugin descriptor for the made-up plugin "demo"."""
    return _override({
        "contract_version": CONTRACT_VERSION,
        "tool_id": "demo",
        "category": "recon",
        "heartbeat_interval_sec": 300,
        "entity_types": ["ip"],
        "event_keys": {"DEMO_*": "The demo plugin saw something."},
        "flags": {"demo_flag": {"label": "Demo", "meaning": "A made-up signal.", "check": ["Nothing, it is a demo."]}},
    }, overrides)


def build_event(**overrides: Any) -> dict[str, Any]:
    """A valid event. Give several events in one batch different ids."""
    return _override({
        "id": "demo:1",
        "ts_ms": int(time.time() * 1000),
        "kind": "recon",
        "event_key": "DEMO_SIGHTING",
        "title": "Demo sighting",
        "message": "192.0.2.10 did something",
        "src_ip": "192.0.2.10",
        "dst_ip": "192.0.2.20",
        "dst_port": 443,
        "risk_code": 2,
        "risk_label": "MEDIUM",
        "flags_mask": 0,
        "flags_csv": "demo_flag",
        "actionable": 1,
        "known_noise": 0,
    }, overrides)


def build_heartbeat(*events: dict[str, Any], descriptor: Optional[dict[str, Any]] = None, **overrides: Any) -> dict[str, Any]:
    """A valid payload with these events. Without a descriptor it looks like an older plugin's."""
    payload = _override({
        "tool_id": "demo",
        "display_name": "Demo",
        "version": "1.0.0",
        "description": "Made-up plugin for tests",
        "metadata": {"window_minutes": 15},
        "events": list(events),
    }, overrides)
    if descriptor is not None:
        payload["metadata"] = {**(payload.get("metadata") or {}), CONTRACT_KEY: descriptor}
    return payload


def load_fixture(name: str) -> Any:
    """Read a synthetic payload, such as load_fixture("event_batch")."""
    return json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Capturing what a plugin posts
# ---------------------------------------------------------------------------
class _Response:
    """The part of an HTTP response that plugins use."""

    status = code = 200

    def __init__(self, reply: Any) -> None:
        self._body = json.dumps(reply).encode("utf-8")

    def read(self, *_size: Any) -> bytes:
        """Return the whole reply."""
        return self._body

    def getcode(self) -> int:
        """Return the HTTP status, as older code asks for it."""
        return self.status

    def __enter__(self) -> "_Response":
        return self

    def __exit__(self, *_exc: Any) -> None:
        return None


class Capture:
    """
    Context manager that keeps the JSON a plugin posts with urllib.request.urlopen().

    requests   list of (url, payload), in order
    payloads   only the payloads posted to /api/ingest
    blocked    what the code tried and was not allowed to do. Check that it is empty:
               a plugin may catch the Blocked error and carry on.

    `reply` answers each request: a value, or a function of the payload, such as
    GooseWatch(...).ingest. It only affects this process while the context is open.
    """

    def __init__(self, reply: Any = None) -> None:
        self.requests: list[tuple[str, Any]] = []
        self.blocked: list[str] = []
        self._reply: Any = {"ok": True} if reply is None else reply
        self._patches: list[Any] = []

    @property
    def payloads(self) -> list[Any]:
        """Payloads posted to /api/ingest."""
        return [payload for url, payload in self.requests if url.split("?")[0].endswith("/api/ingest")]

    def _urlopen(self, request: Any, data: Optional[bytes] = None, *_args: Any, **_kwargs: Any) -> _Response:
        """Stand in for urllib.request.urlopen(). Only a JSON POST is answered."""
        url = request if isinstance(request, str) else request.full_url
        body = data if isinstance(request, str) or data is not None else request.data
        if body is None:
            self._refuse(f"GET {url}")
        payload = json.loads(body.decode("utf-8"))
        self.requests.append((url, payload))
        return _Response(self._reply(payload) if callable(self._reply) else self._reply)

    def _refuse(self, what: str) -> None:
        """Note a forbidden action and stop it."""
        self.blocked.append(what)
        raise Blocked(f"not allowed inside Capture: {what}")

    def _refuser(self, what: str) -> Callable[..., None]:
        """A replacement function that always refuses."""
        return lambda *_args, **_kwargs: self._refuse(what)

    def __enter__(self) -> "Capture":
        network, program = self._refuser("network connection"), self._refuser("starting a program")
        targets = [(urllib.request, "urlopen", self._urlopen), (subprocess, "Popen", program), (os, "system", program),
                   (os, "popen", program), (socket.socket, "connect", network), (socket.socket, "connect_ex", network),
                   (socket.socket, "sendto", network), (socket, "create_connection", network), (socket, "getaddrinfo", network)]
        for owner, name, replacement in targets:
            patch = mock.patch.object(owner, name, replacement)
            patch.start()
            self._patches.append(patch)
        return self

    def __exit__(self, *_exc: Any) -> None:
        while self._patches:
            self._patches.pop().stop()


# ---------------------------------------------------------------------------
# GooseWatch on a temporary database
# ---------------------------------------------------------------------------
class GooseWatch:
    """
    Context manager around GooseWatch's own handlers and an empty temporary database.

    Needs the repository, because it loads goosewatch/web/goosewatch-web.py. A payload
    goes through JSON first, as it would over HTTP. GooseWatch rates plugins with its
    Python fallback here, never with an installed scorer: Capture allows no programs,
    and a test must give the same result on every machine.
    """

    def __enter__(self) -> "GooseWatch":
        web, schema = ROOT / "goosewatch" / "web" / "goosewatch-web.py", ROOT / "flightschool" / "schema.sql"
        for path in (web, schema):
            if not path.is_file():
                raise FileNotFoundError(f"{path} not found: this part of the harness needs the HonkSec repository")
        self._tmp = tempfile.TemporaryDirectory()
        self._no_scorer = mock.patch.dict(os.environ, GOOSEWATCH_RATTLE_BIN="")
        self._no_scorer.start()
        try:
            # A private copy of the module, so changing DB_PATH can't affect other code.
            spec = importlib.util.spec_from_file_location("goosewatch_web_for_plugin_tests", web)
            self.web = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(self.web)
            self.web.DB_PATH = str(Path(self._tmp.name) / "events.db")
            self.conn = sqlite3.connect(self.web.DB_PATH)
            self.conn.row_factory = sqlite3.Row
            self.conn.executescript(schema.read_text(encoding="utf-8"))
            self.web.ensure_commander_schema(self.conn)
            self.conn.commit()
        except BaseException:
            self._no_scorer.stop()
            self._tmp.cleanup()
            raise
        return self

    def __exit__(self, *_exc: Any) -> None:
        self._no_scorer.stop()
        self.conn.close()
        self._tmp.cleanup()

    def call(self, handler_name: str, argument: Any = None) -> tuple[int, Any]:
        """Call one of GooseWatch's request handlers and return (HTTP status, reply)."""
        handler = self.web.HoneypotWebHandler.__new__(self.web.HoneypotWebHandler)
        replies: list[tuple[int, Any]] = []
        handler.send_json = lambda payload, status=200: replies.append((int(status), payload))
        method = getattr(handler, handler_name)
        method() if argument is None else method(argument)
        return replies[-1]

    def post(self, payload: Any) -> tuple[int, Any]:
        """Do what POST /api/ingest does with an allowed request: (HTTP status, reply)."""
        try:
            return self.call("handle_ingest", json.loads(json.dumps(payload)))
        except Exception:  # do_POST answers any error in the handler like this
            return 400, {"error": "bad request"}

    def ingest(self, payload: Any) -> Any:
        """Store a payload and return the reply. Raises ValueError when GooseWatch refuses it."""
        status, reply = self.post(payload)
        if status != 200:
            raise ValueError(f"GooseWatch answered HTTP {status}: {reply.get('error')}")
        return reply

    def events(self) -> dict[str, dict[str, Any]]:
        """Stored events by id."""
        return {row["event_id"]: dict(row) for row in self.conn.execute("SELECT * FROM events")}

    def feeds(self) -> dict[str, dict[str, Any]]:
        """GET /api/feeds, by tool id."""
        return {feed["tool_id"]: feed for feed in self.call("handle_feeds")[1]["feeds"]}
