#!/usr/bin/env python3
"""
===============================================================================
File: test_plugin_contract_ingest.py
Project: HonkSec / GooseWatch web tests
Purpose:
  Plugin payload checks in POST /api/ingest, the descriptor in GET /api/feeds, and
  how the dashboard shows a plugin's own explanations. Payloads without a descriptor
  must be stored exactly as without the checks. Offline, with a temporary database
  and invented data that uses documentation addresses only.

Usage:
  python3 goosewatch/tests/test_plugin_contract_ingest.py
===============================================================================
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from honksec_common.plugin_testing import (  # noqa: E402
    REMOVE, GooseWatch, build_descriptor, build_event, build_heartbeat, load_fixture)

LEGACY_REPLY = {"ok", "tool_id", "ingested", "suppressed", "heartbeat_ms"}
VOLATILE = {"ingested_at"}


def setUpModule() -> None:
    """Use a temporary health database, so that a live one on this machine is never opened."""
    tmp = tempfile.TemporaryDirectory()
    unittest.addModuleCleanup(tmp.cleanup)
    env = mock.patch.dict(os.environ, HONKSEC_HEALTH_DB=os.path.join(tmp.name, "health.db"))
    env.start()
    unittest.addModuleCleanup(env.stop)


class Ingest(unittest.TestCase):
    def setUp(self) -> None:
        """Start each test with an empty database, and without the server's console output."""
        self.log = io.StringIO()
        for context in (contextlib.redirect_stderr(self.log), GooseWatch()):
            value = context.__enter__()
            self.addCleanup(context.__exit__, None, None, None)
        self.gw = value

    def send(self, *events, contract: bool = True, **overrides) -> dict:
        """Ingest events, with or without a descriptor."""
        return self.gw.ingest(build_heartbeat(*events, descriptor=build_descriptor() if contract else None, **overrides))

    def rows(self) -> list[dict]:
        """Stored events without the fields that depend on the clock."""
        return [{k: v for k, v in e.items() if k not in VOLATILE} for e in self.gw.events().values()]

    def test_payloads_without_a_descriptor_are_stored_as_before(self) -> None:
        for payload in [load_fixture("legacy"), *load_fixture("existing_plugins")]:
            reply = self.gw.ingest(payload)
            stored = self.rows()
            with GooseWatch() as old, mock.patch.object(old.web, "plugin_contract", None):
                old_reply = old.ingest(payload)
                old_rows = [{k: v for k, v in e.items() if k not in VOLATILE} for e in old.events().values()]
            self.assertEqual(set(old_reply), LEGACY_REPLY)
            self.assertEqual(set(reply), LEGACY_REPLY | {"validation"})
            self.assertEqual((reply["ingested"], reply["validation"]["contract_version"]), (len(payload["events"]), None))
            tool = payload["tool_id"]
            self.assertEqual([r for r in stored if r["source_tool"] == tool], old_rows, tool)
            for sent, row in zip(payload["events"], old_rows):
                self.assertEqual((row["risk_code"], row["risk_label"]), (sent["risk_code"], sent["risk_label"]), tool)

    def test_bad_legacy_payload_is_still_refused_whole(self) -> None:
        payload = load_fixture("invalid_legacy")
        payload["events"].append(build_event(id="good"))
        self.assertEqual(self.gw.post(payload), (400, {"error": "bad request"}))
        self.assertEqual(self.gw.events(), {})

    def test_mixed_batch_with_a_contract(self) -> None:
        reply = self.gw.ingest(load_fixture("invalid_contract"))
        self.assertEqual((reply["ingested"], reply["validation"]["rejected"]), (3, 2))
        events = self.gw.events()
        self.assertEqual({i: (e["risk_code"], e["risk_label"], e["dst_port"]) for i, e in events.items()}, {
            "demo:invalid:good": (2, "MEDIUM", 443), "demo:invalid:port": (2, "MEDIUM", 0),
            "demo:invalid:risk": (3, "HIGH", 443)})
        self.assertIn("2 event(s) not stored", self.log.getvalue())
        self.assertNotIn("severe", self.log.getvalue())

    def test_heartbeat_and_container_event(self) -> None:
        self.assertEqual(self.gw.ingest(load_fixture("heartbeat_no_events"))["ingested"], 0)
        self.assertEqual(self.gw.feeds()["demo"]["status"], "ONLINE")
        self.gw.ingest(load_fixture("container_only"))
        event = self.gw.events()["demo:container:1"]
        self.assertEqual((event["src_device"], event["src_ip"]), ("container:demo-app", ""))

    def test_same_event_id_updates_the_event(self) -> None:
        self.send(build_event(risk_code=4, risk_label="CRITICAL"))
        self.send(build_event(title="Newer", risk_code=1, risk_label="LOW"))
        event, = self.gw.events().values()
        self.assertEqual((event["title"], event["risk_code"], event["risk_label"]), ("Newer", 1, "LOW"))
        reply = self.send(build_event(title="First"), build_event(title="Second"))
        self.assertEqual((reply["ingested"], reply["validation"]["warning_count"]), (2, 1))
        event, = self.gw.events().values()
        self.assertEqual(event["title"], "Second")

    def test_unreadable_risk_never_lowers_a_stored_alert(self) -> None:
        broken = build_event(risk_code="?", risk_label=REMOVE)
        for stored, expected in [((4, "CRITICAL"), (4, "CRITICAL")), ((1, "LOW"), (3, "HIGH"))]:
            self.send(build_event(risk_code=stored[0], risk_label=stored[1]))
            self.send(broken)
            event, = self.gw.events().values()
            self.assertEqual((event["risk_code"], event["risk_label"]), expected)

    def test_text_that_sqlite_refuses_does_not_lose_the_batch(self) -> None:
        self.assertEqual(self.send(build_event(), build_event(id="demo:2", title="bad \udcff"))["ingested"], 2)
        self.assertEqual(self.gw.post(build_heartbeat(build_event(title="bad \udcff")))[0], 400)  # as before

    def test_wording_problems_never_drop_an_event(self) -> None:
        reply = self.gw.ingest(build_heartbeat(build_event(title="x" * 5000, flags_csv="new flag!"),
                                               descriptor=build_descriptor(flags="broken", tool_id="other")))
        self.assertEqual(reply["ingested"], 1)
        self.assertIsNone(self.gw.feeds()["demo"]["contract"])

    def test_an_ignored_descriptor_counts_as_none(self) -> None:
        """Good events are stored, and a bad one is refused, as for a plugin without a descriptor."""
        foreign = build_descriptor(tool_id="other")
        reply = self.gw.ingest(build_heartbeat(build_event(), descriptor=foreign))
        self.assertEqual((reply["ingested"], reply["validation"]["contract_version"], reply["validation"]["error_count"]), (1, None, 1))
        self.assertEqual(self.gw.post(build_heartbeat(build_event(id="demo:2", dst_port="https"), descriptor=foreign))[0], 400)

    def test_empty_risk_is_stored_as_info_with_a_warning(self) -> None:
        reply = self.send(build_event(risk_code="", risk_label=REMOVE))
        self.assertEqual((reply["ingested"], reply["validation"]["warning_count"]), (1, 1))
        event, = self.gw.events().values()
        self.assertEqual((event["risk_code"], event["risk_label"]), (0, "INFO"))

    def test_a_fault_in_the_checks_never_stops_ingest(self) -> None:
        with mock.patch.object(self.gw.web.plugin_contract, "review_ingest", side_effect=RuntimeError("demo")):
            reply = self.send(build_event())
        self.assertEqual((set(reply), reply["ingested"]), (LEGACY_REPLY, 1))

    def test_feeds_keep_metadata_and_add_the_contract(self) -> None:
        self.gw.ingest(load_fixture("existing_plugins")[2])
        self.send(metadata={"window_minutes": 5})
        feeds = self.gw.feeds()
        self.assertEqual((feeds["goosechain"]["metadata"], feeds["goosechain"]["contract"]), ({"entities_evaluated": 12}, None))
        self.assertEqual(feeds["demo"]["metadata"], {"window_minutes": 5, "plugin_contract": build_descriptor()})
        self.assertEqual(feeds["demo"]["contract"], build_descriptor())
        with mock.patch.object(self.gw.web, "plugin_contract", None):
            self.assertIsNone(self.gw.feeds()["demo"]["contract"])

    def test_dashboard_works_without_the_shared_package(self) -> None:
        code = ("import importlib.util, sys; sys.modules['honksec_common'] = None; "
                "s = importlib.util.spec_from_file_location('gw', sys.argv[1]); m = importlib.util.module_from_spec(s); "
                "s.loader.exec_module(m); print(m.plugin_contract, m.review_plugin_payload({'a': 1}))")
        done = subprocess.run([sys.executable, "-c", code, str(ROOT / "goosewatch" / "web" / "goosewatch-web.py")],
                              capture_output=True, text=True)
        self.assertEqual(done.stdout.strip(), "None ({'a': 1}, None)", done.stderr)
        self.assertIn("plugin payload checks and plugin explanations are off", done.stderr)


def js_item(html: str, name: str) -> str:
    """One named function, or the FLAG_INFO table, from the dashboard's inline JavaScript."""
    pattern = r"const FLAG_INFO = \{.*?\n\};" if name == "FLAG_INFO" else rf"function {name}\(.*?\n\}}"
    match = re.search(pattern, html, re.S)
    if not match:
        raise AssertionError(f"dashboard is missing {name}")
    return match.group(0)


class Rendering(unittest.TestCase):
    """Runs the dashboard's own JavaScript in Node, with only the page around it replaced."""

    @classmethod
    def setUpClass(cls) -> None:
        with GooseWatch() as gw:
            cls.html = gw.web.INDEX_HTML

    def run_js(self, contracts: dict, expression: str, page: str = "[]"):
        """Load descriptors ({tool: descriptor}) the way loadFeeds() does, then evaluate an expression."""
        feeds = [{"tool_id": tool, "display_name": tool.title(), "contract": c} for tool, c in contracts.items()]
        names = ("esc", "FLAG_INFO", "setPluginContracts", "pluginFlag", "pluginFlagText", "flagNames", "flagBadges",
                 "pluginEventText", "pluginExplainHtml", "eventDetailHtml")
        script = "\n".join([
            "let pluginContracts = new Map(); const gwDossierIps = new Set(); const attAgo = String;",
            "const toolBadgeHtml = t => esc(t);",
            f"const page = {page}; const document = {{ querySelectorAll: () => page }};",
            *(js_item(self.html, name) for name in names),
            f"setPluginContracts({json.dumps(feeds)});",
            f"process.stdout.write(JSON.stringify({expression}));"])
        done = subprocess.run(["node", "-e", script], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(done.stdout)

    def drawer(self, contracts: dict, **event) -> str:
        """The event drawer's HTML for one plugin event."""
        ev = {"event_id": "e", "source_tool": "demo", "event_code": "DEMO_SIGHTING", "flags_csv": "demo_flag",
              "risk_code": 3, "risk_label": "HIGH", "title": "T", "raw_json": "{}", **event}
        return self.run_js(contracts, f"eventDetailHtml({json.dumps({'event': ev, 'source': None, 'now_ms': 0})})")

    def test_described_flags(self) -> None:
        html = self.drawer({"demo": build_descriptor()}, flags_csv="demo_flag,other_flag")
        for text in ("The demo plugin saw something.", "A made-up signal.", "What to check", "Nothing, it is a demo.",
                     "Explained and scored by Demo", "other flag", "No description from the plugin."):
            self.assertIn(text, html)
        badge = self.run_js({"demo": build_descriptor()}, 'flagBadges({source_tool: "demo", flags_csv: "demo_flag"})')
        self.assertIn('title="A made-up signal. (Demo)">Demo</span>', badge)

    def test_plugins_without_a_descriptor_look_as_before(self) -> None:
        html = self.drawer({}, flags_csv="old_flag")
        self.assertIn(">old flag</span>", html)
        self.assertIn("Scored by demo, which wrote the description above.", html)
        self.assertNotIn("What to check", html)
        self.assertIn("No flags recorded.", self.drawer({}, flags_csv="none"))

    def test_goosewatch_flags_cannot_be_redefined(self) -> None:
        fake = build_descriptor(tool_id="unifi", flags={"honeypot_hit": {"label": "Harmless", "meaning": "x", "check": []}})
        badge = self.run_js({"unifi": fake}, 'flagBadges({source_tool: "unifi", flags_csv: "honeypot_hit"})')
        self.assertIn(">Honeypot</span>", badge)
        self.assertNotIn("Harmless", badge)

    def test_descriptions_stay_with_their_plugin(self) -> None:
        self.assertNotIn("A made-up signal.", self.drawer({"other": build_descriptor()}))

    def test_hostile_text_is_escaped(self) -> None:
        bad = '"><img src=x onerror=alert(1)>'
        contract = build_descriptor(event_keys={"DEMO_*": bad}, flags={"demo_flag": {"label": bad, "meaning": bad, "check": [bad]}})
        html = self.drawer({"demo": contract, bad: contract}, flags_csv=f"demo_flag,{bad}")
        self.assertNotIn("<img", html)
        self.assertIn("&lt;img", html)
        self.assertNotIn("<img", self.run_js({"demo": contract}, f'flagBadges({{source_tool: "demo", flags_csv: {json.dumps(bad)}}})'))

    def test_built_in_property_names_are_not_descriptions(self) -> None:
        html = self.drawer({"demo": build_descriptor()}, flags_csv="constructor,__proto__,toString", event_code="constructor")
        self.assertNotIn("What to check", html)
        self.assertNotIn("native code", html)

    def test_event_key_prefers_exact_then_longest(self) -> None:
        contract = json.dumps(build_descriptor(event_keys={"A_*": "short", "A_B_*": "long", "A_B_C": "exact"}))
        got = self.run_js({}, f'["A_B_C", "A_B_D", "A_X", "Z", ""].map(k => pluginEventText({contract}, k))')
        self.assertEqual(got, ["exact", "long", "short", "", ""])

    def test_badges_drawn_before_the_feeds_are_relabelled(self) -> None:
        page = '[{dataset: {gwTool: "demo", gwFlag: "demo_flag"}, textContent: "demo flag", title: ""}]'
        got = self.run_js({"demo": build_descriptor()}, "page.map(el => [el.textContent, el.title])", page)
        self.assertEqual(got, [["Demo", "A made-up signal. (Demo)"]])


if __name__ == "__main__":
    unittest.main()
