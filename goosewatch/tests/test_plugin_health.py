#!/usr/bin/env python3
"""
===============================================================================
File: test_plugin_health.py
Project: HonkSec / GooseWatch web tests
Purpose:
  Plugin health in GET /api/feeds and POST /api/ingest, and the details panel:
    - every state, the freshness limits, daily plugins and times in the future;
    - a report of a failed run is not a heartbeat, for the exporter's sake too;
    - which report wins when GooseWatch and the health database disagree;
    - a missing, damaged or forbidden health database;
    - nothing private in the reply, the stored metadata or the page;
    - the settings preview, run with Node;
    - old payloads, and GooseWatch without the helper files.
  Offline: a temporary database and invented data with RFC 5737 addresses.

Usage:
  python3 goosewatch/tests/test_plugin_health.py
===============================================================================
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("goosewatch_web", ROOT / "goosewatch" / "web" / "goosewatch-web.py")
gw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gw)
ph = gw.goosewatch_plugin_health
sh = ph.sensor_health
MINUTE = 60_000
HOUR = 60 * MINUTE
OK = {"status": "ok", "engine": "rattle", "rows_processed": 3, "duration_ms": 1200, "error": ""}
FAILED = {**OK, "status": "error", "error": "scorer is missing"}
WINDOW = {"name": "DEMO_WINDOW_MIN", "label": "Minutes", "value": 30, "default": 15, "source": "environment",
          "minimum": 1, "maximum": 60}


class PluginHealth(unittest.TestCase):
    def setUp(self) -> None:
        """Start each test with an empty archive and no health database."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db, self.health_db = str(Path(tmp.name) / "events.db"), Path(tmp.name) / "health" / "health.db"
        self.conn = sqlite3.connect(self.db)
        self.conn.row_factory = sqlite3.Row
        self.addCleanup(self.conn.close)
        self.conn.executescript((ROOT / "flightschool" / "schema.sql").read_text(encoding="utf-8"))
        gw.ensure_commander_schema(self.conn)
        self.now = int(time.time()) * 1000
        for patcher in (
            mock.patch.object(gw, "DB_PATH", self.db),
            mock.patch.object(gw.time, "time", side_effect=lambda: self.now / 1000),
            mock.patch.dict(os.environ, {"HONKSEC_HEALTH_DB": str(self.health_db), "GOOSEWATCH_RATTLE_BIN": ""}),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def call(self, name: str, *args) -> dict:
        """Call one handler and return its JSON reply."""
        handler = gw.HoneypotWebHandler.__new__(gw.HoneypotWebHandler)
        replies: list[dict] = []
        handler.send_json = lambda payload, status=200: replies.append(json.loads(json.dumps(payload)))
        getattr(handler, name)(*args)
        return replies[-1]

    def send(self, tool_id: str = "demo", run: dict | None = None, age: int = 0, events=(), **metadata) -> dict:
        """Post a report that arrives `age` ms ago."""
        if run is not None:
            metadata["run_summary"] = run
        self.now -= age
        try:
            return self.call("handle_ingest", {"tool_id": tool_id, "metadata": metadata, "events": list(events)})
        finally:
            self.now += age

    def record(self, tool_id: str = "demo", status: str = "ok", age: int = 0, **extra) -> None:
        """Write to the health database, as a plugin on this machine does."""
        self.assertTrue(sh.record_heartbeat(tool_id, status, now=(self.now - age) / 1000, **extra))

    def feed(self, tool_id: str = "demo") -> dict:
        return {f["tool_id"]: f for f in self.call("handle_feeds")["feeds"]}[tool_id]

    def state(self, tool_id: str = "demo") -> tuple[str, str]:
        """Return (health state, the old status field)."""
        feed = self.feed(tool_id)
        return feed["health_state"], feed["status"]

    # --- states -------------------------------------------------------------
    def test_online_with_a_good_run(self) -> None:
        self.send(run=OK)
        feed = self.feed()
        self.assertEqual((feed["health_state"], feed["health_source"], feed["health_next_step"]), ("ONLINE", "goosewatch", ""))
        run = feed["last_run"]
        self.assertEqual((run["status"], run["engine"], run["rows_processed"], run["duration_ms"], run["last_ok_ms"]),
                         ("ok", "rattle", 3, 1200, self.now))
        self.assertNotIn("run_summary", feed["metadata"])

    def test_an_old_plugin_is_online_but_does_not_claim_success(self) -> None:
        self.send(entities_evaluated=5)
        feed = self.feed()
        self.assertEqual((feed["health_state"], feed["health_source"], feed["last_run"]["status"]), ("ONLINE", "heartbeat", ""))
        self.assertIn("does not say whether its run worked", feed["health_reason"])
        self.assertEqual(feed["metadata"], {"entities_evaluated": 5})

    def test_a_degraded_run_does_not_look_healthy(self) -> None:
        self.send(run=OK, age=5 * MINUTE)
        self.send(run={**OK, "status": "degraded", "error": "one log could not be read"})
        self.assertEqual(self.state(), ("DEGRADED", "ONLINE"))
        run = self.feed()["last_run"]
        self.assertEqual((run["error"], run["last_ok_ms"]), ("one log could not be read", self.now - 5 * MINUTE))

    def test_a_failed_run_is_an_error_and_not_a_heartbeat(self) -> None:
        self.send(run=OK, age=14 * MINUTE, entities_evaluated=5)
        self.send(run=FAILED)
        feed = self.feed()
        self.assertEqual((feed["health_state"], feed["status"]), ("ERROR", "ONLINE"))
        self.assertEqual(feed["last_heartbeat_ms"], self.now - 14 * MINUTE)
        self.assertEqual((feed["last_run"]["error"], feed["last_run"]["last_ok_ms"]), ("scorer is missing", self.now - 14 * MINUTE))
        self.assertEqual(feed["metadata"], {"entities_evaluated": 5}, "the last completed run's numbers stay")
        self.now += 2 * MINUTE
        self.send(run=FAILED)
        self.assertEqual(self.state(), ("ERROR", "STALE"), "status readers still see that the plugin stopped working")

    def test_a_first_report_that_is_a_failure(self) -> None:
        self.send(run=FAILED)
        feed = self.feed()
        self.assertEqual((feed["health_state"], feed["status"], feed["last_heartbeat_ms"]), ("ERROR", "STALE", 0))

    def test_an_old_failure_becomes_stale_and_keeps_its_error(self) -> None:
        self.send(run=FAILED, age=HOUR)
        feed = self.feed()
        self.assertEqual((feed["health_state"], feed["last_run"]["is_current"]), ("STALE", False))
        self.assertEqual(feed["last_run"]["error"], "scorer is missing")

    def test_freshness_limits(self) -> None:
        for tool, limit in (("demo", 15 * MINUTE), ("gooseedge", 20 * MINUTE), ("birdbrain", 45 * MINUTE),
                            ("pelicanbrief", 26 * HOUR)):
            with self.subTest(tool):
                self.send(tool, run=OK, age=limit)
                self.assertEqual(self.state(tool), ("ONLINE", "ONLINE"))
                self.send(tool, run=OK, age=limit + 1)
                self.assertEqual(self.state(tool), ("STALE", "STALE"))
        feed = self.feed("pelicanbrief")
        self.assertIn("at least every 26 hours", feed["health_reason"])
        self.assertIn("cron job", feed["health_next_step"])

    def test_declared_interval(self) -> None:
        self.assertEqual([ph.allowed_age_ms(s) // MINUTE for s in (300, 1800, 86400)], [15, 45, 26 * 60])
        self.send(plugin_contract={"heartbeat_interval_sec": 3600}, age=80 * MINUTE)
        self.assertEqual(self.state(), ("ONLINE", "STALE"))
        for bad in (0, 29, 604801, True, "300", 300.0, None):
            with self.subTest(bad):
                self.send(plugin_contract={"heartbeat_interval_sec": bad}, age=80 * MINUTE)
                feed = self.feed()
                self.assertEqual((feed["health_state"], feed["declared_interval_sec"], feed["allowed_age_sec"]), ("STALE", None, 900))

    def test_a_time_in_the_future_is_unknown(self) -> None:
        self.send(run=OK, age=-HOUR)
        self.assertEqual(self.state(), ("UNKNOWN", "ONLINE"))
        self.assertIn("in the future", self.feed()["health_reason"])
        self.send("other", age=-MINUTE)
        self.assertEqual(self.state("other")[0], "ONLINE")

    def test_an_unregistered_source_is_unknown(self) -> None:
        self.send(events=[{"id": "e1", "kind": "recon", "src_ip": "192.0.2.7"}])
        with self.conn:
            self.conn.execute("DELETE FROM tool_feeds")
        feed = self.feed()
        self.assertEqual((feed["health_state"], feed["status"], feed["health_source"]), ("UNKNOWN", "STALE", "none"))
        self.assertIn("never reported in", feed["health_reason"])

    # --- the health database ------------------------------------------------
    def test_no_health_database_is_normal_and_none_is_created(self) -> None:
        self.send(run=OK)
        reply = self.call("handle_feeds")
        self.assertEqual(reply["health_db"], {"status": "missing", "detail": ""})
        self.assertFalse(self.health_db.parent.exists())

    def test_reading_does_not_change_the_health_database(self) -> None:
        self.record()
        before = self.health_db.read_bytes()
        self.feed()
        self.assertEqual(self.health_db.read_bytes(), before)

    def test_the_newest_report_wins(self) -> None:
        self.send(run=OK, age=5 * MINUTE)
        self.record(status="error", error="delivery failed")
        feed = self.feed()
        self.assertEqual((feed["health_state"], feed["health_source"]), ("ERROR", "local"))
        self.now += MINUTE
        self.send(run=OK)
        self.assertEqual((self.feed()["health_state"], self.feed()["health_source"]), ("ONLINE", "goosewatch"))

    def test_the_worse_report_wins_a_tie(self) -> None:
        self.now += 400  # the health database keeps whole seconds
        self.send(run=OK)
        self.record(status="error", error="state could not be saved")
        self.assertEqual(self.state()[0], "ERROR")

    def test_a_local_report_from_the_future_does_not_win(self) -> None:
        self.send(run=FAILED)
        self.record(age=-HOUR)
        self.assertEqual((self.feed()["health_state"], self.feed()["last_run"]["last_ok_ms"]), ("ERROR", 0))

    def test_an_old_local_error_does_not_mark_a_plugin_that_reports(self) -> None:
        self.record(status="error", error="old", age=HOUR)
        self.send()
        self.assertEqual(self.state()[0], "ONLINE")
        self.assertFalse(self.feed()["last_run"]["is_current"])

    def test_runs_that_do_not_reach_goosewatch(self) -> None:
        self.send(run=OK, age=2 * HOUR)
        self.record()
        self.assertEqual(self.state(), ("DEGRADED", "STALE"))
        self.assertIn("INGEST_ALLOWED_IPS", self.feed()["health_next_step"])

    def test_a_plugin_that_only_the_health_database_knows(self) -> None:
        self.record("localonly", "error", error="could not start")
        feed = self.feed("localonly")
        self.assertEqual((feed["health_state"], feed["status"], feed["event_count"]), ("ERROR", "STALE", 0))

    def test_an_unreadable_health_database_is_unknown(self) -> None:
        self.health_db.parent.mkdir()
        self.health_db.write_bytes(b"not a database " * 100)
        self.send("old")
        self.send("new", run=OK)
        self.send("late", age=HOUR)
        reply = self.call("handle_feeds")
        self.assertEqual(reply["health_db"]["status"], "unreadable")
        states = {f["tool_id"]: f["health_state"] for f in reply["feeds"]}
        self.assertEqual(states, {"old": "UNKNOWN", "new": "ONLINE", "late": "STALE"})
        self.assertIn("damaged", self.feed("old")["health_reason"])
        self.assertNotIn(str(self.health_db.parent), json.dumps(reply))

    def test_a_forbidden_health_database_is_unreadable_not_missing(self) -> None:
        with mock.patch.object(Path, "stat", side_effect=PermissionError(13, "Permission denied")):
            self.assertEqual(ph.read_local_health(self.now).status, "unreadable")

    def test_absurd_times_do_not_break_the_page(self) -> None:
        self.record()
        with sqlite3.connect(self.health_db) as conn:
            conn.execute("UPDATE sensor_health SET last_run_ts = ?, last_ok_ts = ?", (10**17, 10**17))
        conn.close()
        self.send()
        self.assertEqual(self.state()[0], "ONLINE")

    # --- privacy ------------------------------------------------------------
    def test_nothing_private_is_stored_or_returned(self) -> None:
        secrets = ("hunter2", "s3cr3tvalue", "192.0.2.200")
        self.send(
            run={**FAILED, "error": "GET https://admin:hunter2@192.0.2.1/ token=s3cr3tvalue", "note": "hunter2"},
            plugin_settings=[
                WINDOW,
                {"name": "DEMO_API_KEY", "value": "hunter2", "default": "", "source": "environment", "configured": True},
                {"name": "DEMO_SERVER", "sensitive": True, "value": "192.0.2.200", "configured": True},
                {"name": "DEMO_NOTE", "value": "s3cr3tvalue", "default": ""},
            ],
        )
        stored = self.conn.execute("SELECT metadata_json FROM tool_feeds").fetchone()[0]
        for text in (stored, json.dumps(self.call("handle_feeds"))):
            for secret in secrets:
                self.assertNotIn(secret, text)
        settings = self.feed()["plugin_settings"]
        self.assertEqual([s["name"] for s in settings], ["DEMO_WINDOW_MIN", "DEMO_API_KEY", "DEMO_SERVER"])
        self.assertEqual((settings[0]["value"], settings[0]["default"], settings[0]["source"]), (30, 15, "environment"))
        self.assertTrue(settings[1]["configured"])

    def test_metadata_stored_by_an_older_goosewatch_is_cleaned_when_shown(self) -> None:
        self.send()
        raw = {"run_summary": {**FAILED, "error": "password=hunter2"}, "plugin_settings": [{"name": "X_TOKEN", "value": "hunter2"}]}
        with self.conn:
            self.conn.execute("UPDATE tool_feeds SET metadata_json = ?", (json.dumps(raw),))
        self.assertEqual(self.state()[0], "ERROR")
        self.assertNotIn("hunter2", json.dumps(self.call("handle_feeds")))

    def test_malformed_reports_are_ignored(self) -> None:
        for junk in ("ok", 5, [], None):
            self.assertTrue(self.send(run_summary=junk, plugin_settings=junk)["ok"])
            self.assertEqual(self.state()[0], "ONLINE")
        with self.conn:
            self.conn.execute("UPDATE tool_feeds SET metadata_json = '[broken'")
        self.assertEqual(self.state()[0], "ONLINE")
        self.assertTrue(self.send(run=OK)["ok"])

    # --- the rest of the reply ----------------------------------------------
    def test_activity_of_seven_days(self) -> None:
        ages = (0, HOUR, 7 * HOUR, 6 * 24 * HOUR, 8 * 24 * HOUR)
        self.send(events=[{"id": f"e{i}", "ts_ms": self.now - age} for i, age in enumerate(ages)])
        self.send("quiet")
        activity = self.feed()["activity_7d"]
        self.assertEqual((len(activity), activity[-1], activity[-2], sum(activity)), (28, 2, 1, 4))
        self.assertEqual(sum(self.feed("quiet")["activity_7d"]), 0)

    def test_one_scorer_call_for_all_plugins(self) -> None:
        for i in range(6):
            self.send(f"demo{i}", run=OK)
        with mock.patch.object(gw.goosewatch_explain, "plugin_states", wraps=gw.goosewatch_explain.plugin_states) as scorer:
            self.assertEqual(self.call("handle_feeds")["health_engine"], "python")
        self.assertEqual(scorer.call_count, 1)

    def test_without_the_helper_files(self) -> None:
        with mock.patch.object(gw, "goosewatch_plugin_health", None):
            self.send(run=FAILED, plugin_settings=[WINDOW], entities_evaluated=5)
            feed = self.feed()
        self.assertEqual((feed["status"], feed["metadata"]), ("ONLINE", {"entities_evaluated": 5}))
        self.assertNotIn("health_state", feed)
        with mock.patch.object(ph, "sensor_health", None):
            self.send(run=OK, plugin_settings=[WINDOW], entities_evaluated=5)
            feed = self.feed()
        self.assertEqual((feed["health_state"], feed["plugin_settings"], feed["metadata"]), ("ONLINE", [], {"entities_evaluated": 5}))

    def test_without_honksec_common_the_state_follows_the_heartbeat(self) -> None:
        """As goosewatch/README.md says: ONLINE, STALE or UNKNOWN, whatever the plugin says about its run."""
        with mock.patch.object(ph, "sensor_health", None):
            self.send(run=FAILED)
            self.send("late", run=OK, age=HOUR)
            self.send("no-beat", events=[{"id": "e1", "kind": "recon", "title": "Demo", "risk_code": 1}])
            self.conn.execute("DELETE FROM tool_feeds WHERE tool_id = 'no-beat'")
            self.conn.commit()
            self.assertEqual([self.feed(t)["health_state"] for t in ("demo", "late", "no-beat")], ["ONLINE", "STALE", "UNKNOWN"])
            self.assertEqual(self.feed()["last_run"]["status"], "")

    def test_a_huge_number_in_a_setting_does_not_lose_the_report(self) -> None:
        event = {"id": "e1", "kind": "recon", "title": "Demo", "risk_code": 1}
        self.send(run=OK, plugin_settings=[{**WINDOW, "name": "DEMO_BIG", "value": 10**400}, WINDOW], events=[event])
        feed = self.feed()
        self.assertEqual((feed["event_count"], feed["health_state"]), (1, "ONLINE"))
        self.assertEqual([s["name"] for s in feed["plugin_settings"]], ["DEMO_WINDOW_MIN"])

    def test_flat_install_without_honksec_common(self) -> None:
        """The web server starts from a folder that holds only its own files."""
        with tempfile.TemporaryDirectory() as folder:
            for name in ("goosewatch-web.py", "goosewatch_explain.py", "goosewatch_plain_english.py", "goosewatch_plugin_health.py"):
                shutil.copy(ROOT / "goosewatch" / "web" / name, folder)
            code = ("import importlib.util as u, sys; s = u.spec_from_file_location('w', sys.argv[1]); m = u.module_from_spec(s);"
                    "s.loader.exec_module(m); h = m.goosewatch_plugin_health; print(h.sensor_health, h.read_local_health(0).status)")
            done = subprocess.run([sys.executable, "-c", code, f"{folder}/goosewatch-web.py"], cwd=folder,
                                  capture_output=True, text=True, check=True)
        self.assertEqual(done.stdout.split(), ["None", "off"])

    def test_span_wording(self) -> None:
        said = {0: "less than a minute", 1: "1 minute", 15: "15 minutes", 60: "1 hour", 90: "90 minutes",
                26 * 60: "26 hours", 24 * 60: "1 day", 72 * 60: "3 days"}
        self.assertEqual({m: ph.span_text(m * MINUTE) for m in said}, said)


@unittest.skipUnless(shutil.which("node"), "needs Node")
class Page(unittest.TestCase):
    """The dashboard's own JavaScript, run with Node."""

    NAMES = ("esc", "feedState", "runTimeText", "durationText", "renderSparklineSvg", "feedFactsHtml",
             "feedSettingsHtml", "settingText", "checkSetting", "settingChanges")

    def js(self, expression: str):
        """Evaluate an expression with the page's functions and constants, and return the result."""
        parts = re.findall(r"^const (?:FEED_STATES|RUN_\w+_TEXT|SETTING_SOURCE_TEXT) = .*$", gw.INDEX_HTML, re.M)
        self.assertEqual(len(parts), 5)
        for name in self.NAMES:
            found = re.search(rf"^function {name}\(.*?\n\}}", gw.INDEX_HTML, re.S | re.M)
            self.assertIsNotNone(found, name)
            parts.append(found.group(0))
        script = "\n".join([*parts, f"process.stdout.write(JSON.stringify({expression}));"])
        return json.loads(subprocess.run(["node", "-e", script], check=True, capture_output=True, text=True).stdout)

    def changes(self, settings: list[dict], typed: dict) -> dict:
        return self.js(f"settingChanges({json.dumps(settings)}, {json.dumps(typed)})")

    def test_preview_shows_only_differences(self) -> None:
        mode = {"name": "DEMO_MODE", "kind": "choice", "choices": ["fast", "full"], "value": "fast", "default": "full"}
        switch = {"name": "DEMO_ON", "kind": "bool", "value": True, "default": True}
        private = {"name": "DEMO_KEY", "sensitive": True, "configured": True}
        settings = [{**WINDOW, "kind": "int"}, mode, switch, private]
        self.assertEqual(self.changes(settings, {"0": "15", "1": "full", "2": "1", "3": "x"}), {
            "errors": {}, "changes": ["DEMO_WINDOW_MIN: 30 to 15 (the default)", "DEMO_MODE: fast to full (the default)"],
            "lines": ["DEMO_WINDOW_MIN=15", "DEMO_MODE=full"]})
        self.assertEqual(self.changes(settings, {"0": " 030 "})["lines"], [])

    def test_preview_refuses_bad_values(self) -> None:
        window = {**WINDOW, "kind": "int"}
        for typed in ("0", "61", "1.5", "", "abc", "5; rm -rf /", "1e1", "0x10", "9" * 20):
            with self.subTest(typed):
                result = self.changes([window], {"0": typed})
                self.assertEqual((list(result["errors"]), result["lines"]), (["0"], []))
        outside = {**window, "value": 500}
        self.assertEqual(self.changes([outside], {"0": "500"})["errors"], {}, "the value in use is never an error")

    def test_hostile_text_is_escaped(self) -> None:
        bad = "<img src=x onerror=alert(1)>"
        feed = {"tool_id": bad, "display_name": bad, "version": bad, "description": bad, "health_state": bad,
                "health_reason": bad, "health_next_step": bad, "activity_7d": [0, 1],
                "last_run": {"status": "error", "error": bad, "engine": bad, "reported_local": bad}}
        settings = [{"name": bad, "label": bad, "kind": "choice", "choices": [bad], "value": bad, "default": bad, "source": bad}]
        html = self.js(f"feedFactsHtml({json.dumps(feed)}, {{health_db: {{status: 'unreadable', detail: {json.dumps(bad)}}}}})"
                       f" + feedSettingsHtml({json.dumps(settings)})")
        self.assertNotIn("<img", html)
        self.assertIn("UNKNOWN", html)

    def test_states_without_the_health_helper(self) -> None:
        self.assertEqual(self.js("[{status: 'ONLINE'}, {status: 'STALE'}, {status: 'ONLINE', health_state: 'ERROR'}].map(feedState)"),
                         ["ONLINE", "STALE", "ERROR"])

    def test_details_button_does_not_replace_the_card_action(self) -> None:
        page = gw.INDEX_HTML
        self.assertIn('data-gw-action="feed-card"\' + cardAction', page)
        self.assertIn('data-gw-view="pelicanbrief"', page)
        self.assertIn('data-gw-view="birdbrain"', page)
        self.assertRegex(page, r'<button type="button" class="secondary feed-details-btn" data-gw-action="feed-details"')

    def test_the_preview_never_calls_the_server(self) -> None:
        for name in ("previewSettings", "copySettingLines", "settingChanges"):
            body = re.search(rf"function {name}\(.*?\n\}}", gw.INDEX_HTML, re.S).group(0)
            self.assertNotRegex(body, r"fetch|apiGet|XMLHttpRequest")


if __name__ == "__main__":
    unittest.main()
