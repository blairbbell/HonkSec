#!/usr/bin/env python3
"""
===============================================================================
File: goosedown/tests/test_goosedown_round3.py
Project: HonkSec - GooseDown round 3 tests
Purpose:
  Exercise GooseWatch reporting and notifications with synthetic sensor
  reports only: plugin-contract validation with the offline test kit, dedupe,
  24 h reminders, recovery, quiet hours (including the CRITICAL bypass),
  independent retries, couldn't-check thresholds, maintenance windows and
  address removal.

  Nothing is sent anywhere: delivery is dry-run or mock, and the test kit
  blocks network access. Names are made up (example-group, vpn-gateway,
  protected-app).

Run:
  python3 goosedown/tests/test_goosedown_round3.py
===============================================================================
"""
from __future__ import annotations

import copy
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

HERE = Path(__file__).resolve().parent
SENSOR = HERE.parent / "sensor"
REPO = HERE.parents[1]
sys.path.insert(0, str(SENSOR))
sys.path.insert(0, str(REPO))

import goosedown_report as rp  # noqa: E402

TZ = ZoneInfo("UTC")


def at(y, mo, d, h, mi=0):
    """Epoch seconds for a UTC local time."""
    return datetime(y, mo, d, h, mi, tzinfo=TZ).timestamp()


NOON = at(2026, 12, 30, 12)
NIGHT = at(2026, 12, 30, 23)
MORNING = at(2026, 12, 31, 8, 5)


def chk(state, reason=""):
    return {"state": state, "reason": reason or state}


def group(name="example-group", risk=0, state="ok", attachment="ok", health="ok", egress="ok",
          killswitch="ok", vpn="vpn-gateway", dep="protected-app"):
    return {
        "name": name, "vpn": vpn, "vpn_status": "running", "state": state, "note": "",
        "risk_code": risk, "risk_label": rp.RISK_LABELS[risk],
        "vpn_health": chk(health, f"VPN container {vpn} is {health}"),
        "dependents": [{"name": dep, "status": "running",
                        "attachment": chk(attachment, f"{dep} attachment {attachment}")}],
        "egress": chk(egress, f"group {name}: egress {egress}"),
        "killswitch": chk(killswitch, f"kill switch on {vpn} is {killswitch}"),
        "endpoints_inferred": 1,
    }


def proxy(app="proxy-app", grp="example-group", state="ok", risk=0, setting="ok", vpn_group="ok", bypass="ok"):
    return {"app": app, "group": grp, "state": state, "risk_code": risk,
            "risk_label": rp.RISK_LABELS[risk],
            "proxy_setting": chk(setting, f"{app} proxy setting {setting}"),
            "vpn_group": chk(vpn_group), "bypass": chk(bypass, f"{app} bypass {bypass}")}


def report(groups=None, proxies=None, overall="ok", maintenance=False, usable=True):
    return {"tool": "goosedown", "version": "0.2.0", "round": 2, "generated": int(NOON),
            "groups": groups if groups is not None else [group()],
            "proxy_clients": proxies or [], "overall": overall, "scorer": "python-fallback",
            "snapshot": {"usable": usable},
            "notifications": {"maintenance_active": maintenance, "delay": maintenance}}


HIGH_DRIFT = lambda: report([group(risk=3, state="alert", attachment="alert")], overall="alert")
CRIT_LEAK = lambda: report([group(risk=4, state="alert", attachment="alert", egress="alert",
                                  killswitch="alert")], overall="alert")
CC = lambda: report([group(risk=2, state="couldnt_check", egress="couldnt_check")],
                    overall="couldnt_check", usable=False)


class FakeDelivery(rp.Delivery):
    """Records deliveries and can be told to fail a channel."""

    def __init__(self):
        super().__init__("mock")
        self.fail = set()
        self.sent = []
        self.configured = True

    def goosewatch(self, url, payload):
        if "goosewatch" in self.fail:
            return False
        self.sent.append(("goosewatch", payload))
        return True

    def notify(self, cfg, title, message, priority):
        if not self.configured:
            return None
        if "notify" in self.fail:
            return False
        self.sent.append(("notify", title, message, priority))
        return True

    def notes(self):
        return [s for s in self.sent if s[0] == "notify"]


def cfg(**kw):
    c = copy.deepcopy(rp.NOTIFY_DEFAULTS)
    c["timezone"] = "UTC"
    c["notify_cmd"] = "mock-notifier"   # a notifier is configured; delivery stays mock
    c.update(kw)
    return c


class ContractTests(unittest.TestCase):
    def payload(self, rep):
        subs = rp.group_subjects(rep)
        return rp.build_payload(rep, subs, [], NOON)

    def test_payload_passes_offline_contract_check(self):
        from honksec_common.plugin_contract import validate_payload
        for rep in (report(), HIGH_DRIFT(), CRIT_LEAK(), CC()):
            res = validate_payload(self.payload(rep))
            self.assertEqual(res.get("error_count", 0), 0, res)
            self.assertEqual(res.get("warning_count", 0), 0, res)

    def test_payload_fields(self):
        p = self.payload(HIGH_DRIFT())
        self.assertEqual(p["tool_id"], "goosedown")
        d = p["metadata"]["plugin_contract"]
        self.assertEqual(d["entity_types"], ["container"])
        self.assertEqual(d["contract_version"], 1)
        ev = p["events"][0]
        self.assertEqual((ev["risk_code"], ev["risk_label"], ev["actionable"]), (3, "HIGH", 1))
        self.assertEqual(ev["container_name"], "vpn-gateway")
        self.assertIn("attachment_drift", ev["flags_csv"])
        self.assertEqual(ev["src_ip"], "")
        checks = p["metadata"]["checks"]["group:example-group"]
        self.assertEqual(checks["attachment:protected-app"], "alert")
        self.assertIn("killswitch", checks)

    def test_offline_goosewatch_ingest_accepts_payload(self):
        from honksec_common import plugin_testing
        with plugin_testing.GooseWatch() as gw:
            reply = gw.ingest(self.payload(CRIT_LEAK()))
            self.assertIsInstance(reply, dict)
            events = gw.events()
            self.assertTrue(any("goosedown" in json.dumps(e) for e in events.values()))

    def test_proxy_client_counts_toward_its_group(self):
        rep = report([group()], [proxy(state="alert", risk=3, setting="alert")])
        subs = rp.group_subjects(rep)
        self.assertEqual(len(subs), 1)
        self.assertEqual(subs[0]["status"], "alert")
        self.assertIn("proxy_misconfigured", subs[0]["flags"])
        self.assertIn("proxy-app", subs[0]["containers"])

    def test_addresses_removed_from_outgoing_text(self):
        rep = HIGH_DRIFT()
        rep["groups"][0]["dependents"][0]["attachment"]["reason"] = "connected to 203.0.113.7 and 2001:db8::5"
        p = self.payload(rep)
        text = json.dumps(p)
        self.assertNotIn("203.0.113.7", text)
        self.assertNotIn("2001:db8::5", text)
        st = {}
        d = FakeDelivery()
        rp.process(rep, st, NOON, cfg(), d)
        for n in d.notes():
            self.assertNotIn("203.0.113.7", n[2])
            self.assertNotIn("2001:db8::5", n[2])


class NotificationTests(unittest.TestCase):
    def run_(self, rep, st, now, d=None, c=None):
        d = d or FakeDelivery()
        out = rp.process(rep, st, now, c or cfg(), d)
        return out, d

    def test_only_high_or_critical_pushed(self):
        st = {}
        for risk, state in ((0, "ok"), (1, "warning"), (2, "warning")):
            _, d = self.run_(report([group(risk=risk, state=state)]), st, NOON)
            self.assertEqual(d.notes(), [])
        _, d = self.run_(HIGH_DRIFT(), st, NOON)
        self.assertEqual(len(d.notes()), 1)
        title, msg = d.notes()[0][1], d.notes()[0][2]
        self.assertIn("example-group", title)
        self.assertIn("protected-app", msg)
        self.assertIn("kill switch still appears to be blocking", msg)
        self.assertIn("Next step", msg)

    def test_critical_says_kill_switch_not_blocking(self):
        _, d = self.run_(CRIT_LEAK(), {}, NOON)
        self.assertIn("does NOT appear", d.notes()[0][2])
        self.assertEqual(d.notes()[0][3], "critical")

    def test_one_alert_per_incident_then_reminder_after_24h(self):
        st = {}
        self.run_(HIGH_DRIFT(), st, NOON)
        _, d = self.run_(HIGH_DRIFT(), st, NOON + 3600)
        self.assertEqual(d.notes(), [])
        _, d = self.run_(HIGH_DRIFT(), st, NOON + 23 * 3600)
        self.assertEqual(d.notes(), [])
        _, d = self.run_(HIGH_DRIFT(), st, NOON + 24 * 3600)
        self.assertEqual(len(d.notes()), 1)
        self.assertIn("reminder", d.notes()[0][1])
        _, d = self.run_(HIGH_DRIFT(), st, NOON + 25 * 3600)
        self.assertEqual(d.notes(), [])

    def test_proxy_and_group_problem_is_one_alert(self):
        rep = report([group(risk=3, state="alert", attachment="alert")],
                     [proxy(state="alert", risk=3, bypass="alert")], overall="alert")
        _, d = self.run_(rep, {}, NOON)
        self.assertEqual(len(d.notes()), 1)

    def test_recovery_only_if_original_pushed(self):
        st = {}
        self.run_(HIGH_DRIFT(), st, NOON)
        out, d = self.run_(report(), st, NOON + 600)
        self.assertEqual(len(d.notes()), 1)
        self.assertIn("recovered", d.notes()[0][1])
        self.assertEqual(out["recovered"], ["group:example-group"])
        _, d = self.run_(report(), st, NOON + 1200)
        self.assertEqual(d.notes(), [])

    def test_no_recovery_when_alert_never_pushed(self):
        st = {}
        d = FakeDelivery()
        d.configured = False
        self.run_(HIGH_DRIFT(), st, NOON, d)
        d2 = FakeDelivery()
        _, d2 = self.run_(report(), st, NOON + 600, d2)
        self.assertEqual(d2.notes(), [])

    def test_quiet_hours_hold_high_until_8am(self):
        st = {}
        out, d = self.run_(HIGH_DRIFT(), st, NIGHT)
        self.assertEqual(d.notes(), [])
        self.assertEqual(out["held"], [{"key": "group:example-group", "type": "alert"}])
        _, d = self.run_(HIGH_DRIFT(), st, at(2026, 12, 31, 7, 59))
        self.assertEqual(d.notes(), [])
        _, d = self.run_(HIGH_DRIFT(), st, MORNING)
        self.assertEqual(len(d.notes()), 1)

    def test_quiet_hours_critical_bypass(self):
        _, d = self.run_(CRIT_LEAK(), {}, NIGHT)
        self.assertEqual(len(d.notes()), 1)

    def test_quiet_alert_that_recovers_overnight_is_dropped(self):
        st = {}
        self.run_(HIGH_DRIFT(), st, NIGHT)
        _, d = self.run_(report(), st, at(2026, 12, 31, 2))
        self.assertEqual(d.notes(), [])
        _, d = self.run_(report(), st, MORNING)
        self.assertEqual(d.notes(), [])

    def test_quiet_recovery_held_until_morning(self):
        st = {}
        self.run_(HIGH_DRIFT(), st, at(2026, 12, 30, 20))
        _, d = self.run_(report(), st, NIGHT)
        self.assertEqual(d.notes(), [])
        _, d = self.run_(report(), st, MORNING)
        self.assertEqual(len(d.notes()), 1)
        self.assertIn("recovered", d.notes()[0][1])

    def test_maintenance_delays_even_critical_but_dashboard_gets_finding(self):
        st = {}
        rep = CRIT_LEAK()
        rep["notifications"] = {"maintenance_active": True, "delay": True}
        out, d = self.run_(rep, st, NOON)
        self.assertEqual(d.notes(), [])
        gw = [s for s in d.sent if s[0] == "goosewatch"][0][1]
        self.assertEqual(gw["events"][0]["risk_code"], 4)
        self.assertIn("maintenance_delayed", gw["events"][0]["flags_csv"])
        _, d = self.run_(CRIT_LEAK(), st, NOON + 3600)
        self.assertEqual(len(d.notes()), 1)

    def test_couldnt_check_pushed_once_after_three_runs(self):
        st = {}
        for i in range(2):
            _, d = self.run_(CC(), st, NOON + i * 300)
            self.assertEqual(d.notes(), [])
        _, d = self.run_(CC(), st, NOON + 600)
        self.assertEqual(len(d.notes()), 1)
        self.assertIn("couldn't check", d.notes()[0][1])
        for i in range(3, 8):
            _, d = self.run_(CC(), st, NOON + i * 300)
            self.assertEqual(d.notes(), [])

    def test_couldnt_check_does_not_clear_open_incident_or_recover(self):
        st = {}
        self.run_(HIGH_DRIFT(), st, NOON)
        notices = []
        for i in range(4):
            _, d = self.run_(CC(), st, NOON + 300 * (i + 1))
            notices += d.notes()
        # One "couldn't check" notice for the open incident; never a recovery.
        self.assertEqual(len(notices), 1)
        self.assertIn("incident still open", notices[0][1])
        self.assertTrue(st["incidents"]["group:example-group"]["open"])
        _, d = self.run_(report(), st, NOON + 3000)
        self.assertEqual(len(d.notes()), 1)
        self.assertIn("recovered", d.notes()[0][1])

    def test_couldnt_check_streak_resets_when_ok(self):
        st = {}
        self.run_(CC(), st, NOON)
        self.run_(CC(), st, NOON + 300)
        self.run_(report(), st, NOON + 600)
        self.run_(CC(), st, NOON + 900)
        _, d = self.run_(CC(), st, NOON + 1200)
        self.assertEqual(d.notes(), [])

    def test_goosewatch_failure_does_not_block_notify_and_retries(self):
        st = {}
        d = FakeDelivery()
        d.fail.add("goosewatch")
        out, _ = self.run_(HIGH_DRIFT(), st, NOON, d)
        self.assertEqual(out["goosewatch"], "failed")
        self.assertEqual(len(d.notes()), 1)
        d2 = FakeDelivery()
        out, _ = self.run_(HIGH_DRIFT(), st, NOON + 60, d2)
        self.assertEqual(out["goosewatch"], "waiting_retry")
        d3 = FakeDelivery()
        out, _ = self.run_(HIGH_DRIFT(), st, NOON + 301, d3)
        self.assertEqual(out["goosewatch"], "sent")
        self.assertEqual(d3.notes(), [])   # alert already pushed, not repeated

    def test_notify_failure_does_not_block_goosewatch_and_retries(self):
        st = {}
        d = FakeDelivery()
        d.fail.add("notify")
        out, _ = self.run_(HIGH_DRIFT(), st, NOON, d)
        self.assertEqual(out["goosewatch"], "sent")
        self.assertEqual(out["notifications"][0]["result"], "failed")
        self.assertFalse(st["incidents"]["group:example-group"]["alert_pushed"])
        d2 = FakeDelivery()
        _, d2 = self.run_(HIGH_DRIFT(), st, NOON + 301, d2)
        self.assertEqual(len(d2.notes()), 1)
        self.assertTrue(st["incidents"]["group:example-group"]["alert_pushed"])

    def test_escalation_to_critical_notifies_again(self):
        st = {}
        self.run_(HIGH_DRIFT(), st, NOON)
        _, d = self.run_(CRIT_LEAK(), st, NOON + 300)
        self.assertEqual(len(d.notes()), 1)
        self.assertIn("CRITICAL", d.notes()[0][1])

    def test_dry_run_default_sends_nothing_and_cli_writes_state_only_on_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            repf = os.path.join(tmp, "r.json")
            stf = os.path.join(tmp, "s.json")
            with open(repf, "w") as fh:
                json.dump(HIGH_DRIFT(), fh)
            from honksec_common import plugin_testing
            import contextlib
            import io
            with plugin_testing.Capture() as cap, contextlib.redirect_stdout(io.StringIO()) as buf:
                rc = rp.main(["--report", repf, "--state", stf, "--now", str(NOON)])
                self.assertEqual(cap.requests, [])
            self.assertEqual(json.loads(buf.getvalue())["delivery"], "dry-run")
            self.assertEqual(rc, 0)
            # Dry runs never save notification state, so they cannot mark an alert delivered.
            self.assertFalse(os.path.exists(stf))
            with contextlib.redirect_stdout(io.StringIO()):
                rp.main(["--report", repf, "--state", stf, "--now", str(NOON + 60)])
            self.assertFalse(os.path.exists(stf))

    def test_ntfy_disabled_by_default(self):
        self.assertFalse(rp.NOTIFY_DEFAULTS["ntfy"]["enabled"])
        d = rp.Delivery("live")
        self.assertIsNone(d.notify(copy.deepcopy(rp.NOTIFY_DEFAULTS), "t", "m", "high"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
