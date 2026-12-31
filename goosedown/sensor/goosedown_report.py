#!/usr/bin/env python3
"""
===============================================================================
File: goosedown/sensor/goosedown_report.py
Project: HonkSec - GooseDown (VPN-only container watch), round 3
Purpose:
  Turn a GooseDown sensor report (round 2 JSON) into:
    1. A GooseWatch payload for POST /api/ingest: tool_id "goosedown", entity
       type "container", explicit risk codes, and a PR #33 plugin-contract
       descriptor that explains "why flagged" and "what to check". The
       heartbeat carries the state of every check in its metadata.
    2. Notifications for people, through an optional generic ntfy notifier
       that is disabled by default, or through a caller-supplied command
       (for example an existing notifier on the machine that runs GooseDown).

  Notification rules:
    - Only HIGH and CRITICAL actionable incidents are pushed. A message names
      the VPN group and the containers involved, says whether the kill switch
      still appears to be blocking, and gives the next step. Addresses are
      removed from every outgoing text.
    - One alert per VPN-group incident (proxy clients count toward their
      group). A reminder follows after 24 hours while the incident stays open.
      One recovery notice is sent, and only if the original alert was pushed.
    - Quiet hours (10 PM to 8 AM in the configured time zone) hold
      notifications until 8 AM, except confirmed CRITICAL leaks.
    - "Couldn't check" is pushed once, and only after 3 runs in a row.
    - GooseWatch and the notifier are retried independently: a failure on one
      never blocks or repeats the other.
    - Maintenance windows delay notifications only; the dashboard still gets
      every finding.
    - State is small and is written only when it changes.

  Delivery is "dry-run" by default: nothing is sent, and the planned
  deliveries are printed. "live" must be asked for explicitly.

Inputs:
  --report FILE|-     sensor report JSON
  --state FILE        small notification state file
  --delivery MODE     dry-run (default), mock (records to --mock-log), live
  --notify-config F   optional JSON, see NOTIFY_DEFAULTS

Output:
  JSON summary of what was built, sent, held or failed.
===============================================================================
"""
from __future__ import annotations

import argparse
import copy
import ipaddress
import json
import os
import re
import shlex
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta
from typing import Any, Callable, Optional
from zoneinfo import ZoneInfo

VERSION = "0.3.0"
TOOL_ID = "goosedown"

OK, NOT_APPLICABLE, WARNING, COULDNT_CHECK, ALERT = "ok", "not_applicable", "warning", "couldnt_check", "alert"
RISK_LABELS = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
HIGH, CRITICAL = 3, 4

REMINDER_SEC = 24 * 3600
COULDNT_CHECK_RUNS = 3
RETRY_BASE_SEC = 300          # first retry waits 5 minutes
RETRY_MAX_SEC = 3600          # then backs off up to 1 hour

NOTIFY_DEFAULTS: dict[str, Any] = {
    "timezone": "UTC",
    "quiet_start_hour": 22,
    "quiet_end_hour": 8,
    "ntfy": {"enabled": False, "url": "", "topic": "", "token_file": ""},
    "notify_cmd": "",
    "goosewatch_url": "",
    "heartbeat_interval_sec": 300,
}

# ---------------------------------------------------------------------------
# Plugin contract descriptor (PR #33). Plain data, sent with every heartbeat.
# ---------------------------------------------------------------------------
PLUGIN_CONTRACT: dict[str, Any] = {
    "contract_version": 1,
    "tool_id": TOOL_ID,
    "category": "vpn_leak",
    "heartbeat_interval_sec": 300,
    "entity_types": ["container"],
    "event_keys": {
        "goosedown_group_status": "Current result for one VPN group: its VPN container and the containers that must use it.",
        "goosedown_proxy_client_status": "Current result for an app that should reach the internet only through a VPN group's proxy.",
        "goosedown_recovered": "A VPN group or proxy client that had a problem is back to normal.",
    },
    "flags": {
        "attachment_drift": {
            "label": "Left the VPN network",
            "meaning": "A container that must share its VPN container's network is using another network, so its traffic may leave without the VPN.",
            "check": ["Check the container's network mode; it should be container:<vpn container>.",
                      "Check whether the VPN container was recreated and the dependent was not restarted.",
                      "Stop the dependent until it shares the VPN network again."],
        },
        "vpn_unhealthy": {
            "label": "VPN not healthy",
            "meaning": "The VPN container is stopped, restarting, unhealthy, or its tunnel is missing while containers depend on it.",
            "check": ["Check the VPN container's status and logs.",
                      "Check that the tunnel interface exists inside the VPN container."],
        },
        "direct_egress": {
            "label": "Direct public connection",
            "meaning": "A protected container made an answered connection straight to a public address instead of through the tunnel.",
            "check": ["Check the container's network attachment and the VPN container's firewall.",
                      "Stop the affected container until the cause is fixed."],
        },
        "egress_attempt": {
            "label": "Unanswered public attempt",
            "meaning": "A protected container sent traffic straight to a public address outside the tunnel and got no reply. A packet dropped by the kill switch leaves no connection-table entry, so this traffic got past it; for UDP the sender's address may already have been exposed.",
            "check": ["Check why the container tried a direct connection.",
                      "Check the container's network attachment and the VPN container's firewall."],
        },
        "killswitch_missing": {
            "label": "Kill switch missing",
            "meaning": "The VPN container's outgoing firewall is not default-deny, or allows public traffic outside the tunnel.",
            "check": ["Compare the IPv4 and IPv6 OUTPUT rules in the VPN container's network namespace.",
                      "Restore the default-deny rule before starting the dependents."],
        },
        "proxy_misconfigured": {
            "label": "Proxy setting wrong",
            "meaning": "An app that should use a VPN group's proxy has no proxy setting or points somewhere else.",
            "check": ["Check the app's HTTP(S)_PROXY settings against the expected proxy host and port."],
        },
        "proxy_bypass": {
            "label": "Bypassed the proxy",
            "meaning": "An app that should use a VPN group's proxy made a direct public connection.",
            "check": ["Check the app's proxy settings and stop it until it uses the proxy again."],
        },
        "couldnt_check": {
            "label": "Couldn't check",
            "meaning": "At least one check could not be done, for example because data was missing, stale or unreadable. This is not the same as healthy.",
            "check": ["Check that the collector ran and its output is complete and recent.",
                      "Check that the protected containers still exist."],
        },
        "maintenance_delayed": {
            "label": "Maintenance window",
            "meaning": "A maintenance window is open. Notifications are delayed, but findings are still shown.",
            "check": [],
        },
    },
}

# ---------------------------------------------------------------------------
# Address scrubbing
# ---------------------------------------------------------------------------
_V4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_V6_RE = re.compile(r"\b(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}\b")


def scrub(text: Any) -> str:
    """Remove anything that looks like an IPv4 or IPv6 address from outgoing text."""
    s = str(text)

    def v4(m: re.Match) -> str:
        try:
            ipaddress.IPv4Address(m.group(0))
            return "[address removed]"
        except ValueError:
            return m.group(0)

    def v6(m: re.Match) -> str:
        try:
            ipaddress.IPv6Address(m.group(0))
            return "[address removed]"
        except ValueError:
            return m.group(0)

    return _V6_RE.sub(v6, _V4_RE.sub(v4, s))


# ---------------------------------------------------------------------------
# Reading the sensor report
# ---------------------------------------------------------------------------
def _state_of(check: Any) -> str:
    return check.get("state", COULDNT_CHECK) if isinstance(check, dict) else COULDNT_CHECK


def _reason_of(check: Any) -> str:
    return scrub(check.get("reason", "")) if isinstance(check, dict) else ""


def group_subjects(report: dict[str, Any]) -> list[dict[str, Any]]:
    """
    One subject per VPN group, with proxy clients folded into their group, so
    there is one incident per VPN group. Each subject has:
      key, name, containers, checks {name: state}, reasons [..], risk,
      killswitch state, status: "alert" | "couldnt_check" | "ok"
    """
    subjects: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for g in report.get("groups", []):
        checks = {"vpn_health": _state_of(g.get("vpn_health"))}
        reasons = []
        containers = [g.get("vpn", "")]
        for d in g.get("dependents", []):
            checks["attachment:" + d["name"]] = _state_of(d.get("attachment"))
            containers.append(d["name"])
            if _state_of(d.get("attachment")) not in (OK, NOT_APPLICABLE):
                reasons.append(_reason_of(d.get("attachment")))
        for k in ("vpn_health", "egress", "killswitch"):
            if k in g:
                checks[k] = _state_of(g.get(k))
                if checks[k] not in (OK, NOT_APPLICABLE):
                    reasons.append(_reason_of(g.get(k)))
        key = "group:" + g["name"]
        subjects[key] = {
            "key": key, "kind": "group", "name": g["name"], "entity": g.get("vpn", g["name"]),
            "containers": [c for c in containers if c], "checks": checks, "reasons": reasons,
            "risk": int(g.get("risk_code", 2 if g.get("state") == COULDNT_CHECK else 0)),
            "killswitch": checks.get("killswitch", COULDNT_CHECK),
            "state": g.get("state", COULDNT_CHECK), "flags": [],
        }
        order.append(key)
    for pc in report.get("proxy_clients", []):
        gkey = "group:" + pc.get("group", "")
        pchecks = {f"proxy_setting:{pc['app']}": _state_of(pc.get("proxy_setting")),
                   f"proxy_vpn_group:{pc['app']}": _state_of(pc.get("vpn_group")),
                   f"proxy_bypass:{pc['app']}": _state_of(pc.get("bypass"))}
        preasons = [_reason_of(pc.get(k)) for k in ("proxy_setting", "vpn_group", "bypass")
                    if _state_of(pc.get(k)) not in (OK, NOT_APPLICABLE)]
        if gkey in subjects:
            s = subjects[gkey]
            s["checks"].update(pchecks)
            s["reasons"].extend(preasons)
            s["containers"].append(pc["app"])
            s["risk"] = max(s["risk"], int(pc.get("risk_code", 0)))
            if pc.get("state") == COULDNT_CHECK and s["state"] in (OK, NOT_APPLICABLE, WARNING):
                s["state"] = COULDNT_CHECK
            elif pc.get("state") == WARNING and s["state"] in (OK, NOT_APPLICABLE):
                s["state"] = WARNING
            elif pc.get("state") == ALERT:
                s["state"] = ALERT
        else:
            subjects[gkey] = {
                "key": gkey, "kind": "group", "name": pc.get("group", ""), "entity": pc["app"],
                "containers": [pc["app"]], "checks": pchecks, "reasons": preasons,
                "risk": int(pc.get("risk_code", 0)), "killswitch": COULDNT_CHECK,
                "state": pc.get("state", COULDNT_CHECK), "flags": [],
            }
            order.append(gkey)
    out = []
    for key in order:
        s = subjects[key]
        states = list(s["checks"].values())
        if s["risk"] >= HIGH:
            s["status"] = "alert"
        elif s["state"] == COULDNT_CHECK or COULDNT_CHECK in states:
            s["status"] = "couldnt_check"
            s["risk"] = max(s["risk"], 2)
        elif s["state"] == WARNING or WARNING in states or s["risk"] >= 1:
            # A warning is neither healthy nor an alert: it neither opens nor closes an incident.
            s["status"] = "warning"
        else:
            s["status"] = "ok"
        s["flags"] = subject_flags(s)
        out.append(s)
    return out


def subject_flags(s: dict[str, Any]) -> list[str]:
    """Map check states to descriptor flag names."""
    flags = []
    c = s["checks"]
    if any(k.startswith("attachment:") and v == ALERT for k, v in c.items()):
        flags.append("attachment_drift")
    if c.get("vpn_health") in (ALERT, WARNING) or any(k.startswith("proxy_vpn_group:") and v == ALERT for k, v in c.items()):
        flags.append("vpn_unhealthy")
    if c.get("egress") == ALERT or any(k.startswith("proxy_bypass:") and v == ALERT for k, v in c.items()):
        flags.append("direct_egress" if c.get("egress") == ALERT else "proxy_bypass")
    if c.get("egress") == WARNING or any(k.startswith("proxy_bypass:") and v == WARNING for k, v in c.items()):
        flags.append("egress_attempt")
    if c.get("killswitch") == ALERT:
        flags.append("killswitch_missing")
    if any(k.startswith("proxy_setting:") and v == ALERT for k, v in c.items()):
        flags.append("proxy_misconfigured")
    if s.get("status") == "couldnt_check" or COULDNT_CHECK in c.values():
        flags.append("couldnt_check")
    return flags


# ---------------------------------------------------------------------------
# GooseWatch payload
# ---------------------------------------------------------------------------
def killswitch_phrase(state: str, egress_answered: bool = False) -> str:
    if egress_answered and state == OK:
        return "The firewall rules look correct, but traffic got out."
    return _killswitch_phrase(state)


def _killswitch_phrase(state: str) -> str:
    return {
        OK: "The kill switch still appears to be blocking.",
        ALERT: "The kill switch does NOT appear to be blocking.",
        NOT_APPLICABLE: "The kill switch check did not apply.",
    }.get(state, "Could not confirm whether the kill switch is blocking.")


def next_step(s: dict[str, Any]) -> str:
    f = s["flags"]
    if "direct_egress" in f or "proxy_bypass" in f or "attachment_drift" in f:
        return "Next step: stop the affected container until it uses the VPN again, then check its network attachment."
    if "proxy_misconfigured" in f:
        return "Next step: point the app's proxy setting back at its VPN group's proxy."
    if "killswitch_missing" in f:
        return "Next step: restore the VPN container's default-deny outgoing firewall."
    if "vpn_unhealthy" in f:
        return "Next step: check the VPN container's status, logs and tunnel."
    return "Next step: open GooseDown in GooseWatch and review the checks."


def build_payload(report: dict[str, Any], subjects: list[dict[str, Any]], recovered: list[str],
                  now: float, interval: int = 300) -> dict[str, Any]:
    """Build the GooseWatch ingest payload: heartbeat with descriptor and per-check states, plus events."""
    ts_ms = int(now * 1000)
    maint = bool(report.get("notifications", {}).get("maintenance_active"))
    events = []
    for s in subjects:
        risk = s["risk"] if s["status"] != "ok" else min(s["risk"], 1)
        if s["status"] == "ok":
            risk = 0 if s["state"] in (OK, NOT_APPLICABLE) else min(s["risk"], 2)
        flags = list(s["flags"]) + (["maintenance_delayed"] if maint else [])
        why = "; ".join(r for r in s["reasons"] if r) or f"group {s['name']}: {s['state']}"
        events.append({
            "id": f"goosedown:{s['key']}",
            "ts_ms": ts_ms,
            "kind": "vpn_leak",
            "event_key": "goosedown_group_status",
            "title": scrub(f"VPN group {s['name']}: {s['status'].replace('_', ' ')} ({RISK_LABELS[risk]})"),
            "message": scrub(why),
            "src_ip": "", "src_mac": "",
            "src_name": s["entity"],
            "container_name": s["entity"],
            "risk_code": risk,
            "risk_label": RISK_LABELS[risk],
            "flags_csv": ",".join(flags),
            "actionable": 1 if risk >= HIGH else 0,
            "raw_json": json.dumps({"checks": s["checks"], "containers": s["containers"],
                                    "status": s["status"], "killswitch": s["killswitch"]}, sort_keys=True),
        })
    for key in recovered:
        name = key.split(":", 1)[1]
        events.append({
            "id": f"goosedown:{key}:recovered:{int(now)}",
            "ts_ms": ts_ms, "kind": "vpn_leak", "event_key": "goosedown_recovered",
            "title": scrub(f"VPN group {name}: recovered"),
            "message": scrub(f"VPN group {name} is back to normal."),
            "src_ip": "", "src_mac": "", "src_name": name, "container_name": name,
            "risk_code": 0, "risk_label": "INFO", "flags_csv": "", "actionable": 0,
        })
    descriptor = copy.deepcopy(PLUGIN_CONTRACT)
    descriptor["heartbeat_interval_sec"] = interval
    overall = report.get("overall", COULDNT_CHECK)
    return {
        "tool_id": TOOL_ID,
        "display_name": "GooseDown",
        "version": VERSION,
        "description": "Checks that containers which must use a VPN still do, and that the VPN kill switch holds.",
        "status": "ok" if overall in (OK, NOT_APPLICABLE) else ("error" if overall == ALERT else "degraded"),
        "metadata": {
            "plugin_contract": descriptor,
            "overall": overall,
            "scorer": report.get("scorer", "python-fallback"),
            "snapshot_usable": bool(report.get("snapshot", {}).get("usable")),
            "maintenance_active": maint,
            "checks": {s["key"]: {"status": s["status"], "risk": RISK_LABELS[s["risk"]], **s["checks"]}
                       for s in subjects},
        },
        "events": events,
    }


# ---------------------------------------------------------------------------
# Time helpers
# ---------------------------------------------------------------------------
def in_quiet_hours(now: float, tz: str, start: int, end: int) -> bool:
    h = datetime.fromtimestamp(now, ZoneInfo(tz)).hour
    if start == end:
        return False
    if start > end:
        return h >= start or h < end
    return start <= h < end


# ---------------------------------------------------------------------------
# Notification state machine
# ---------------------------------------------------------------------------
def _incident(state: dict[str, Any], key: str) -> dict[str, Any]:
    return state.setdefault("incidents", {}).setdefault(key, {
        "open": False, "risk": 0, "alert_pushed": False, "last_push": 0,
        "pending": None, "cc_streak": 0, "cc_pushed": False,
    })


def plan_notifications(subjects: list[dict[str, Any]], state: dict[str, Any], now: float,
                       cfg: dict[str, Any], maintenance: bool) -> tuple[list[dict[str, Any]], list[str]]:
    """
    Update incident state and return (notifications due now, groups recovered since last run).

    Each incident keeps at most one pending notification. A pending item is
    delivered when it is allowed (not quiet hours unless CRITICAL, not in
    maintenance) and is dropped if it no longer applies.
    """
    due: list[dict[str, Any]] = []
    recovered: list[str] = []
    quiet = in_quiet_hours(now, cfg["timezone"], cfg["quiet_start_hour"], cfg["quiet_end_hour"])
    seen = set()
    for s in subjects:
        seen.add(s["key"])
        inc = _incident(state, s["key"])
        if s["status"] == "alert":
            if not inc["open"]:
                inc.update(open=True, alert_pushed=False, last_push=0, pending="alert", opened=int(now))
            inc["risk"] = max(int(s["risk"]), HIGH)
            inc["cc_streak"] = 0
            # An escalation to CRITICAL is worth a new notice if the earlier one was lower.
            if inc["alert_pushed"] and inc["risk"] >= CRITICAL and inc.get("pushed_risk", 0) < CRITICAL:
                inc["pending"] = "alert"
            if inc["alert_pushed"] and inc["pending"] is None and now - inc["last_push"] >= REMINDER_SEC:
                inc["pending"] = "reminder"
        elif s["status"] == "couldnt_check":
            # Couldn't check never clears an open incident and never counts as healthy.
            if not inc["open"]:
                inc["cc_streak"] = int(inc.get("cc_streak", 0)) + 1
                if inc["cc_streak"] >= COULDNT_CHECK_RUNS and not inc["cc_pushed"]:
                    inc["pending"] = "couldnt_check"
            else:
                # While an incident is open, keep the 24-hour reminder going.
                if inc["alert_pushed"] and inc["pending"] in (None, "couldnt_check") \
                        and now - inc["last_push"] >= REMINDER_SEC:
                    inc["pending"] = "reminder"
                inc["cc_streak"] = int(inc.get("cc_streak", 0)) + 1
                if inc["cc_streak"] >= COULDNT_CHECK_RUNS and not inc.get("cc_open_pushed") \
                        and inc["pending"] is None:
                    inc["pending"] = "couldnt_check_open"
        elif s["status"] == "warning":
            # A warning keeps an open incident open and does not open a new one.
            if inc["open"] and inc["alert_pushed"] and inc["pending"] is None \
                    and now - inc["last_push"] >= REMINDER_SEC:
                inc["pending"] = "reminder"
            inc["cc_streak"] = 0
        else:
            if inc["open"]:
                recovered.append(s["key"])
                if inc["alert_pushed"]:
                    inc["pending"] = "recovery"
                elif inc["pending"] in ("alert", "reminder"):
                    inc["pending"] = None   # never pushed, so no recovery notice
            elif inc["pending"] == "couldnt_check":
                inc["pending"] = None
            inc.update(open=False, risk=0, cc_streak=0, cc_pushed=False, cc_open_pushed=False)
            if inc["pending"] != "recovery":
                inc["alert_pushed"] = False

        pend = inc.get("pending")
        if pend is None:
            continue
        if pend == "recovery" and s["status"] in ("couldnt_check", "warning"):
            continue   # can't confirm recovery while the group can't be checked or still warns
        critical = pend == "alert" and inc.get("risk", 0) >= CRITICAL
        if maintenance or (quiet and not critical):
            continue
        due.append({"key": s["key"], "type": pend, "subject": s, "risk": inc.get("risk", 0)})

    # Groups that vanished from the policy are forgotten.
    for key in list(state.get("incidents", {})):
        if key not in seen:
            del state["incidents"][key]
    return due, recovered


def notification_text(item: dict[str, Any]) -> tuple[str, str]:
    """Title and message for one notification. Never contains addresses."""
    s = item["subject"]
    name = s["name"]
    containers = ", ".join(c for c in s["containers"] if c)
    t = item["type"]
    if t == "recovery":
        return scrub(f"GooseDown recovered: VPN group {name}"), scrub(
            f"VPN group {name} ({containers}) is back to normal.")
    if t == "couldnt_check_open":
        reasons = "; ".join(r for r in s["reasons"] if r) or "data missing or unreadable"
        return scrub(f"GooseDown couldn't check: VPN group {name} (incident still open)"), scrub(
            f"VPN group {name} ({containers}) has an open incident and could not be checked for "
            f"{COULDNT_CHECK_RUNS} runs in a row: {reasons}. The incident is not considered resolved. "
            f"Next step: check that the collector output is complete and recent.")
    if t == "couldnt_check":
        reasons = "; ".join(r for r in s["reasons"] if r) or "data missing or unreadable"
        return scrub(f"GooseDown couldn't check: VPN group {name}"), scrub(
            f"VPN group {name} ({containers}) could not be checked for {COULDNT_CHECK_RUNS} runs in a row: "
            f"{reasons}. Next step: check that the collector output is complete and recent.")
    label = RISK_LABELS[max(item.get("risk", HIGH), HIGH)]
    prefix = "GooseDown reminder" if t == "reminder" else "GooseDown"
    reasons = "; ".join(r for r in s["reasons"] if r)
    answered = "direct_egress" in s["flags"] or "proxy_bypass" in s["flags"]
    msg = (f"VPN group {name} ({containers}): {reasons}. "
           f"{killswitch_phrase(s['killswitch'], answered)} {next_step(s)}")
    return scrub(f"{prefix} {label}: VPN group {name}"), scrub(msg)


def mark_delivered(state: dict[str, Any], item: dict[str, Any], now: float) -> None:
    inc = _incident(state, item["key"])
    t = item["type"]
    if t in ("alert", "reminder"):
        inc["alert_pushed"] = True
        inc["last_push"] = int(now)
        inc["pushed_risk"] = int(item.get("risk", 0))
    elif t == "recovery":
        inc.update(alert_pushed=False, risk=0)
        inc.pop("pushed_risk", None)
    elif t == "couldnt_check":
        inc["cc_pushed"] = True
    elif t == "couldnt_check_open":
        inc["cc_open_pushed"] = True
        inc["last_push"] = int(now)
    inc["pending"] = None


# ---------------------------------------------------------------------------
# Delivery
# ---------------------------------------------------------------------------
class Delivery:
    """
    Sends payloads. mode:
      dry-run  send nothing, record what would be sent
      mock     send nothing, append records to mock_log
      live     really POST (must be requested explicitly)
    """

    def __init__(self, mode: str = "dry-run", mock_log: Optional[str] = None) -> None:
        if mode not in ("dry-run", "mock", "live"):
            raise ValueError("delivery must be dry-run, mock or live")
        self.mode = mode
        self.mock_log = mock_log
        self.records: list[dict[str, Any]] = []

    def _record(self, rec: dict[str, Any]) -> None:
        self.records.append(rec)
        if self.mode == "mock" and self.mock_log:
            with open(self.mock_log, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, sort_keys=True) + "\n")

    def goosewatch(self, url: str, payload: dict[str, Any]) -> bool:
        if self.mode != "live":
            self._record({"channel": "goosewatch", "mode": self.mode, "payload": payload})
            return True
        if not url:
            return False
        try:
            req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"),
                                         headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=20) as resp:
                return 200 <= resp.status < 300
        except (urllib.error.URLError, OSError, ValueError):
            return False

    def notify(self, cfg: dict[str, Any], title: str, message: str, priority: str) -> Optional[bool]:
        """Return True/False for delivery result, or None when no notifier is configured."""
        cmd = cfg.get("notify_cmd") or ""
        ntfy = cfg.get("ntfy") or {}
        if self.mode != "live":
            if not cmd and not ntfy.get("enabled"):
                return None
            self._record({"channel": "notify", "mode": self.mode, "title": title,
                          "message": message, "priority": priority})
            return True
        if not cmd and not ntfy.get("enabled"):
            return None
        if cmd:
            try:
                proc = subprocess.run(shlex.split(cmd) + [title, message, priority],
                                      capture_output=True, timeout=60)
                return proc.returncode == 0
            except (OSError, subprocess.SubprocessError):
                return False
        url = (ntfy.get("url") or "").rstrip("/")
        topic = ntfy.get("topic") or ""
        if not url or not topic:
            return False
        headers = {"Title": title.encode("ascii", "replace").decode("ascii"),
                   "Priority": {"critical": "5", "high": "4"}.get(priority, "3")}
        token_file = ntfy.get("token_file") or ""
        if token_file:
            try:
                with open(token_file, encoding="utf-8") as fh:
                    headers["Authorization"] = "Bearer " + fh.read().strip()
            except OSError:
                return False
        try:
            req = urllib.request.Request(f"{url}/{topic}", data=message.encode("utf-8"),
                                         headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=20) as resp:
                return 200 <= resp.status < 300
        except (urllib.error.URLError, OSError, ValueError):
            return False


def _retry_ok(state: dict[str, Any], channel: str, now: float) -> bool:
    r = state.get("retry", {}).get(channel)
    return not r or now >= r.get("next", 0)


def _retry_failed(state: dict[str, Any], channel: str, now: float) -> None:
    r = state.setdefault("retry", {}).setdefault(channel, {"fails": 0})
    r["fails"] = int(r.get("fails", 0)) + 1
    r["next"] = int(now + min(RETRY_MAX_SEC, RETRY_BASE_SEC * (2 ** (r["fails"] - 1))))


def _retry_clear(state: dict[str, Any], channel: str) -> None:
    state.get("retry", {}).pop(channel, None)


# ---------------------------------------------------------------------------
# One reporting run
# ---------------------------------------------------------------------------
def process(report: dict[str, Any], state: dict[str, Any], now: float, cfg: dict[str, Any],
            delivery: Delivery) -> dict[str, Any]:
    """Build the payload, decide notifications, deliver, and update state."""
    subjects = group_subjects(report)
    maintenance = bool(report.get("notifications", {}).get("maintenance_active"))
    due, recovered = plan_notifications(subjects, state, now, cfg, maintenance)
    payload = build_payload(report, subjects, recovered, now, int(cfg.get("heartbeat_interval_sec", 300)))
    out: dict[str, Any] = {"tool": TOOL_ID, "version": VERSION, "delivery": delivery.mode,
                           "goosewatch": None, "notifications": [], "held": [], "recovered": recovered}

    # GooseWatch: always try to send the current heartbeat; retry independently with backoff.
    if cfg.get("goosewatch_url") or delivery.mode != "live":
        if _retry_ok(state, "goosewatch", now):
            ok = delivery.goosewatch(cfg.get("goosewatch_url", ""), payload)
            out["goosewatch"] = "sent" if ok else "failed"
            if ok:
                _retry_clear(state, "goosewatch")
            else:
                _retry_failed(state, "goosewatch", now)
        else:
            out["goosewatch"] = "waiting_retry"
    else:
        out["goosewatch"] = "not_configured"

    by_key = {s["key"]: s for s in subjects}
    # Pending items not due now are held (quiet hours, maintenance, or retry backoff).
    due_keys = {d["key"] for d in due}
    for key, inc in state.get("incidents", {}).items():
        if inc.get("pending") and key not in due_keys:
            out["held"].append({"key": key, "type": inc["pending"]})

    for item in due:
        title, message = notification_text(item)
        priority = "critical" if item["type"] == "alert" and item.get("risk", 0) >= CRITICAL else (
            "default" if item["type"] in ("recovery", "couldnt_check", "couldnt_check_open") else "high")
        if not _retry_ok(state, "notify", now):
            out["notifications"].append({"key": item["key"], "type": item["type"], "result": "waiting_retry"})
            continue
        res = delivery.notify(cfg, title, message, priority)
        if res is None:
            out["notifications"].append({"key": item["key"], "type": item["type"], "result": "not_configured",
                                         "title": title, "message": message})
            continue
        if res:
            mark_delivered(state, item, now)
            _retry_clear(state, "notify")
            out["notifications"].append({"key": item["key"], "type": item["type"], "result": "sent",
                                         "title": title, "message": message})
        else:
            _retry_failed(state, "notify", now)
            out["notifications"].append({"key": item["key"], "type": item["type"], "result": "failed"})
    out["planned"] = delivery.records if delivery.mode != "live" else []
    return out


def load_json(path: Optional[str], default: Any) -> Any:
    if not path or not os.path.exists(path):
        return copy.deepcopy(default)
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return copy.deepcopy(default)


def save_if_changed(path: Optional[str], data: Any) -> bool:
    """Write JSON atomically only when the content changed."""
    if not path:
        return False
    new = json.dumps(data, sort_keys=True)
    try:
        with open(path, encoding="utf-8") as fh:
            if fh.read() == new:
                return False
    except OSError:
        pass
    tmp = f"{path}.tmp{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(new)
    os.replace(tmp, path)
    return True


class NotifyConfigError(ValueError):
    """The notification config that was asked for cannot be used."""


def load_notify_config(path: Optional[str]) -> dict[str, Any]:
    """
    Load notification settings. Without a path, defaults are used (delivery off).

    A path that was given but is missing, unreadable, not valid JSON or not an object
    is an error, so a typo cannot silently turn delivery off.
    """
    cfg = copy.deepcopy(NOTIFY_DEFAULTS)
    if path:
        if not os.path.exists(path):
            raise NotifyConfigError(f"notification config not found: {path}")
        try:
            with open(path, encoding="utf-8") as fh:
                raw = json.load(fh)
        except (OSError, ValueError) as exc:
            raise NotifyConfigError(f"notification config cannot be read: {exc}") from exc
        if not isinstance(raw, dict):
            raise NotifyConfigError("notification config must be a JSON object")
        for k, v in raw.items():
            if k == "ntfy" and isinstance(v, dict):
                cfg["ntfy"].update(v)
            elif k in cfg:
                cfg[k] = v
    try:
        ZoneInfo(str(cfg["timezone"]))
    except Exception as exc:  # ZoneInfoNotFoundError is a KeyError; bad types raise ValueError
        raise NotifyConfigError(f"unknown time zone in notification config: {cfg['timezone']!r}") from exc
    return cfg


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="GooseDown round 3 reporting (dry-run by default)")
    ap.add_argument("--report", required=True, help="sensor report JSON, or - for stdin")
    ap.add_argument("--state", help="notification state file")
    ap.add_argument("--delivery", choices=("dry-run", "mock", "live"), default="dry-run")
    ap.add_argument("--mock-log", help="file that mock delivery appends to")
    ap.add_argument("--notify-config", help="optional notification settings JSON")
    ap.add_argument("--now", type=float, help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    now = time.time() if args.now is None else args.now
    try:
        report = json.load(sys.stdin) if args.report == "-" else json.load(open(args.report, encoding="utf-8"))
        cfg = load_notify_config(args.notify_config)
    except (OSError, ValueError, KeyError) as exc:
        print(json.dumps({"tool": TOOL_ID, "error": str(exc)}))
        return 3
    state = load_json(args.state, {})
    before = json.dumps(state, sort_keys=True)
    out = process(report, state, now, cfg, Delivery(args.delivery, args.mock_log))
    # Only live delivery records what was delivered. A dry run or mock run must not mark
    # an alert as delivered, or the first live run would stay quiet about an open leak.
    if args.state and args.delivery == "live" and json.dumps(state, sort_keys=True) != before:
        save_if_changed(args.state, state)
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
