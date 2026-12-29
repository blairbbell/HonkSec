#!/usr/bin/env python3
"""
===============================================================================
File: failover_windows.py
Purpose:
  Classify a narrow set of security events as known noise when they are caused
  by a recorded failover to a standby host or by the following failback.

  Moving monitoring between hosts can make decoys appear missing or recreated,
  report different baselines, and leave paused sensor feeds temporarily stale.
  This module recognizes only those patterns, and only inside recorded windows.

Safety:
  * Authentication events, accessed or modified decoys, and anything outside a
    recorded window always remain visible.
  * Unknown event types always remain visible.
  * No host is treated as a primary or standby host unless the caller configures
    it explicitly.
  * Classification is read-only. Callers decide whether to store the result.

Standard library only. The module has no default filesystem or network settings.
===============================================================================
"""
from __future__ import annotations

import argparse
import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Sequence

MINUTE_MS = 60_000
NOISE_PREFIX = "failover-window-maintenance"
AUTH_TERMS = ("auth", "login", "logon", "brute", "credential", "password", "ssh")

# Event types that can legitimately differ between a primary and a standby host.
DR_BASELINE_EVENTS = {
    "goosesupply": {"supply_image_drift", "supply_container_added"},
    "goosesentinel": {"goosesentinel_persistence_tamper", "goosesentinel_new_privileged_container"},
    "gooseeye": {"gooseeye_recon_rdns_sweep"},
}
# Sensors allowed to contribute evidence to a failover-only correlation verdict.
HOST_MOVE_TOOLS = {"goosesupply", "goosesentinel", "gooseedge", "gooseeye",
                   "goosetrap", "gooseeggs", "flockwatch"}


@dataclass(frozen=True)
class FailoverWindow:
    """A recorded failover. Times are epoch milliseconds; end=None means still active."""
    start: int
    end: int | None = None

    def __post_init__(self) -> None:
        """Reject windows that end before they start."""
        if self.end is not None and self.end < self.start:
            raise ValueError("failover window ends before it starts")


@dataclass(frozen=True)
class Policy:
    """Operator-supplied host identifiers and timing margins."""
    primary_host: str = ""
    standby_hosts: frozenset[str] = frozenset()
    lead_in_minutes: int = 10
    settle_minutes: int = 120


def find_window(ts: int, windows: Iterable[FailoverWindow], policy: Policy,
                now: int) -> FailoverWindow | None:
    """Return the first recorded window, including its margins, that contains ts."""
    if ts <= 0:
        return None
    for w in windows:
        lower = w.start - policy.lead_in_minutes * MINUTE_MS
        upper = now if w.end is None else w.end + policy.settle_minutes * MINUTE_MS
        if lower <= ts <= upper:
            return w
    return None


def _details(event: Mapping[str, Any]) -> dict[str, Any] | None:
    """Read optional event details; return None when they are present but unreadable."""
    raw = event.get("raw_json")
    if not raw:
        return {}
    try:
        value = json.loads(raw) if isinstance(raw, str) else raw
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def classify(event: Mapping[str, Any], windows: Sequence[FailoverWindow], policy: Policy,
             now: int) -> str:
    """
    Return a human-readable noise reason, or an empty string to keep the event visible.

    event fields: ts_ms, source_tool, event_code, message, and optionally kind,
    title, src_ip (the identifier of the observed host) and raw_json.
    """
    tool = str(event.get("source_tool") or "").strip().lower()
    code = str(event.get("event_code") or "").strip().lower()
    kind = str(event.get("kind") or "").strip().lower()
    message = str(event.get("message") or "")
    low = message.lower()
    host = str(event.get("src_ip") or "").strip()

    # Authentication findings are never suppressed as failover maintenance.
    if any(term in code or term in kind for term in AUTH_TERMS):
        return ""
    try:
        ts = int(event.get("ts_ms") or 0)
    except (TypeError, ValueError):
        return ""
    window = find_window(ts, windows, policy, now)
    if window is None:
        return ""
    details = _details(event)
    if details is None:
        return ""

    is_primary = bool(policy.primary_host) and host == policy.primary_host
    is_standby = bool(host) and host in policy.standby_hosts
    after_failback = window.end is not None and window.end <= ts

    # A decoy that disappeared or reappeared because monitoring changed hosts.
    if tool == "goosetrap" and code == "canary_tripwire_triggered":
        if not (is_primary or is_standby) or details.get("canary_accessed"):
            return ""
        _, sep, tail = low.partition(" tripped: ")
        reasons = [p.strip() for p in tail.split(";") if p.strip()]
        allowed = {"decoy file missing/deleted", "decoy file recreated after deletion"}
        if sep and reasons and all(r in allowed for r in reasons):
            return f"{NOISE_PREFIX}: decoy moved with monitoring"
        return ""

    # Known baseline differences on a configured standby host.
    if is_standby:
        known = code in DR_BASELINE_EVENTS.get(tool, set())
        if tool == "gooseedge":
            known = code.startswith("gooseedge:listener:")
        if known and "unexpected" not in low:
            return f"{NOISE_PREFIX}: standby host baseline differs"
        if tool not in ("goosechain",):
            return ""

    # Rediscovery of the primary host shortly after monitoring returned to it.
    if is_primary and after_failback:
        if tool == "gooseedge" and "(previous=none)" in low:
            return f"{NOISE_PREFIX}: primary host rediscovered after failback"
        if tool == "goosesupply" and code == "supply_container_added":
            return f"{NOISE_PREFIX}: primary host rediscovered after failback"

    # Feeds paused during the switch catch up for a while afterwards.
    if tool == "flockwatch" and "classified as feed_stale" in low:
        return f"{NOISE_PREFIX}: sensor feed paused during failover"

    # A delayed backup report is explained only by the time of the original
    # connection failure. Other backup failures and ransomware signs remain visible.
    if tool == "henhouse" and code.startswith("backup_integrity"):
        return _backup_reason(event, windows, policy, now)

    if tool == "goosechain" and is_standby:
        return _chain_reason(message)
    return ""


def _backup_reason(event: Mapping[str, Any], windows: Sequence[FailoverWindow],
                   policy: Policy, now: int) -> str:
    """Classify a backup event when its structured failure time is inside a window."""
    details = _details(event) or {}
    low = str(event.get("message") or "").lower()
    if re.search(r"\b(churn|ransom_ext)=[1-9]", low) or "ransomware detected" in low:
        return ""
    failed_at = details.get("failed_at_ms")
    if details.get("failure") == "target_unreachable" and isinstance(failed_at, int):
        if find_window(failed_at, windows, policy, now) is not None:
            return f"{NOISE_PREFIX}: backup target unreachable during failover"
    return ""


def _chain_reason(message: str) -> str:
    """Classify a standby-host correlation only if every listed evidence item is a host move."""
    match = re.search(r"Tactic sources:(.*?)(?:\| Count by tool:|$)", message)
    if not match:
        return ""
    parts = [p.strip() for p in match.group(1).split(";") if p.strip()]
    if not parts:
        return ""
    for part in parts:
        item = re.match(r"[A-Za-z0-9/]+:\s*\d{2}:\d{2}\s+(\S+)\((\w+)\)", part)
        if not item:
            return ""
        name, tool = item.group(1).lower(), item.group(2).lower()
        if tool not in HOST_MOVE_TOOLS:
            return ""
        if any(term in name for term in AUTH_TERMS):
            return ""
    return f"{NOISE_PREFIX}: correlation based only on standby host changes"


def main(argv: Sequence[str] | None = None) -> int:
    """Read a JSON document from standard input and print a read-only classification."""
    import sys
    parser = argparse.ArgumentParser(description="Classify failover events from JSON on stdin (read-only).")
    parser.parse_args(argv)
    doc = json.load(sys.stdin)
    policy = Policy(
        primary_host=str(doc.get("primary_host") or ""),
        standby_hosts=frozenset(str(h) for h in doc.get("standby_hosts") or []),
    )
    windows = [FailoverWindow(int(w["start"]), None if w.get("end") is None else int(w["end"]))
               for w in doc.get("windows") or []]
    now = int(doc["now"])
    for event in doc.get("events") or []:
        reason = classify(event, windows, policy, now)
        print(json.dumps({"id": event.get("id"), "known_noise": bool(reason), "noise_reason": reason}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
