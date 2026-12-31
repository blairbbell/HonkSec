#!/usr/bin/env python3
"""
===============================================================================
File: reference.py
Project: HonkSec / GooseFence - test-only Python copy of the decision table
Purpose:
  States what the verified core should answer, so that tests can run without the
  Rattle toolchain and the compiled binary can be compared with it row by row.
  TEST ONLY: the sensor has no fallback scorer, and without the binary it
  reports "couldn't check".

  Run as a program it behaves like goosefence-audit (rows on stdin, JSON on
  stdout), which lets the sensor tests exercise the real subprocess path.
===============================================================================
"""
from __future__ import annotations

import json
import sys

FLAGS = ("addresses_known", "endpoints_mapped", "same_vlan", "service_known", "deny_match", "allow_match",
         "default_deny", "mirror_allow_match", "mirror_deny_match", "restricted_source", "sensitive_port",
         "unprivileged_port", "learning", "baseline_frozen", "in_baseline")
NAMES = ("OUT_OF_SCOPE", "SAME_VLAN", "ALLOWED", "LIKELY_REPLY", "ALLOWED_NEW", "BLOCKED_BY_DEFAULT",
         "DENY_VIOLATION", "COULD_NOT_CHECK")
OUT, SAME, ALLOWED, REPLY, NEW, BLOCKED, DENY, UNKNOWN = range(8)


def decide(**f: int) -> dict:
    """The expected answer for one combination of flags."""
    new = bool(f["baseline_frozen"] and not f["learning"] and not f["in_baseline"])
    reply = f["mirror_allow_match"] and f["unprivileged_port"] and not (f["mirror_deny_match"] or f["sensitive_port"])
    between_vlans = f["addresses_known"] and f["endpoints_mapped"] and not f["same_vlan"]
    if not f["addresses_known"]:
        verdict = UNKNOWN
    elif not between_vlans:
        verdict = SAME if f["endpoints_mapped"] else OUT
    elif f["deny_match"]:
        verdict = DENY
    elif not f["service_known"]:
        verdict = UNKNOWN
    elif f["allow_match"] or not f["default_deny"]:
        verdict = NEW if new else ALLOWED
    else:
        verdict = REPLY if reply else BLOCKED
    severity = {NEW: 1, UNKNOWN: 1,
                BLOCKED: 2 + (f["restricted_source"] | f["sensitive_port"]),
                DENY: 3 + (f["restricted_source"] & f["sensitive_port"])}.get(verdict, 0)
    return {"verdict": verdict, "verdict_name": NAMES[verdict], "severity": severity, "alert": verdict >= NEW,
            "deviates": new and verdict in (NEW, BLOCKED, DENY),
            "learn": bool(f["learning"]) and verdict in (ALLOWED, NEW, BLOCKED)}


def main() -> int:
    """Answer rows like the compiled scorer, including its refusal of bad rows."""
    for number, line in enumerate(sys.stdin, 1):
        key, *flags = line.rstrip("\n").split("\t")
        if not key or len(flags) != len(FLAGS) or set(flags) - {"0", "1"}:
            print(f"reference: line {number}: bad row", file=sys.stderr)
            return 2
        print(json.dumps({"key": key, **decide(**dict(zip(FLAGS, map(int, flags))))}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
