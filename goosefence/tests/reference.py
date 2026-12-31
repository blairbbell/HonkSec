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
PLAN = ("endpoints_mapped", "same_vlan", "deny_match", "allow_match", "default_deny", "policy_enabled",
        "command_enabled", "dry_run", "honeypot", "target_listed", "source_matches", "limits_remaining", "written")
RESULT = ("endpoints_mapped", "same_vlan", "deny_match", "allow_match", "default_deny", "restricted_source",
          "sensitive_port", "outcome", "probe_health", "target_health")
KNOWN = ("exact_connection", "in_time", "without_data")
EXPECTED = ("NONE", "REACHABLE", "BLOCKED")
DECISIONS = ("NOT_ENABLED", "SEND", "WOULD_SEND", "HONEYPOT", "NOT_LISTED", "WRONG_SOURCE", "NO_EXPECTATION",
             "CONTRADICTION", "LIMIT_REACHED")
OUTCOMES = ("NOT_ATTEMPTED", "CONNECTED", "TIMED_OUT", "REFUSED", "UNREACHABLE", "ERROR")
PROBE_VERDICTS = ("COULD_NOT_TEST", "HOLDS", "VIOLATION", "PATH_UNAVAILABLE")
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


def expect(f: dict) -> int:
    """The expected result of a test connection: 0 none, 1 reachable, 2 blocked."""
    if not f["endpoints_mapped"] or f["same_vlan"]:
        return 0
    return 1 if not f["deny_match"] and (f["allow_match"] or not f["default_deny"]) else 2


def plan(**f: int) -> dict:
    """The expected answer of --plan for one combination."""
    expected = expect(f)
    reasons = [  # (applies, decision), first one wins
        (not f["dry_run"] and not (f["policy_enabled"] and f["command_enabled"]), 0),
        (f["honeypot"], 3),
        (not f["target_listed"], 4),
        (not f["source_matches"], 5),
        (expected == 0, 6),
        (f["written"] not in (0, expected), 7),
        (not f["limits_remaining"], 8),
        (f["dry_run"], 2),
        (True, 1),
    ]
    decision = next(code for applies, code in reasons if applies)
    return {"expected": expected, "expected_name": EXPECTED[expected],
            "decision": decision, "decision_name": DECISIONS[decision]}


def result(**f: int) -> dict:
    """The expected answer of --result for one combination."""
    expected, outcome = expect(f), OUTCOMES[f["outcome"]]
    healthy = f["probe_health"] == f["target_health"] == 1
    table = {  # (expected, outcome) -> (verdict if both are up, verdict otherwise)
        (1, "CONNECTED"): (1, 1), (1, "TIMED_OUT"): (3, 0), (1, "REFUSED"): (3, 0), (1, "UNREACHABLE"): (3, 0),
        (2, "CONNECTED"): (2, 2), (2, "TIMED_OUT"): (1, 0),
    }
    verdict = table.get((expected, outcome), (0, 0))[0 if healthy else 1]
    severity = {0: 1, 1: 0, 2: 3 + (f["restricted_source"] & f["sensitive_port"]), 3: 2}[verdict]
    return {"expected": expected, "expected_name": EXPECTED[expected], "verdict": verdict,
            "verdict_name": PROBE_VERDICTS[verdict], "severity": severity,
            "report": (2, 0, 1, 1)[verdict], "report_name": ("SUMMARY", "NONE", "EVENT", "EVENT")[verdict]}


def known(**f: int) -> dict:
    """The expected answer of --known for one combination."""
    return {"known": all(f.values())}


MODES = {  # argument -> (columns, largest value of each, function)
    None: (FLAGS, (1,) * len(FLAGS), decide),
    "--plan": (PLAN, (1,) * 12 + (2,), plan),
    "--result": (RESULT, (1,) * 7 + (5, 3, 3), result),
    "--known": (KNOWN, (1,) * 3, known),
}


def main() -> int:
    """Answer rows like the compiled scorer, including its refusal of bad rows."""
    columns, largest, answer = MODES[sys.argv[1] if len(sys.argv) > 1 else None]
    for number, line in enumerate(sys.stdin, 1):
        key, *values = line.rstrip("\n").split("\t")
        if not key or len(values) != len(columns) \
                or any(v not in map(str, range(high + 1)) for v, high in zip(values, largest)):
            print(f"reference: line {number}: bad row", file=sys.stderr)
            return 2
        print(json.dumps({"key": key, **answer(**dict(zip(columns, map(int, values))))}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
