#!/usr/bin/env python3
"""
================================================================================
File: goosewatch/web/goosewatch_explain.py
Project: GooseWatch (part of HonkSec)
Purpose:
  Explains stored verdicts, scores groups of related events, and says how each
  plugin is doing, by running the verified `honeypot-audit` scorer in batched TSV
  mode.

  - explain_events():  why each event got its verdict, and what to check.
  - rollup_groups():   one priority and one pattern for each group of events.
  - trend_counts():    whether each kind of activity is new, rising, steady or falling.
  - plugin_states():   whether each plugin is online, degraded, failing or stale.
  - engine_status():   whether the verified scorer or the fallback is in use.

How it works:
  - One scorer process per call, however many rows there are. No rows, no process.
  - If the scorer is missing, too old, slow, or answers with anything unexpected,
    the whole batch is answered by the Python functions below. They follow the
    AnTT specifications in rattle/core/specs/Lib.antt line by line, and
    tests/test_goosewatch_explain.py checks that both give the same answers.
  - Every batch says which engine answered. Only "rattle" results are verified.

Explain mode is for GooseWatch's own events (source_tool = 'unifi'). Plugins keep
bits with other meanings in the same flags_mask column.

Configuration (environment):
  GOOSEWATCH_RATTLE_BIN   Path or command name of the local honeypot-audit
                          scorer (default /usr/local/bin/honeypot-audit). Set it
                          to nothing to always use the Python fallback.

Standard library only. No network access and no file writes.
================================================================================
"""

from __future__ import annotations

import os
import shutil
import subprocess
from typing import Any, Callable, Iterable, Mapping, NamedTuple, Optional

DEFAULT_BINARY = "/usr/local/bin/honeypot-audit"
SCORER_TIMEOUT_S = 10

ENGINE_RATTLE = "rattle"
ENGINE_PYTHON = "python"

U16_MAX = 2**16 - 1
U32_MAX = 2**32 - 1

# -----------------------------------------------------------------------------
# Code names. The numbers are fixed by rattle/core/src/lib.rt.
# -----------------------------------------------------------------------------
SERVICES = {
    0: "other",
    1: "remote_admin",
    2: "file_sharing",
    3: "database",
    4: "web",
    5: "dns",
    6: "iot_messaging",
    7: "container_api",
    8: "no_port",
}
REASONS = {
    0: "routine_activity",
    1: "known_noise",
    2: "honeypot_touch",
    3: "ips_high_severity",
    4: "ips_alert",
    5: "port_sweep",
    6: "cross_vlan_lateral",
    7: "cross_vlan",
    8: "sensitive_port",
    9: "wan_inbound",
    10: "unknown_device",
    11: "repeated_activity",
    12: "many_ports",
    13: "unexplained_verdict",
}
ACTIONS = {
    0: "no_action",
    1: "ignore_known_noise",
    2: "verify_device_owner",
    3: "check_vlan_firewall",
    4: "investigate_lateral_probe",
    5: "urgent_containment",
    6: "check_wan_exposure",
    7: "review_ips_alert",
}
PRIORITIES = {0: "INFO", 1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}
PATTERNS = {
    0: "single_hit",
    1: "repeated_probe",
    2: "port_sweep",
    3: "cross_vlan_lateral",
    4: "wan_scanner_burst",
    5: "host_sweep",
}
TRENDS = {0: "quiet", 1: "new", 2: "rising", 3: "falling", 4: "steady"}
FRESHNESS = {0: "never", 1: "fresh", 2: "late", 3: "future"}
RUN_RESULTS = {"none": 0, "ok": 1, "degraded": 2, "error": 3, "unreadable": 4}
HEALTH = {0: "UNKNOWN", 1: "ONLINE", 2: "DEGRADED", 3: "ERROR", 4: "STALE"}
CLOCK_SLACK_MS = 60_000  # a time may be this far in the future, because clocks differ

# Event kinds, with the same spellings that honeypot-audit accepts.
KINDS = {
    "0": 0, "unknown": 0,
    "1": 1, "honeypot": 1,
    "2": 2, "ips": 2, "threat": 2,
    "3": 3, "firewall": 3, "fw": 3,
    "4": 4, "flow": 4, "traffic_flow": 4,
}  # fmt: skip


class Batch(NamedTuple):
    """Answers for one batch, in the order of the input."""

    results: list[Optional[dict[str, Any]]]  # None stands for an invalid row
    engine: str  # ENGINE_RATTLE or ENGINE_PYTHON
    detail: str  # why the fallback answered, or ""


class ScorerUnavailable(Exception):
    """The verified scorer could not answer; the message says why."""


# -----------------------------------------------------------------------------
# Input rows
# -----------------------------------------------------------------------------
def _number(value: Any, limit: int, cap: bool = False) -> int:
    """Read a whole number in 0..limit. An empty value is 0. Raises ValueError."""
    if value is None or value == "":
        return 0
    number = int(value)
    if isinstance(value, float) and number != value:
        raise ValueError("not a whole number")
    if number < 0 or (number > limit and not cap):
        raise ValueError("out of range")
    return min(number, limit)


def _risk(value: Any) -> int:
    """Read a risk level, which has to be present."""
    if value is None or value == "":
        raise ValueError("no risk level")
    return _number(value, 4)


def _explain_row(event: Mapping[str, Any]) -> tuple[int, ...]:
    """Turn an event into the numbers of an --explain row, without its id."""
    return (
        KINDS[str(event["kind"]).strip().lower()],
        _number(event.get("src_vlan"), U16_MAX),
        _number(event.get("dst_vlan"), U16_MAX),
        _number(event.get("dst_port"), U16_MAX),
        _number(event.get("flags_mask"), 255),
        _risk(event.get("risk_code")),
        _number(event.get("repeat_count_24h"), U32_MAX, cap=True),
        _number(event.get("distinct_ports_24h"), U32_MAX, cap=True),
    )


def _rollup_row(group: Mapping[str, Any]) -> tuple[int, ...]:
    """Turn a group into the numbers of a --rollup row, without its id."""
    return (
        _number(group.get("hit_count"), U32_MAX, cap=True),
        _number(group.get("distinct_ports"), U32_MAX, cap=True),
        _number(group.get("distinct_targets"), U32_MAX, cap=True),
        _risk(group.get("max_risk_code")),
        _number(group.get("any_cross_vlan"), 1, cap=True),
        _number(group.get("any_lateral_port"), 1, cap=True),
        _number(group.get("any_unknown_device"), 1, cap=True),
        _number(group.get("span_minutes"), U32_MAX, cap=True),
        _number(group.get("any_wan_inbound"), 1, cap=True),
    )


def _trend_row(counts: Mapping[str, Any]) -> tuple[int, ...]:
    """Turn activity counts into the numbers of a --trend row, without its id."""
    return tuple(_number(counts.get(name), U32_MAX, cap=True) for name in ("recent", "previous", "older"))


def _health_row(plugin: Mapping[str, Any]) -> tuple[int, ...]:
    """Turn a plugin's reports into the numbers of a --health row, without its id."""
    beat, run = plugin.get("heartbeat_age_ms"), plugin.get("run_age_ms")
    return (
        int(beat is not None),
        _number(max(0, beat or 0), U32_MAX, cap=True),
        _number(max(0, -(beat or 0)), U32_MAX, cap=True),
        RUN_RESULTS[plugin.get("run") or "none"],
        _number(max(0, run or 0), U32_MAX, cap=True),
        _number(max(0, -(run or 0)), U32_MAX, cap=True),
        _number(plugin["allowed_age_ms"], U32_MAX, cap=True),
    )


# -----------------------------------------------------------------------------
# Python fallback: rattle/core/specs/Lib.antt in Python
# -----------------------------------------------------------------------------
_LATERAL_PORTS = frozenset({21, 22, 23, 135, 139, 445, 1433, 2375, 3306, 3389, 5432, 5900, 6379, 8080, 8443})
_SERVICE_PORTS = {
    1: (22, 23, 135, 3389, 5900, 5985, 5986),
    2: (21, 137, 138, 139, 445, 873, 2049),
    3: (1433, 1521, 3306, 5432, 6379, 9200, 27017),
    4: (80, 443, 8000, 8080, 8443, 8888),
    5: (53, 853, 5353),
    6: (1883, 5683, 8883),
    7: (2375, 2376, 6443, 10250),
    8: (0,),
}
_PORT_SERVICE = {port: code for code, ports in _SERVICE_PORTS.items() for port in ports}


def _risk_level(kind: int, mask: int) -> int:
    """The risk that a kind and flags mask stand for (specs.mask_risk)."""
    cross, lateral = bool(mask & 2), bool(mask & 4)
    unknown, sweep, severe, noise = bool(mask & 16), bool(mask & 32), bool(mask & 64), bool(mask & 128)
    if kind == 1:
        if noise and not unknown:
            return 1
        return 4 if unknown or cross or sweep else 3
    if noise:
        return 0
    if kind == 2:
        if severe and (cross or lateral or sweep):
            return 4
        return 3 if severe or sweep else 2
    if kind in (3, 4):
        if (cross and lateral) or sweep:
            return 3
        return 2 if cross or lateral else 1
    return 2 if sweep or (cross and lateral) else 0


def _consistent(kind: int, src_vlan: int, dst_vlan: int, port: int, mask: int, risk: int) -> bool:
    """True if risk, kind, VLANs and port all agree with the flags (specs.consistent)."""
    crossed = src_vlan != 0 and dst_vlan != 0 and src_vlan != dst_vlan
    return (
        _risk_level(kind, mask) == risk
        and bool(mask & 1) == (kind == 1)
        and bool(mask & 2) == crossed
        and bool(mask & 4) == (port in _LATERAL_PORTS)
    )


def _leading_reason(kind: int, mask: int) -> int:
    """The factor that best accounts for the risk (specs.leading)."""
    cross, lateral, unknown = bool(mask & 2), bool(mask & 4), bool(mask & 16)
    if mask & 128 and not (kind == 1 and unknown):
        return 1
    if kind == 1:
        return 2
    if kind == 2 and mask & 64:
        return 3
    if mask & 32:
        return 5
    if kind == 2:
        return 4
    if cross and lateral:
        return 6
    if cross:
        return 7
    if lateral:
        return 8
    if mask & 8:
        return 9
    return 10 if unknown else 0


def _contributing(primary: int, kind: int, mask: int, repeats: int, ports: int) -> int:
    """Mask of the other reasons that apply (specs.contributing)."""
    cross, lateral, severe = bool(mask & 2), bool(mask & 4), bool(mask & 64)
    applies = {
        1: bool(mask & 128),
        2: kind == 1,
        3: kind == 2 and severe,
        4: kind == 2 and not severe,
        5: bool(mask & 32),
        6: cross and lateral,
        7: cross and not lateral,
        8: lateral and not cross,
        9: bool(mask & 8),
        10: bool(mask & 16),
        11: repeats >= 10,
        12: ports >= 5,
    }
    return sum(1 << (code - 1) for code, holds in applies.items() if holds and code != primary)


def _action(kind: int, mask: int, risk: int) -> int:
    """What to check first (specs.action)."""
    if risk >= 4:
        return 5
    if risk <= 1:
        return 1 if mask & 128 else 0
    if mask & 8:
        return 6
    if risk == 3 and mask & (32 | 2 | 4):
        return 4
    if mask & 2:
        return 3
    return 7 if kind == 2 else 2


def _explain_python(row: tuple[int, ...]) -> tuple[int, ...]:
    """Answer one --explain row: service, primary, contributing, action, consistent."""
    kind, src_vlan, dst_vlan, port, mask, risk, repeats, ports = row
    consistent = _consistent(kind, src_vlan, dst_vlan, port, mask, risk)
    primary = _leading_reason(kind, mask) if consistent else 13
    return (
        _PORT_SERVICE.get(port, 0),
        primary,
        _contributing(primary, kind, mask, repeats, ports),
        _action(kind, mask, risk),
        int(consistent),
    )


def _rollup_python(row: tuple[int, ...]) -> tuple[int, ...]:
    """Answer one --rollup row: priority, pattern, needs_attention."""
    hits, ports, targets, max_risk, cross, lateral, unknown, span, wan = row
    # specs.priority
    spreading = not wan and ((cross and lateral) or ports >= 5 or targets >= 5)
    priority = max_risk
    if spreading and (max_risk == 2 or (max_risk == 3 and unknown)):
        priority = max_risk + 1
    # specs.pattern
    if cross and lateral:
        pattern = 3
    elif hits <= 1:
        pattern = 0
    elif wan and (ports >= 5 or targets >= 5 or (hits >= 20 and span <= 60)):
        pattern = 4
    elif ports >= 5:
        pattern = 2
    elif targets >= 5:
        pattern = 5
    else:
        pattern = 1
    return priority, pattern, int(priority >= 3)


def _trend_python(row: tuple[int, ...]) -> tuple[int, ...]:
    """Answer one --trend row (specs.trend)."""
    recent, previous, older = row
    if recent == 0 and previous == 0:
        return (0,)
    if previous == 0 and older == 0:
        return (1,)
    if recent >= 4 and recent // 2 >= previous:
        return (2,)
    if previous >= 4 and previous // 2 >= recent:
        return (3,)
    return (4,)


def _freshness(seen: bool, age: int, ahead: int, limit: int) -> int:
    """How recent a report is (specs.freshness)."""
    if not seen:
        return 0
    if ahead > CLOCK_SLACK_MS:
        return 3
    return 1 if age <= limit else 2


def _health_python(row: tuple[int, ...]) -> tuple[int, ...]:
    """Answer one --health row: heartbeat freshness, run freshness, health."""
    seen, age, ahead, run, run_age, run_ahead, limit = row
    beat = _freshness(bool(seen), age, ahead, limit)
    run_seen = _freshness(run in (1, 2, 3), run_age, run_ahead, limit)
    # specs.health
    if run_seen == 1 and run in (2, 3):
        health = run
    elif beat == 3:
        health = 0
    elif run_seen == 1 and run == 1:
        health = 2 if beat == 2 else 1
    elif beat == 1:
        health = 0 if run == 4 else 1
    else:
        health = 4 if 2 in (beat, run_seen) else 0
    return beat, run_seen, health


# -----------------------------------------------------------------------------
# Verified scorer
# -----------------------------------------------------------------------------
def _reason_codes(mask: int) -> list[int]:
    """Reason codes in a contributing mask; reason n is bit n - 1."""
    return [code for code in range(1, 13) if mask & (1 << (code - 1))]


def _reasons_csv(mask: int) -> str:
    """The contributing_reasons column for a mask."""
    return ",".join(REASONS[code] for code in _reason_codes(mask)) or "none"


def _read_explain(cols: list[str]) -> tuple[int, ...]:
    """Read an --explain output row after its id. Raises on anything unexpected."""
    service, primary, mask, action, consistent = (int(cols[i]) for i in (0, 2, 4, 6, 8))
    names = [SERVICES[service], REASONS[primary], _reasons_csv(mask), ACTIONS[action]]
    if len(cols) != 9 or cols[1:8:2] != names or not 0 <= mask <= 4095 or consistent not in (0, 1):
        raise ValueError("unexpected row")
    return service, primary, mask, action, consistent


def _read_rollup(cols: list[str]) -> tuple[int, ...]:
    """Read a --rollup output row after its id. Raises on anything unexpected."""
    priority, pattern, attention = (int(cols[i]) for i in (0, 2, 4))
    if len(cols) != 5 or cols[1:4:2] != [PRIORITIES[priority], PATTERNS[pattern]] or attention not in (0, 1):
        raise ValueError("unexpected row")
    return priority, pattern, attention


def _read_trend(cols: list[str]) -> tuple[int, ...]:
    """Read a --trend output row after its id. Raises on anything unexpected."""
    trend = int(cols[0])
    if cols[1:] != [TRENDS[trend]]:
        raise ValueError("unexpected row")
    return (trend,)


def _read_health(cols: list[str]) -> tuple[int, ...]:
    """Read a --health output row after its id. Raises on anything unexpected."""
    beat, run_seen, health = (int(cols[i]) for i in (0, 2, 4))
    if len(cols) != 6 or cols[1::2] != [FRESHNESS[beat], FRESHNESS[run_seen], HEALTH[health]]:
        raise ValueError("unexpected row")
    return beat, run_seen, health


def _find_binary(binary: Optional[str]) -> str:
    """Resolve the scorer's path, or raise ScorerUnavailable."""
    wanted = os.environ.get("GOOSEWATCH_RATTLE_BIN", DEFAULT_BINARY) if binary is None else binary
    if not wanted.strip():
        raise ScorerUnavailable("no scorer is configured")
    found = shutil.which(wanted.strip())
    if not found:
        raise ScorerUnavailable("the scorer was not found or cannot be run")
    return found


def _run_scorer(
    path: str,
    mode: str,
    rows: list[tuple[int, ...]],
    read: Callable[[list[str]], tuple[int, ...]],
) -> list[tuple[int, ...]]:
    """Send every row to one scorer process. Rows are numbered, so ids stay here."""
    text = "".join("\t".join(map(str, (i, *row))) + "\n" for i, row in enumerate(rows))
    try:
        # No shell, and only numbers on stdin.
        proc = subprocess.run(
            [path, mode], input=text, capture_output=True, text=True, timeout=SCORER_TIMEOUT_S, check=False
        )
    except subprocess.TimeoutExpired:
        raise ScorerUnavailable(f"the scorer took longer than {SCORER_TIMEOUT_S} s") from None
    except (OSError, UnicodeError):
        raise ScorerUnavailable("the scorer could not be run") from None
    if proc.returncode != 0:
        raise ScorerUnavailable(f"the scorer does not support {mode} or failed (exit code {proc.returncode})")
    lines = [line.split("\t") for line in proc.stdout.splitlines()]
    try:
        if [cols[0] for cols in lines] != [str(i) for i in range(len(rows))]:
            raise ValueError("rows are missing")
        return [read(cols[1:]) for cols in lines]
    except (ValueError, KeyError, IndexError):
        raise ScorerUnavailable("the scorer gave an unexpected answer") from None


def _answer(
    items: Iterable[Mapping[str, Any]],
    binary: Optional[str],
    mode: str,
    to_row: Callable[[Mapping[str, Any]], tuple[int, ...]],
    read: Callable[[list[str]], tuple[int, ...]],
    fallback: Callable[[tuple[int, ...]], tuple[int, ...]],
    describe: Callable[[Mapping[str, Any], tuple[int, ...]], dict[str, Any]],
) -> Batch:
    """Answer a batch with one scorer process, or with the fallback if that fails."""
    items = list(items)
    rows: list[tuple[int, ...]] = []
    kept: list[int] = []
    for index, item in enumerate(items):
        try:
            rows.append(to_row(item))
            kept.append(index)
        except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
            continue  # an invalid row stays None
    detail = ""
    try:
        path = _find_binary(binary)
        answers = _run_scorer(path, mode, rows, read) if rows else []
        engine = ENGINE_RATTLE
    except ScorerUnavailable as exc:
        answers = [fallback(row) for row in rows]
        engine, detail = ENGINE_PYTHON, str(exc)
    results: list[Optional[dict[str, Any]]] = [None] * len(items)
    for index, answer in zip(kept, answers):
        results[index] = describe(items[index], answer)
    return Batch(results, engine, detail)


def _describe_explain(event: Mapping[str, Any], answer: tuple[int, ...]) -> dict[str, Any]:
    """Name the codes of an explained event."""
    service, primary, mask, action, consistent = answer
    codes = _reason_codes(mask)
    return {
        "event_id": event.get("event_id"),
        "service_code": service,
        "service_category": SERVICES[service],
        "primary_reason_code": primary,
        "primary_reason": REASONS[primary],
        "contributing_mask": mask,
        "contributing_reason_codes": codes,
        "contributing_reasons": [REASONS[code] for code in codes],
        "action_code": action,
        "suggested_action": ACTIONS[action],
        "verdict_consistent": consistent,
    }


def _describe_rollup(group: Mapping[str, Any], answer: tuple[int, ...]) -> dict[str, Any]:
    """Name the codes of a scored group."""
    priority, pattern, attention = answer
    return {
        "group_id": group.get("group_id"),
        "incident_priority": priority,
        "priority_label": PRIORITIES[priority],
        "pattern_code": pattern,
        "pattern": PATTERNS[pattern],
        "needs_attention": attention,
    }


def _describe_trend(counts: Mapping[str, Any], answer: tuple[int, ...]) -> dict[str, Any]:
    """Name the code of a trend."""
    return {"id": counts.get("id"), "trend_code": answer[0], "trend": TRENDS[answer[0]]}


def _describe_health(plugin: Mapping[str, Any], answer: tuple[int, ...]) -> dict[str, Any]:
    """Name the codes of a plugin's health."""
    beat, run_seen, health = answer
    return {
        "plugin_id": plugin.get("plugin_id"),
        "heartbeat": FRESHNESS[beat],
        "run": FRESHNESS[run_seen],
        "health_code": health,
        "health": HEALTH[health],
    }


# -----------------------------------------------------------------------------
# Public functions
# -----------------------------------------------------------------------------
def explain_events(events: Iterable[Mapping[str, Any]], *, binary: Optional[str] = None) -> Batch:
    """
    Explain stored verdicts in one batch.

    Each event is a mapping with event_id, kind, src_vlan, dst_vlan, dst_port,
    flags_mask, risk_code, repeat_count_24h and distinct_ports_24h. Pass only
    events with source_tool = 'unifi'. Missing numbers count as 0, except for
    risk_code, which is needed. `binary` overrides GOOSEWATCH_RATTLE_BIN.
    """
    return _answer(events, binary, "--explain", _explain_row, _read_explain, _explain_python, _describe_explain)


def rollup_groups(groups: Iterable[Mapping[str, Any]], *, binary: Optional[str] = None) -> Batch:
    """
    Score groups of related events in one batch.

    Each group is a mapping with group_id, hit_count, distinct_ports,
    distinct_targets, max_risk_code, any_cross_vlan, any_lateral_port,
    any_unknown_device, span_minutes and any_wan_inbound. Missing numbers count
    as 0, except for max_risk_code, which is needed. A count works for the any_
    columns too: anything above 0 is true.
    """
    return _answer(groups, binary, "--rollup", _rollup_row, _read_rollup, _rollup_python, _describe_rollup)


def trend_counts(items: Iterable[Mapping[str, Any]], *, binary: Optional[str] = None) -> Batch:
    """
    Name the direction of several kinds of activity in one batch.

    Each item is a mapping with id, recent (events in the last 24 hours), previous
    (the 24 hours before) and older (everything earlier). "quiet" means neither of
    the two days had any. A scorer that predates --trend leads to the fallback, and
    engine_status() does not check for it.
    """
    return _answer(items, binary, "--trend", _trend_row, _read_trend, _trend_python, _describe_trend)


def plugin_states(plugins: Iterable[Mapping[str, Any]], *, binary: Optional[str] = None) -> Batch:
    """
    Say how plugins are doing, in one batch.

    Each plugin is a mapping with plugin_id, heartbeat_age_ms (None if there never was
    one), run (a key of RUN_RESULTS), run_age_ms and allowed_age_ms. An age below 0 is a
    time in the future.
    """
    return _answer(plugins, binary, "--health", _health_row, _read_health, _health_python, _describe_health)


# Sample rows for engine_status(): an ordinary critical event and a sweep.
_SAMPLE_EVENT = {"kind": "honeypot", "src_vlan": 2, "dst_vlan": 3, "dst_port": 22, "flags_mask": 23, "risk_code": 4}
_SAMPLE_GROUP = {"hit_count": 9, "distinct_ports": 6, "distinct_targets": 1, "max_risk_code": 2, "span_minutes": 5}
_checked: set[tuple[str, int, int]] = set()  # scorers that passed, by path, time and size


def engine_status(*, binary: Optional[str] = None) -> dict[str, Any]:
    """
    Report which engine answers: {"engine", "verified", "binary", "detail"}.

    Runs the scorer on sample rows of both modes, so a scorer without them is
    reported as the Python fallback. A scorer that passed is not run again until
    its file changes.
    """
    path = ""
    try:
        path = _find_binary(binary)
        info = os.stat(path)
        key = (path, info.st_mtime_ns, info.st_size)
        if key not in _checked:
            event, group = _explain_row(_SAMPLE_EVENT), _rollup_row(_SAMPLE_GROUP)
            if (
                _run_scorer(path, "--explain", [event], _read_explain) != [_explain_python(event)]
                or _run_scorer(path, "--rollup", [group], _read_rollup) != [_rollup_python(group)]
            ):
                raise ScorerUnavailable("the scorer gave an unexpected answer")
            _checked.add(key)
    except (ScorerUnavailable, OSError) as exc:
        detail = str(exc) if isinstance(exc, ScorerUnavailable) else "the scorer could not be read"
        return {"engine": ENGINE_PYTHON, "verified": False, "binary": path, "detail": detail}
    return {"engine": ENGINE_RATTLE, "verified": True, "binary": path, "detail": ""}
