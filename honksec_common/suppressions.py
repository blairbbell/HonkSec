"""
===============================================================================
File: honksec_common/suppressions.py
Project: HonkSec (homelab security toolkit)
Purpose:
  Tells a plugin whether an event is expected noise, with the same answer in
  every plugin, and always with a reason that can be logged. Reads three places:
    1. The suppression rules made in GooseWatch (events.db, opened read-only).
    2. An optional JSON file with rules and maintenance windows that GooseWatch
       cannot express: address ranges, containers, expiry times, schedules.
    3. The weekly scan window HONKSEC_SCAN_WINDOW, for the vulnerability scanner
       named in SCANNER_IPS or SCANNER_MACS.

  It only answers. It never drops, changes or stores an event. Send a suppressed
  event to GooseWatch anyway, with known_noise = 1 and noise_reason = result.reason:
  it stays searchable, and GooseChain can still link it to other findings.

  When in doubt an event is not suppressed. A rule with a mistake in it (an unknown
  field, a bad address, an unreadable time) is ignored as a whole and listed in
  `warnings`, because guessing could hide too much. A rule or window has to name at
  least one thing to match; "everything during these hours" is not possible.

Configuration (environment variables; each has an argument with the same meaning):
  GOOSEWATCH_DB_PATH         events.db
                             (default: /var/lib/honksec/honeypot-audit/events.db)
  HONKSEC_SUPPRESSIONS_FILE  JSON file with extra rules and windows
                             (default: /var/lib/honksec/suppressions.json)
  HONKSEC_SCAN_WINDOW        Weekly window, such as "Sun 01:00-Sun 05:00"
  SCANNER_IPS, SCANNER_MACS  The scanner's addresses, comma-separated
  HONKSEC_TZ                 Time zone for schedules (default: the system's)

Security: whoever can write the JSON file can hide alerts. Let only the
administrator write it. For a finding that must always be seen, such as a firewall
bypass, call check(event, allow_suppress=False).
===============================================================================
"""

from __future__ import annotations

import datetime
import ipaddress
import json
import re
import sqlite3
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional
from zoneinfo import ZoneInfo

from . import _shared

DEFAULT_RULES_FILE = "/var/lib/honksec/suppressions.json"
NO_MATCH = "no rule or window matched"

_DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
_DAY_MIN = 24 * 60
_WEEK_MIN = 7 * _DAY_MIN
_CLOCK = r"(\d{1,2}):(\d{2})"
_WEEKLY_RE = re.compile(rf"([A-Za-z]{{3}})[a-z]*\s+{_CLOCK}\s*-\s*([A-Za-z]{{3}})[a-z]*\s+{_CLOCK}")
_DAILY_RE = re.compile(rf"{_CLOCK}\s*-\s*{_CLOCK}")
_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")

Matcher = Callable[[Any], bool]


@dataclass(frozen=True)
class SuppressionResult:
    """The answer for one event. It is true in an `if` only when the event is suppressed."""

    suppressed: bool
    rule_id: Optional[str]  # the rule or window that matched, also when it was overruled
    reason: str  # never empty; suits noise_reason when suppressed

    def __bool__(self) -> bool:
        return self.suppressed


# ---------------------------------------------------------------------------
# What an event says about itself
# ---------------------------------------------------------------------------
def _text(event: Mapping[str, Any], *names: str) -> str:
    """Return the first of these fields that is set."""
    return next((str(event[name]).strip() for name in names if event.get(name)), "")


def _port(event: Mapping[str, Any]) -> int:
    """Return the destination port; 0 when there is none."""
    try:
        return int(event.get("dst_port") or 0)
    except (TypeError, ValueError):
        return 0


def _address(event: Mapping[str, Any]) -> Any:
    """Return the source address as an address object; None when there is none."""
    text = _shared.norm_ip(event.get("src_ip"))
    return ipaddress.ip_address(text) if text else None


# How to read each field that a rule in the JSON file can match. Names as in POST /api/ingest.
_EVENT_FIELDS: dict[str, Callable[[Mapping[str, Any]], Any]] = {
    "src_ip": _address,
    "src_mac": lambda event: _shared.norm_mac(event.get("src_mac")),
    "container": lambda event: _text(event, "container", "container_name", "src_device"),
    "dst_port": _port,
    "kind": lambda event: _text(event, "kind").lower(),
    "event_key": lambda event: _text(event, "event_key", "event_code"),
}


# ---------------------------------------------------------------------------
# Reading rules. Everything here raises ValueError for a value it does not understand.
# ---------------------------------------------------------------------------
def _match_ip(value: Any) -> Matcher:
    """Match an address or a range such as 192.0.2.0/28."""
    if not isinstance(value, str):
        raise ValueError(f"{value!r} is not an IP address or range")
    network = ipaddress.ip_network(value.strip())
    return lambda seen: seen is not None and seen in network


def _match_mac(value: Any) -> Matcher:
    """Match a MAC address in any common spelling."""
    mac = _shared.norm_mac(value)
    if not mac:
        raise ValueError(f"{value!r} is not a MAC address")
    return lambda seen: seen == mac


def _match_port(value: Any) -> Matcher:
    """Match a destination port."""
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise ValueError(f"{value!r} is not a port number")
    return lambda seen: seen == value


def _match_word(value: Any) -> Matcher:
    """Match a name exactly."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{value!r} is not a name")
    return lambda seen: seen == value.strip()


_FIELD_MATCHERS: dict[str, Callable[[Any], Matcher]] = {
    "src_ip": _match_ip,
    "src_mac": _match_mac,
    "container": _match_word,
    "dst_port": _match_port,
    "kind": lambda value: _match_word(value.lower() if isinstance(value, str) else value),
    "event_key": _match_word,
}


def parse_time(value: Any, zone: Optional[datetime.tzinfo]) -> float:
    """Read an ISO 8601 time or epoch seconds. A time without an offset is in the configured zone."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if not 0 < value < 1e11:  # larger numbers are milliseconds
            raise ValueError(f"{value} is not a time in epoch seconds")
        return float(value)
    if not isinstance(value, str):
        raise ValueError(f"{value!r} is not a time")
    parsed = datetime.datetime.fromisoformat(re.sub(r"[Zz]$", "+00:00", value.strip()))
    if parsed.tzinfo is None and zone is not None:
        parsed = parsed.replace(tzinfo=zone)
    return parsed.timestamp()


def parse_schedule(text: Any) -> tuple[int, int, int]:
    """
    Read a recurring window as (start minute, end minute, period in minutes).

    "Sun 01:00-Sun 05:00" repeats every week, in the format of HONKSEC_SCAN_WINDOW.
    "23:30-01:00" repeats every day. Both may run past midnight. The end is not included.
    """
    spec = text.strip() if isinstance(text, str) else ""
    weekly, daily = _WEEKLY_RE.fullmatch(spec), _DAILY_RE.fullmatch(spec)
    if weekly:
        day1, hour1, min1, day2, hour2, min2 = weekly.groups()
    elif daily:
        (hour1, min1, hour2, min2), day1, day2 = daily.groups(), "mon", "mon"
    else:
        raise ValueError(f"{text!r} is not a schedule such as 'Sun 01:00-Sun 05:00' or '02:00-03:30'")
    points = []
    for day, hour, minute in ((day1, hour1, min1), (day2, hour2, min2)):
        if day.lower() not in _DAYS or int(hour) > 23 or int(minute) > 59:
            raise ValueError(f"{text!r} has an impossible day or time")
        points.append(_DAYS.index(day.lower()) * _DAY_MIN + int(hour) * 60 + int(minute))
    if points[0] == points[1]:
        raise ValueError(f"{text!r} starts and ends at the same time")
    return points[0], points[1], _WEEK_MIN if weekly else _DAY_MIN


def _as_list(value: Any) -> list[Any]:
    """Accept one value or a list of them."""
    if isinstance(value, list):
        if not value:
            raise ValueError("a list is empty")
        return value
    return [value]


@dataclass(frozen=True)
class _Rule:
    """One rule or maintenance window from the JSON file, or the scan window."""

    rule_id: str
    reason: str
    fields: dict[str, list[Matcher]]  # every field has to match, with any one of its values
    start: Optional[float] = None
    end: Optional[float] = None
    schedules: list[tuple[int, int, int]] = field(default_factory=list)

    def matches(self, seen: Mapping[str, Any], at: float, zone: Optional[datetime.tzinfo]) -> bool:
        """True if the rule was active at that time and every field matches. `seen` holds the event's fields."""
        if self.start is not None and at < self.start:
            return False
        if self.end is not None and at >= self.end:
            return False
        if not all(any(match(seen[name]) for match in matchers) for name, matchers in self.fields.items()):
            return False
        return not self.schedules or self._scheduled(at, zone)

    def _scheduled(self, at: float, zone: Optional[datetime.tzinfo]) -> bool:
        """True if a recurring window is open at that time, by the wall clock."""
        local = datetime.datetime.fromtimestamp(at, tz=zone)
        minute = local.weekday() * _DAY_MIN + local.hour * 60 + local.minute
        for start, end, period in self.schedules:
            now = minute % period
            if (start <= now < end) if start < end else (now >= start or now < end):
                return True
        return False


def _build(raw: Any, kind: str, time_fields: tuple[str, ...], zone: Optional[datetime.tzinfo]) -> _Rule:
    """Build a rule from JSON. Raises ValueError, KeyError or TypeError for any mistake."""
    if not isinstance(raw, dict):
        raise ValueError("not a JSON object")
    unknown = sorted(set(raw) - {"id", "reason"} - set(time_fields) - set(_FIELD_MATCHERS))
    if unknown:
        raise ValueError(f"unknown field {', '.join(unknown)}")
    if not isinstance(raw.get("id"), str) or not _ID_RE.fullmatch(raw["id"]):
        raise ValueError("needs an id made of letters, digits, '.', '_' and '-'")
    if not isinstance(raw.get("reason"), str) or not raw["reason"].strip():
        raise ValueError("needs a reason")
    fields = {
        name: [make(value) for value in _as_list(raw[name])] for name, make in _FIELD_MATCHERS.items() if name in raw
    }
    if not fields:
        raise ValueError(f"needs at least one of {', '.join(_FIELD_MATCHERS)}")
    start = parse_time(raw["start"], zone) if "start" in raw else None
    end_name = "expires_at" if "expires_at" in raw else "end"
    end = parse_time(raw[end_name], zone) if end_name in raw else None
    schedules = [parse_schedule(spec) for spec in _as_list(raw["schedule"])] if "schedule" in raw else []
    if kind == "window":
        if not schedules and (start is None or end is None):
            raise ValueError("needs a schedule, or both start and end")
        if start is not None and end is not None and start >= end:
            raise ValueError("ends before it starts")
    rule_id = f"{kind}:{raw['id']}"
    return _Rule(rule_id, f"{rule_id} ({' '.join(raw['reason'].split())[:200]})", fields, start, end, schedules)


class SuppressionChecker:
    """
    Loads the rules once and checks events against them. Create one per run; a program
    that keeps running has to create a new one to see changed rules.
    """

    def __init__(
        self,
        *,
        events_db: Optional[_shared.PathLike] = None,
        rules_file: Optional[_shared.PathLike] = None,
        scan_window: Optional[str] = None,
        scanner_ips: Optional[list[str]] = None,
        scanner_macs: Optional[list[str]] = None,
        time_zone: Optional[str] = None,
    ) -> None:
        env = _shared.setting
        self.warnings: list[str] = []
        self._zone = self._load_zone(env("HONKSEC_TZ", "") if time_zone is None else time_zone)
        self._goosewatch_rules = self._load_goosewatch(
            Path(events_db or env("GOOSEWATCH_DB_PATH", _shared.DEFAULT_EVENTS_DB)).expanduser()
        )
        self._rules = self._load_file(Path(rules_file or env("HONKSEC_SUPPRESSIONS_FILE", DEFAULT_RULES_FILE)))
        self._rules += self._load_scan_window(
            env("HONKSEC_SCAN_WINDOW", "") if scan_window is None else scan_window,
            env("SCANNER_IPS", "").split(",") if scanner_ips is None else scanner_ips,
            env("SCANNER_MACS", "").split(",") if scanner_macs is None else scanner_macs,
        )

    # -- Loading ---------------------------------------------------------------
    def _load_zone(self, name: str) -> Optional[datetime.tzinfo]:
        """Return the configured time zone, or None for the system's."""
        if not name.strip():
            return None
        if name.strip().upper() == "UTC":
            return datetime.timezone.utc  # works without the system's time zone files
        try:
            return ZoneInfo(name.strip())
        except (KeyError, ValueError, OSError):
            self.warnings.append(f"unknown time zone {name!r}; using the system's")
            return None

    def _load_goosewatch(self, path: Path) -> list[dict[str, Any]]:
        """Read the rules made in the dashboard, in the order GooseWatch tries them."""
        try:
            rows = _shared.query(path, "SELECT * FROM suppression_rules") if path.is_file() else []
        except (sqlite3.Error, OSError) as exc:
            self.warnings.append(f"could not read the GooseWatch rules: {exc}")
            return []
        names = ("src_mac", "src_ip", "kind", "policy_name")
        return [row for row in rows if any(row.get(name) for name in names) or row.get("dst_port") is not None]

    def _load_file(self, path: Path) -> list[_Rule]:
        """Read the JSON file: {"rules": [...], "windows": [...]}."""
        path = path.expanduser()
        try:
            if not path.is_file():
                return []
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("not a JSON object")
        except (OSError, ValueError) as exc:
            self.warnings.append(f"could not read {path}: {exc}")
            return []
        rules: list[_Rule] = []
        seen: set[str] = set()
        for section, kind, time_fields in (
            ("rules", "suppression", ("expires_at",)),
            ("windows", "window", ("start", "end", "schedule")),
        ):
            entries = data.get(section, [])
            if not isinstance(entries, list):
                self.warnings.append(f"{path}: {section} is not a list")
                continue
            for position, raw in enumerate(entries, 1):
                try:
                    rule = _build(raw, kind, time_fields, self._zone)
                    if rule.rule_id in seen:
                        raise ValueError(f"the id {rule.rule_id} is used twice")
                except (ValueError, TypeError, OverflowError) as exc:
                    self.warnings.append(f"{path}: ignored entry {position} of {section}: {exc}")
                    continue
                seen.add(rule.rule_id)
                rules.append(rule)
        for section in sorted(set(data) - {"rules", "windows"}):
            self.warnings.append(f"{path}: unknown section {section}")
        return rules

    def _load_scan_window(self, spec: str, ips: list[str], macs: list[str]) -> list[_Rule]:
        """Turn the shared scan-window setting into rules for the scanner's own addresses."""
        ips, macs = [ip.strip() for ip in ips if ip.strip()], [mac.strip() for mac in macs if mac.strip()]
        if not spec.strip() or not (ips or macs):
            return []  # without a scanner address, scan traffic cannot be told from an attack
        rules = []
        for name, values in (("src_ip", ips), ("src_mac", macs)):
            if not values:
                continue
            raw = {"id": "scan", "reason": "vulnerability scan", "schedule": spec, name: values}
            try:
                rules.append(_build(raw, "window", ("schedule",), self._zone))
            except (ValueError, TypeError) as exc:
                self.warnings.append(f"ignored HONKSEC_SCAN_WINDOW for {name}: {exc}")
        return rules

    # -- Checking --------------------------------------------------------------
    def check(
        self, event: Mapping[str, Any], *, allow_suppress: bool = True, now: Optional[float] = None
    ) -> SuppressionResult:
        """
        Check one event, with the field names of POST /api/ingest.

        Uses src_ip, src_mac, container (or container_name, src_device), dst_port, kind and
        event_key. Expiry times and windows are compared with the event's ts_ms, so an
        event that is reported late is still judged by when it happened. Without ts_ms,
        `now` (epoch seconds, default: the current time) is used.

        A rule for a MAC address needs src_mac in the event. GooseWatch fills in a missing
        one from its client list; EntityLookup.get_device(ip=...) gives the same answer.

        allow_suppress=False never suppresses. The result still names the rule that
        matched, so the log shows that a noisy window was overruled.
        """
        found = self._find(event, self._event_time(event, now))
        if found is None:
            return SuppressionResult(False, None, NO_MATCH)
        rule_id, reason = found
        if not allow_suppress:
            return SuppressionResult(False, rule_id, f"not suppressed: the finding is protected; matched {reason}")
        return SuppressionResult(True, rule_id, reason)

    @staticmethod
    def _event_time(event: Mapping[str, Any], now: Optional[float]) -> float:
        """Return when an event happened, in epoch seconds."""
        ts_ms = event.get("ts_ms")
        if isinstance(ts_ms, (int, float)) and not isinstance(ts_ms, bool) and 0 < ts_ms < 1e14:
            return ts_ms / 1000
        return time.time() if now is None else now

    def _find(self, event: Mapping[str, Any], at: float) -> Optional[tuple[str, str]]:
        """Return the id and reason of the first rule that matches."""
        for rule in self._goosewatch_rules:
            if self._goosewatch_matches(rule, event):
                # The same text as GooseWatch writes, so deleting the rule there un-hides the event.
                note = f" ({rule['note']})" if rule.get("note") else ""
                return f"rule:{rule['id']}", f"rule:{rule['id']}{note}"
        seen = {name: read(event) for name, read in _EVENT_FIELDS.items()}
        for entry in self._rules:
            if entry.matches(seen, at, self._zone):
                return entry.rule_id, entry.reason
        return None

    @staticmethod
    def _goosewatch_matches(rule: Mapping[str, Any], event: Mapping[str, Any]) -> bool:
        """Compare exactly like GooseWatch's POST /api/ingest: one address, and the whole event_key."""
        return not (
            (rule.get("src_mac") and rule["src_mac"].lower() != _text(event, "src_mac").lower())
            or (rule.get("src_ip") and rule["src_ip"] != _text(event, "src_ip"))
            or (rule.get("kind") and rule["kind"].lower() != _text(event, "kind").lower())
            or (rule.get("dst_port") is not None and int(rule["dst_port"]) != _port(event))
            or (rule.get("policy_name") and rule["policy_name"] != _text(event, "event_key", "event_code"))
        )
