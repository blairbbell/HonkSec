"""
===============================================================================
File: honksec_common/plugin_contract.py
Project: HonkSec (homelab security toolkit)
Purpose:
  Check what a plugin sends to GooseWatch (POST /api/ingest), and the optional
  descriptor in which a plugin explains its own flags and events.

  The descriptor is ordinary data in the heartbeat: metadata["plugin_contract"].
  A plugin does not need this module to send one. README.md lists its fields.

  GooseWatch, the test harness (plugin_testing.py) and the command line below all
  use the same three functions:
    validate_payload()   list the problems in a payload; changes nothing
    review_ingest()      the same, plus a copy that is safe to store
    clean_descriptor()   the parts of a descriptor that are fit to display

Rules:
  - Without a descriptor, or with one that is ignored (unknown contract version,
    another tool's id, too large), a payload is only reported on. It is stored,
    or refused, exactly as before.
  - With contract version 1, one bad item does not cost the rest of the batch.
    Unreadable fields are replaced so that the event stays visible. Only an item
    that is not an object, or has no id, is left out, and the report says so.
  - A readable risk is never changed. An unreadable one counts as HIGH, or as the
    risk that GooseWatch already stored for that event if that is higher.
  - Messages name the field, never its value: it could be a secret.

Usage:
  python3 -m honksec_common.plugin_contract payload.json     ("-" reads stdin)
  Exit status: 0 no errors, 1 errors found, 2 the file could not be read.
===============================================================================
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Optional

from ._shared import norm_ip, norm_mac

CONTRACT_KEY = "plugin_contract"
CONTRACT_VERSION = 1
RISK_LABELS = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
UNREADABLE_RISK = 3  # HIGH: a broken alert should be looked at, not overlooked
ENTITY_TYPES = ("ip", "mac", "device", "container", "host", "service", "account", "file", "network")

MAX_PAYLOAD_BYTES = 4 * 1024 * 1024  # GooseWatch refuses larger requests
MAX_METADATA_BYTES = 64 * 1024
MAX_DESCRIPTOR_BYTES = 32 * 1024
MAX_RAW_JSON_BYTES = 256 * 1024
MAX_ISSUES = 50                      # listed per severity; the counts are always complete
HEARTBEAT_RANGE_SEC = (30, 7 * 86400)
MAX_FLAGS, MAX_EVENT_KEYS, MAX_CHECKS = 64, 128, 6
MAX_LABEL, MAX_TEXT = 40, 300
MAX_EVENT_FLAGS = 32

# Whole-number event fields: (lowest, highest) value that makes sense.
INT_FIELDS = {
    "ts_ms": (1_000_000_000_000, 4_102_444_800_000),  # 2001 to 2100, so seconds are noticed
    "risk_code": (0, 4),
    "flags_mask": (0, 255),
    "src_vlan": (0, 4095),
    "dst_vlan": (0, 4095),
    "dst_port": (0, 65535),
}
# Yes/no event fields, and what an unreadable value becomes: the choice that keeps the event visible.
BOOL_FIELDS = {"actionable": 1, "known_noise": 0}
# Text event fields: length above which GooseWatch still stores them, but they are hard to read.
TEXT_FIELDS = {
    "id": 200, "event_id": 200, "kind": 40, "event_key": 160, "event_code": 160, "title": 300, "message": 4000,
    "src_ip": 64, "src_mac": 32, "src_name": 200, "src_hostname": 200, "src_vendor": 200, "src_network": 200,
    "src_device": 160, "container_name": 160, "dst_ip": 255, "dst_network": 200, "proto": 40, "protocol": 40,
    "risk_label": 20, "severity": 20, "noise_reason": 200,
}
# Text at the top of the payload. GooseWatch cuts it to these lengths.
TOP_FIELDS = {"display_name": 80, "version": 32, "description": 240}

_TOOL_ID_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,47}")
_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:+-]{0,79}")      # flag names
_EVENT_KEY_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:+-]{0,158}\*?")  # a final * matches any ending


class Report:
    """The errors and warnings found in one payload."""

    def __init__(self) -> None:
        self.errors: list[dict[str, str]] = []
        self.warnings: list[dict[str, str]] = []
        self.error_count = self.warning_count = self.rejected = 0
        self.contract_version: Optional[int] = None  # set when the payload has a descriptor that is used
        self.guessed_risk: set[str] = set()  # ids of events whose risk nobody could read

    def error(self, path: str, message: str) -> None:
        """Note something that is wrong and has an effect."""
        self.error_count += 1
        if len(self.errors) < MAX_ISSUES:
            self.errors.append({"path": path, "message": message})

    def warn(self, path: str, message: str) -> None:
        """Note something that is stored anyway, but probably not meant."""
        self.warning_count += 1
        if len(self.warnings) < MAX_ISSUES:
            self.warnings.append({"path": path, "message": message})

    def repaired(self, path: str, problem: str, remedy: str) -> None:
        """Note an unreadable event field. Only a declared contract gets it repaired."""
        self.error(path, f"{problem}; " + (remedy if self.contract_version is not None else
                                           "GooseWatch refuses the whole payload, because it has no usable plugin contract"))

    def as_dict(self) -> dict[str, Any]:
        """The "validation" field of GooseWatch's reply to POST /api/ingest."""
        return {
            "contract_version": self.contract_version,
            "error_count": self.error_count,
            "warning_count": self.warning_count,
            "rejected": self.rejected,
            "errors": self.errors,
            "warnings": self.warnings,
        }


# ---------------------------------------------------------------------------
# Small readers
# ---------------------------------------------------------------------------
def _to_int(value: Any) -> Optional[int]:
    """Read a whole number the way GooseWatch does (int()), or None when it can't."""
    try:
        return int(value or 0)
    except (TypeError, ValueError, OverflowError):
        return None


def _storable(text: str) -> str:
    """Replace half characters (lone surrogates, e.g. from a broken log line), which SQLite refuses."""
    return text.encode("utf-8", "replace").decode("utf-8")


def _json_size(value: Any) -> int:
    """Size of a value as stored JSON."""
    return len(json.dumps(value))


def _event_id(event: dict[str, Any]) -> str:
    """The id GooseWatch stores an event under, or "" when it has none."""
    return str(event.get("id") or event.get("event_id") or "").strip()


def event_flags(event: dict[str, Any]) -> list[str]:
    """An event's flag names, read from the same fields as GooseWatch: flags_csv, then flags."""
    raw = event.get("flags_csv")
    if not raw or str(raw).strip().lower() == "none":
        raw = event.get("flags")
    parts = raw if isinstance(raw, (list, tuple)) else str(raw or "").split(",")
    return [name for name in (str(part).strip() for part in parts) if name and name != "none"]


def describes_event_key(event_keys: Any, event_key: str) -> bool:
    """True when a descriptor's event_keys cover this key, directly or through a final *."""
    return any(key == event_key or (key.endswith("*") and event_key.startswith(key[:-1])) for key in event_keys)


# ---------------------------------------------------------------------------
# Descriptor
# ---------------------------------------------------------------------------
def _clean_text(value: Any, limit: int, path: str, report: Report) -> str:
    """Return a descriptor text, or "" with an error when it is missing, not text, or too long."""
    if not isinstance(value, str) or not value.strip():
        report.error(path, "must be text and not empty")
    elif len(value) > limit:
        report.error(path, f"is longer than {limit} characters")
    else:
        return _storable(value.strip())
    return ""


def _clean_named(raw: Any, limit: int, pattern: re.Pattern[str], path: str, report: Report) -> list[tuple[str, str, Any]]:
    """Return (name, path, value) for each usable entry of a descriptor object, such as "flags"."""
    if raw is None:
        return []
    if not isinstance(raw, dict):
        report.error(path, "must be an object")
        return []
    if len(raw) > limit:
        report.error(path, f"has more than {limit} entries; the rest are ignored")
    out = []
    for number, (name, value) in enumerate(list(raw.items())[:limit]):
        if pattern.fullmatch(name):
            out.append((name, f"{path}.{name}", value))
        else:
            # The name itself is not repeated: it is unchecked text from the plugin.
            report.error(f"{path}[{number}]", "has a name with characters that are not allowed, or is too long")
    return out


def _check_descriptor(raw: Any, tool_id: str, report: Report) -> Optional[dict[str, Any]]:
    """Report a descriptor's problems and return its usable parts, or None if it can't be shown."""
    path = f"metadata.{CONTRACT_KEY}"
    if raw is None:
        return None
    if not isinstance(raw, dict):
        report.error(path, "must be an object")
        return None
    version = raw.get("contract_version")
    if type(version) is not int or version != CONTRACT_VERSION:  # True == 1, so check the type too
        report.warn(f"{path}.contract_version", f"is not supported (this GooseWatch knows version {CONTRACT_VERSION}); "
                                                "the descriptor is ignored")
        return None
    if _json_size(raw) > MAX_DESCRIPTOR_BYTES:
        report.error(path, f"is larger than {MAX_DESCRIPTOR_BYTES // 1024} KiB; it is ignored")
        return None
    if raw.get("tool_id") != tool_id:
        report.error(f"{path}.tool_id", "differs from the payload's tool_id; the descriptor is ignored")
        return None
    report.contract_version = CONTRACT_VERSION  # only now: an ignored descriptor must not turn on repairs

    clean: dict[str, Any] = {"contract_version": CONTRACT_VERSION, "tool_id": tool_id, "category": "",
                             "heartbeat_interval_sec": None, "entity_types": [], "event_keys": {}, "flags": {}}
    if raw.get("category") is not None:
        clean["category"] = _clean_text(raw["category"], MAX_LABEL, f"{path}.category", report)
    interval = raw.get("heartbeat_interval_sec")
    low, high = HEARTBEAT_RANGE_SEC
    if type(interval) is int and low <= interval <= high:
        clean["heartbeat_interval_sec"] = interval
    elif interval is not None:
        report.error(f"{path}.heartbeat_interval_sec", f"must be a whole number from {low} to {high}")
    types = raw.get("entity_types")
    if types is not None and not isinstance(types, list):
        report.error(f"{path}.entity_types", "must be a list")
    elif types:
        clean["entity_types"] = [name for name in ENTITY_TYPES if name in types]
        if any(name not in ENTITY_TYPES for name in types):
            report.warn(f"{path}.entity_types", "has an unknown type; known types are " + ", ".join(ENTITY_TYPES))

    for name, where, text in _clean_named(raw.get("event_keys"), MAX_EVENT_KEYS, _EVENT_KEY_RE, f"{path}.event_keys", report):
        text = _clean_text(text, MAX_TEXT, where, report)
        if text:
            clean["event_keys"][name] = text
    for name, where, info in _clean_named(raw.get("flags"), MAX_FLAGS, _NAME_RE, f"{path}.flags", report):
        if not isinstance(info, dict):
            report.error(where, "must be an object with label, meaning and check")
            continue
        label = _clean_text(info.get("label"), MAX_LABEL, f"{where}.label", report)
        meaning = _clean_text(info.get("meaning"), MAX_TEXT, f"{where}.meaning", report)
        checks = info.get("check", [])
        if not isinstance(checks, list) or len(checks) > MAX_CHECKS:
            report.error(f"{where}.check", f"must be a list of at most {MAX_CHECKS} texts")
            checks = []
        steps = [_clean_text(step, MAX_TEXT, f"{where}.check[{i}]", report) for i, step in enumerate(checks)]
        if label and meaning:  # one bad text loses that flag's explanation, not the others
            clean["flags"][name] = {"label": label, "meaning": meaning, "check": [step for step in steps if step]}
    return clean


def clean_descriptor(metadata: Any, tool_id: str) -> Optional[dict[str, Any]]:
    """
    Return the usable parts of the descriptor in a heartbeat's metadata.

    None when there is none, its version is unknown, or it belongs to another tool.
    The texts come from the plugin: escape them before putting them in HTML.
    """
    raw = metadata.get(CONTRACT_KEY) if isinstance(metadata, dict) else None
    return _check_descriptor(raw, tool_id, Report())


# ---------------------------------------------------------------------------
# Events
# ---------------------------------------------------------------------------
def _check_risk(event: dict[str, Any], path: str, report: Report) -> dict[str, Any]:
    """Check risk_code against risk_label. Returns the replacement for an unreadable risk."""
    raw = event.get("risk_code")
    code = _to_int(raw)
    # GooseWatch also reads "", [], {} and false as 0. Only a real zero is a risk that was given.
    empty = not raw and (isinstance(raw, bool) or not isinstance(raw, (int, float)))
    field = "risk_label" if event.get("risk_label") else "severity"
    label = str(event.get(field) or "").strip().upper()
    known = label in RISK_LABELS
    if label and not known:
        report.warn(f"{path}.{field}", "is not one of " + ", ".join(RISK_LABELS) + "; the label of risk_code is used")
    if code is None:
        usable = RISK_LABELS.index(label) if known else UNREADABLE_RISK
        if not known:
            report.guessed_risk.add(_event_id(event))
        report.repaired(f"{path}.risk_code", "is not a number",
                        f"the number of {field} is used" if known else f"the event counts as {RISK_LABELS[UNREADABLE_RISK]}")
        return {"risk_code": usable, "risk_label": RISK_LABELS[usable]}
    if empty and not known:
        report.warn(f"{path}.risk_code", "is missing or empty; the event is stored as INFO")
    elif known and RISK_LABELS[max(0, min(4, code))] != label:
        report.warn(f"{path}.risk_code", f"does not match {field}")
    return {}


def _check_text(event: dict[str, Any], path: str, report: Report) -> dict[str, Any]:
    """Check the text fields. Returns replacements for text that the database would refuse."""
    fixes: dict[str, Any] = {}
    for name, limit in TEXT_FIELDS.items():
        value = event.get(name)
        if not value:
            continue
        if not isinstance(value, str):
            report.warn(f"{path}.{name}", "should be text")
            continue
        if len(value) > limit:
            report.warn(f"{path}.{name}", f"is longer than {limit} characters")
        if _storable(value) != value:
            fixes[name] = _storable(value)
            report.repaired(f"{path}.{name}", "has characters that are not valid text", "they are replaced")
    if isinstance(event.get("src_ip"), str) and event["src_ip"].strip() and not norm_ip(event["src_ip"]):
        report.warn(f"{path}.src_ip", "is not an IP address")
    if isinstance(event.get("src_mac"), str) and event["src_mac"].strip() and not norm_mac(event["src_mac"]):
        report.warn(f"{path}.src_mac", "is not a MAC address")
    raw = event.get("raw_json")
    if isinstance(raw, str) and raw:
        if len(raw) > MAX_RAW_JSON_BYTES:
            report.warn(f"{path}.raw_json", f"is larger than {MAX_RAW_JSON_BYTES // 1024} KiB")
        try:
            json.loads(raw)
        except (ValueError, RecursionError):
            report.warn(f"{path}.raw_json", "is not valid JSON")
        if _storable(raw) != raw:
            fixes["raw_json"] = _storable(raw)
    return fixes


def _check_event(event: dict[str, Any], path: str, descriptor: Optional[dict[str, Any]], report: Report) -> dict[str, Any]:
    """Report one event's problems. Returns the fields to replace so that it can be stored."""
    fixes = _check_text(event, path, report)
    for name, (low, high) in INT_FIELDS.items():
        value = event.get(name)
        number = _to_int(value)
        if number is None:
            if name != "risk_code":  # _check_risk reports that one
                fixes[name] = 0      # GooseWatch reads 0 as "not given"; for ts_ms that is the current time
                report.repaired(f"{path}.{name}", "is not a number", "it is treated as not given")
        elif value and not low <= number <= high:
            # Risk and mask are cut to their range, as before. Any other number out of range means nothing.
            cut = name in ("risk_code", "flags_mask")
            fixes[name] = max(low, min(high, number)) if cut else 0
            remedy = "the nearest value is used" if cut else (
                "it is treated as not given" if report.contract_version is not None else "it is used as sent")
            report.error(f"{path}.{name}", f"is outside {low} to {high}; {remedy}")
        elif value and type(value) is not int:
            report.warn(f"{path}.{name}", "should be a whole number")
    for name, visible in BOOL_FIELDS.items():
        if _to_int(event.get(name)) is None:
            fixes[name] = visible
            report.repaired(f"{path}.{name}", "must be 0 or 1", f"{visible} is used")
        elif event.get(name) not in (None, 0, 1):
            report.warn(f"{path}.{name}", "must be 0 or 1")
    fixes.update(_check_risk(event, path, report))

    flags = event_flags(event)
    if len(flags) > MAX_EVENT_FLAGS:
        report.warn(f"{path}.flags_csv", f"has more than {MAX_EVENT_FLAGS} flags")
    for number, name in enumerate(flags[:MAX_EVENT_FLAGS]):
        if not _NAME_RE.fullmatch(name):
            report.warn(f"{path}.flags_csv[{number}]", "has characters that are not allowed in a flag name, or is too long")
        elif descriptor and name not in descriptor["flags"]:
            report.warn(f"{path}.flags_csv[{number}]", f"is not described in {CONTRACT_KEY}.flags")
    if any(_storable(name) != name for name in flags):
        fixes["flags_csv"] = ",".join(_storable(name) for name in flags)
    key = str(event.get("event_key") or event.get("event_code") or "").strip()
    if descriptor and descriptor["event_keys"] and key and not describes_event_key(descriptor["event_keys"], key):
        report.warn(f"{path}.event_key", f"is not described in {CONTRACT_KEY}.event_keys")
    if fixes and not isinstance(event.get("raw_json"), str):
        fixes["raw_json"] = json.dumps(event)  # keep what the plugin really sent
    return fixes


# ---------------------------------------------------------------------------
# Payload
# ---------------------------------------------------------------------------
def review_ingest(body: Any) -> tuple[Any, Report]:
    """
    Check a payload and return (payload to store, report).

    Without a supported contract version the payload is returned as it is. With one,
    a copy is returned in which bad items are repaired or left out (see the top of
    this file). The argument is never changed.
    """
    report = Report()
    if not isinstance(body, dict):
        report.error("", "the payload must be a JSON object")
        return body, report
    tool_id = str(body.get("tool_id") or "").strip().lower()
    if not _TOOL_ID_RE.fullmatch(tool_id):
        report.error("tool_id", "must be 1 to 48 lowercase letters, digits, - or _; GooseWatch refuses the payload")

    fixed = dict(body)
    for name, limit in TOP_FIELDS.items():
        value = body.get(name)
        if value and not isinstance(value, str):
            report.warn(name, "should be text")
        elif value:
            fixed[name] = _storable(value)
            if len(value) > limit:
                report.warn(name, f"is longer than {limit} characters and will be cut")

    metadata = body.get("metadata")
    descriptor = None
    if isinstance(metadata, dict):
        descriptor = _check_descriptor(metadata.get(CONTRACT_KEY), tool_id, report)
        if _json_size(metadata) > MAX_METADATA_BYTES:
            report.warn("metadata", f"is larger than {MAX_METADATA_BYTES // 1024} KiB")
    elif metadata is not None:
        report.error("metadata", "must be an object; it is ignored")

    events = body.get("events")
    if events is not None and not isinstance(events, list):
        report.error("events", "must be a list; it is ignored")
    kept, seen = [], {}
    for number, event in enumerate(events if isinstance(events, list) else []):
        path = f"events[{number}]"
        if not isinstance(event, dict) or not _event_id(event):
            report.rejected += 1
            if isinstance(event, dict):
                report.error(f"{path}.id", "is missing; the event is not stored")
            else:
                report.error(path, "must be an object; it is not stored")
            continue
        first = seen.setdefault(_event_id(event), number)
        if first != number:
            report.warn(f"{path}.id", f"is the same as events[{first}].id; the later event replaces the earlier one")
        fixes = _check_event(event, path, descriptor, report)
        kept.append({**event, **fixes} if fixes else event)
    if report.contract_version is None:
        return body, report
    fixed["events"] = kept
    return fixed, report


def validate_payload(body: Any) -> dict[str, Any]:
    """Return the report on a payload: contract_version, counts, and errors and warnings with paths."""
    return review_ingest(body)[1].as_dict()


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------
def format_report(result: dict[str, Any]) -> str:
    """Turn a validate_payload() result into text for a person."""
    version = result["contract_version"]
    lines = [f"Contract version: {version if version is not None else 'none declared, or not usable'}",
             f"{result['error_count']} error(s), {result['warning_count']} warning(s), "
             f"{result['rejected']} event(s) that would not be stored"]
    for title in ("errors", "warnings"):
        for issue in result[title]:
            lines.append(f"  {title[:-1].upper():8}{issue['path'] or 'payload'}: {issue['message']}")
        hidden = result[f"{title[:-1]}_count"] - len(result[title])
        if hidden:
            lines.append(f"  ... and {hidden} more {title}")
    return "\n".join(lines)


def main(argv: Optional[list[str]] = None) -> int:
    """Check one JSON payload file and print the report."""
    parser = argparse.ArgumentParser(prog="python3 -m honksec_common.plugin_contract",
                                     description="Check a plugin payload for GooseWatch's POST /api/ingest. Sends nothing.")
    parser.add_argument("file", help='JSON payload file, or "-" for standard input')
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    args = parser.parse_args(argv)
    try:
        data = sys.stdin.buffer.read() if args.file == "-" else Path(args.file).read_bytes()
        body = json.loads(data.decode("utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        # Not str(exc): a decoding error would repeat part of the file.
        reason = exc.strerror if isinstance(exc, OSError) else "it is not valid UTF-8 JSON"
        print(f"Cannot read the payload: {reason}", file=sys.stderr)
        return 2
    result = validate_payload(body)
    if len(data) > MAX_PAYLOAD_BYTES:
        result["error_count"] += 1
        result["errors"].insert(0, {"path": "", "message": "is larger than 4 MiB; GooseWatch refuses the payload"})
    print(json.dumps(result, indent=2) if args.json else format_report(result))
    return 1 if result["error_count"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
