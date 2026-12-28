#!/usr/bin/env python3
"""
===============================================================================
File: honksec_maint.py
Project: HonkSec — Evidence-Backed Planned Maintenance Matcher (Public Edition)
Purpose:
  Records and matches structured maintenance receipts (host + tight time window
  + exact changed artifact) so GooseChain avoids escalating verified planned
  maintenance into a kill chain while keeping underlying persistence alerts
  visible and leaving unreceipted changes in the same window unmasked.

  Rules (anything unclear means "no match", so the change still counts):
    - The receipt must name the host. Every change in the event must be listed
      in that one receipt, by its exact name.
    - One receipt explains one change per file or container. A second change to
      the same file in the same window still counts.
    - Never matched: auth-file, account and privileged-group changes, container
      privilege changes, content GooseSentinel found unexpected, and a changed
      image origin or a switch to root.
===============================================================================
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

DEFAULT_RECEIPTS_PATH = os.environ.get("HONKSEC_MAINT_RECEIPTS", "./data/maintenance/receipts.jsonl")
DEFAULT_WINDOW_MINUTES = 15


def record_receipt(
    job: str,
    host: str,
    files: list[str] | None = None,
    containers: list[str] | None = None,
    note: str = "",
    window_minutes: int = DEFAULT_WINDOW_MINUTES,
    ts_ms: int | None = None,
    receipts_path: str = DEFAULT_RECEIPTS_PATH,
) -> dict[str, Any]:
    p = Path(receipts_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    rec = {
        "ts_ms": int(ts_ms if ts_ms is not None else time.time() * 1000),
        "job": str(job).strip().lower(),
        "host": str(host).strip().lower(),
        "files": [str(f).strip() for f in (files or []) if str(f).strip()],
        "containers": [str(c).strip() for c in (containers or []) if str(c).strip()],
        "window_minutes": max(1, min(60, int(window_minutes))),
        "note": str(note).strip()[:240],
    }
    with p.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, sort_keys=True) + "\n")
    return rec


def _name_list(value: Any) -> list[str] | None:
    """The value as a list of non-empty strings, or None when it is anything else."""
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        return None
    return [x.strip() for x in value if x.strip()]


def _clean_receipt(obj: Any) -> dict[str, Any] | None:
    """A usable receipt, or None when a field is missing or has the wrong type."""
    if not isinstance(obj, dict):
        return None
    host = str(obj.get("host") or "").strip().lower()
    files = _name_list(obj.get("files"))
    containers = _name_list(obj.get("containers"))
    if not host or files is None or containers is None or not (files or containers):
        return None
    try:
        ts_ms = int(obj.get("ts_ms") or 0)
        window = int(obj.get("window_minutes", DEFAULT_WINDOW_MINUTES))
    except (TypeError, ValueError, OverflowError):
        return None
    if ts_ms <= 0:
        return None
    return {
        "ts_ms": ts_ms,
        "job": str(obj.get("job") or ""),
        "host": host,
        "files": files,
        "containers": containers,
        "window_minutes": max(1, min(60, window)),
    }


def load_receipts(receipts_path: str | None = None) -> tuple[list[dict[str, Any]], int]:
    """
    Read the receipts file. Returns (usable receipts, number of lines ignored).
    A missing file means no receipts. Raises OSError when the file exists but
    cannot be read, so the caller can report it.
    """
    receipts: list[dict[str, Any]] = []
    ignored = 0
    try:
        with open(receipts_path or DEFAULT_RECEIPTS_PATH, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if not line.strip():
                    continue
                try:
                    rec = _clean_receipt(json.loads(line))
                except (ValueError, RecursionError):
                    rec = None
                if rec is None:
                    ignored += 1
                else:
                    receipts.append(rec)
    except FileNotFoundError:
        pass
    return receipts, ignored


def _json_object(text: Any) -> dict[str, Any]:
    """Parse a JSON object; anything else gives an empty dict."""
    try:
        obj = json.loads(text or "{}")
    except (TypeError, ValueError, RecursionError):
        return {}
    return obj if isinstance(obj, dict) else {}


def changed_artifacts(ev: dict[str, Any]) -> tuple[str, set[str], set[str]] | None:
    """
    What a stored event says was changed, as (receipt field, names, host names).
    None when the event is of a kind a receipt may not explain, or when it is
    not certain that the names are the complete list of changes.
    """
    tool = str(ev.get("source_tool") or "").strip().lower()
    code = str(ev.get("event_code") or "").strip().lower()
    raw = _json_object(ev.get("raw_json"))
    hosts = {str(ev.get("src_ip") or "").strip().lower()}

    if tool == "goosesentinel":
        if code != "goosesentinel_persistence_tamper" and not code.startswith("goosesentinel_host_drift"):
            return None
        # Message: "<label> (<ip>): persistence changed: <key>, <key>". Any other
        # finding (auth files, accounts, groups, content review) adds a "; " part.
        message = str(ev.get("message") or "")
        _, found, listed = message.partition("): persistence changed: ")
        if not found or ";" in message:
            return None
        names = [x.strip() for x in listed.split(", ")]
        # GooseSentinel's own count must agree, so an odd file name or a cut-off
        # message cannot pass for a different list.
        details = _json_object(raw.get("details"))
        if not all(names) or details.get("changed_items") != len(names):
            return None
        hosts.add(str(ev.get("src_name") or "").strip().lower())
        return "files", set(names), hosts - {""}

    if tool == "goosesupply":
        if code not in ("supply_image_drift", "supply_container_added"):
            return None
        flags = {f.strip() for f in str(ev.get("flags_csv") or "").lower().split(",")}
        if flags & {"registry-origin-drift", "root-user-drift"}:
            return None
        name = raw.get("container")
        if not isinstance(name, str) or not name.strip():
            return None
        return "containers", {name.strip()}, hosts - {""}

    return None


def match_maintenance_evidence(
    ev: dict[str, Any],
    receipts: list[dict[str, Any]],
    used: set[tuple[int, str, str]] | None = None,
) -> dict[str, Any] | None:
    """
    The receipt that explains every change in this event, or None. Names already
    in `used` are not matched again; the names matched here are added to it.
    """
    changed = changed_artifacts(ev)
    if changed is None:
        return None
    field, names, hosts = changed
    tool = str(ev.get("source_tool") or "").strip().lower()
    ev_ts = int(ev.get("ts_ms") or 0)
    for i, rec in enumerate(receipts):
        if rec["host"] not in hosts:
            continue
        if abs(ev_ts - rec["ts_ms"]) > rec["window_minutes"] * 60 * 1000:
            continue
        if not names <= set(rec[field]):
            continue
        keys = {(i, tool, name) for name in names}
        if used is not None:
            if keys & used:
                continue
            used |= keys
        return {"job": rec["job"], "host": rec["host"], "matched_artifacts": sorted(names)}
    return None
