#!/usr/bin/env python3
"""
===============================================================================
File: honksec_common/flightschool_runs.py
Project: HonkSec — Registered FlightSchool Test-Run Recognition
Purpose:
  Recognizes telemetry events belonging to an active, controller-registered
  FlightSchool sandbox test run (such as mock docker binaries under /tmp or
  synthetic registry.example.com lookups) WITHOUT using a blanket /tmp or
  domain exclusion.

Security & Threat Model:
  - Disabled by default unless a records directory is explicitly configured
    via HONKSEC_FLIGHTSCHOOL_RECORDS_DIR or passed by the caller.
  - Only trusts JSON registration records written by the FlightSchool host
    controller outside any test container. Self-claims inside untrusted event
    text, container labels, or command arguments NEVER match on their own.
  - Every record's time window is capped at MAX_WINDOW_SEC (2 hours) so a
    crashed or stale test run expires automatically.
  - Any missing directory, unreadable/malformed record, expired window, or
    missing required field fails open toward alerting (returns None).
===============================================================================
"""
from __future__ import annotations

import datetime
import json
import os
import re
from pathlib import Path
from typing import Any

# Maximum lifetime honored for any single FlightSchool registration record.
MAX_WINDOW_SEC = 2 * 3600
MAX_WINDOW_MS = MAX_WINDOW_SEC * 1000

RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{5,79}$")
CONTAINER_ID_RE = re.compile(r"^[0-9a-f]{64}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

DEFAULT_RECORDS_DIR = os.environ.get("HONKSEC_FLIGHTSCHOOL_RECORDS_DIR", "").strip()


def _parse_ts_ms(value: Any) -> int | None:
    """Parse an epoch-ms integer, epoch-seconds float/int, or ISO-8601 string into epoch ms."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        num = float(value)
        if num <= 0:
            return None
        # Values < 1e11 are epoch seconds; values >= 1e11 are epoch milliseconds.
        return int(num * 1000) if num < 1e11 else int(num)
    text = str(value).strip()
    if not text:
        return None
    try:
        return _parse_ts_ms(float(text))
    except ValueError:
        pass
    try:
        dt = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return int(dt.timestamp() * 1000)
    except ValueError:
        return None


def _clean_str_list(value: Any) -> list[str]:
    """Return a normalized list of non-empty strings, or [] for invalid inputs."""
    if not isinstance(value, list):
        return []
    out: list[str] = []
    for item in value:
        if isinstance(item, str):
            s = item.strip()
            if s:
                out.append(s)
    return out


def _normalize_record(raw: Any) -> dict[str, Any] | None:
    """Validate and normalize one FlightSchool run registration record."""
    if not isinstance(raw, dict):
        return None
    run_id = str(raw.get("run_id") or "").strip()
    if not RUN_ID_RE.match(run_id):
        return None

    started_ms = _parse_ts_ms(raw.get("started_ms") if "started_ms" in raw else raw.get("start"))
    expires_ms = _parse_ts_ms(raw.get("expires_ms") if "expires_ms" in raw else raw.get("expires"))
    if started_ms is None or expires_ms is None or expires_ms < started_ms:
        return None
    # Enforce hard upper bound on record lifetime even if controller wrote a wider window.
    capped_expires_ms = min(expires_ms, started_ms + MAX_WINDOW_MS)

    container_name = str(raw.get("container_name") or "").strip()
    if container_name and not container_name.startswith("flightschool-"):
        return None

    container_id = str(raw.get("container_id") or "").strip().lower()
    if container_id and not CONTAINER_ID_RE.match(container_id):
        return None

    image_digest = str(raw.get("image_digest") or "").strip().lower()
    if image_digest and not DIGEST_RE.match(image_digest):
        return None

    mock_paths = _clean_str_list(raw.get("allowed_mock_paths"))
    mock_hosts = [h.lower() for h in _clean_str_list(raw.get("allowed_mock_hosts"))]

    # A record must bind at least one concrete identity (container or registered mock target).
    if not (container_name or container_id or mock_paths or mock_hosts):
        return None

    return {
        "run_id": run_id,
        "started_ms": started_ms,
        "expires_ms": capped_expires_ms,
        "container_name": container_name,
        "container_id": container_id,
        "image_digest": image_digest,
        "allowed_mock_paths": mock_paths,
        "allowed_mock_hosts": mock_hosts,
    }


def load_registered_runs(records_dir: str | Path | None = None) -> list[dict[str, Any]]:
    """
    Load all valid FlightSchool registration JSON records from records_dir.
    Missing, unreadable, or malformed files are ignored (fail open toward alerting).
    """
    raw_dir = str(records_dir if records_dir is not None else os.environ.get("HONKSEC_FLIGHTSCHOOL_RECORDS_DIR", "")).strip()
    if not raw_dir:
        return []
    root = Path(raw_dir)
    if not root.is_dir():
        return []
    records: list[dict[str, Any]] = []
    try:
        entries = sorted(root.iterdir())
    except OSError:
        return []
    for p in entries:
        if not p.is_file() or p.suffix.lower() != ".json":
            continue
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        rec = _normalize_record(data)
        if rec is not None:
            records.append(rec)
    return records


def _path_matches_registered(path_str: str, allowed_paths: list[str]) -> bool:
    """Return True iff path_str equals or is strictly inside a registered mock path."""
    if not path_str or not allowed_paths:
        return False
    norm = os.path.normpath(path_str.strip())
    for allowed in allowed_paths:
        a = os.path.normpath(allowed)
        # Never allow a blanket /tmp or root directory exclusion.
        if a in ("/", "/tmp", "/var/tmp", "/dev/shm"):
            continue
        if norm == a or norm.startswith(a + "/"):
            return True
    return False


def match_registered_flightschool_run(
    *,
    ts_ms: int,
    container_name: str = "",
    container_id: str = "",
    image_digest: str = "",
    binary: str = "",
    arguments: str = "",
    target_host: str = "",
    message: str = "",
    records: list[dict[str, Any]] | None = None,
    records_dir: str | Path | None = None,
) -> dict[str, Any] | None:
    """
    Return the matching FlightSchool registration record if this event belongs
    to an active, controller-registered test run, or None otherwise.

    Match rules (all required):
      1. ts_ms falls inside [record.started_ms, record.expires_ms].
      2. If both event and record carry image_digest, they must match exactly.
      3. At least one registered identity matches:
         - exact container_id (64-hex), OR
         - exact container_name (flightschool-*), OR
         - binary matches an explicitly registered allowed_mock_paths entry
           (never a blanket /tmp exclusion), OR
         - target_host / arguments / message references an explicitly registered
           allowed_mock_hosts domain (e.g. registry.example.com).
    """
    if not isinstance(ts_ms, int) or ts_ms <= 0:
        return None
    recs = records if records is not None else load_registered_runs(records_dir)
    if not recs:
        return None

    ev_cname = (container_name or "").strip()
    ev_cid = (container_id or "").strip().lower()
    ev_digest = (image_digest or "").strip().lower()
    ev_bin = (binary or "").strip()
    ev_host = (target_host or "").strip().lower()
    ev_text = f"{ev_host} {arguments or ''} {message or ''}".lower()

    for rec in recs:
        if not (rec["started_ms"] <= ts_ms <= rec["expires_ms"]):
            continue
        if rec["image_digest"] and ev_digest and rec["image_digest"] != ev_digest:
            continue

        # 1. Exact container ID match
        if rec["container_id"] and ev_cid and rec["container_id"] == ev_cid:
            return rec

        # 2. Exact container name match (must be flightschool-* per _normalize_record)
        if rec["container_name"] and ev_cname and rec["container_name"] == ev_cname:
            if not rec["container_id"] or not ev_cid or rec["container_id"] == ev_cid:
                return rec

        # 3. Registered mock binary path (e.g. /tmp/flightschool-xyz/bin/docker)
        if _path_matches_registered(ev_bin, rec["allowed_mock_paths"]):
            return rec

        # 4. Registered synthetic test host (e.g. registry.example.com)
        if rec["allowed_mock_hosts"]:
            for host in rec["allowed_mock_hosts"]:
                if ev_host == host or (host and host in ev_text):
                    return rec

    return None
