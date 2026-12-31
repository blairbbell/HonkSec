#!/usr/bin/env python3
"""
===============================================================================
File: honksec_common/flightschool_runs.py
Project: HonkSec — Registered FlightSchool Test-Run Recognition
Purpose:
  Recognizes telemetry events belonging to an active, controller-registered
  FlightSchool sandbox test run WITHOUT using a blanket /tmp or domain
  exclusion. Several runs may be active at once; each has its own record.
  Used by CobraChicken, PelicanBrief, GooseSentinel and GooseSupply.

Records directory (written by flightschool/flightschool.sh):
  <run_id>.json   One run: time window, slot, container name.
  <run_id>.cid    The container ID, written by Docker itself (--cidfile).
                  A record may carry the ID in "container_id" as well. If the
                  two disagree, neither is used.

Security & Threat Model:
  - Disabled by default unless a records directory is explicitly configured
    via HONKSEC_FLIGHTSCHOOL_RECORDS_DIR or passed by the caller.
  - Only trusts JSON registration records written by the FlightSchool host
    controller outside any test container. Self-claims inside untrusted event
    text, container labels, or command arguments NEVER match on their own.
  - Anything that happened in a container matches by container ID only. A
    container that merely has the name, labels or paths of a test does not
    match, and neither does a process on the host.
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
# Process sensors may report only the first part of the ID. Docker's own short form has 12 digits.
SHORT_CONTAINER_ID_RE = re.compile(r"^[0-9a-f]{12,64}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

DEFAULT_RECORDS_DIR = os.environ.get("HONKSEC_FLIGHTSCHOOL_RECORDS_DIR", "").strip()

# Parsed records by file, so that callers that match many events do not parse every file each time.
_CACHE: dict[str, tuple[tuple[int, ...], dict[str, Any] | None]] = {}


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


def _file_stamp(path: Path) -> tuple[int, int, int]:
    """Identity, change time and size of a file; zeros if there is none."""
    try:
        st = path.stat()
        return st.st_ino, st.st_mtime_ns, st.st_size
    except OSError:
        return 0, 0, 0


def _read_record(path: Path) -> dict[str, Any] | None:
    """Read one record and add the container ID from its --cidfile marker."""
    try:
        rec = _normalize_record(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return None
    if rec is None or path.stem != rec["run_id"]:
        # Without a marker of its own, a record stands alone.
        return rec
    try:
        marker = path.with_suffix(".cid").read_text(encoding="utf-8").strip().lower()
    except (OSError, ValueError):
        return rec
    if CONTAINER_ID_RE.match(marker) and rec["container_id"] in ("", marker):
        rec["container_id"] = marker
    elif marker:
        rec["container_id"] = ""
    return rec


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
        stamp = _file_stamp(p) + _file_stamp(p.with_suffix(".cid"))
        cached = _CACHE.get(str(p))
        if cached is None or cached[0] != stamp:
            cached = (stamp, _read_record(p))
            if len(_CACHE) > 4096:
                _CACHE.clear()
            _CACHE[str(p)] = cached
        if cached[1] is not None:
            records.append(cached[1])
    return records


def _same_container(event_id: str, record_id: str) -> bool:
    """True iff the event's container ID, possibly shortened by the sensor, is the registered one."""
    return bool(record_id and SHORT_CONTAINER_ID_RE.match(event_id) and record_id.startswith(event_id))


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
      3. Either
         - the event's container_id is the registered one (sensors may shorten
           it, but not below 12 digits), OR
         - the event is about no process and no container at all, and its
           target_host is exactly a registered allowed_mock_hosts entry
           (e.g. a lookup of registry.example.com).

    Names, paths, arguments and message text are never evidence: anybody can
    choose them. container_name, arguments and message are accepted so that
    callers can pass what they have, but they do not lead to a match.
    """
    if not isinstance(ts_ms, int) or ts_ms <= 0:
        return None
    recs = records if records is not None else load_registered_runs(records_dir)
    if not recs:
        return None

    ev_cid = (container_id or "").strip().lower().removeprefix("docker://")
    ev_digest = (image_digest or "").strip().lower()
    ev_host = (target_host or "").strip().lower()
    only_a_host = not (ev_cid or (binary or "").strip())

    for rec in recs:
        if not (rec["started_ms"] <= ts_ms <= rec["expires_ms"]):
            continue
        if rec["image_digest"] and ev_digest and rec["image_digest"] != ev_digest:
            continue

        if _same_container(ev_cid, rec["container_id"]):
            return rec
        if only_a_host and ev_host and ev_host in rec["allowed_mock_hosts"]:
            return rec

    return None


def drop_registered_containers(
    containers: dict[str, dict[str, Any]],
    ts_ms: int,
    records_dir: str | Path | None = None,
) -> list[str]:
    """
    Remove the containers of registered, active test runs from a snapshot of
    name -> details, and return their names. Details need the full container ID
    in "container_id". Take the snapshot first and call this afterwards: a run
    is registered before its container starts, so none can slip in between.
    """
    records = load_registered_runs(records_dir)
    names = [
        name for name, info in containers.items()
        if match_registered_flightschool_run(
            ts_ms=ts_ms, container_id=str(info.get("container_id") or ""), records=records)
    ]
    for name in names:
        del containers[name]
    return names
