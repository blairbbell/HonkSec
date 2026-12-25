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


def match_maintenance_evidence(
    ev: dict[str, Any],
    receipts: list[dict[str, Any]],
) -> dict[str, Any] | None:
    tool = str(ev.get("source_tool") or "").strip().lower()
    if tool not in ("goosesentinel", "goosesupply"):
        return None
    ev_ts = int(ev.get("ts_ms") or 0)
    if ev_ts <= 0:
        return None
    ev_host = str(ev.get("host") or ev.get("src_host") or "").strip().lower()
    haystack = f"{ev.get('title', '')} {ev.get('message', '')} {ev.get('raw_json', '')}".lower()
    for rec in receipts:
        r_host = str(rec.get("host") or "").strip().lower()
        if r_host and ev_host and r_host != ev_host:
            continue
        r_ts = int(rec.get("ts_ms") or 0)
        win_ms = max(1, min(60, int(rec.get("window_minutes") or DEFAULT_WINDOW_MINUTES))) * 60 * 1000
        if abs(ev_ts - r_ts) > win_ms:
            continue
        for artifact in list(rec.get("files") or []) + list(rec.get("containers") or []):
            tok = os.path.basename(str(artifact)).lower()
            if tok and (tok in haystack or str(artifact).lower() in haystack):
                return {"job": rec.get("job", ""), "host": r_host, "matched_artifact": str(artifact)}
    return None
