#!/usr/bin/env python3
"""
===============================================================================
File: honksec_dedup.py
Project: HonkSec — Repeat Grouping Adapter (Public Sanitized Edition)
Purpose:
  Thin zero-dependency Python adapter around the formally verified #![total]
  Rattle core honksec-dedup. Collapses repeated LOW/MEDIUM alerts from the same
  device and behavior within a 6-hour window while keeping raw evidence intact.
===============================================================================
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

WINDOW_MS = 6 * 60 * 60 * 1000
DEFAULT_REPEATS_DB = os.environ.get("HONKSEC_REPEATS_DB", "./data/honksec-dedup/repeats.db")
DEFAULT_EVENTS_DB = os.environ.get("HONKSEC_EVENTS_DB", "./data/events.db")
RATTLE_BIN = os.environ.get("HONKSEC_DEDUP_BIN", "/usr/local/bin/honksec-dedup")
LOCAL_ONLY = os.environ.get("HONKSEC_DEDUP_LOCAL_ONLY", "0") == "1"
# BirdBrain verdicts published by birdbrain/sensor/birdbrain_verdict.py (Phase 2).
BIRDBRAIN_VERDICTS_PATH = os.environ.get(
    "HONKSEC_DEDUP_VERDICTS_PATH", "/var/lib/honksec/birdbrain/verdicts.json"
)
# Phase 2 can be switched off entirely (HONKSEC_DEDUP_PHASE2=0): rows then carry
# fail-safe columns and nothing is ever quieted.
ENABLE_PHASE2 = os.environ.get("HONKSEC_DEDUP_PHASE2", "1") != "0"

SEV_NAME_TO_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "VERY_HIGH": 3, "CRITICAL": 4}


def severity_rank(ev: dict[str, Any]) -> int:
    """
    Return numeric severity rank (0..4) for an ingest event dict.
    Takes the conservative maximum of risk_code and named severity so an event
    labeled HIGH, VERY_HIGH, or CRITICAL is NEVER downgraded below rank 3.
    Unknown severity stays CRITICAL (4), never grouped.
    """
    rc_rank: int | None = None
    if "risk_code" in ev and ev["risk_code"] is not None:
        try:
            rc_rank = max(0, min(4, int(ev["risk_code"])))
        except (TypeError, ValueError):
            rc_rank = None
    sev = str(ev.get("severity") or ev.get("risk_label") or "").strip().upper()
    name_rank = SEV_NAME_TO_RANK.get(sev)
    if rc_rank is not None and name_rank is not None:
        return max(rc_rank, name_rank)
    if rc_rank is not None:
        return rc_rank
    if name_rank is not None:
        return name_rank
    return 4


def _build_dedup_row(
    idx: int,
    sev: int,
    prev_sev: int,
    within_win: int,
    same_beh: int,
    is_first: int,
    cur_cnt: int,
    bb_verdict: int = 0,
    bb_frozen: int = 0,
    bb_stale: int = 1,
    is_protected: int = 1,
) -> str:
    """Build ONE tab-separated honksec-dedup input row (11 columns; v1 ignores columns past 7)."""
    return (
        f"{idx}\t{sev}\t{prev_sev}\t{within_win}\t{same_beh}\t{is_first}\t{cur_cnt}"
        f"\t{int(bb_verdict)}\t{int(bb_frozen)}\t{int(bb_stale)}\t{int(is_protected)}"
    )


def _load_phase2_verdict_helpers(
    verdict_store: Any = None,
    verdicts_path: str | None = None,
) -> tuple[Any, Any]:
    """
    Fail-safe loader for the birdbrain_verdict module and a read-only VerdictStore.
    Looks next to this file (flat install) and in ../../birdbrain/sensor (repo layout).
    Returns (None, None) on any problem, which disables quieting.
    """
    try:
        here = Path(__file__).resolve().parent
        for cand in (here, here.parent.parent / "birdbrain" / "sensor"):
            if (cand / "birdbrain_verdict.py").is_file() and str(cand) not in sys.path:
                sys.path.insert(0, str(cand))
        import birdbrain_verdict  # type: ignore

        store = (
            verdict_store
            if verdict_store is not None
            else birdbrain_verdict.load_verdict_store(
                verdicts_path=verdicts_path or BIRDBRAIN_VERDICTS_PATH,
                db_path=None,
            )
        )
        return birdbrain_verdict, store
    except Exception:
        return None, None


def _phase2_columns(
    ev: dict[str, Any],
    dev_key: str,
    bb_mod: Any,
    vstore: Any,
    enable_phase2: bool,
) -> tuple[int, int, int, int]:
    """
    Return (bb_verdict, bb_frozen, bb_stale, is_protected) for one event.
    Fail-safe: when Phase 2 is disabled, the verdict store is unavailable, or
    anything raises, the result is (0, 0, stale=1, protected=1). The verified
    honksec-dedup 2.0.0 core never returns QUIET_NOMINAL for a stale or
    protected event, so an error can only ever mean "alert as before".
    """
    bb_verdict, bb_frozen, bb_stale, is_protected = 0, 0, 1, 1
    if enable_phase2 and bb_mod is not None and vstore is not None:
        try:
            is_protected = 1 if bb_mod.is_protected_event(ev) else 0
            dv = vstore.lookup(
                ip=str(ev.get("src_ip") or ""),
                mac=str(ev.get("src_mac") or ""),
                entity=dev_key,
            )
            bb_verdict = int(dv.verdict_code)
            bb_frozen = 1 if dv.baseline_frozen else 0
            bb_stale = 1 if dv.stale else 0
        except Exception:
            bb_verdict, bb_frozen, bb_stale, is_protected = 0, 0, 1, 1
    return bb_verdict, bb_frozen, bb_stale, is_protected


def extract_behavior_key(tool_id: str, ev: dict[str, Any]) -> tuple[str, str]:
    src = str(ev.get("src_ip") or ev.get("src_mac") or ev.get("src_name") or "").strip().lower()
    dst = str(ev.get("dst_ip") or "").strip().lower()
    dport = str(ev.get("dst_port") or 0)
    code = str(ev.get("event_code") or ev.get("event_key") or ev.get("kind") or "").strip().upper()
    flags = str(ev.get("flags_csv") or "").strip().lower()
    noise = str(ev.get("noise_reason") or "").strip().lower()
    if tool_id == "goosesentinel" and code == "GOOSESENTINEL_SSH_AUTH_ANOMALY":
        m_fail = re.search(r"failed=(\d+)", str(ev.get("message") or ""))
        auth_kind = "accepted_only" if (m_fail and int(m_fail.group(1)) == 0) else "failed_auth"
        return src, f"{code}|{dst}|{auth_kind}"
    return src, f"{code}|{dst}|{dport}|{flags}|{noise}"


def ensure_repeats_db(db_path: str = DEFAULT_REPEATS_DB) -> sqlite3.Connection:
    p = Path(db_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(p), timeout=10)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS repeat_groups (
            group_key TEXT PRIMARY KEY, source_tool TEXT NOT NULL,
            kept_event_id TEXT NOT NULL, device_key TEXT NOT NULL,
            behavior_sig TEXT NOT NULL, severity_rank INTEGER NOT NULL,
            first_seen_ms INTEGER NOT NULL, last_seen_ms INTEGER NOT NULL,
            repeat_count INTEGER NOT NULL DEFAULT 1
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS repeat_evidence (
            id INTEGER PRIMARY KEY AUTOINCREMENT, group_key TEXT NOT NULL,
            kept_event_id TEXT NOT NULL, ts_ms INTEGER NOT NULL,
            source_tool TEXT NOT NULL, event_code TEXT NOT NULL,
            severity_rank INTEGER NOT NULL, title TEXT NOT NULL, raw_json TEXT NOT NULL
        )
        """
    )
    conn.commit()
    return conn


def decide_via_rattle(rows: list[str]) -> dict[str, dict[str, Any]]:
    if not rows:
        return {}
    payload = "\n".join(rows) + "\n"
    if not LOCAL_ONLY and os.path.isfile(RATTLE_BIN) and os.access(RATTLE_BIN, os.X_OK):
        try:
            proc = subprocess.run([RATTLE_BIN], input=payload, capture_output=True, text=True, timeout=10, check=False)
            if proc.returncode == 0 and proc.stdout.strip():
                out = {str(obj["key"]): obj for ln in proc.stdout.splitlines() if ln.strip() for obj in [json.loads(ln)]}
                if len(out) == len(rows):
                    return out
        except Exception:
            pass
    fallback: dict[str, dict[str, Any]] = {}
    for r in rows:
        cols = r.split("\t")
        key, sev, prev_sev, within_win, same_beh, is_first, cur_cnt = cols[:7]
        if len(cols) >= 11:
            bb_verdict, bb_frozen, bb_stale, is_protected = (int(c) for c in cols[7:11])
        else:
            # 7-column (Phase 1) row: fail-safe, never quiet.
            bb_verdict, bb_frozen, bb_stale, is_protected = 0, 0, 1, 1
        sev, prev_sev, within_win, same_beh, is_first, cur_cnt = (
            int(sev), int(prev_sev), int(within_win), int(same_beh), int(is_first), int(cur_cnt)
        )
        # Mirrors the proved honksec-dedup 2.0.0 rule: QUIET_NOMINAL only for a
        # non-protected LOW/MEDIUM event with a FROZEN, fresh NOMINAL verdict.
        quieted = sev < 3 and is_protected == 0 and bb_frozen >= 1 and bb_stale == 0 and bb_verdict == 2
        grouped = (not quieted) and is_first == 0 and sev < 3 and sev <= prev_sev and within_win >= 1 and same_beh >= 1
        fallback[key] = {
            "key": key,
            "action": "QUIET_NOMINAL" if quieted else ("GROUP_REPEAT" if grouped else "KEEP_NEW"),
            "group_repeat": grouped,
            "quiet_nominal": quieted,
            "new_repeat_count": min(cur_cnt + 1, 1000000) if grouped else 1,
        }
    return fallback


def group_events(
    tool_id: str,
    events: list[dict[str, Any]],
    repeats_db: str = DEFAULT_REPEATS_DB,
    events_db: str = DEFAULT_EVENTS_DB,  # accepted for call compatibility; not written
    window_ms: int = WINDOW_MS,
    verdict_store: Any = None,
    verdicts_path: str | None = None,
    enable_phase2: bool = ENABLE_PHASE2,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Filter a plugin's outgoing events through 6h repeat grouping and the Phase 2 nominal-quiet gate."""
    if not events:
        return [], {"kept": 0, "grouped": 0, "quieted_nominal": 0}
    bb_mod, vstore = (
        _load_phase2_verdict_helpers(verdict_store=verdict_store, verdicts_path=verdicts_path)
        if enable_phase2
        else (None, None)
    )
    conn = ensure_repeats_db(repeats_db)
    kept: list[dict[str, Any]] = []
    grouped_cnt = 0
    quieted_cnt = 0
    try:
        ordered = sorted(events, key=lambda e: int(e.get("ts_ms") or int(time.time() * 1000)))
        for idx, ev in enumerate(ordered):
            ts_ms = int(ev.get("ts_ms") or int(time.time() * 1000))
            sev = severity_rank(ev)
            dev_key, beh_sig = extract_behavior_key(tool_id, ev)
            gkey = f"{tool_id}|{dev_key}|{beh_sig}"
            ev_id = str(ev.get("event_id") or ev.get("id") or f"{tool_id}:{idx}:{ts_ms}")
            row = conn.execute(
                "SELECT kept_event_id, behavior_sig, severity_rank, first_seen_ms, repeat_count FROM repeat_groups WHERE group_key = ?",
                (gkey,),
            ).fetchone()
            if row is None:
                is_first, prev_sev, within_win, same_beh, cur_cnt, kept_ev_id = 1, sev, 0, 1, 0, ev_id
            else:
                kept_ev_id, prev_beh, prev_sev, first_ms, cur_cnt = row
                is_first = 0
                within_win = 1 if (0 <= ts_ms - int(first_ms) <= window_ms) else 0
                same_beh = 1 if prev_beh == beh_sig else 0
            # Phase 2 BirdBrain columns for this event (fail-safe: stale + protected).
            bb_verdict, bb_frozen, bb_stale, is_protected = _phase2_columns(
                ev, dev_key, bb_mod, vstore, enable_phase2
            )
            tsv_row = _build_dedup_row(
                idx, sev, prev_sev, within_win, same_beh, is_first, cur_cnt,
                bb_verdict, bb_frozen, bb_stale, is_protected,
            )
            verdict = decide_via_rattle([tsv_row]).get(str(idx), {})
            if verdict.get("quiet_nominal"):
                # Evidence only: record it, do not return it, and leave the
                # repeat-group state unchanged.
                raw_payload = ev.get("raw_json") if isinstance(ev.get("raw_json"), str) else json.dumps(ev, sort_keys=True)
                conn.execute(
                    "INSERT INTO repeat_evidence (group_key, kept_event_id, ts_ms, source_tool, event_code, severity_rank, title, raw_json) VALUES (?,?,?,?,?,?,?,?)",
                    (gkey, "quieted_nominal", ts_ms, tool_id, str(ev.get("event_code") or ev.get("event_key") or ""), sev, str(ev.get("title") or "")[:240], raw_payload),
                )
                conn.commit()
                quieted_cnt += 1
            elif verdict.get("group_repeat"):
                new_cnt = int(verdict.get("new_repeat_count", cur_cnt + 1))
                conn.execute("UPDATE repeat_groups SET last_seen_ms = ?, repeat_count = ? WHERE group_key = ?", (ts_ms, new_cnt, gkey))
                raw_payload = ev.get("raw_json") if isinstance(ev.get("raw_json"), str) else json.dumps(ev, sort_keys=True)
                conn.execute(
                    "INSERT INTO repeat_evidence (group_key, kept_event_id, ts_ms, source_tool, event_code, severity_rank, title, raw_json) VALUES (?,?,?,?,?,?,?,?)",
                    (gkey, kept_ev_id, ts_ms, tool_id, str(ev.get("event_code") or ev.get("event_key") or ""), sev, str(ev.get("title") or "")[:240], raw_payload),
                )
                conn.commit()
                grouped_cnt += 1
            else:
                if sev <= 2:
                    conn.execute(
                        "INSERT OR REPLACE INTO repeat_groups (group_key, source_tool, kept_event_id, device_key, behavior_sig, severity_rank, first_seen_ms, last_seen_ms, repeat_count) VALUES (?,?,?,?,?,?,?,?,1)",
                        (gkey, tool_id, ev_id, dev_key, beh_sig, sev, ts_ms, ts_ms),
                    )
                    conn.commit()
                kept.append(ev)
    finally:
        conn.close()
    return kept, {"kept": len(kept), "grouped": grouped_cnt, "quieted_nominal": quieted_cnt}
