#!/usr/bin/env python3
"""
===============================================================================
File: henhouse.py
Project: HonkSec — Plugin #13: HenHouse (Backup & Ransomware-Integrity Watcher)
Purpose:
  Strictly passive, read-only backup freshness and ransomware-integrity watcher.
  Monitors:
    1. Local host backup logs (scripts-backup.log, appdata-backup-check.log).
    2. Server Backrest dump status (/var/lib/docker-appdata/backrest/dumps/STATUS) and
       read-only oplog.sqlite (?mode=ro) snapshot counts & failure statuses.
    3. Read-only file-count and ransomware-extension metadata counters on key
       Server backup shares without
       ever modifying any user file or share.

  Classifies every target through the formally verified #![total] Rattle
  binary henhouse-audit on Server via SSH, and posts heartbeat + verified
  events to GooseWatch /api/ingest.

Security & DevSecOps Invariants:
  - Strictly passive/read-only metadata & log checks only.
  - Zero shell=True subprocess calls.
  - Single-instance O_NOFOLLOW 0600 lockfile with fcntl.flock.
  - Atomic 0600 state writes via temp file + os.replace.
===============================================================================
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import shlex
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any

TOOL_ID = "henhouse"
DISPLAY_NAME = "HenHouse"
VERSION = "1.1.0"
DESCRIPTION = (
    "Passive backup freshness & ransomware-integrity watcher (Backrest, "
    "application-data/scripts backups, share churn & extension anomalies) "
    "backed by henhouse-audit."
)

GOOSEWATCH_INGEST_URL = os.environ.get(
    "HENHOUSE_INGEST_URL", "http://192.0.2.33:8095/api/ingest"
)
STATE_PATH = Path(
    os.environ.get("HENHOUSE_STATE_PATH", "/var/lib/honksec/henhouse/state.json")
)
LOCK_PATH = Path(
    os.environ.get("HENHOUSE_LOCK_PATH", "/var/lib/honksec/state/henhouse.lock")
)
SERVER_HOST = os.environ.get("HENHOUSE_SERVER_HOST", "audit@192.0.2.34")
RATTLE_BIN = os.environ.get("HENHOUSE_RATTLE_BIN", "/usr/local/bin/henhouse-audit")
SERVER_IP = os.environ.get("HENHOUSE_SERVER_IP", "192.0.2.34")
LOCAL_IP = os.environ.get("HENHOUSE_LOCAL_IP", "192.0.2.33")
BACKUP_EXT_ALLOWLIST: tuple[str, ...] = tuple(
    p.strip()
    for p in os.environ.get(
        "HENHOUSE_BACKUP_EXT_ALLOWLIST",
        "encrypted-backup-*.tar.gz.enc,*.tar.gz.enc,*.restic.enc",
    ).split(",")
    if p.strip()
)

# Backup share directories on the server to check for file-count churn and
# ransomware-style extensions (comma-separated absolute paths). Default: empty,
# which means the share check is NOT configured. An unconfigured share check is
# reported as "not checked" (a missing-backup finding), never as healthy.
SHARE_DIRS: tuple[str, ...] = tuple(
    d.strip()
    for d in os.environ.get("HENHOUSE_WATCH_SHARES", "").split(",")
    if d.strip()
)

SCRIPTS_BACKUP_LOG = Path(
    os.environ.get("HENHOUSE_SCRIPTS_BACKUP_LOG", "/var/log/honksec/scripts-backup.log")
)
APPDATA_BACKUP_LOG = Path(
    os.environ.get("HENHOUSE_APPDATA_LOG", "/var/log/honksec/appdata-backup-check.log")
)
# Stale limit for the application-data (appdata) backup log, in hours.
# Default 48 h suits a daily backup. A backup that runs less often (for example
# weekly) would be flagged BACKUP_STALE from day 2 onward although it is
# healthy; set this to a little more than the backup interval (for example 192
# = 8 days for a weekly backup). A missing log, a failed backup, or a backup
# older than the limit still alerts.
APPDATA_BACKUP_MAX_AGE_HOURS = int(os.environ.get("HENHOUSE_APPDATA_MAX_AGE_HOURS", "48"))

SEV_TO_CODE = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def acquire_lock(lock_path: Path) -> int | None:
    """Open a 0600 O_NOFOLLOW lockfile and acquire a non-blocking exclusive flock."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(lock_path), flags, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except BlockingIOError:
        os.close(fd)
        return None


def load_state() -> dict[str, Any]:
    """Load persisted HenHouse baseline state."""
    if not STATE_PATH.exists():
        return {}
    try:
        return json.loads(STATE_PATH.read_text(encoding="utf-8"))
    except Exception:
        return {}


def save_state(state: dict[str, Any]) -> None:
    """Atomically write HenHouse baseline state with 0600 permissions."""
    STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE_PATH.with_suffix(".json.tmp")
    fd = os.open(str(tmp), os.O_CREAT | os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(state, fh, indent=2, sort_keys=True)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except Exception:
            pass
        raise
    os.replace(tmp, STATE_PATH)


def age_hours_from_mtime(path: Path, now_s: float) -> int:
    """Return file modification age in whole hours (clamped >= 0)."""
    return max(0, int((now_s - path.stat().st_mtime) // 3600))


def check_local_backup_log(path: Path, max_age_hours: int, now_s: float) -> dict[str, Any]:
    """Passively inspect a local host backup log for missing, failed, or stale status."""
    if not path.exists():
        return {
            "missing": 1,
            "failed": 0,
            "age_hours": 0,
            "max_age_hours": max_age_hours,
            "detail": f"missing log: {path}",
        }
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()[-30:]
    age_h = age_hours_from_mtime(path, now_s)
    failed = 0
    last_line = lines[-1] if lines else ""
    tail_text = "\n".join(lines[-8:]).lower()
    if any(tok in tail_text for tok in ("error:", "failed:", "fatal:", "traceback", "exit code 1")):
        if "failed: none" not in tail_text:
            failed = 1
    return {
        "missing": 0,
        "failed": failed,
        "age_hours": age_h,
        "max_age_hours": max_age_hours,
        "detail": last_line[:160],
    }


def collect_server_backup_and_shares() -> dict[str, Any]:
    """Passively query Server Backrest status + read-only share metadata counters via SSH."""
    remote_sh = (
        "set -u; "
        "echo '===STATUS==='; "
        "if [ -f /var/lib/docker-appdata/backrest/dumps/STATUS ]; then "
        "  stat -c '%Y' /var/lib/docker-appdata/backrest/dumps/STATUS; "
        "  cat /var/lib/docker-appdata/backrest/dumps/STATUS; "
        "else echo 'MISSING'; fi; "
        "echo '===OPLOG==='; "
        "if [ -f /var/lib/docker-appdata/backrest/data/oplog.sqlite ]; then "
        "  sqlite3 'file:/var/lib/docker-appdata/backrest/data/oplog.sqlite?mode=ro' "
        "    \"SELECT COUNT(*), SUM(CASE WHEN status=4 THEN 1 ELSE 0 END), COALESCE(MAX(start_time_ms),0) FROM operations;\" 2>/dev/null || echo 'ERR'; "
        "else echo 'MISSING'; fi; "
        "echo '===SHARES==='; " + ("" if SHARE_DIRS else "echo 'NOT_CONFIGURED'; ") +
        "for d in " + " ".join(shlex.quote(d) for d in SHARE_DIRS) + "; do "
        "  if [ -d \"$d\" ]; then "
        "    fc=$(find \"$d\" -maxdepth 3 -type f 2>/dev/null | wc -l); "
        "    rext=$(find \"$d\" -maxdepth 3 -type f \\( -iname '*.locked' -o -iname '*.encrypted' -o -iname '*.crypt' -o -iname '*.enc' -o -iname '*.akira' -o -iname '*.lockbit' -o -iname '*.ransom' \\) 2>/dev/null | wc -l); "
        "    kbkp=$(find \"$d\" -maxdepth 3 -type f \\( -iname 'encrypted-backup-*.tar.gz.enc' -o -iname '*.tar.gz.enc' -o -iname '*.restic.enc' \\) 2>/dev/null | wc -l); "
        "    echo \"$d|$fc|$rext|$kbkp\"; "
        "  else "
        "    echo \"$d|MISSING|0|0\"; "
        "  fi; "
        "done"
    )
    proc = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", SERVER_HOST, remote_sh],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        return {"reachable": False, "error": proc.stderr.strip()[:200]}

    out: dict[str, Any] = {"reachable": True, "shares": {}, "oplog": None, "status_line": "", "status_mtime": 0}
    section = ""
    for raw in proc.stdout.splitlines():
        line = raw.strip()
        if line in ("===STATUS===", "===OPLOG===", "===SHARES==="):
            section = line
            continue
        if not line:
            continue
        if section == "===STATUS===":
            if line == "MISSING":
                out["status_missing"] = True
            elif line.isdigit() and out["status_mtime"] == 0:
                out["status_mtime"] = int(line)
            else:
                out["status_line"] = line
        elif section == "===OPLOG===":
            if "|" in line:
                parts = line.split("|")
                if len(parts) >= 3 and parts[0].isdigit():
                    out["oplog"] = {
                        "total_ops": int(parts[0]),
                        "failed_ops": int(parts[1] or 0),
                        "last_start_ms": int(parts[2] or 0),
                    }
        elif section == "===SHARES===":
            if line == "NOT_CONFIGURED":
                out["shares_not_configured"] = True
                continue
            parts = line.split("|")
            if len(parts) >= 3:
                dpath, fc_s, rext_s = parts[0], parts[1], parts[2]
                kbkp_s = parts[3] if len(parts) >= 4 else "0"
                if fc_s.isdigit():
                    out["shares"][dpath] = {
                        "file_count": int(fc_s),
                        "ransom_ext_hits": int(rext_s or 0),
                        "known_backup_ext_hits": int(kbkp_s or 0),
                    }
    return out


def classify_via_rattle(tsv_rows: list[str]) -> dict[str, dict[str, Any]]:
    """Invoke formally verified henhouse-audit on Server via SSH (no shell=True)."""
    if not tsv_rows:
        return {}
    payload = "\n".join(tsv_rows) + "\n"
    proc = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", SERVER_HOST, f"{RATTLE_BIN} --summary"],
        input=payload,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"henhouse-audit failed (rc={proc.returncode}): {proc.stderr.strip()}")
    results: dict[str, dict[str, Any]] = {}
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        obj = json.loads(line)
        results[str(obj["target_id"])] = obj
    return results


def push_to_goosewatch(events: list[dict[str, Any]], metadata: dict[str, Any]) -> dict[str, Any]:
    """POST heartbeat + verified backup/integrity events to GooseWatch /api/ingest."""
    payload = {
        "tool_id": TOOL_ID,
        "display_name": DISPLAY_NAME,
        "version": VERSION,
        "description": DESCRIPTION,
        "metadata": metadata,
        "events": events,
    }
    req = urllib.request.Request(
        GOOSEWATCH_INGEST_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def stable_event_id(key: str, ts_ms: int) -> str:
    """Create a deterministic event ID per 6-hour bucket."""
    bucket = ts_ms // (6 * 3600 * 1000)
    digest = hashlib.sha256(f"{TOOL_ID}:{key}:{bucket}".encode("utf-8")).hexdigest()[:16]
    return f"{TOOL_ID}-{digest}"


def main() -> int:
    """Run one passive HenHouse backup & ransomware-integrity check cycle."""
    lock_fd = acquire_lock(LOCK_PATH)
    if lock_fd is None:
        print("[henhouse] skip: another instance is already running", file=sys.stderr)
        return 0

    try:
        now_s = time.time()
        now_ms = int(now_s * 1000)
        state = load_state()
        is_first_run = not bool(state.get("initialized_at_ms"))
        prev_shares: dict[str, dict[str, Any]] = dict(state.get("shares") or {})
        prev_ops: int = int(state.get("backrest_total_ops") or 0)

        targets: dict[str, dict[str, Any]] = {}

        hl = check_local_backup_log(SCRIPTS_BACKUP_LOG, max_age_hours=36, now_s=now_s)
        targets["scripts-backup"] = {**hl, "churn": 0, "ransom_ext": 0, "known_backup_ext": 0, "canary": 0, "snap_drop": 0, "host_ip": LOCAL_IP, "host_name": "local", "share_name": ""}

        ad = check_local_backup_log(APPDATA_BACKUP_LOG, max_age_hours=APPDATA_BACKUP_MAX_AGE_HOURS, now_s=now_s)
        targets["appdata-backup-check"] = {**ad, "churn": 0, "ransom_ext": 0, "known_backup_ext": 0, "canary": 0, "snap_drop": 0, "host_ip": LOCAL_IP, "host_name": "local", "share_name": ""}

        server = collect_server_backup_and_shares()
        curr_shares = dict(prev_shares)
        curr_ops = prev_ops

        if server.get("reachable"):
            status_missing = 1 if server.get("status_missing") or not server.get("status_mtime") else 0
            status_line = str(server.get("status_line") or "")
            status_age_h = max(0, int((now_s - int(server.get("status_mtime") or now_s)) // 3600)) if not status_missing else 0
            status_failed = 1 if ("failed:" in status_line.lower() and "failed: none" not in status_line.lower()) else 0

            oplog = server.get("oplog") or {}
            curr_ops = int(oplog.get("total_ops") or 0)
            snap_drop = 1 if (not is_first_run and prev_ops > 0 and curr_ops < prev_ops) else 0
            targets["server-backrest-dumps"] = {
                "missing": status_missing,
                "failed": status_failed,
                "age_hours": status_age_h,
                "max_age_hours": 36,
                "churn": 0,
                "ransom_ext": 0,
                "known_backup_ext": 0,
                "canary": 0,
                "snap_drop": snap_drop,
                "host_ip": SERVER_IP,
                "host_name": "Server",
                "share_name": "",
                "detail": f"ops={curr_ops} {status_line[:120]}",
            }

            if server.get("shares_not_configured"):
                # No share directories configured: report the share check as not
                # checked (missing), so it is never mistaken for healthy.
                targets["server-shares-not-configured"] = {
                    "missing": 1,
                    "failed": 0,
                    "age_hours": 0,
                    "max_age_hours": 0,
                    "churn": 0,
                    "ransom_ext": 0,
                    "known_backup_ext": 0,
                    "canary": 0,
                    "snap_drop": 0,
                    "host_ip": SERVER_IP,
                    "host_name": "Server",
                    "share_name": "",
                    "detail": "HENHOUSE_WATCH_SHARES is empty; backup shares not checked",
                }
            for share_path, sc in (server.get("shares") or {}).items():
                short = "share-" + Path(share_path).name
                prev_fc = int((prev_shares.get(share_path) or {}).get("file_count") or 0)
                curr_fc = int(sc.get("file_count") or 0)
                churn = abs(curr_fc - prev_fc) if (not is_first_run and prev_fc > 0) else 0
                rext = int(sc.get("ransom_ext_hits") or 0)
                kbkp = int(sc.get("known_backup_ext_hits") or 0)
                targets[short] = {
                    "missing": 0,
                    "failed": 0,
                    "age_hours": 0,
                    "max_age_hours": 0,
                    "churn": churn,
                    "ransom_ext": rext,
                    "known_backup_ext": kbkp,
                    "canary": 0,
                    "snap_drop": 0,
                    "host_ip": SERVER_IP,
                    "host_name": "Server",
                    "share_name": Path(share_path).name,
                    "detail": f"path={share_path} files={curr_fc} prev={prev_fc} ransom_ext={rext} known_backup_ext={kbkp}",
                }
                curr_shares[share_path] = sc

        tsv_rows: list[str] = []
        for tid, t in targets.items():
            tsv_rows.append(
                f"{tid}\t{t['missing']}\t{t['failed']}\t{t['age_hours']}\t{t['max_age_hours']}\t"
                f"{t['churn']}\t{t['ransom_ext']}\t{t['canary']}\t{t['snap_drop']}\t{t.get('known_backup_ext', 0)}"
            )

        classified = classify_via_rattle(tsv_rows) if server.get("reachable") else {}
        ingest_events: list[dict[str, Any]] = []

        for tid, verdict in classified.items():
            if not verdict.get("alertable"):
                continue
            t = targets[tid]
            sev = str(verdict.get("severity") or "MEDIUM")
            risk_code = SEV_TO_CODE.get(sev, 2)
            reasons = verdict.get("reason_codes") or []
            kind = "ransomware_integrity" if verdict.get("ransomware_burst") else "backup_integrity"
            title = f"HenHouse {sev}: {tid} ({', '.join(reasons)})"
            msg = (
                f"target={tid} age={t['age_hours']}h/{t['max_age_hours']}h "
                f"churn={t['churn']} ransom_ext={t['ransom_ext']} "
                f"score={verdict.get('risk_score')} detail={t.get('detail', '')}"
            )
            host_ip = str(t.get("host_ip") or SERVER_IP)
            host_name = str(t.get("host_name") or "Server")
            share_name = str(t.get("share_name") or "")
            src_device = f"share:{share_name}" if share_name else f"backup:{tid}"
            ingest_events.append(
                {
                    "id": stable_event_id(f"{kind}:{tid}", now_ms),
                    "ts_ms": now_ms,
                    "kind": kind,
                    "event_key": f"{kind}:{tid}",
                    "title": title,
                    "message": msg,
                    "src_ip": host_ip,
                    "src_mac": "",
                    "src_name": host_name,
                    "src_hostname": host_name,
                    "src_device": src_device,
                    "dst_ip": "",
                    "risk_code": risk_code,
                    "risk_label": sev,
                    "flags_mask": 0,
                    "flags_csv": ",".join(reasons),
                    "actionable": True,
                    "raw_json": json.dumps(
                        {
                            "rattle_core": "henhouse-audit",
                            "rattle_version": VERSION,
                            "host_ip": host_ip,
                            "host_name": host_name,
                            "share_name": share_name,
                            "src_device": src_device,
                            "verdict": verdict,
                            "telemetry": t,
                        }
                    ),
                }
            )

        backup_health = {
            "degraded": any(bool(v.get("alertable")) for v in classified.values()),
            "degraded_targets": [tid for tid, v in classified.items() if v.get("alertable")],
            "target_severities": {tid: str(v.get("severity") or "INFO") for tid, v in classified.items()},
            "checked_at_ms": now_ms,
        }
        save_state(
            {
                "initialized_at_ms": state.get("initialized_at_ms") or now_ms,
                "updated_at_ms": now_ms,
                "backrest_total_ops": curr_ops,
                "shares": curr_shares,
                "backup_health": backup_health,
            }
        )

        metadata = {
            "rattle_core": "henhouse-audit",
            "first_run": is_first_run,
            "server_reachable": bool(server.get("reachable")),
            "targets_checked": len(targets),
            "backrest_total_ops": curr_ops,
            "shares_monitored": len(curr_shares),
            "events_emitted": len(ingest_events),
        }
        resp = push_to_goosewatch(ingest_events, metadata)
        print(
            f"[henhouse] ok: targets={len(targets)} ops={curr_ops} shares={len(curr_shares)} "
            f"first_run={is_first_run} events={len(ingest_events)} ingest={resp}"
        )
        if not SHARE_DIRS:
            print("[henhouse] not checked: backup shares (HENHOUSE_WATCH_SHARES is empty); reported as missing, not healthy")
        return 0
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)
        except Exception:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
