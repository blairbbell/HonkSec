#!/usr/bin/env python3
"""
================================================================================
File: flockwatch.py
Project: FlockWatch (HonkSec Plugin #8 — Performance, Hang & Retry-Loop Monitor)
Purpose:
  Ultra-lightweight, single-shot performance and health monitor for all HonkSec
  resources on the sensor host. Runs every 5 minutes under cron + flock with
  near-zero CPU/RAM overhead using only the Python 3 standard library.

  Telemetry Collected:
    - Local host vitals (/proc/loadavg, /proc/meminfo, thermal_zone0, root disk)
    - GooseWatch Commander service (systemctl --user show, /proc RSS/CPU, HTTP
      /api/feeds liveness probe, 1-hour restart counter)
    - SQLite database & WAL file sizes (events.db, events.db-wal)
    - Active HonkSec single-shot sensor processes in /proc (elapsed runtime,
      RSS, hung-process detection > 300s)
    - Registered HonkSec tool feeds from GooseWatch SQLite (?mode=ro):
      heartbeat ages, recent duration_ms metadata, and 1-hour failure counts

  Verification & Bounded Self-Healing:
    - Pipes 14-column TSV telemetry rows to the formally verified Rattle
      binary (/usr/local/bin/flockwatch-audit --audit --summary, compiled under
      #![total] + AnTT with zero axioms).
    - Executes ONLY strictly bounded self-healing when recommended by Rattle:
        1. Kill genuinely hung single-shot HonkSec sensor scripts (> 300s)
        2. Clean genuinely orphaned stale /tmp/goose*.cron.lock files
        3. Run PRAGMA wal_checkpoint(TRUNCATE) ONLY when WAL >= 32 MB
        4. Restart honeypot-web.service ONLY after consecutive HTTP health
           failures AND strictly under a 2-restarts/hour circuit breaker
           (if breached, stops restarting and emits CRITICAL toxic_retry_loop)
    - NEVER touches, stops, or restarts any Docker containers or system
      daemons.

  Reporting:
    - Posts telemetry samples & self-heal audit entries to GooseWatch Commander
      (POST /api/flockwatch/sample) for the UI health strip, FlockWatch tab,
      and GooseIntel/PelicanBrief 24-hour performance rollups.
    - Posts heartbeat and deduplicated non-healthy findings to POST /api/ingest
      with source_tool="flockwatch" and kind="flock".
================================================================================
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

# -----------------------------------------------------------------------------
# Configuration & Constants
# -----------------------------------------------------------------------------
TOOL_ID = "flockwatch"
DISPLAY_NAME = "FlockWatch"
VERSION = "1.0.0"
DESCRIPTION = (
    "Ultra-lightweight HonkSec performance, hang, and toxic-retry-loop monitor "
    "with bounded self-healing (Rattle flockwatch-audit)"
)

# How GooseWatch explains this plugin's events. Plain data, sent in the heartbeat's metadata.
# Fields: "Plugin descriptor" in honksec_common/README.md. Each event has three flags: the
# plugin's name, the classification and the recommended action. Keep them in step with
# rattle/src/main.rt. There are no event_keys, because the events don't send one.
PLUGIN_CONTRACT = {
    "contract_version": 1,
    "tool_id": TOOL_ID,
    "category": "health",
    "heartbeat_interval_sec": 300,
    "entity_types": ["host", "service"],
    "flags": {
        "flockwatch": {
            "label": "HonkSec health",
            "meaning": "This is about how HonkSec itself is running, not about an attack.",
            "check": [],
        },
        "toxic_retry_loop": {
            "label": "Failing repeatedly",
            "meaning": "It failed at least 6 times, or was restarted at least 3 times, within an hour.",
            "check": ["Read its log for the error that repeats, and fix that before you restart it."],
        },
        "process_hung": {
            "label": "Not responding",
            "meaning": "It ran for 5 minutes or longer without finishing, or the dashboard stopped answering.",
            "check": ["Check whether the machine or service it was waiting for is reachable."],
        },
        "feed_stale": {
            "label": "Stopped reporting",
            "meaning": "Its last report is much older than its schedule allows, so what it watches is not being checked.",
            "check": ["Check that its scheduled job still runs, then run it by hand and read the output."],
        },
        "wal_bloat": {
            "label": "Database log too large",
            "meaning": "The event database's write-ahead log reached 32 MB, which slows the dashboard down.",
            "check": ["If it does not shrink by itself, look for a program that keeps the database open."],
        },
        "resource_pressure": {
            "label": "Machine under strain",
            "meaning": "The machine is short on memory, hot or overloaded, or one HonkSec program uses a lot of memory.",
            "check": ["See what else is running on that machine, and check its cooling."],
        },
        "slow_run": {
            "label": "Slow run",
            "meaning": "Its last run took longer than 30 seconds.",
            "check": ["One slow run is harmless. If it repeats, check the network and the machines it reads from."],
        },
        "healthy": {"label": "Healthy", "meaning": "Nothing is wrong.", "check": []},
        "no_action": {"label": "No automatic fix", "meaning": "FlockWatch does nothing about this by itself.", "check": []},
        "wal_checkpoint": {
            "label": "Fix: shrink the log",
            "meaning": "The recommended fix is to write the database log back into the database.",
            "check": [],
        },
        "kill_hung_sensor": {
            "label": "Fix: stop the plugin",
            "meaning": "The recommended fix is to stop the run that hangs. The next scheduled run starts normally.",
            "check": [],
        },
        "restart_with_breaker": {
            "label": "Fix: restart",
            "meaning": "The recommended fix is to restart the dashboard, at most twice an hour.",
            "check": [],
        },
        "circuit_break_alert": {
            "label": "Needs a person",
            "meaning": "Restarting again would not help, so FlockWatch leaves it alone.",
            "check": [],
        },
    },
}

GOOSEWATCH_BASE_URL = os.environ.get(
    "FLOCKWATCH_GOOSEWATCH_URL", "http://127.0.0.1:8095"
).rstrip("/")
EVENTS_DB_PATH = Path(
    os.environ.get("FLOCKWATCH_EVENTS_DB", "/var/lib/honksec/events.db")
)
STATE_DIR = Path(os.environ.get("FLOCKWATCH_STATE_DIR", "/var/lib/honksec/flockwatch"))
STATE_PATH = STATE_DIR / "state.json"
LOCK_PATH = Path(os.environ.get("FLOCKWATCH_LOCK_PATH", "/tmp/flockwatch.lock"))
LOGS_DIR = Path(os.environ.get("FLOCKWATCH_LOGS_DIR", "/var/log/honksec"))

REMOTE_SSH_TARGET = os.environ.get("FLOCKWATCH_REMOTE_SSH", "")
RATTLE_BIN = os.environ.get("FLOCKWATCH_RATTLE_BIN", "/usr/local/bin/flockwatch-audit")
SSH_TIMEOUT_SEC = int(os.environ.get("FLOCKWATCH_SSH_TIMEOUT", "20"))
GOOSEWATCH_SERVICE = os.environ.get("FLOCKWATCH_GW_SERVICE", "honeypot-web.service")

HUNG_THRESHOLD_SEC = 300

# The only settings that GooseWatch may show. Values of the sensitive ones never leave this
# machine; they are listed so that the dashboard can say "configured", and so that they are
# taken out of error texts.
REPORTED_SETTINGS = (
    {"name": "FLOCKWATCH_SSH_TIMEOUT", "label": "Seconds to wait for the scorer",
     "value": SSH_TIMEOUT_SEC, "default": 20, "minimum": 1, "maximum": 300},
    {"name": "FLOCKWATCH_REMOTE_SSH", "label": "SSH target of the scorer (empty: this machine)",
     "value": REMOTE_SSH_TARGET, "sensitive": True},
    {"name": "FLOCKWATCH_GOOSEWATCH_URL", "label": "GooseWatch address", "value": GOOSEWATCH_BASE_URL,
     "sensitive": True},
)


def _load_run_report():
    """
    Return honksec_common's RunReport, which tells GooseWatch how a run went. Without that
    package, return a stand-in whose methods do nothing, so the sensor works the same.
    """
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    if os.path.isdir(os.path.join(root, "honksec_common")) and root not in sys.path:
        sys.path.append(root)  # repository layout; a copy next to this file is found anyway
    try:
        from honksec_common.run_report import RunReport
        return RunReport
    except Exception:
        class NoReport:
            """Stands in for RunReport: every method accepts anything and returns an empty dict."""

            def __init__(self, *_args, **_kwargs) -> None:
                self.rows = 0

            def __getattr__(self, _name):
                return lambda *_args, **_kwargs: {}

        return NoReport


RunReport = _load_run_report()
RUN = RunReport(TOOL_ID, engine="rattle", settings=REPORTED_SETTINGS)  # replaced at the start of each run


def _ensure_user_bus_env() -> None:
    """
    Cron runs jobs without a login session, so XDG_RUNTIME_DIR and
    DBUS_SESSION_BUS_ADDRESS are unset and "systemctl --user" cannot reach the
    per-user systemd bus ("Failed to connect to user scope bus"). That made
    FlockWatch read the GooseWatch service as inactive (MainPID 0, RSS 0) and
    falsely classify a healthy GooseWatch as process_hung. Point systemctl at
    the standard user runtime dir when those variables are missing.
    """
    runtime_dir = f"/run/user/{os.getuid()}"
    if not os.environ.get("XDG_RUNTIME_DIR") and os.path.isdir(runtime_dir):
        os.environ["XDG_RUNTIME_DIR"] = runtime_dir
    bus = os.path.join(os.environ.get("XDG_RUNTIME_DIR", runtime_dir), "bus")
    if not os.environ.get("DBUS_SESSION_BUS_ADDRESS") and os.path.exists(bus):
        os.environ["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={bus}"


_ensure_user_bus_env()
WAL_CHECKPOINT_MB = 32.0
MAX_GW_RESTARTS_1H = 2

# Strictly allow-listed single-shot HonkSec sensor script basenames eligible
# for hung-process termination (never includes honeypot-web.py or flockwatch.py).
ALLOWED_SENSOR_SCRIPTS = {
    "honeypot-collector.py": "unifi",
    "gooseeye.py": "gooseeye",
    "goosesentinel.py": "goosesentinel",
    "goosebeacon.py": "goosebeacon",
    "goosesupply.py": "goosesupply",
    "goosetrap.py": "goosetrap",
    "gooseedge.py": "gooseedge",
    "goosechain.py": "goosechain",
    "gooseintel.py": "gooseintel",
    "pelicanbrief.py": "pelicanbrief",
}

SEV_TO_RISK_CODE = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}


# -----------------------------------------------------------------------------
# State Management
# -----------------------------------------------------------------------------
def load_state() -> dict[str, Any]:
    """Load persisted circuit-breaker & dedup state from STATE_PATH."""
    if not STATE_PATH.exists():
        return {"gw_restarts": [], "last_verdicts": {}, "heals": []}
    try:
        data = json.loads(STATE_PATH.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data.setdefault("gw_restarts", [])
            data.setdefault("last_verdicts", {})
            data.setdefault("heals", [])
            return data
    except Exception:
        pass
    return {"gw_restarts": [], "last_verdicts": {}, "heals": []}


def save_state(state: dict[str, Any]) -> None:
    """Atomically write updated state JSON to STATE_PATH."""
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = STATE_PATH.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")
    tmp.replace(STATE_PATH)


# -----------------------------------------------------------------------------
# Lightweight Host, DB, Service & Process Collectors (stdlib + /proc only)
# -----------------------------------------------------------------------------
def collect_local_host_vitals() -> dict[str, Any]:
    """Read Local load averages, RAM, CPU temperature, and root disk usage."""
    load_1m = load_5m = load_15m = 0.0
    try:
        parts = Path("/proc/loadavg").read_text(encoding="utf-8").split()
        load_1m, load_5m, load_15m = float(parts[0]), float(parts[1]), float(parts[2])
    except Exception:
        pass

    mem_total_kb = mem_avail_kb = 0
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                mem_total_kb = int(line.split()[1])
            elif line.startswith("MemAvailable:"):
                mem_avail_kb = int(line.split()[1])
    except Exception:
        pass

    mem_total_mb = mem_total_kb // 1024
    mem_avail_mb = mem_avail_kb // 1024
    mem_used_mb = max(0, mem_total_mb - mem_avail_mb)

    temp_c = 0.0
    try:
        raw_t = Path("/sys/class/thermal/thermal_zone0/temp").read_text(encoding="utf-8").strip()
        temp_c = round(int(raw_t) / 1000.0, 1)
    except Exception:
        pass

    disk_pct = 0.0
    disk_free_gb = 0.0
    try:
        du = shutil.disk_usage("/")
        disk_pct = round((du.used / du.total) * 100.0, 1) if du.total else 0.0
        disk_free_gb = round(du.free / (1024.0 ** 3), 2)
    except Exception:
        pass

    return {
        "load_1m": round(load_1m, 2),
        "load_5m": round(load_5m, 2),
        "load_15m": round(load_15m, 2),
        "mem_total_mb": mem_total_mb,
        "mem_avail_mb": mem_avail_mb,
        "mem_used_mb": mem_used_mb,
        "temp_c": temp_c,
        "disk_pct": disk_pct,
        "disk_free_gb": disk_free_gb,
    }


def collect_sqlite_vitals() -> dict[str, Any]:
    """Read SQLite main DB and WAL file sizes in megabytes."""
    db_bytes = EVENTS_DB_PATH.stat().st_size if EVENTS_DB_PATH.exists() else 0
    wal_path = Path(str(EVENTS_DB_PATH) + "-wal")
    wal_bytes = wal_path.stat().st_size if wal_path.exists() else 0
    return {
        "db_size_mb": round(db_bytes / (1024.0 * 1024.0), 2),
        "wal_size_mb": round(wal_bytes / (1024.0 * 1024.0), 2),
    }


def probe_goosewatch_http(attempts: int = 2, delay_sec: float = 2.0) -> bool:
    """
    Probe GooseWatch Commander /api/feeds endpoint. Retries once after a short
    delay so a transient busy response never triggers a false restart.
    """
    url = f"{GOOSEWATCH_BASE_URL}/api/feeds"
    for i in range(attempts):
        try:
            req = urllib.request.Request(url, method="GET")
            with urllib.request.urlopen(req, timeout=5) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            pass
        if i + 1 < attempts:
            time.sleep(delay_sec)
    return False


def collect_goosewatch_service(restarts_1h_tracked: int) -> dict[str, Any]:
    """Inspect honeypot-web.service state, PID, RSS, CPU %, and HTTP health."""
    props: dict[str, str] = {}
    try:
        out = subprocess.check_output(
            [
                "systemctl",
                "--user",
                "show",
                GOOSEWATCH_SERVICE,
                "--property=ActiveState,SubState,MainPID,MemoryCurrent,NRestarts",
            ],
            text=True,
            timeout=5,
            stderr=subprocess.DEVNULL,
        )
        for line in out.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                props[k.strip()] = v.strip()
    except Exception:
        pass

    pid = int(props.get("MainPID") or "0") if (props.get("MainPID") or "").isdigit() else 0
    rss_kb = 0
    cpu_pct = 0.0
    if pid > 0:
        try:
            ps_out = subprocess.check_output(
                ["ps", "-o", "rss=,pcpu=", "-p", str(pid)],
                text=True,
                timeout=3,
                stderr=subprocess.DEVNULL,
            ).strip()
            parts = ps_out.split()
            if len(parts) >= 2:
                rss_kb = int(parts[0])
                cpu_pct = float(parts[1])
        except Exception:
            pass

    http_ok = probe_goosewatch_http(attempts=2, delay_sec=1.5)
    active = props.get("ActiveState", "unknown") == "active"

    return {
        "active": active,
        "http_ok": http_ok,
        "pid": pid,
        "rss_kb": rss_kb,
        "rss_mb": round(rss_kb / 1024.0, 2),
        "cpu_pct": round(cpu_pct, 2),
        "restarts_1h": restarts_1h_tracked,
    }


def scan_active_honksec_procs() -> dict[str, list[dict[str, Any]]]:
    """
    Scan /proc for currently running HonkSec single-shot sensor processes.
    Returns a map of tool_id -> list of {pid, script, elapsed_sec, rss_kb}.
    """
    found: dict[str, list[dict[str, Any]]] = {}
    my_pid = os.getpid()
    try:
        uptime_sec = float(Path("/proc/uptime").read_text(encoding="utf-8").split()[0])
    except Exception:
        return found
    clk_tck = os.sysconf(os.sysconf_names["SC_CLK_TCK"])

    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid == my_pid:
            continue
        try:
            cmdline_raw = (entry / "cmdline").read_bytes()
            if not cmdline_raw:
                continue
            argv = [a.decode("utf-8", errors="ignore") for a in cmdline_raw.split(b"\x00") if a]
            matched_tool = None
            matched_script = None
            for arg in argv:
                base = os.path.basename(arg)
                if base in ALLOWED_SENSOR_SCRIPTS and (
                    "/opt/honksec/" in arg or arg == base
                ):
                    matched_tool = ALLOWED_SENSOR_SCRIPTS[base]
                    matched_script = base
                    break
            if not matched_tool:
                continue

            # Compute process elapsed seconds from /proc/<pid>/stat field 22 (starttime)
            stat_txt = (entry / "stat").read_text(encoding="utf-8")
            rparen = stat_txt.rfind(")")
            if rparen == -1:
                continue
            fields = stat_txt[rparen + 2 :].split()
            if len(fields) < 20:
                continue
            start_ticks = int(fields[19])
            elapsed_sec = max(0, int(uptime_sec - (start_ticks / clk_tck)))

            rss_kb = 0
            for sline in (entry / "status").read_text(encoding="utf-8").splitlines():
                if sline.startswith("VmRSS:"):
                    rss_kb = int(sline.split()[1])
                    break

            found.setdefault(matched_tool, []).append(
                {
                    "pid": pid,
                    "script": matched_script,
                    "elapsed_sec": elapsed_sec,
                    "rss_kb": rss_kb,
                }
            )
        except (FileNotFoundError, ProcessLookupError, PermissionError, ValueError):
            continue
    return found


def read_registered_feeds() -> dict[str, dict[str, Any]]:
    """
    Read registered HonkSec tool feeds from GooseWatch SQLite in strictly
    read-only mode (?mode=ro). Undeployed future tools are not present and
    therefore never trigger false-positive staleness alerts.
    """
    feeds: dict[str, dict[str, Any]] = {}
    if not EVENTS_DB_PATH.exists():
        return feeds
    try:
        uri = f"file:{EVENTS_DB_PATH}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=5)
        conn.row_factory = sqlite3.Row
        try:
            for row in conn.execute(
                "SELECT tool_id, last_heartbeat_ms, status, metadata_json FROM tool_feeds"
            ).fetchall():
                tid = str(row["tool_id"])
                try:
                    meta = json.loads(row["metadata_json"] or "{}")
                except Exception:
                    meta = {}
                feeds[tid] = {
                    "last_heartbeat_ms": int(row["last_heartbeat_ms"] or 0),
                    "status": str(row["status"] or "ONLINE"),
                    "metadata": meta,
                }
        finally:
            conn.close()
    except Exception:
        pass
    return feeds


def count_recent_log_errors(tool_id: str) -> int:
    """
    Lightweight check of the tail of /var/log/honksec/<tool_id>.log (only if the
    file was modified within the last hour) to detect repeated crashes/errors.
    """
    log_name = "honeypot-collector.log" if tool_id == "unifi" else f"{tool_id}.log"
    p = LOGS_DIR / log_name
    if not p.exists():
        return 0
    try:
        st = p.stat()
        if (time.time() - st.st_mtime) > 3600:
            return 0
        # Read at most the last 16 KiB to keep memory & I/O near zero
        with p.open("rb") as f:
            size = st.st_size
            f.seek(max(0, size - 16384))
            tail = f.read().decode("utf-8", errors="ignore")
        errs = 0
        for line in tail.splitlines()[-80:]:
            if "Traceback (most recent call last):" in line or "CRITICAL:" in line:
                errs += 1
        return errs
    except Exception:
        return 0


# -----------------------------------------------------------------------------
# Remote Rattle Classifier Invocation (flockwatch-audit)
# -----------------------------------------------------------------------------
def run_rattle_audit(tsv_payload: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """
    Pipe 14-column TSV telemetry rows to the formally verified Rattle binary
    (/usr/local/bin/flockwatch-audit --audit --summary) over SSH and parse the
    7-column verdict rows plus deterministic Flock Health Score & Grade.
    """
    if REMOTE_SSH_TARGET:
        cmd = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            REMOTE_SSH_TARGET,
            f"{RATTLE_BIN} --audit --summary",
        ]
    else:
        cmd = [RATTLE_BIN, "--audit", "--summary"]
    proc = subprocess.run(
        cmd,
        input=tsv_payload,
        text=True,
        capture_output=True,
        timeout=SSH_TIMEOUT_SEC,
        check=True,
    )

    verdicts: list[dict[str, Any]] = []
    for line in proc.stdout.splitlines():
        cols = line.strip().split("\t")
        if len(cols) != 7:
            continue
        verdicts.append(
            {
                "resource": cols[0],
                "kind": cols[1],
                "severity": cols[2],
                "classification": cols[3],
                "recommended_action": cols[4],
                "actionable": cols[5] == "1",
                "penalty": int(cols[6]),
            }
        )

    summary: dict[str, Any] = {"health_score": 100, "health_grade": "A+"}
    for line in proc.stderr.splitlines():
        if line.startswith("SUMMARY\t"):
            for kv in line.split("\t")[1:]:
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    summary[k] = int(v) if v.isdigit() else v
    return verdicts, summary


# -----------------------------------------------------------------------------
# Bounded, Safe Self-Healing Actions
# -----------------------------------------------------------------------------
def heal_orphaned_cron_locks(now_ms: int) -> list[dict[str, Any]]:
    """
    Remove genuinely corrupt/orphaned non-empty /tmp/goose*.cron.lock files
    that are older than 1 hour AND not held by any active process (verified
    via non-blocking flock).

    Normal 0-byte sentinel files created by /usr/bin/flock are intentionally
    persistent and their mtime never updates on lock/unlock; they are skipped
    to avoid spurious self-heal noise and flock inode race conditions.
    """
    heals: list[dict[str, Any]] = []
    now_s = time.time()
    for p in Path("/tmp").glob("goose*.cron.lock"):
        fd = -1
        try:
            # Never follow symlinks: a symlink planted in /tmp
            # could otherwise make FlockWatch inspect or delete an unrelated file.
            st = p.lstat()
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                continue
            # Normal flock(1) sentinel files are 0 bytes and persist indefinitely.
            if st.st_size == 0:
                continue
            if (now_s - st.st_mtime) < 3600:
                continue
            fd = os.open(str(p), os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode) or (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
                continue  # replaced or not the regular file we inspected
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                continue
            # Non-empty, unlocked, and untouched for > 1h -> stale/corrupt lock.
            # Re-check right before unlinking that the path still names the same
            # regular file (and is not a symlink swapped in meanwhile).
            now_st = p.lstat()
            if stat.S_ISLNK(now_st.st_mode) or (now_st.st_dev, now_st.st_ino) != (fst.st_dev, fst.st_ino):
                continue
            p.unlink(missing_ok=True)
            heals.append(
                {
                    "ts_ms": now_ms,
                    "resource": p.name,
                    "action": "clear_orphaned_lock",
                    "outcome": "ok",
                    "detail": f"Removed stale non-empty lockfile {p} ({st.st_size}B, stale > 3600s, unlocked)",
                }
            )
        except Exception:
            continue
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
    return heals


def execute_bounded_heals(
    verdicts: list[dict[str, Any]],
    active_procs: dict[str, list[dict[str, Any]]],
    sqlite_vitals: dict[str, Any],
    gw_vitals: dict[str, Any],
    state: dict[str, Any],
    now_ms: int,
) -> list[dict[str, Any]]:
    """
    Execute strictly bounded self-healing actions recommended by Rattle's
    formally verified flockwatch-audit binary. Never touches Docker containers
    or system daemons.
    """
    heals: list[dict[str, Any]] = []
    heals.extend(heal_orphaned_cron_locks(now_ms))

    for v in verdicts:
        res = v["resource"]
        act = v["recommended_action"]

        if act == "kill_hung_sensor":
            for pinfo in active_procs.get(res, []):
                if pinfo["elapsed_sec"] < HUNG_THRESHOLD_SEC:
                    continue
                pid = pinfo["pid"]
                try:
                    os.kill(pid, signal.SIGTERM)
                    time.sleep(2.0)
                    try:
                        os.kill(pid, 0)
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    heals.append(
                        {
                            "ts_ms": now_ms,
                            "resource": res,
                            "action": "kill_hung_sensor",
                            "outcome": "ok",
                            "detail": (
                                f"Terminated hung sensor {pinfo['script']} "
                                f"(PID {pid}, runtime {pinfo['elapsed_sec']}s > {HUNG_THRESHOLD_SEC}s)"
                            ),
                        }
                    )
                except Exception as exc:
                    heals.append(
                        {
                            "ts_ms": now_ms,
                            "resource": res,
                            "action": "kill_hung_sensor",
                            "outcome": "error",
                            "detail": f"Failed to kill PID {pid}: {exc}",
                        }
                    )

        elif act == "wal_checkpoint" and sqlite_vitals["wal_size_mb"] >= WAL_CHECKPOINT_MB:
            try:
                conn = sqlite3.connect(str(EVENTS_DB_PATH), timeout=15)
                try:
                    row = conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
                    conn.commit()
                finally:
                    conn.close()
                heals.append(
                    {
                        "ts_ms": now_ms,
                        "resource": "sqlite_db",
                        "action": "wal_checkpoint",
                        "outcome": "ok",
                        "detail": (
                            f"Checkpointed events.db-wal ({sqlite_vitals['wal_size_mb']} MB >= "
                            f"{WAL_CHECKPOINT_MB} MB); result={row}"
                        ),
                    }
                )
            except Exception as exc:
                heals.append(
                    {
                        "ts_ms": now_ms,
                        "resource": "sqlite_db",
                        "action": "wal_checkpoint",
                        "outcome": "error",
                        "detail": f"WAL checkpoint failed: {exc}",
                    }
                )

        elif act == "restart_with_breaker" and res == "goosewatch":
            # Double-check circuit breaker (max 2 restarts/hour) and HTTP liveness
            now_s = time.time()
            recent = [t for t in state.get("gw_restarts", []) if (now_s - t) < 3600]
            state["gw_restarts"] = recent
            if gw_vitals["http_ok"]:
                continue
            if len(recent) >= MAX_GW_RESTARTS_1H:
                heals.append(
                    {
                        "ts_ms": now_ms,
                        "resource": "goosewatch",
                        "action": "circuit_break_alert",
                        "outcome": "tripped",
                        "detail": (
                            f"Circuit breaker tripped ({len(recent)} restarts in 1h >= "
                            f"{MAX_GW_RESTARTS_1H}); refusing further restarts"
                        ),
                    }
                )
                continue
            try:
                subprocess.run(
                    ["systemctl", "--user", "restart", GOOSEWATCH_SERVICE],
                    check=True,
                    timeout=15,
                )
                recent.append(now_s)
                state["gw_restarts"] = recent
                time.sleep(2.0)
                recovered = probe_goosewatch_http(attempts=2, delay_sec=1.5)
                heals.append(
                    {
                        "ts_ms": now_ms,
                        "resource": "goosewatch",
                        "action": "restart_with_breaker",
                        "outcome": "ok" if recovered else "degraded",
                        "detail": (
                            f"Restarted {GOOSEWATCH_SERVICE} ({len(recent)}/{MAX_GW_RESTARTS_1H} in 1h); "
                            f"http_recovered={recovered}"
                        ),
                    }
                )
            except Exception as exc:
                heals.append(
                    {
                        "ts_ms": now_ms,
                        "resource": "goosewatch",
                        "action": "restart_with_breaker",
                        "outcome": "error",
                        "detail": f"Restart failed: {exc}",
                    }
                )

    return heals


# -----------------------------------------------------------------------------
# HTTP Posting to GooseWatch Commander
# -----------------------------------------------------------------------------
def http_post_json(url: str, payload: dict[str, Any]) -> dict[str, Any]:
    """POST JSON payload to GooseWatch Commander with compact timeout."""
    data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8") or "{}")


def report_failed_run(metadata: dict[str, Any]) -> None:
    """Tell GooseWatch that this run failed. It does not count as a heartbeat there."""
    http_post_json(
        f"{GOOSEWATCH_BASE_URL}/api/ingest",
        {
            "tool_id": TOOL_ID,
            "display_name": DISPLAY_NAME,
            "version": VERSION,
            "description": DESCRIPTION,
            "metadata": metadata,
            "events": [],
        },
    )


# -----------------------------------------------------------------------------
# Main Single-Shot Execution
# -----------------------------------------------------------------------------
def main() -> int:
    """Run one check, unless another one is still running, and report how it went."""
    global RUN
    start_ms = int(time.time() * 1000)
    RUN = RunReport(TOOL_ID, engine="rattle", settings=REPORTED_SETTINGS)

    # Single-instance lock via fcntl.flock
    LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    # Open the lockfile without following symlinks and with owner-only permissions
    # (O_NOFOLLOW fails if LOCK_PATH is a symlink). DevSecOps hardening.
    try:
        lock_raw_fd = os.open(
            str(LOCK_PATH), os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600
        )
    except OSError as exc:
        print(f"flockwatch: cannot open lockfile {LOCK_PATH} safely: {exc}")
        return 1
    lock_fd = os.fdopen(lock_raw_fd, "w", encoding="utf-8")
    try:
        fcntl.flock(lock_fd.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("flockwatch: another instance is already running; exiting cleanly.")
        return 0

    try:
        now_s = time.time()
        now_ms = int(now_s * 1000)
        state = load_state()

        # Prune GooseWatch restart timestamps to rolling 1-hour window
        state["gw_restarts"] = [
            float(t) for t in state.get("gw_restarts", []) if (now_s - float(t)) < 3600
        ]
        gw_restarts_1h = len(state["gw_restarts"])

        # Collect all lightweight vitals
        local_vitals = collect_local_host_vitals()
        sqlite_vitals = collect_sqlite_vitals()
        gw_vitals = collect_goosewatch_service(gw_restarts_1h)
        active_procs = scan_active_honksec_procs()
        feeds = read_registered_feeds()
        if not feeds:
            RUN.problem("no plugins were found in the GooseWatch archive, so none were checked")

        # Build 14-column TSV telemetry rows for Rattle flockwatch-audit
        # Columns: resource kind runtime_ms rss_kb cpu_pct_x10 heartbeat_age_sec
        #          failures_1h restarts_1h hung_sec db_mb wal_mb load_x100
        #          mem_avail_mb temp_c_x10
        raw_metrics: dict[str, dict[str, Any]] = {}
        tsv_lines = [
            "resource\tkind\truntime_ms\trss_kb\tcpu_pct_x10\theartbeat_age_sec\t"
            "failures_1h\trestarts_1h\thung_sec\tdb_mb\twal_mb\tload_x100\t"
            "mem_avail_mb\ttemp_c_x10"
        ]

        def add_row(
            resource: str,
            kind: str,
            runtime_ms: int = 0,
            rss_kb: int = 0,
            cpu_pct_x10: int = 0,
            heartbeat_age_sec: int = 0,
            failures_1h: int = 0,
            restarts_1h: int = 0,
            hung_sec: int = 0,
            db_mb: int = 0,
            wal_mb: int = 0,
            load_x100: int = 0,
            mem_avail_mb: int = 0,
            temp_c_x10: int = 0,
        ) -> None:
            raw_metrics[resource] = {
                "resource": resource,
                "kind": kind,
                "runtime_ms": runtime_ms,
                "rss_kb": rss_kb,
                "cpu_pct_x10": cpu_pct_x10,
                "heartbeat_age_sec": heartbeat_age_sec,
                "failures_1h": failures_1h,
                "restarts_1h": restarts_1h,
                "hung_sec": hung_sec,
                "db_mb": db_mb,
                "wal_mb": wal_mb,
                "load_x100": load_x100,
                "mem_avail_mb": mem_avail_mb,
                "temp_c_x10": temp_c_x10,
            }
            tsv_lines.append(
                "\t".join(
                    str(x)
                    for x in (
                        resource,
                        kind,
                        runtime_ms,
                        rss_kb,
                        cpu_pct_x10,
                        heartbeat_age_sec,
                        failures_1h,
                        restarts_1h,
                        hung_sec,
                        db_mb,
                        wal_mb,
                        load_x100,
                        mem_avail_mb,
                        temp_c_x10,
                    )
                )
            )

        # 1. Local host row
        add_row(
            resource="local_host",
            kind="host",
            load_x100=int(round(local_vitals["load_1m"] * 100)),
            mem_avail_mb=int(local_vitals["mem_avail_mb"]),
            temp_c_x10=int(round(local_vitals["temp_c"] * 10)),
        )

        # 2. SQLite DB & WAL row
        add_row(
            resource="sqlite_db",
            kind="db",
            db_mb=int(round(sqlite_vitals["db_size_mb"])),
            wal_mb=int(sqlite_vitals["wal_size_mb"]),
        )

        # 3. GooseWatch Commander service row
        gw_hung_sec = 0 if (gw_vitals["active"] and gw_vitals["http_ok"]) else HUNG_THRESHOLD_SEC
        add_row(
            resource="goosewatch",
            kind="service",
            rss_kb=int(gw_vitals["rss_kb"]),
            cpu_pct_x10=int(round(gw_vitals["cpu_pct"] * 10)),
            heartbeat_age_sec=0 if gw_vitals["http_ok"] else 600,
            restarts_1h=gw_restarts_1h,
            hung_sec=gw_hung_sec,
        )

        # 4. Registered HonkSec sensors (skip undeployed tools so zero false alarms)
        for tid in sorted(feeds.keys()):
            if tid == TOOL_ID:
                continue
            finfo = feeds[tid]
            hb_ms = finfo["last_heartbeat_ms"]
            hb_age = max(0, int((now_ms - hb_ms) / 1000)) if hb_ms > 0 else 0
            meta = finfo.get("metadata") or {}
            runtime_ms = int(meta.get("duration_ms") or 0)

            procs = active_procs.get(tid, [])
            max_elapsed = max((p["elapsed_sec"] for p in procs), default=0)
            max_rss_kb = max((p["rss_kb"] for p in procs), default=0)
            failures_1h = count_recent_log_errors(tid)

            add_row(
                resource=tid,
                kind="sensor",
                runtime_ms=runtime_ms,
                rss_kb=max_rss_kb,
                heartbeat_age_sec=hb_age,
                failures_1h=failures_1h,
                hung_sec=max_elapsed,
            )

        # Classify via the formally verified Rattle binary
        verdicts, summary = run_rattle_audit("\n".join(tsv_lines) + "\n")
        RUN.rows = len(raw_metrics)
        unjudged = len(set(raw_metrics) - {v["resource"] for v in verdicts})
        if unjudged:
            RUN.problem(f"the scorer gave no verdict for {unjudged} of {len(raw_metrics)} resources")

        # Execute strictly bounded self-healing if recommended
        heals = execute_bounded_heals(
            verdicts=verdicts,
            active_procs=active_procs,
            sqlite_vitals=sqlite_vitals,
            gw_vitals=gw_vitals,
            state=state,
            now_ms=now_ms,
        )

        # Merge verdicts + raw telemetry for GooseWatch UI & GooseIntel rollups
        resources_merged: list[dict[str, Any]] = []
        hung_count = 0
        retry_loop_count = 0
        stale_count = 0
        events_to_emit: list[dict[str, Any]] = []
        new_last_verdicts: dict[str, str] = {}
        prev_verdicts = state.get("last_verdicts") or {}

        for v in verdicts:
            res = v["resource"]
            merged = dict(raw_metrics.get(res, {}))
            merged.update(v)
            resources_merged.append(merged)

            cls = v["classification"]
            sev = v["severity"]
            if cls == "process_hung":
                hung_count += 1
            elif cls == "toxic_retry_loop":
                retry_loop_count += 1
            elif cls == "feed_stale":
                stale_count += 1

            # Deduplicate non-healthy findings so unchanged states never spam
            if cls != "healthy":
                sig = f"{cls}:{sev}:{v['recommended_action']}"
                new_last_verdicts[res] = sig
                if prev_verdicts.get(res) != sig:
                    ev_hash = hashlib.sha256(
                        f"flockwatch:{res}:{sig}:{now_ms // 300000}".encode("utf-8")
                    ).hexdigest()[:16]
                    events_to_emit.append(
                        {
                            "event_id": f"flockwatch-{ev_hash}",
                            "ts_ms": now_ms,
                            "kind": "flock",
                            "risk_code": SEV_TO_RISK_CODE.get(sev, 1),
                            "src_name": res,
                            "src_hostname": "sensor-host",
                            "src_ip": "127.0.0.1",
                            "signature": f"flockwatch:{cls}",
                            "policy_name": f"action:{v['recommended_action']}",
                            "title": f"FlockWatch: {res} — {cls} ({sev})",
                            "message": (
                                f"Resource {res} ({v['kind']}) classified as {cls} ({sev}), "
                                f"recommended_action={v['recommended_action']}, "
                                f"runtime_ms={merged.get('runtime_ms', 0)}, "
                                f"hb_age={merged.get('heartbeat_age_sec', 0)}s, "
                                f"failures_1h={merged.get('failures_1h', 0)}, "
                                f"restarts_1h={merged.get('restarts_1h', 0)}"
                            ),
                            "flags_csv": f"flockwatch,{cls},{v['recommended_action']}",
                        }
                    )

        state["last_verdicts"] = new_last_verdicts
        if heals:
            state["heals"] = (state.get("heals") or [])[-50:] + heals
        save_state(state)

        health_score = int(summary.get("health_score", 100))
        health_grade = str(summary.get("health_grade", "A+"))
        duration_ms = int(time.time() * 1000) - start_ms

        # 1. Post telemetry sample + self-heal log to /api/flockwatch/sample
        sample_payload = {
            "ts_ms": now_ms,
            "health_score": health_score,
            "health_grade": health_grade,
            "local_host": local_vitals,
            "sqlite_db": sqlite_vitals,
            "goosewatch": {
                "rss_mb": gw_vitals["rss_mb"],
                "cpu_pct": gw_vitals["cpu_pct"],
                "restarts_1h": len(state["gw_restarts"]),
            },
            "flags": {
                "hung_count": hung_count,
                "retry_loop_count": retry_loop_count,
                "stale_count": stale_count,
            },
            "resources": resources_merged,
            "heals": heals,
        }
        http_post_json(f"{GOOSEWATCH_BASE_URL}/api/flockwatch/sample", sample_payload)

        # 2. Post heartbeat + any new non-healthy findings to /api/ingest
        ingest_payload = {
            "tool_id": TOOL_ID,
            "source_tool": TOOL_ID,
            "display_name": DISPLAY_NAME,
            "version": VERSION,
            "description": DESCRIPTION,
            "metadata": {
                "rattle_core": "flockwatch-audit",
                "health_score": health_score,
                "health_grade": health_grade,
                "resources_evaluated": len(resources_merged),
                "hung_count": hung_count,
                "retry_loop_count": retry_loop_count,
                "stale_count": stale_count,
                "heals_executed": len(heals),
                "events_emitted": len(events_to_emit),
                "local_load_1m": local_vitals["load_1m"],
                "local_mem_avail_mb": local_vitals["mem_avail_mb"],
                "local_temp_c": local_vitals["temp_c"],
                "db_size_mb": sqlite_vitals["db_size_mb"],
                "wal_size_mb": sqlite_vitals["wal_size_mb"],
                "duration_ms": duration_ms,
                "plugin_contract": PLUGIN_CONTRACT,
                **RUN.metadata(),
            },
            "events": events_to_emit,
        }
        http_post_json(f"{GOOSEWATCH_BASE_URL}/api/ingest", ingest_payload)
        RUN.record()

        print(
            f"flockwatch: OK grade={health_grade} score={health_score} "
            f"resources={len(resources_merged)} hung={hung_count} "
            f"retry_loops={retry_loop_count} stale={stale_count} "
            f"heals={len(heals)} events={len(events_to_emit)} duration_ms={duration_ms}"
        )
        return 0
    except Exception as exc:
        RUN.failed(exc, report_failed_run)
        raise
    finally:
        try:
            fcntl.flock(lock_fd.fileno(), fcntl.LOCK_UN)
        except Exception:
            pass
        lock_fd.close()


if __name__ == "__main__":
    sys.exit(main())
