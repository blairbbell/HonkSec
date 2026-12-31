#!/usr/bin/env python3
"""
===============================================================================
File: cobrachicken.py
Project: HonkSec — CobraChicken Real-Time Alert-Only EDR Ingester
Purpose:
  Consumes real-time or batched process-execution telemetry in Tetragon
  process_exec JSONL format (or from CobraChicken's native zero-BTF Linux
  tracefs/proc fallback collector), extracts 10 normalized behavioral EDR
  indicators, deduplicates and filters benign allowlisted container executions,
  scores each event through the formally verified #![total] Rattle binary
  cobrachicken-audit (with an exact pure-Python parity fallback when offline
  or testing locally), and persists alertable events into SQLite.

Safety Policy:
  STRICTLY ALERT-ONLY. CobraChicken NEVER issues SIGKILL, container stops, or
  kernel-level enforcement actions. Human-gated containment belongs exclusively
  to GooseCage.
===============================================================================
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

# Optional shared FlightSchool run-registration recognizer (off unless configured).
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
try:
    from honksec_common.flightschool_runs import (
        load_registered_runs as _load_fs_runs,
        match_registered_flightschool_run as _match_fs_run,
    )
except Exception:
    _load_fs_runs = None
    _match_fs_run = None

# ---------------------------------------------------------------------------
# Configuration defaults (overridable via environment variables)
# ---------------------------------------------------------------------------
DEFAULT_DB_PATH = os.environ.get(
    "COBRACHICKEN_DB_PATH", "/var/lib/honksec/cobrachicken/cobrachicken.db"
)
DEFAULT_RATTLE_BIN = os.environ.get(
    "COBRACHICKEN_RATTLE_BIN", "/usr/local/bin/cobrachicken-audit"
)
DEFAULT_SERVER_SSH = os.environ.get("COBRACHICKEN_SERVER_SSH", "audit@192.0.2.34")
DEFAULT_DEDUP_WINDOW_SEC = int(os.environ.get("COBRACHICKEN_DEDUP_WINDOW_SEC", "300"))
DEFAULT_INGEST_URL = os.environ.get("COBRACHICKEN_INGEST_URL", "http://192.0.2.33:8095/api/ingest")
DEFAULT_TRACEFS_BIN = os.environ.get("COBRACHICKEN_TRACEFS_BIN", "/usr/local/bin/cobrachicken-tracefs.sh")

# ---------------------------------------------------------------------------
# Detection heuristics & allowlists
# ---------------------------------------------------------------------------
SHELL_BINARIES = {
    "sh", "bash", "dash", "ash", "zsh", "ksh", "csh", "fish", "busybox",
}
NET_TOOL_BINARIES = {
    "curl", "wget", "nc", "ncat", "netcat", "socat", "nmap", "masscan",
    "ssh", "scp", "sftp", "telnet", "ftp", "tftp", "python", "python3",
    "perl", "ruby", "php", "openssl",
}
PRIV_ESC_BINARIES = {
    "sudo", "su", "nsenter", "unshare", "chroot", "mount", "umount",
    "setcap", "capsh", "passwd", "usermod", "visudo", "pkexec",
}
SUSPICIOUS_PARENTS = {
    "nginx", "caddy", "apache2", "httpd", "node", "nodejs", "java",
    "postgres", "mysqld", "mariadbd", "redis-server",
    "php-fpm", "uwsgi", "gunicorn",
}
SENSITIVE_PATH_PATTERNS = (
    "/etc/shadow",
    "/etc/gshadow",
    "/root/.ssh",
    "/.ssh/id_",
    "/proc/1/environ",
    "/proc/1/root",
    "unifi-key",
    ".env",
)
TMP_OR_SHM_PREFIXES = (
    "/tmp/",
    "/dev/shm/",
    "/var/tmp/",
    "memfd:",
)
STANDARD_OUTBOUND_PORTS = {53, 80, 123, 443, 587, 853, 8080, 8443}

# Benign noisy container healthcheck / entrypoint execs that are allowlisted
DEFAULT_BENIGN_ALLOWLIST: list[tuple[str, str]] = [
    ("pihole", "/usr/bin/dig"),
    ("pihole", "pihole-FTL"),
    ("caddy", "caddy validate"),
    ("crowdsec", "cscli metrics"),
    ("*", "CWA_PORT_OVERRIDE"),
]
# Extra benign (container, command substring) pairs, comma-separated as
# "container:command", default empty. Pairs listed here are treated as benign.
for _pair in os.environ.get("COBRACHICKEN_EXTRA_BENIGN_ALLOWLIST", "").split(","):
    if ":" in _pair:
        _c, _cmd = _pair.split(":", 1)
        if _c.strip() and _cmd.strip():
            DEFAULT_BENIGN_ALLOWLIST.append((_c.strip(), _cmd.strip()))

# Loopback-only Docker container HEALTHCHECK pattern (e.g. sh -c "curl -fsL http://localhost:8083/")
_LOOPBACK_HEALTHCHECK_RE = re.compile(
    r"\b(?:curl|wget)\b[^|;&]*https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9${}:_-]+)?/",
    re.IGNORECASE,
)
_PIPE_TO_SHELL_RE = re.compile(r"\|\s*(?:sh|bash|dash|ash|python|perl)\b", re.IGNORECASE)

try:
    import honksec_registry as _cc_registry
except Exception:
    _cc_registry = None  # type: ignore[assignment]

SEVERITY_LABELS = {0: "INFO", 1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}


@dataclass
class ProcessEvent:
    """Normalized representation of a single process execution event."""

    event_id: str
    ts_ms: int
    host: str
    container_name: str
    container_id: str
    pid: int
    ppid: int
    uid: int
    binary: str
    arguments: str
    parent_binary: str
    cwd: str = ""
    outbound_port: int = 0
    source_sensor: str = "tetragon"
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class IndicatorVector:
    """Ten binary indicators fed to cobrachicken-audit."""

    in_container: int
    is_root: int
    shell_spawned: int
    net_tool_spawned: int
    sensitive_path_read: int
    docker_sock_access: int
    tmp_or_shm_exec: int
    suspicious_parent: int
    priv_esc_signal: int
    unexpected_outbound_port: int

    def to_tsv_row(self, event_id: str) -> str:
        """Format as the exact 11-column TSV row expected by cobrachicken-audit."""
        safe_id = re.sub(r"[\t\r\n]", "_", event_id)
        return "\t".join(
            [
                safe_id,
                str(self.in_container),
                str(self.is_root),
                str(self.shell_spawned),
                str(self.net_tool_spawned),
                str(self.sensitive_path_read),
                str(self.docker_sock_access),
                str(self.tmp_or_shm_exec),
                str(self.suspicious_parent),
                str(self.priv_esc_signal),
                str(self.unexpected_outbound_port),
            ]
        )


def _basename(path: str) -> str:
    """Return the final path component for a binary path."""
    if not path:
        return ""
    return path.rstrip("/").rsplit("/", 1)[-1]


def parse_tetragon_or_fallback_event(
    record: dict[str, Any], default_host: str = "server"
) -> Optional[ProcessEvent]:
    """
    Parse either a Cilium Tetragon process_exec JSON event OR a CobraChicken
    native zero-BTF tracefs/proc JSON event into a normalized ProcessEvent.
    Returns None for non-exec or malformed records.
    """
    if not isinstance(record, dict):
        return None

    if "process_exec" in record and isinstance(record["process_exec"], dict):
        pe = record["process_exec"]
        proc = pe.get("process") or {}
        parent = pe.get("parent") or {}
        pod = proc.get("pod") or {}
        container = pod.get("container") or {}
        binary = str(proc.get("binary") or "")
        if not binary:
            return None
        args = str(proc.get("arguments") or "")
        pid = int(proc.get("pid") or 0)
        ppid = int(parent.get("pid") or 0)
        uid = int(proc.get("uid") if proc.get("uid") is not None else -1)
        container_id = str(proc.get("docker") or container.get("id") or "")
        container_name = str(
            container.get("name")
            or pod.get("name")
            or record.get("container_name")
            or ""
        )
        host = str(record.get("node_name") or default_host)
        parent_binary = str(parent.get("binary") or "")
        cwd = str(proc.get("cwd") or "")
        outbound_port = int(record.get("outbound_port") or 0)
        ts_ms = int(record.get("ts_ms") or int(time.time() * 1000))
        sensor = str(record.get("source_sensor") or "tetragon")
    elif "binary" in record:
        binary = str(record.get("binary") or "")
        if not binary:
            return None
        args = str(record.get("arguments") or record.get("cmdline") or "")
        pid = int(record.get("pid") or 0)
        ppid = int(record.get("ppid") or 0)
        uid = int(record.get("uid") if record.get("uid") is not None else -1)
        container_id = str(record.get("container_id") or "")
        container_name = str(record.get("container_name") or "")
        host = str(record.get("host") or default_host)
        parent_binary = str(record.get("parent_binary") or record.get("parent_comm") or "")
        cwd = str(record.get("cwd") or "")
        outbound_port = int(record.get("outbound_port") or 0)
        ts_ms = int(record.get("ts_ms") or int(time.time() * 1000))
        sensor = str(record.get("source_sensor") or "tracefs-fallback")
    else:
        return None

    raw_key = f"{host}|{container_name}|{pid}|{ppid}|{binary}|{args}|{ts_ms}"
    event_id = "cc-" + hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:16]

    return ProcessEvent(
        event_id=event_id,
        ts_ms=ts_ms,
        host=host,
        container_name=container_name,
        container_id=container_id,
        pid=pid,
        ppid=ppid,
        uid=uid,
        binary=binary,
        arguments=args,
        parent_binary=parent_binary,
        cwd=cwd,
        outbound_port=outbound_port,
        source_sensor=sensor,
        raw=record,
    )


def is_benign_healthcheck(ev: ProcessEvent) -> bool:
    """
    Return True for benign loopback-only Docker container HEALTHCHECK commands
    spawned by containerd-shim/runc/dockerd (e.g. a web app's curl to localhost),
    provided they contain no pipe-to-shell, sensitive-path read, or docker.sock.
    """
    parent_base = _basename(ev.parent_binary).lower()
    if parent_base not in ("containerd-shim", "containerd-shim-runc-v2", "runc", "dockerd"):
        return False
    full_cmd = f"{ev.binary} {ev.arguments}".strip()
    full_lc = full_cmd.lower()
    if any(p in full_lc for p in SENSITIVE_PATH_PATTERNS) or "docker.sock" in full_lc:
        return False
    if _PIPE_TO_SHELL_RE.search(full_cmd):
        return False
    return bool(_LOOPBACK_HEALTHCHECK_RE.search(full_cmd))


def is_allowlisted(
    ev: ProcessEvent, allowlist: Iterable[tuple[str, str]] = DEFAULT_BENIGN_ALLOWLIST
) -> bool:
    """Return True if the process execution matches a known benign healthcheck/command."""
    if is_benign_healthcheck(ev):
        return True
    full_cmd = f"{ev.binary} {ev.arguments}".strip()
    for container_pattern, cmd_substr in allowlist:
        if container_pattern and container_pattern != "*" and ev.container_name != container_pattern:
            continue
        if cmd_substr in full_cmd:
            return True
    return False


def extract_indicators(ev: ProcessEvent) -> IndicatorVector:
    """Extract the 10 binary EDR indicators from a normalized ProcessEvent."""
    bin_name = _basename(ev.binary).lower()
    parent_name = _basename(ev.parent_binary)
    full_cmd = f"{ev.binary} {ev.arguments}".lower()

    in_container = 1 if (ev.container_name or ev.container_id) else 0
    is_root = 1 if ev.uid == 0 else 0
    shell_spawned = 1 if bin_name in SHELL_BINARIES else 0

    net_tool_spawned = 1 if (
        bin_name in NET_TOOL_BINARIES
        or any(
            re.search(rf"(?:^|[\s;|&]){re.escape(tool)}(?:$|[\s;|&])", ev.arguments.lower())
            for tool in ("curl", "wget", "nc", "ncat", "socat", "nmap")
        )
    ) else 0

    sensitive_path_read = 1 if any(p in full_cmd for p in SENSITIVE_PATH_PATTERNS) else 0

    docker_sock_access = 1 if (
        "/var/run/docker.sock" in full_cmd
        or "/run/docker.sock" in full_cmd
        or (in_container == 1 and bin_name == "docker")
    ) else 0

    tmp_or_shm_exec = 1 if (
        any(ev.binary.startswith(prefix) for prefix in TMP_OR_SHM_PREFIXES)
        or any(prefix in ev.arguments for prefix in ("/dev/shm/", "memfd:"))
    ) else 0

    suspicious_parent = 1 if (
        (parent_name in SUSPICIOUS_PARENTS or parent_name.lower() in {p.lower() for p in SUSPICIOUS_PARENTS})
        and (shell_spawned == 1 or net_tool_spawned == 1 or tmp_or_shm_exec == 1)
    ) else 0

    priv_esc_signal = 1 if (
        bin_name in PRIV_ESC_BINARIES
        or "chmod +s" in full_cmd
        or "chmod 4755" in full_cmd
        or "setuid" in full_cmd
    ) else 0

    unexpected_outbound_port = 1 if (
        ev.outbound_port > 0 and ev.outbound_port not in STANDARD_OUTBOUND_PORTS
    ) else 0

    return IndicatorVector(
        in_container=in_container,
        is_root=is_root,
        shell_spawned=shell_spawned,
        net_tool_spawned=net_tool_spawned,
        sensitive_path_read=sensitive_path_read,
        docker_sock_access=docker_sock_access,
        tmp_or_shm_exec=tmp_or_shm_exec,
        suspicious_parent=suspicious_parent,
        priv_esc_signal=priv_esc_signal,
        unexpected_outbound_port=unexpected_outbound_port,
    )


def score_indicators_python(event_id: str, vec: IndicatorVector) -> dict[str, Any]:
    """
    Pure-Python exact parity implementation of the formally verified Rattle
    core (cobrachicken_audit_core). Used when the compiled Server binary is
    unavailable (e.g., local unit tests).
    """
    def add_clamped(cur: int, delta: int) -> int:
        return min(100, cur + delta)

    score = 0
    if vec.docker_sock_access:
        score = add_clamped(score, 60 if vec.in_container else 45)
    if vec.priv_esc_signal:
        score = add_clamped(score, 35)
    if vec.tmp_or_shm_exec:
        score = add_clamped(score, 30)
    if vec.sensitive_path_read:
        score = add_clamped(score, 30)
    if vec.suspicious_parent:
        score = add_clamped(score, 25)
    if vec.unexpected_outbound_port:
        score = add_clamped(score, 25)
    if vec.shell_spawned:
        score = add_clamped(score, 25 if vec.in_container else 15)
    if vec.net_tool_spawned:
        score = add_clamped(score, 25 if vec.shell_spawned else 15)
    if vec.is_root and score > 0:
        score = add_clamped(score, 10)

    if score >= 80:
        sev = 4
    elif score >= 60:
        sev = 3
    elif score >= 35:
        sev = 2
    elif score >= 15:
        sev = 1
    else:
        sev = 0

    bits = [
        (1, "in_container", vec.in_container),
        (2, "is_root", vec.is_root),
        (4, "shell_spawned", vec.shell_spawned),
        (8, "net_tool_spawned", vec.net_tool_spawned),
        (16, "sensitive_path_read", vec.sensitive_path_read),
        (32, "docker_sock_access", vec.docker_sock_access),
        (64, "tmp_or_shm_exec", vec.tmp_or_shm_exec),
        (128, "suspicious_parent", vec.suspicious_parent),
        (256, "priv_esc_signal", vec.priv_esc_signal),
        (512, "unexpected_outbound_port", vec.unexpected_outbound_port),
    ]
    mask = sum(bit for bit, _, flag in bits if flag)
    codes = [name for _, name, flag in bits if flag]

    return {
        "event_id": event_id,
        "risk_score": score,
        "severity": SEVERITY_LABELS[sev],
        "severity_code": sev,
        "reason_mask": mask,
        "reason_codes": codes,
        "alertable": sev >= 2,
        "alert_only": True,
    }


def classify_batch_via_rattle(
    rows: list[tuple[str, IndicatorVector]],
    rattle_bin: str = DEFAULT_RATTLE_BIN,
    server_ssh: Optional[str] = None,
) -> list[dict[str, Any]]:
    """
    Score a batch of (event_id, IndicatorVector) rows using the formally
    verified cobrachicken-audit Rattle binary (local or via SSH to Server).
    Falls back cleanly to exact-parity Python scoring if the binary is absent.
    """
    if not rows:
        return []

    tsv_payload = "\n".join(vec.to_tsv_row(eid) for eid, vec in rows) + "\n"
    cmd: Optional[list[str]] = None

    if os.path.isfile(rattle_bin) and os.access(rattle_bin, os.X_OK):
        cmd = [rattle_bin]
    elif server_ssh:
        cmd = [
            "ssh",
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=6",
            server_ssh,
            rattle_bin,
        ]

    if cmd is not None:
        try:
            proc = subprocess.run(
                cmd,
                input=tsv_payload,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                parsed = [
                    json.loads(line)
                    for line in proc.stdout.splitlines()
                    if line.strip()
                ]
                if len(parsed) == len(rows):
                    return parsed
        except Exception:
            pass

    return [score_indicators_python(eid, vec) for eid, vec in rows]


def init_db(db_path: str | Path) -> sqlite3.Connection:
    """Initialize the CobraChicken SQLite database schema with WAL mode."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=15)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS cobrachicken_events (
            event_id          TEXT PRIMARY KEY,
            dedup_key         TEXT NOT NULL,
            ts_ms             INTEGER NOT NULL,
            host              TEXT NOT NULL,
            container_name    TEXT NOT NULL DEFAULT '',
            container_id      TEXT NOT NULL DEFAULT '',
            pid               INTEGER NOT NULL DEFAULT 0,
            ppid              INTEGER NOT NULL DEFAULT 0,
            uid               INTEGER NOT NULL DEFAULT -1,
            binary            TEXT NOT NULL,
            arguments         TEXT NOT NULL DEFAULT '',
            parent_binary     TEXT NOT NULL DEFAULT '',
            source_sensor     TEXT NOT NULL DEFAULT 'tetragon',
            risk_score        INTEGER NOT NULL,
            severity          TEXT NOT NULL,
            severity_code     INTEGER NOT NULL,
            reason_mask       INTEGER NOT NULL,
            reason_codes_json TEXT NOT NULL,
            alertable         INTEGER NOT NULL,
            alert_only        INTEGER NOT NULL DEFAULT 1,
            ingested_at_ms    INTEGER NOT NULL
        );
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_cc_events_ts
        ON cobrachicken_events(ts_ms DESC, severity_code DESC);
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_cc_events_dedup
        ON cobrachicken_events(dedup_key, ts_ms DESC);
        """
    )
    conn.commit()
    try:
        os.chmod(str(path), 0o600)
    except OSError:
        pass
    return conn


def compute_dedup_key(ev: ProcessEvent, reason_mask: int) -> str:
    """Compute a stable deduplication key for repeated identical exec patterns."""
    key_src = f"{ev.host}|{ev.container_name}|{ev.parent_binary}|{ev.binary}|{reason_mask}"
    return hashlib.sha256(key_src.encode("utf-8")).hexdigest()[:24]


def ingest_jsonl_stream(
    lines: Iterable[str],
    db_path: str | Path = DEFAULT_DB_PATH,
    rattle_bin: str = DEFAULT_RATTLE_BIN,
    server_ssh: Optional[str] = None,
    dedup_window_sec: int = DEFAULT_DEDUP_WINDOW_SEC,
    allowlist: Iterable[tuple[str, str]] = DEFAULT_BENIGN_ALLOWLIST,
    flightschool_records_dir: Optional[str | Path] = None,
) -> dict[str, int]:
    """
    Ingest a stream of Tetragon or tracefs-fallback JSONL lines, filter
    allowlisted benign commands, classify via cobrachicken-audit, deduplicate
    within dedup_window_sec, and persist into SQLite.
    """
    conn = init_db(db_path)
    stats = {
        "parsed": 0,
        "allowlisted": 0,
        "flightschool_recognized": 0,
        "deduped": 0,
        "stored": 0,
        "alertable": 0,
        "malformed": 0,
    }
    fs_runs = _load_fs_runs(flightschool_records_dir) if _load_fs_runs is not None else []

    batch_events: list[ProcessEvent] = []
    batch_rows: list[tuple[str, IndicatorVector]] = []

    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            stats["malformed"] += 1
            continue

        ev = parse_tetragon_or_fallback_event(rec)
        if ev is None:
            stats["malformed"] += 1
            continue
        stats["parsed"] += 1

        if is_allowlisted(ev, allowlist):
            stats["allowlisted"] += 1
            continue

        vec = extract_indicators(ev)
        batch_events.append(ev)
        batch_rows.append((ev.event_id, vec))

    scored = classify_batch_via_rattle(
        batch_rows, rattle_bin=rattle_bin, server_ssh=server_ssh
    )

    now_ms = int(time.time() * 1000)
    window_ms = dedup_window_sec * 1000

    for ev, res in zip(batch_events, scored):
        dedup_key = compute_dedup_key(ev, int(res["reason_mask"]))
        cur = conn.execute(
            """
            SELECT ts_ms FROM cobrachicken_events
            WHERE dedup_key = ? AND ts_ms >= ?
            ORDER BY ts_ms DESC LIMIT 1
            """,
            (dedup_key, ev.ts_ms - window_ms),
        )
        if cur.fetchone() is not None:
            stats["deduped"] += 1
            continue

        # Recognize events belonging to an active, controller-registered
        # FlightSchool test run (never a blanket /tmp exclusion). Events are
        # still recorded in SQLite for full auditability, but alertable is 0.
        fs_match = (
            _match_fs_run(
                ts_ms=ev.ts_ms,
                container_name=ev.container_name,
                container_id=ev.container_id,
                binary=ev.binary,
                arguments=ev.arguments,
                records=fs_runs,
            )
            if (_match_fs_run is not None and fs_runs)
            else None
        )
        reason_codes = list(res["reason_codes"])
        is_alertable = bool(res["alertable"])
        if fs_match is not None:
            is_alertable = False
            reason_codes.append(f"registered-flightschool-run:{fs_match['run_id']}")
            stats["flightschool_recognized"] += 1

        conn.execute(
            """
            INSERT OR IGNORE INTO cobrachicken_events (
                event_id, dedup_key, ts_ms, host, container_name, container_id,
                pid, ppid, uid, binary, arguments, parent_binary, source_sensor,
                risk_score, severity, severity_code, reason_mask,
                reason_codes_json, alertable, alert_only, ingested_at_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ev.event_id,
                dedup_key,
                ev.ts_ms,
                ev.host,
                ev.container_name,
                ev.container_id,
                ev.pid,
                ev.ppid,
                ev.uid,
                ev.binary,
                ev.arguments,
                ev.parent_binary,
                ev.source_sensor,
                int(res["risk_score"]),
                str(res["severity"]),
                int(res["severity_code"]),
                int(res["reason_mask"]),
                json.dumps(reason_codes),
                1 if is_alertable else 0,
                1,
                now_ms,
            ),
        )
        stats["stored"] += 1
        if is_alertable:
            stats["alertable"] += 1

    conn.commit()
    conn.close()
    return stats




def sample_server_tracefs(
    server_ssh: str = DEFAULT_SERVER_SSH,
    tracefs_bin: str = DEFAULT_TRACEFS_BIN,
    duration: int = 8,
    max_events: int = 200,
) -> list[str]:
    """Collect a bounded read-only process-exec JSONL sample from Server tracefs."""
    cmd = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=8",
        server_ssh,
        "--",
        tracefs_bin,
        "--duration", str(max(1, int(duration))),
        "--max-events", str(max(1, int(max_events))),
    ]
    proc = subprocess.run(
        cmd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=max(15, int(duration) + 15),
        check=False,
    )
    if proc.returncode != 0 and not proc.stdout.strip():
        return []
    return [ln for ln in proc.stdout.splitlines() if ln.strip()]


def fetch_recent_alertable_events(db_path: str | Path, since_ms: int) -> list[dict[str, Any]]:
    """Load alertable CobraChicken events stored since since_ms for GooseWatch ingest."""
    if not os.path.exists(str(db_path)):
        return []
    conn = sqlite3.connect(str(db_path), timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            """
            SELECT event_id, ts_ms, host, container_name, pid, ppid, uid,
                   binary, arguments, parent_binary, source_sensor,
                   risk_score, severity, severity_code, reason_codes_json
            FROM cobrachicken_events
            WHERE alertable = 1 AND ingested_at_ms >= ?
            ORDER BY ts_ms DESC
            LIMIT 50
            """,
            (since_ms,),
        ).fetchall()
    finally:
        conn.close()
    out: list[dict[str, Any]] = []
    for r in rows:
        try:
            reasons = json.loads(r["reason_codes_json"] or "[]")
        except Exception:
            reasons = []
        reason_str = ",".join(str(x) for x in reasons)
        target_label = r["container_name"] or r["host"] or "server"
        code = "cobrachicken_process_alert"
        if "docker_sock_access" in reasons:
            code = "cobrachicken_container_escape"
        elif "shell_spawned" in reasons and "net_tool_spawned" in reasons:
            code = "cobrachicken_reverse_shell"
        elif "priv_esc_signal" in reasons:
            code = "cobrachicken_priv_esc"
        src_ip = "192.0.2.34" if str(r["host"]).lower() == "server" else str(r["host"])
        sev_label = str(r["severity"] or SEVERITY_LABELS.get(int(r["severity_code"]), "INFO")).upper()
        container_label = str(r["container_name"] or "").strip()
        src_device = f"container:{container_label}" if container_label else target_label
        asset_ctx = _cc_registry.load_registry().context_summary(ip=src_ip) if _cc_registry is not None else {}
        out.append({
            "event_id": f"cc:{r['event_id']}",
            "ts_ms": int(r["ts_ms"]),
            "kind": "edr_process",
            "event_code": code,
            "severity": sev_label,
            "risk_label": sev_label,
            "risk_code": int(r["severity_code"]),
            "actionable": 1 if int(r["severity_code"]) >= 2 else 0,
            "known_noise": 0,
            "title": f"CobraChicken {sev_label}: {os.path.basename(str(r['binary']))} on {target_label}",
            "message": f"parent={r['parent_binary']} -> bin={r['binary']} args={str(r['arguments'])[:180]} reasons={reason_str}",
            "src_ip": src_ip,
            "src_name": str(r["host"] or "Server"),
            "src_hostname": str(r["host"] or "Server"),
            "src_device": src_device,
            "flags_csv": reason_str or "none",
            "flags": reason_str or "none",
            "raw_json": json.dumps({
                "container_name": container_label,
                "src_device": src_device,
                "binary": str(r["binary"]),
                "parent_binary": str(r["parent_binary"]),
                "arguments": str(r["arguments"])[:240],
                "reasons": reasons,
                "asset_context": asset_ctx,
            }),
        })
    return out


def push_to_goosewatch(
    events: list[dict[str, Any]],
    metadata: dict[str, Any],
    ingest_url: str = DEFAULT_INGEST_URL,
) -> dict[str, Any]:
    """POST CobraChicken heartbeat + alertable EDR events to GooseWatch /api/ingest."""
    payload = {
        "tool_id": "cobrachicken",
        "display_name": "CobraChicken",
        "version": "1.0.0",
        "description": "Real-time alert-only eBPF/tracefs process-tree EDR (cobrachicken-audit)",
        "heartbeat_ms": int(time.time() * 1000),
        "metadata": metadata,
        "events": events,
    }
    req = urllib.request.Request(
        ingest_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def main(argv: Optional[list[str]] = None) -> int:
    """CLI entry point for CobraChicken JSONL ingestion and Server tracefs sampling."""
    parser = argparse.ArgumentParser(
        description="CobraChicken — HonkSec alert-only process-tree EDR ingester"
    )
    parser.add_argument("--input", "-i", help="Path to JSONL stream file (default: stdin)")
    parser.add_argument("--sample-server", action="store_true", help="Sample Server tracefs collector over SSH")
    parser.add_argument("--duration", type=int, default=8, help="Tracefs sample duration in seconds")
    parser.add_argument("--max-events", type=int, default=200, help="Max events per tracefs sample")
    parser.add_argument("--db", default=DEFAULT_DB_PATH, help="SQLite database path")
    parser.add_argument("--rattle-bin", default=DEFAULT_RATTLE_BIN, help="Path to cobrachicken-audit binary")
    parser.add_argument("--server-ssh", default=None, help="Optional SSH target for remote cobrachicken-audit")
    parser.add_argument("--ingest-url", default=DEFAULT_INGEST_URL, help="GooseWatch /api/ingest URL")
    parser.add_argument("--no-ingest", action="store_true", help="Skip pushing heartbeat/events to GooseWatch")
    args = parser.parse_args(argv)

    # Show the benign health-check allowlist in effect at startup.
    print(
        "cobrachicken: benign allowlist: "
        + ", ".join(f"{c}:{cmd}" for c, cmd in DEFAULT_BENIGN_ALLOWLIST)
        + ". Add pairs with COBRACHICKEN_EXTRA_BENIGN_ALLOWLIST.",
        file=sys.stderr,
    )

    run_start_ms = int(time.time() * 1000)
    server_ssh = args.server_ssh or (DEFAULT_SERVER_SSH if args.sample_server else None)

    if args.sample_server:
        lines = sample_server_tracefs(
            server_ssh=server_ssh or DEFAULT_SERVER_SSH,
            duration=args.duration,
            max_events=args.max_events,
        )
        stats = ingest_jsonl_stream(
            lines, db_path=args.db, rattle_bin=args.rattle_bin, server_ssh=server_ssh
        )
    elif args.input:
        with open(args.input, "r", encoding="utf-8") as fh:
            stats = ingest_jsonl_stream(
                fh, db_path=args.db, rattle_bin=args.rattle_bin, server_ssh=server_ssh
            )
    else:
        stats = ingest_jsonl_stream(
            sys.stdin, db_path=args.db, rattle_bin=args.rattle_bin, server_ssh=server_ssh
        )

    ingest_resp: Optional[dict[str, Any]] = None
    if not args.no_ingest and (args.sample_server or os.environ.get("COBRACHICKEN_PUSH_INGEST") == "1"):
        gw_events = fetch_recent_alertable_events(args.db, run_start_ms)
        ingest_resp = push_to_goosewatch(
            gw_events,
            metadata={"alert_only": True, "sensor": "tracefs-fallback", "stats": stats},
            ingest_url=args.ingest_url,
        )

    out = {"status": "ok", "alert_only": True, "stats": stats}
    if ingest_resp is not None:
        out["ingest"] = ingest_resp
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
