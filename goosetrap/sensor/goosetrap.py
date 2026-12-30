#!/usr/bin/env python3
"""
===============================================================================
File: goosetrap.py
Project: GooseTrap (HonkSec Plugin #5 — Canary Honey-File & Credential-Stuffing Tripwire)
Purpose:
  Passive intrusion tripwire and credential-stuffing sensor for HonkSec.
  Deploys and monitors synthetic canary honey-files on the local controller
  host (Local) and remote server, inspects rolling 15-minute auth failure
  logs across SSH and running web/git/vault containers, classifies every event
  through the formally verified #![total] Rattle binary (goosetrap-audit on
  Server), and posts structured events + heartbeats to GooseWatch Commander
  (POST /api/ingest).

Safety & Anti-False-Alarm Guarantees:
  - Decoys are placed ONLY in dedicated non-repo data directories
    (/var/lib/honksec/goosetrap/decoys/ and /var/lib/docker-appdata/goosetrap/decoys/)
    and contain clearly synthetic canary markers (never real credentials or
    secret-scanner prefixes).
  - Polling inspects decoys using stat() ONLY (never opening or reading file
    contents on routine checks), so polling itself NEVER bumps atime.
  - Content SHA256 is computed once on initial baseline and re-hashed ONLY if
    size, mtime, or ctime changes.
  - a ctime-only metadata change (for example
    a storage mover rewriting inode metadata) is NOT a canary trip when
    size, mtime, atime, and content SHA256 are unchanged; the stored baseline
    simply adopts the new ctime. Normal git smart-HTTP 401 auth
    challenges (credential handshake) are not counted as failed logins, while
    real failure bursts and ordered failure-then-success logins stay active.
  - Container and host log inspection is strictly read-only (no restarts, no
    config changes, and passwords/tokens are never logged or forwarded).
  - Server commands use plain POSIX bash/coreutils only (no python3 on Server).
===============================================================================
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
TOOL_ID = "goosetrap"
DISPLAY_NAME = "GooseTrap"
VERSION = "1.1.0"
DESCRIPTION = (
    "Canary honey-file tripwire & credential-stuffing detector "
    "(Local/Server decoys + SSH and container auth logs; Rattle goosetrap-audit)"
)

# How GooseWatch explains this plugin's events. Plain data, sent in the heartbeat's metadata.
# Fields: "Plugin descriptor" in honksec_common/README.md. Keep the flag names in step with
# rattle/src/main.rt.
PLUGIN_CONTRACT = {
    "contract_version": 1,
    "tool_id": TOOL_ID,
    "category": "deception",
    "heartbeat_interval_sec": 300,
    "entity_types": ["ip", "host", "service", "file"],
    "event_keys": {
        "trap_baseline_armed": "First run: the decoy files are in place and are being watched. This is not an alert.",
        "canary_tripwire_triggered": "A decoy file changed, disappeared or was read. Nothing should normally use it.",
        "credential_stuffing_detected": "One address failed to log in several times within a few minutes.",
        "AUTH_BRUTE_FORCE_SUCCEEDED": "One address failed to log in several times, and then a login worked.",
    },
    "flags": {
        "canary_accessed": {
            "label": "Decoy read",
            "meaning": "Something read a decoy file. Backups, virus scanners and search indexing can also cause this.",
            "check": ["Did a backup, scan or indexing job run at that time? If so, exclude the decoy folder from it.",
                      "If not, find out who was logged in to that machine."],
        },
        "canary_modified": {
            "label": "Decoy changed",
            "meaning": "A decoy file was changed, or came back after it was deleted. Ransomware changes files like this.",
            "check": ["Check whether other files on that machine changed at the same time.",
                      "Find out who was logged in to that machine."],
        },
        "canary_deleted": {
            "label": "Decoy deleted",
            "meaning": "A decoy file is gone.",
            "check": ["Was the folder cleaned up on purpose? If not, look for other missing files.",
                      "Find out who was logged in to that machine."],
        },
        "cred_stuffing_burst": {
            "label": "Many failed logins",
            "meaning": "The address failed to log in many times in a short period.",
            "check": ["If the address is one of your devices, look for an app with an old password.",
                      "If it is not, block it, and check that the service needs to be reachable."],
        },
        "multi_account_spray": {
            "label": "Several accounts tried",
            "meaning": "The address tried several different user names, which a person who forgot a password does not do.",
            "check": ["Check that the accounts it tried have strong, unique passwords."],
        },
        "ssh_invalid_user_burst": {
            "label": "Made-up SSH users",
            "meaning": "The address repeatedly tried SSH logins that were refused, for example for users that do not exist.",
            "check": ["Check that SSH only accepts keys, and is not reachable from the internet."],
        },
        "post_fail_success": {
            "label": "Login worked after failures",
            "meaning": "A login worked soon after several failures. The password may have been guessed.",
            "check": ["Ask the account's owner whether it was them.",
                      "If not, end the session, change the password, and check what the account did."],
        },
        "known_scanner_noise": {
            "label": "Known noise",
            "meaning": "The address is the machine itself, as with a local health check.",
            "check": [],
        },
    },
}

GOOSEWATCH_INGEST_URL = os.environ.get(
    "GOOSETRAP_INGEST_URL", "http://192.0.2.33:8095/api/ingest"
)
LOCAL_HOST_IP = os.environ.get("GOOSETRAP_LOCAL_IP", "192.0.2.33")
SERVER_HOST_IP = os.environ.get("GOOSETRAP_REMOTE_IP", "192.0.2.34")
SERVER_SSH_TARGET = os.environ.get("GOOSETRAP_REMOTE_SSH", "audit@192.0.2.34")
RATTLE_BIN_REMOTE = os.environ.get(
    "GOOSETRAP_RATTLE_BIN", "/usr/local/bin/goosetrap-audit"
)

STATE_DIR = Path(os.environ.get("GOOSETRAP_STATE_DIR", "/var/lib/honksec/goosetrap"))
STATE_FILE = STATE_DIR / "state.json"
LOCAL_DECOY_DIR = Path(
    os.environ.get("GOOSETRAP_LOCAL_DECOY_DIR", "/var/lib/honksec/goosetrap/decoys")
)
SERVER_DECOY_DIR = os.environ.get(
    "GOOSETRAP_REMOTE_DECOY_DIR", "/var/lib/docker-appdata/goosetrap/decoys"
)
WINDOW_MINUTES = int(os.environ.get("GOOSETRAP_WINDOW_MINUTES", "15"))
# Containers whose logs are checked for auth failures (comma-separated).
# Default: only the reverse proxy. Add your own auth-serving containers.
WATCHED_CONTAINERS = tuple(
    c.strip() for c in os.environ.get("GOOSETRAP_WATCHED_CONTAINERS", "caddy").split(",") if c.strip()
)
# Container names that are git hosting services (git 401 handshake exemption).
# Safe default: empty, so no git handshake is exempted and every failure counts.
GIT_CONTAINERS = frozenset(
    c.strip() for c in os.environ.get("GOOSETRAP_GIT_CONTAINERS", "").split(",") if c.strip()
)
# Container names whose HTTP 200 responses count as a successful login even when
# the path is not a known auth endpoint (for example a password manager).
# Default: empty; successes on known auth endpoints still count.
LOGIN_SUCCESS_CONTAINERS = frozenset(
    c.strip() for c in os.environ.get("GOOSETRAP_LOGIN_SUCCESS_CONTAINERS", "").split(",") if c.strip()
)

# The only settings that GooseWatch may show. Values of the sensitive ones never leave this
# machine; they are listed so that the dashboard can say "configured", and so that they are
# taken out of error texts.
REPORTED_SETTINGS = (
    {"name": "GOOSETRAP_WINDOW_MINUTES", "label": "Minutes of login attempts checked per run",
     "value": WINDOW_MINUTES, "default": 15, "minimum": 1, "maximum": 1440},
    {"name": "GOOSETRAP_WATCHED_CONTAINERS", "label": "Containers whose logs are checked", "sensitive": True},
    {"name": "GOOSETRAP_GIT_CONTAINERS", "label": "Containers that are git services", "sensitive": True},
    {"name": "GOOSETRAP_LOGIN_SUCCESS_CONTAINERS", "label": "Containers where any HTTP 200 is a login",
     "sensitive": True},
    {"name": "GOOSETRAP_REMOTE_SSH", "label": "SSH target of the server", "value": SERVER_SSH_TARGET, "sensitive": True},
    {"name": "GOOSETRAP_INGEST_URL", "label": "GooseWatch address", "value": GOOSEWATCH_INGEST_URL, "sensitive": True},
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

# Synthetic decoy file templates — clearly synthetic non-functional markers
# designed to never trip secret scanners while serving as realistic tripwires.
DECOY_FILES: dict[str, str] = {
    ".env.prod.bak": (
        "# HONKSEC_CANARY_DECOY_ONLY_DO_NOT_USE\n"
        "# Synthetic tripwire file monitored by GooseTrap (HonkSec)\n"
        "CANARY_ID=HONKSEC-TRAP-ENV-001\n"
        "SERVICE_ENDPOINT=https://canary.invalid/internal\n"
        "DECOY_NOTICE=synthetic-honeypot-file-do-not-open\n"
    ),
    "id_ed25519_backup.key": (
        "# HONKSEC_CANARY_DECOY_ONLY_DO_NOT_USE\n"
        "# Synthetic SSH decoy monitored by GooseTrap (HonkSec)\n"
        "CANARY_ID=HONKSEC-TRAP-SSH-002\n"
        "DECOY_NOTICE=synthetic-honeypot-file-do-not-open\n"
    ),
    "cloud_credentials.ini": (
        "# HONKSEC_CANARY_DECOY_ONLY_DO_NOT_USE\n"
        "# Synthetic cloud decoy monitored by GooseTrap (HonkSec)\n"
        "[default]\n"
        "canary_id = HONKSEC-TRAP-CLOUD-003\n"
        "decoy_notice = synthetic-honeypot-file-do-not-open\n"
    ),
}

# Local loopback addresses treated as routine local healthcheck noise for
# non-canary auth signals (never suppresses canary or post_fail_success).
LOCAL_NOISE_IPS = {"127.0.0.1", "::1"}

# Regexes for SSH and container auth log parsing (never capturing passwords).
RE_SSH_INVALID = re.compile(
    r"Invalid user\s+(\S+)\s+from\s+([0-9a-fA-F:.]+)"
)
RE_SSH_FAILED = re.compile(
    r"Failed (?:password|publickey) for (?:invalid user\s+)?(\S+)\s+from\s+([0-9a-fA-F:.]+)"
)
RE_SSH_ACCEPTED = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive/pam) for\s+(\S+)\s+from\s+([0-9a-fA-F:.]+)"
)
RE_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# Git hosting smart-HTTP endpoints. Git clients legitimately receive a
# 401 challenge on the first request and then retry with credentials, so a
# 401 from the local controller (Local) on these paths is a normal handshake,
# NOT a failed login attempt.
RE_GIT_SMART_HTTP = re.compile(r"/(?:info/refs\?service=git-(?:upload|receive)-pack|git-(?:upload|receive)-pack)")
# Successful (HTTP 200) responses on authentication-relevant endpoints, used to
# detect ordered failure-then-success sequences in web/git/vault container logs.
RE_HTTP_SUCCESS = re.compile(r"(?:,|\s)200(?:\s|$)")
RE_AUTH_ENDPOINT = re.compile(
    r"(?:/login|/api/login|/auth|/signin|/session|/identity/connect/token|/admin|"
    r"/info/refs|/git-(?:upload|receive)-pack|/api/v1/users)",
    re.IGNORECASE,
)
# Sources whose git smart-HTTP 401 challenges are known automated handshakes.
KNOWN_GIT_HANDSHAKE_SOURCES = {LOCAL_HOST_IP, "127.0.0.1", "::1"}

RE_USER_HINT = re.compile(
    r"(?:user(?:name)?|email|login|account)[=:\s\"']+([A-Za-z0-9_.@+-]{1,64})",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# State Persistence
# ---------------------------------------------------------------------------
def load_state() -> dict[str, Any]:
    """Load persisted decoy metadata state from JSON, or return empty dict."""
    if not STATE_FILE.exists():
        return {}
    try:
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}


def save_state(state: dict[str, Any]) -> None:
    """Atomically write decoy state JSON to disk."""
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")
    tmp.replace(STATE_FILE)


def save_baseline(state: dict[str, Any], decoys: dict[str, dict[str, Any]], now_ms: int) -> None:
    """Save the decoy baseline that the next run compares against."""
    save_state(
        {
            "initialized_at_ms": state.get("initialized_at_ms") or now_ms,
            "updated_at_ms": now_ms,
            "decoys": decoys,
        }
    )


# ---------------------------------------------------------------------------
# Local Decoy Management & Stat-Only Monitoring
# ---------------------------------------------------------------------------
def sha256_file_local(path: Path) -> str:
    """Compute SHA256 digest of a local file (called ONLY on init or drift)."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def ensure_and_stat_local_decoys(
    prev_decoys: dict[str, dict[str, Any]], is_first_run: bool
) -> dict[str, dict[str, Any]]:
    """
    Ensure local host decoys exist on first run, then inspect all decoys via
    os.stat() ONLY so routine polling never reads file contents or bumps atime.
    """
    LOCAL_DECOY_DIR.mkdir(parents=True, exist_ok=True)
    results: dict[str, dict[str, Any]] = {}

    for filename, content in DECOY_FILES.items():
        path = LOCAL_DECOY_DIR / filename
        key = f"local:{filename}"
        prev = prev_decoys.get(key)

        if is_first_run and not path.exists():
            path.write_text(content, encoding="utf-8")
            os.chmod(path, 0o600)

        if not path.exists():
            results[key] = {
                "host": "local",
                "host_ip": LOCAL_HOST_IP,
                "path": str(path),
                "filename": filename,
                "exists": False,
                "size": 0,
                "atime": 0,
                "mtime": 0,
                "ctime": 0,
                "sha256": "",
            }
            continue

        # On first run (or if no prior sha256 exists), hash once FIRST, then
        # stat() AFTER hashing so the recorded baseline atime already includes
        # the initial hash read and run #2 produces zero false alarms.
        observed_atime = None
        if prev is None or not prev.get("sha256"):
            digest = sha256_file_local(path)
            st = os.stat(path)
        else:
            st = os.stat(path)
            meta_changed = (
                st.st_size != prev.get("size")
                or int(st.st_mtime) != int(prev.get("mtime", -1))
                or int(st.st_ctime) != int(prev.get("ctime", -1))
            )
            # atime observed BEFORE any re-hash read. Hashing opens the file and
            # bumps atime, so using the post-hash atime would look like a decoy
            # access (for example after a ctime-only mover touch).
            # The post-hash atime is still saved as the new baseline, so the next run
            # does not mistake GooseTrap's own read for an access.
            observed_atime = int(st.st_atime)
            if meta_changed:
                digest = sha256_file_local(path)
                st = os.stat(path)
            else:
                digest = str(prev.get("sha256", ""))

        results[key] = {
            "host": "local",
            "host_ip": LOCAL_HOST_IP,
            "path": str(path),
            "filename": filename,
            "exists": True,
            "size": st.st_size,
            "atime": int(st.st_atime),
            "observed_atime": int(st.st_atime) if observed_atime is None else observed_atime,
            "mtime": int(st.st_mtime),
            "ctime": int(st.st_ctime),
            "sha256": digest,
        }

    return results


# ---------------------------------------------------------------------------
# Remote (Server) Decoy Management & Stat-Only Monitoring (POSIX Bash Only)
# ---------------------------------------------------------------------------
def ensure_remote_decoys_initial() -> bool:
    """
    Create Server decoy honey-files once during first-run initialization using
    plain POSIX bash/coreutils (Server has no python3).
    """
    lines = [
        "set -eu",
        f"mkdir -p '{SERVER_DECOY_DIR}'",
        f"chmod 700 '{SERVER_DECOY_DIR}'",
    ]
    for filename, content in DECOY_FILES.items():
        marker = f"DECOY_EOF_{abs(hash(filename)) % 100000}"
        fpath = f"{SERVER_DECOY_DIR}/{filename}"
        lines.append(f"if [ ! -f '{fpath}' ]; then")
        lines.append(f"cat > '{fpath}' <<'{marker}'")
        lines.append(content.rstrip("\n"))
        lines.append(marker)
        lines.append(f"chmod 600 '{fpath}'")
        lines.append("fi")

    script = "\n".join(lines) + "\n"
    proc = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", SERVER_SSH_TARGET, "sh -s"],
        input=script,
        text=True,
        capture_output=True,
        timeout=25,
    )
    return proc.returncode == 0


def stat_remote_decoys(
    prev_decoys: dict[str, dict[str, Any]], is_first_run: bool
) -> tuple[dict[str, dict[str, Any]], bool]:
    """
    Inspect Server decoy honey-files via POSIX stat only (never opening files
    on routine polls). Re-hashes ONLY on first run or when size/mtime/ctime
    changes. Returns (decoys_dict, server_reachable).
    """
    if is_first_run:
        ensure_remote_decoys_initial()

    filenames_quoted = " ".join(f"'{fn}'" for fn in DECOY_FILES)
    if is_first_run:
        remote_script = f"""
set -u
for fn in {filenames_quoted}; do
  p="{SERVER_DECOY_DIR}/$fn"
  if [ -f "$p" ]; then
    h=$(sha256sum "$p" | awk '{{print $1}}')
    s=$(stat -c '%s %X %Y %Z' "$p")
    printf 'OK\\t%s\\t%s\\t%s\\n' "$fn" "$s" "$h"
  else
    printf 'MISSING\\t%s\\n' "$fn"
  fi
done
"""
    else:
        remote_script = f"""
set -u
for fn in {filenames_quoted}; do
  p="{SERVER_DECOY_DIR}/$fn"
  if [ -f "$p" ]; then
    s=$(stat -c '%s %X %Y %Z' "$p")
    printf 'OK\\t%s\\t%s\\t-\\n' "$fn" "$s"
  else
    printf 'MISSING\\t%s\\n' "$fn"
  fi
done
"""

    try:
        proc = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", SERVER_SSH_TARGET, "sh -s"],
            input=remote_script,
            text=True,
            capture_output=True,
            timeout=25,
        )
    except Exception:
        return {}, False

    if proc.returncode != 0:
        return {}, False

    results: dict[str, dict[str, Any]] = {}
    need_rehash: list[str] = []

    for raw_line in proc.stdout.splitlines():
        parts = raw_line.split("\t")
        if not parts:
            continue
        status = parts[0]
        if status == "MISSING" and len(parts) >= 2:
            fn = parts[1]
            key = f"server:{fn}"
            results[key] = {
                "host": "server",
                "host_ip": SERVER_HOST_IP,
                "path": f"{SERVER_DECOY_DIR}/{fn}",
                "filename": fn,
                "exists": False,
                "size": 0,
                "atime": 0,
                "mtime": 0,
                "ctime": 0,
                "sha256": "",
            }
        elif status == "OK" and len(parts) >= 4:
            fn = parts[1]
            stat_fields = parts[2].split()
            if len(stat_fields) != 4:
                continue
            size, atime, mtime, ctime = (int(x) for x in stat_fields)
            digest = parts[3]
            key = f"server:{fn}"
            prev = prev_decoys.get(key)
            if digest == "-":
                if prev and prev.get("sha256"):
                    meta_changed = (
                        size != int(prev.get("size", -1))
                        or mtime != int(prev.get("mtime", -1))
                        or ctime != int(prev.get("ctime", -1))
                    )
                    if meta_changed:
                        need_rehash.append(fn)
                        digest = ""
                    else:
                        digest = str(prev.get("sha256", ""))
                else:
                    need_rehash.append(fn)
                    digest = ""

            results[key] = {
                "host": "server",
                "host_ip": SERVER_HOST_IP,
                "path": f"{SERVER_DECOY_DIR}/{fn}",
                "filename": fn,
                "exists": True,
                "size": size,
                "atime": atime,
                "observed_atime": atime,
                "mtime": mtime,
                "ctime": ctime,
                "sha256": digest,
            }

    # Re-hash ONLY files whose size/mtime/ctime actually drifted.
    # sha256sum opens the file and bumps atime, so access checks use observed_atime
    # from the stat-only poll above. The post-hash atime becomes the saved baseline,
    # so the next run does not mistake GooseTrap's own read for an access.
    if need_rehash:
        rehash_quoted = " ".join(f"'{fn}'" for fn in need_rehash)
        rehash_script = f"""
set -u
for fn in {rehash_quoted}; do
  p="{SERVER_DECOY_DIR}/$fn"
  if [ -f "$p" ]; then
    h=$(sha256sum "$p" | awk '{{print $1}}')
    s=$(stat -c '%s %X %Y %Z' "$p")
    printf 'HASH\\t%s\\t%s\\t%s\\n' "$fn" "$s" "$h"
  fi
done
"""
        try:
            p2 = subprocess.run(
                ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", SERVER_SSH_TARGET, "sh -s"],
                input=rehash_script,
                text=True,
                capture_output=True,
                timeout=25,
            )
            if p2.returncode == 0:
                for line in p2.stdout.splitlines():
                    parts = line.split("\t")
                    if len(parts) >= 4 and parts[0] == "HASH":
                        fn = parts[1]
                        key = f"server:{fn}"
                        sf = parts[2].split()
                        if key in results and len(sf) == 4:
                            results[key]["size"] = int(sf[0])
                            results[key]["atime"] = int(sf[1])
                            results[key]["mtime"] = int(sf[2])
                            results[key]["ctime"] = int(sf[3])
                            results[key]["sha256"] = parts[3]
        except Exception:
            pass

    return results, True


# ---------------------------------------------------------------------------
# Passive Rolling 15-Minute Auth-Failure Collection (Local + Server)
# ---------------------------------------------------------------------------
def _record_auth_event(
    buckets: dict[tuple[str, str], dict[str, Any]],
    service: str,
    src_ip: str,
    username: str,
    is_failure: bool,
    is_ssh_invalid: bool = False,
) -> None:
    """Accumulate per-(service, src_ip) auth failure/success counters safely."""
    k = (service, src_ip)
    b = buckets.setdefault(
        k,
        {
            "service": service,
            "src_ip": src_ip,
            "failed": 0,
            "ssh_invalid": 0,
            "success_after_fail": False,
            "users": set(),
            # Ordered outcome sequence ("F"/"S") used for order-aware
            # failure-then-success detection.
            "sequence": [],
            # Count of exempted routine handshake challenges (reporting only).
            "handshake_exempted": 0,
        },
    )
    if is_failure:
        b["failed"] += 1
        if is_ssh_invalid:
            b["ssh_invalid"] += 1
        if username:
            b["users"].add(username)
    else:
        # Legacy behaviour: a success seen after >= 3 failures counted so far.
        if b["failed"] >= 3:
            b["success_after_fail"] = True
    b["sequence"].append("F" if is_failure else "S")


def collect_local_ssh_auth(buckets: dict[tuple[str, str], dict[str, Any]]) -> int:
    """Read local host SSH auth entries from systemd journal (last 15 minutes)."""
    lines: list[str] = []
    try:
        proc = subprocess.run(
            [
                "journalctl",
                "-u",
                "ssh",
                "-u",
                "sshd",
                "--since",
                f"{WINDOW_MINUTES} min ago",
                "--no-pager",
            ],
            text=True,
            capture_output=True,
            timeout=15,
        )
        if proc.returncode == 0:
            lines = proc.stdout.splitlines()
    except Exception:
        pass

    if not lines:
        auth_log = Path("/var/log/auth.log")
        if auth_log.exists() and os.access(auth_log, os.R_OK):
            try:
                lines = auth_log.read_text(encoding="utf-8", errors="ignore").splitlines()[-300:]
            except Exception:
                pass

    scanned = 0
    for line in lines:
        if "sshd" not in line:
            continue
        scanned += 1
        m = RE_SSH_INVALID.search(line)
        if m:
            _record_auth_event(buckets, "local-ssh", m.group(2), m.group(1), True, is_ssh_invalid=True)
            continue
        m = RE_SSH_FAILED.search(line)
        if m:
            _record_auth_event(buckets, "local-ssh", m.group(2), m.group(1), True, is_ssh_invalid=True)
            continue
        m = RE_SSH_ACCEPTED.search(line)
        if m:
            _record_auth_event(buckets, "local-ssh", m.group(2), m.group(1), False)
    return scanned


def collect_server_auth(buckets: dict[tuple[str, str], dict[str, Any]]) -> dict[str, int]:
    """
    Read Server SSH syslog tail and read-only docker logs --since 15m for
    the watched containers. Never logs secrets.
    """
    stats = {"server_ssh_lines": 0, "container_auth_lines": 0, "containers_checked": 0}
    containers_list = " ".join(shlex.quote(c) for c in WATCHED_CONTAINERS)
    remote_script = f"""
set -u
echo "===SYSLOG==="
if [ -r /var/log/syslog ]; then
  tail -n 400 /var/log/syslog | grep -E "sshd" | grep -E "Invalid user|Failed password|Failed publickey|Accepted " || true
fi
RUNNING=$(docker ps --format '{{{{.Names}}}}' 2>/dev/null || true)
for c in {containers_list}; do
  if printf '%s\\n' "$RUNNING" | grep -qx "$c"; then
    echo "===CONTAINER:$c==="
    docker logs --since {WINDOW_MINUTES}m "$c" 2>&1 \
      | grep -iE "401|403|invalid password|wrong password|failed login|unauthorized|authentication failed|login failed|invalid credentials|, 200 | 200 " \
      | grep -viE "authorization:|cookie:|bearer |password=" \
      | tail -n 400 || true
  fi
done
"""
    try:
        proc = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", SERVER_SSH_TARGET, "sh -s"],
            input=remote_script,
            text=True,
            capture_output=True,
            timeout=30,
        )
    except Exception:
        RUN.problem("the server's login logs could not be read")
        return stats

    if proc.returncode != 0:
        RUN.problem("the server's login logs could not be read")
        return stats

    now_dt = datetime.now()
    cutoff_dt = now_dt - timedelta(minutes=WINDOW_MINUTES)

    section = ""
    for line in proc.stdout.splitlines():
        if line == "===SYSLOG===":
            section = "syslog"
            continue
        if line.startswith("===CONTAINER:") and line.endswith("==="):
            section = line[len("===CONTAINER:") : -3]
            stats["containers_checked"] += 1
            continue

        if section == "syslog":
            parts = line.split()
            if len(parts) >= 3:
                try:
                    ts = datetime.strptime(
                        f"{now_dt.year} {parts[0]} {parts[1]} {parts[2]}",
                        "%Y %b %d %H:%M:%S",
                    )
                    if ts < cutoff_dt:
                        continue
                except Exception:
                    pass
            stats["server_ssh_lines"] += 1
            m = RE_SSH_INVALID.search(line)
            if m:
                _record_auth_event(buckets, "server-ssh", m.group(2), m.group(1), True, is_ssh_invalid=True)
                continue
            m = RE_SSH_FAILED.search(line)
            if m:
                _record_auth_event(buckets, "server-ssh", m.group(2), m.group(1), True, is_ssh_invalid=True)
                continue
            m = RE_SSH_ACCEPTED.search(line)
            if m:
                _record_auth_event(buckets, "server-ssh", m.group(2), m.group(1), False)
        elif section:
            stats["container_auth_lines"] += 1
            ip_match = RE_IPV4.search(line)
            src_ip = ip_match.group(0) if ip_match else SERVER_HOST_IP
            u_match = RE_USER_HINT.search(line)
            username = u_match.group(1) if u_match else ""
            service = f"server-{section}"
            is_git_handshake = section in GIT_CONTAINERS and bool(RE_GIT_SMART_HTTP.search(line))
            is_failure_line = bool(
                re.search(
                    r"(?:,|\s)(?:401|403)(?:\s|$)|invalid password|wrong password|failed login|"
                    r"unauthorized|authentication failed|login failed|invalid credentials",
                    line,
                    re.IGNORECASE,
                )
            )
            if is_failure_line:
                # Known automated backup handshake: the Local's git client probes
                # git smart-HTTP endpoints without credentials first and is
                # answered with the expected 401 challenge before authenticating.
                if is_git_handshake and src_ip in KNOWN_GIT_HANDSHAKE_SOURCES:
                    b = buckets.get((service, src_ip))
                    if b is not None:
                        b["handshake_exempted"] += 1
                    else:
                        _record_auth_event(buckets, service, src_ip, "", False)
                        b = buckets[(service, src_ip)]
                        b["sequence"].clear()
                        b["handshake_exempted"] += 1
                    stats["git_handshake_exempted"] = stats.get("git_handshake_exempted", 0) + 1
                    continue
                _record_auth_event(buckets, service, src_ip, username, True)
            elif RE_HTTP_SUCCESS.search(line) and not (RE_AUTH_ENDPOINT.search(line) or section in LOGIN_SUCCESS_CONTAINERS):
                # HTTP 200 that is not on a known auth endpoint and not from a
                # configured login-success container. It is not treated as a
                # successful login, so a failure-then-success sequence can be
                # missed. Count it so the gap is visible in the run output.
                stats["unclassified_http_200"] = stats.get("unclassified_http_200", 0) + 1
            elif RE_HTTP_SUCCESS.search(line) and (RE_AUTH_ENDPOINT.search(line) or section in LOGIN_SUCCESS_CONTAINERS):
                # Successful auth-relevant response. Git handshake completions by
                # the known Local backup source are not "success after failure".
                if is_git_handshake and src_ip in KNOWN_GIT_HANDSHAKE_SOURCES:
                    continue
                if (service, src_ip) in buckets:
                    _record_auth_event(buckets, service, src_ip, username, False)

    return stats


# ---------------------------------------------------------------------------
# Candidate Event Building
# ---------------------------------------------------------------------------
def build_candidates(
    prev_decoys: dict[str, dict[str, Any]],
    curr_decoys: dict[str, dict[str, Any]],
    auth_buckets: dict[tuple[str, str], dict[str, Any]],
    is_first_run: bool,
    now_ms: int,
) -> list[dict[str, Any]]:
    """Build unclassified candidate records for the Rattle goosetrap-audit core."""
    candidates: list[dict[str, Any]] = []
    bucket_5m = now_ms // (5 * 60 * 1000)
    # Decoys whose ctime changed while content/size/mtime/atime stayed identical.
    ctime_only_refreshed: list[str] = []

    if is_first_run:
        armed_names = sorted(curr_decoys.keys())
        candidates.append(
            {
                "id": f"goosetrap:baseline:{bucket_5m}",
                "ts_ms": now_ms,
                "kind": "trap",
                "event_key": "trap_baseline_armed",
                "title": f"GooseTrap canary baseline armed ({len(armed_names)} decoys)",
                "message": (
                    f"Armed {len(armed_names)} synthetic canary honey-files across Local and Server "
                    f"(stat-only polling; zero atime impact): " + ", ".join(armed_names)
                ),
                "src_ip": LOCAL_HOST_IP,
                "src_name": "GooseTrap",
                "dst_ip": SERVER_HOST_IP,
                "canary_accessed": False,
                "canary_modified": False,
                "canary_deleted": False,
                "cred_stuffing_burst": False,
                "multi_account_spray": False,
                "ssh_invalid_user_burst": False,
                "post_fail_success": False,
                "known_scanner_noise": False,
                "failed_attempts": 0,
                "distinct_users": 0,
                "details": {
                    "decoys_armed": armed_names,
                    "local_decoy_dir": str(LOCAL_DECOY_DIR),
                    "server_decoy_dir": SERVER_DECOY_DIR,
                },
            }
        )
    else:
        for key, prev in prev_decoys.items():
            curr = curr_decoys.get(key)
            if curr is None:
                continue

            canary_deleted = bool(prev.get("exists")) and not bool(curr.get("exists"))
            canary_modified = False
            canary_accessed = False
            reasons: list[str] = []

            if canary_deleted:
                reasons.append("decoy file missing/deleted")
            elif not bool(prev.get("exists")) and bool(curr.get("exists")):
                # A decoy that was deleted earlier and has reappeared was
                # recreated by someone; treat that as a tripwire event.
                canary_modified = True
                reasons.append("decoy file recreated after deletion")
            elif curr.get("exists"):
                # NOTE: ctime is deliberately NOT a trip condition. ctime changes
                # on any inode metadata update (chmod/chown/rename, and the
                # a nightly storage mover relocating the file between disks) even
                # when nobody read or wrote the decoy. Only size, mtime, content
                # SHA256, or atime changes indicate real access/modification.
                content_changed = bool(prev.get("sha256")) and bool(curr.get("sha256")) and (
                    curr["sha256"] != prev.get("sha256")
                )
                if (
                    curr["size"] != prev.get("size")
                    or curr["mtime"] != prev.get("mtime")
                    or content_changed
                ):
                    canary_modified = True
                    reasons.append(
                        f"metadata/content modified (size {prev.get('size')}->{curr['size']}, "
                        f"mtime {prev.get('mtime')}->{curr['mtime']}, "
                        f"sha256_changed={content_changed})"
                    )
                elif curr.get("ctime") != prev.get("ctime"):
                    # ctime-only drift: no candidate is raised. The baseline
                    # adopts the new ctime when state is saved at run end.
                    ctime_only_refreshed.append(key)
                # observed_atime was read before any re-hash by GooseTrap itself.
                observed_atime = int(curr.get("observed_atime", curr["atime"]))
                if observed_atime > int(prev.get("atime", 0)):
                    canary_accessed = True
                    reasons.append(
                        f"decoy accessed (atime {prev.get('atime')}->{observed_atime})"
                    )

            if canary_deleted or canary_modified or canary_accessed:
                candidates.append(
                    {
                        "id": f"goosetrap:canary:{key}:{bucket_5m}",
                        "ts_ms": now_ms,
                        "kind": "trap",
                        "event_key": "canary_tripwire_triggered",
                        "title": f"CANARY TRIPWIRE: {curr['filename']} on {curr['host']}",
                        "message": f"Canary honey-file {curr['path']} tripped: " + "; ".join(reasons),
                        "src_ip": curr["host_ip"],
                        "src_name": f"{curr['host']}:{curr['filename']}",
                        "dst_ip": curr["host_ip"],
                        "canary_accessed": canary_accessed,
                        "canary_modified": canary_modified,
                        "canary_deleted": canary_deleted,
                        "cred_stuffing_burst": False,
                        "multi_account_spray": False,
                        "ssh_invalid_user_burst": False,
                        "post_fail_success": False,
                        "known_scanner_noise": False,
                        "failed_attempts": 0,
                        "distinct_users": 0,
                        "details": {
                            "decoy_key": key,
                            "path": curr["path"],
                            "host": curr["host"],
                            "reasons": reasons,
                            "prev": prev,
                            "curr": curr,
                        },
                    }
                )

    for (service, src_ip), b in sorted(auth_buckets.items()):
        failed = int(b["failed"])
        distinct_users = len(b["users"])
        ssh_invalid_burst = int(b["ssh_invalid"]) >= 3
        cred_stuffing = failed >= 10
        multi_spray = distinct_users >= 3
        # Order-aware failure-then-success: >= 3 failures must appear BEFORE a
        # success in the observed log order (classic brute force that worked).
        failures_seen = 0
        ordered_fts = False
        for outcome in b.get("sequence", []):
            if outcome == "F":
                failures_seen += 1
            elif outcome == "S" and failures_seen >= 3:
                ordered_fts = True
                break
        post_fail_success = bool(b["success_after_fail"]) or ordered_fts
        is_noise = src_ip in LOCAL_NOISE_IPS

        if failed < 3 and not multi_spray and not post_fail_success:
            continue

        candidates.append(
            {
                "id": f"goosetrap:auth:{service}:{src_ip}:{bucket_5m}",
                "ts_ms": now_ms,
                "kind": "trap",
                # High-signal differentiator: failures followed by a success.
                "event_key": (
                    "AUTH_BRUTE_FORCE_SUCCEEDED" if post_fail_success else "credential_stuffing_detected"
                ),
                "title": (
                    f"FAILURE_THEN_SUCCESS: login succeeded after {failed} failures on {service} from {src_ip}"
                    if post_fail_success
                    else f"Auth burst on {service} from {src_ip}"
                ),
                "message": (
                    f"{src_ip} generated {failed} failed auth attempts across "
                    f"{distinct_users} distinct user(s) on {service} in the last {WINDOW_MINUTES}m"
                    + (" followed by a successful login!" if post_fail_success else "")
                ),
                "src_ip": src_ip,
                "src_name": service,
                "dst_ip": LOCAL_HOST_IP if service.startswith("local-") else SERVER_HOST_IP,
                "canary_accessed": False,
                "canary_modified": False,
                "canary_deleted": False,
                "cred_stuffing_burst": cred_stuffing,
                "multi_account_spray": multi_spray,
                "ssh_invalid_user_burst": ssh_invalid_burst,
                "post_fail_success": post_fail_success,
                "known_scanner_noise": is_noise,
                "failed_attempts": failed,
                "distinct_users": distinct_users,
                "details": {
                    "service": service,
                    "window_minutes": WINDOW_MINUTES,
                    "failed_attempts": failed,
                    "distinct_users": distinct_users,
                    "ssh_invalid_count": int(b["ssh_invalid"]),
                    "post_fail_success": post_fail_success,
                    "ordered_failure_then_success": ordered_fts,
                    "git_handshake_exempted": int(b.get("handshake_exempted", 0)),
                },
            }
        )

    # Expose ctime-only refreshes to main() for metadata/logging without
    # changing the candidate contract.
    build_candidates.ctime_only_refreshed = list(ctime_only_refreshed)  # type: ignore[attr-defined]
    return candidates


# ---------------------------------------------------------------------------
# Rattle Verified Classification & GooseWatch Ingest
# ---------------------------------------------------------------------------
def classify_via_rattle(
    candidates: list[dict[str, Any]]
) -> dict[str, tuple[int, str, int, str, int, bool]]:
    """
    Pipe candidate 11-column TSV rows into Server's formally verified
    /usr/local/bin/goosetrap-audit --classify binary and parse 7-column verdicts.
    """
    tsv_lines: list[str] = []
    for c in candidates:
        row = "\t".join(
            [
                str(c["id"]),
                "1" if c["canary_accessed"] else "0",
                "1" if c["canary_modified"] else "0",
                "1" if c["canary_deleted"] else "0",
                "1" if c["cred_stuffing_burst"] else "0",
                "1" if c["multi_account_spray"] else "0",
                "1" if c["ssh_invalid_user_burst"] else "0",
                "1" if c["post_fail_success"] else "0",
                "1" if c["known_scanner_noise"] else "0",
                str(int(c["failed_attempts"])),
                str(int(c["distinct_users"])),
            ]
        )
        tsv_lines.append(row)

    payload = "\n".join(tsv_lines) + "\n"
    proc = subprocess.run(
        [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            SERVER_SSH_TARGET,
            f"{RATTLE_BIN_REMOTE} --classify",
        ],
        input=payload,
        text=True,
        capture_output=True,
        timeout=30,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"goosetrap-audit failed (rc={proc.returncode}): {proc.stderr.strip()}")

    verdicts: dict[str, tuple[int, str, int, str, int, bool]] = {}
    for line in proc.stdout.splitlines():
        cols = line.split("\t")
        if len(cols) != 7:
            continue
        eid, rcode, rlabel, fmask, fcsv, sigs, act = cols
        verdicts[eid] = (int(rcode), rlabel, int(fmask), fcsv, int(sigs), act == "1")
    return verdicts


def push_to_goosewatch(
    events: list[dict[str, Any]], metadata: dict[str, Any]
) -> dict[str, Any]:
    """POST tool heartbeat + classified trap events to GooseWatch Commander."""
    payload = {
        "tool_id": TOOL_ID,
        "display_name": DISPLAY_NAME,
        "version": VERSION,
        "description": DESCRIPTION,
        "metadata": {**metadata, "plugin_contract": PLUGIN_CONTRACT},
        "events": events,
    }
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        GOOSEWATCH_INGEST_URL,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main() -> int:
    """Entry point: run one cycle and report how it went. An error still ends the program."""
    global RUN
    RUN = RunReport(TOOL_ID, engine="rattle", settings=REPORTED_SETTINGS)
    try:
        return run_cycle()
    except Exception as exc:
        RUN.failed(exc, lambda metadata: push_to_goosewatch([], metadata))
        raise


def run_cycle() -> int:
    """Check decoys (stat-only), scan 15m auth logs, classify via Rattle, ingest."""
    now_ms = int(time.time() * 1000)
    state = load_state()
    prev_decoys: dict[str, dict[str, Any]] = state.get("decoys") or {}
    is_first_run = len(prev_decoys) == 0

    local_decoys = ensure_and_stat_local_decoys(prev_decoys, is_first_run)
    server_decoys, server_reachable = stat_remote_decoys(prev_decoys, is_first_run)

    if not server_reachable:
        RUN.problem("the server could not be reached, so its decoys and login logs were not checked")

    curr_decoys: dict[str, dict[str, Any]] = {}
    curr_decoys.update(local_decoys)
    curr_decoys.update(server_decoys)

    auth_buckets: dict[tuple[str, str], dict[str, Any]] = {}
    local_ssh_lines = collect_local_ssh_auth(auth_buckets)
    server_auth_stats = collect_server_auth(auth_buckets) if server_reachable else {
        "server_ssh_lines": 0,
        "container_auth_lines": 0,
        "containers_checked": 0,
    }

    candidates = build_candidates(prev_decoys, curr_decoys, auth_buckets, is_first_run, now_ms)

    # A tripped decoy keeps its old baseline until GooseWatch has accepted the alert, so a
    # run that cannot classify or send it raises the alert again next time. Every other
    # decoy is saved now, including the first run, which arms the decoys.
    tripped = {c["id"]: c["details"]["decoy_key"] for c in candidates if "decoy_key" in c["details"]}
    baseline = dict(prev_decoys)
    baseline.update((key, decoy) for key, decoy in curr_decoys.items() if key not in tripped.values())
    save_baseline(state, baseline, now_ms)

    verdicts = classify_via_rattle(candidates) if candidates else {}
    RUN.rows = len(candidates)
    unjudged = sum(c["id"] not in verdicts for c in candidates)
    if unjudged:
        RUN.problem(f"the scorer gave no verdict for {unjudged} finding(s), so they were not sent")

    ingest_events: list[dict[str, Any]] = []
    for c in candidates:
        v = verdicts.get(c["id"])
        if not v:
            continue
        risk_code, risk_label, flags_mask, flags_csv, signals, actionable = v
        ingest_events.append(
            {
                "id": c["id"],
                "ts_ms": c["ts_ms"],
                "kind": c["kind"],
                "event_key": c["event_key"],
                "title": c["title"],
                "message": c["message"],
                "src_ip": c["src_ip"],
                "src_mac": "",
                "src_name": c["src_name"],
                "dst_ip": c["dst_ip"],
                "risk_code": risk_code,
                "risk_label": risk_label,
                "flags_mask": flags_mask,
                "flags_csv": flags_csv,
                "actionable": actionable,
                "raw_json": json.dumps(
                    {
                        "signals": signals,
                        "rattle_core": "goosetrap-audit",
                        "rattle_version": VERSION,
                        **c["details"],
                    }
                ),
            }
        )

    metadata = {
        "rattle_core": "goosetrap-audit",
        "window_minutes": WINDOW_MINUTES,
        "first_run": is_first_run,
        "server_reachable": server_reachable,
        "local_decoys_armed": sum(1 for d in local_decoys.values() if d.get("exists")),
        "server_decoys_armed": sum(1 for d in server_decoys.values() if d.get("exists")),
        "local_ssh_lines_scanned": local_ssh_lines,
        "server_ssh_lines_scanned": server_auth_stats["server_ssh_lines"],
        "server_containers_checked": server_auth_stats["containers_checked"],
        # Empty GOOSETRAP_WATCHED_CONTAINERS means container auth logs are not checked.
        "server_container_auth_check": ("configured" if WATCHED_CONTAINERS else "not_checked"),
        "container_auth_lines_scanned": server_auth_stats["container_auth_lines"],
        "auth_sources_evaluated": len(auth_buckets),
        "git_handshake_401_exempted": int(server_auth_stats.get("git_handshake_exempted", 0)),
        "login_success_containers_check": ("configured" if LOGIN_SUCCESS_CONTAINERS else "not_checked"),
        "unclassified_http_200": int(server_auth_stats.get("unclassified_http_200", 0)),
        "ctime_only_baseline_refreshed": list(
            getattr(build_candidates, "ctime_only_refreshed", [])
        ),
        "events_emitted": len(ingest_events),
    }

    resp = push_to_goosewatch(ingest_events, {**metadata, **RUN.metadata()})
    # The alerts are in GooseWatch: adopt the tripped decoys' new state so they alert once.
    delivered = {tripped[e["id"]] for e in ingest_events if e["id"] in tripped}
    if delivered:
        baseline.update((key, curr_decoys[key]) for key in delivered)
        save_baseline(state, baseline, now_ms)
    RUN.record()
    print(
        f"[goosetrap] ok: local_decoys={metadata['local_decoys_armed']} "
        f"server_decoys={metadata['server_decoys_armed']} "
        f"containers={metadata['server_containers_checked']} "
        f"auth_sources={metadata['auth_sources_evaluated']} "
        f"first_run={is_first_run} events={len(ingest_events)} ingest_resp={resp} "
        f"container_auth={metadata['server_container_auth_check']} "
        f"login_success_containers={'configured' if LOGIN_SUCCESS_CONTAINERS else 'not_checked'} "
        f"unclassified_http_200={metadata.get('unclassified_http_200', 0)}"
    )
    if not WATCHED_CONTAINERS:
        print("[goosetrap] not checked: container auth logs (GOOSETRAP_WATCHED_CONTAINERS is empty)")
    if not LOGIN_SUCCESS_CONTAINERS:
        print(
            "[goosetrap] not checked: container-specific HTTP 200 login success "
            "(GOOSETRAP_LOGIN_SUCCESS_CONTAINERS is empty; successes on known auth endpoints still count)"
        )
    if metadata.get("unclassified_http_200"):
        print(
            f"[goosetrap] not checked: {metadata['unclassified_http_200']} HTTP 200 response(s) "
            "were not classified as login success"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
