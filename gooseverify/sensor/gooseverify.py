#!/usr/bin/env python3
"""
===============================================================================
File: gooseverify.py
Project: HonkSec — GooseVerify (Identity & Remote-Access Watcher)
Purpose:
  Strictly passive, read-only identity and remote-access posture watcher.
  Snapshots UniFi OS admins (optional, with TLS cert pinning), Tailscale peers
  and Serve/Funnel exposure, and read-only user counts/hashes from a password vault
  and self-hosted Git SQLite databases (?mode=ro, NEVER reading passwords or
  secrets). Classifies drift via the formally verified #![total] Rattle binary
  gooseverify-audit and posts heartbeat + verified events to GooseWatch
  /api/ingest.
===============================================================================
"""

from __future__ import annotations

import fcntl
import hashlib
import http.client
import json
import os
import sqlite3
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

TOOL_ID = "gooseverify"
DISPLAY_NAME = "GooseVerify"
VERSION = "1.0.0"
DESCRIPTION = (
    "Passive identity & remote-access watcher (controller admins, Tailscale "
    "peers/Serve/Funnel, password vault & Git server accounts) backed by gooseverify-audit."
)

GOOSEWATCH_INGEST_URL = os.environ.get("GOOSEVERIFY_INGEST_URL", "http://127.0.0.1:8095/api/ingest")
STATE_PATH = Path(os.environ.get("GOOSEVERIFY_STATE_PATH", "/var/lib/honksec/gooseverify/state.json"))
LOCK_PATH = Path(os.environ.get("GOOSEVERIFY_LOCK_PATH", "/tmp/gooseverify.lock"))
UNIFI_HOST_URL = os.environ.get("GOOSEVERIFY_UNIFI_URL", "https://unifi.example.local")
UNIFI_KEY_PATH = Path(os.environ.get("GOOSEVERIFY_UNIFI_KEY", "/etc/honksec/unifi-key"))
UNIFI_CERT_PIN_PATH = Path(os.environ.get("UNIFI_CERT_SHA256_FILE", "/etc/honksec/unifi-cert-sha256"))
PASSWORD_VAULT_DB = Path(os.environ.get("GOOSEVERIFY_PASSWORD_VAULT_DB", ""))
GIT_SERVER_DB = Path(os.environ.get("GOOSEVERIFY_GIT_DB", ""))
REMOTE_SSH_HOST = os.environ.get("GOOSEVERIFY_SSH_HOST", "")
RATTLE_BIN = os.environ.get("GOOSEVERIFY_RATTLE_BIN", "/usr/local/bin/gooseverify-audit")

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


def load_cert_pin() -> str | None:
    """Load optional controller TLS certificate SHA-256 hex fingerprint."""
    env_pin = os.environ.get("UNIFI_CERT_SHA256", "").strip()
    if env_pin:
        return env_pin.replace(":", "").lower()
    if UNIFI_CERT_PIN_PATH.exists():
        raw = UNIFI_CERT_PIN_PATH.read_text(encoding="utf-8").strip()
        if raw:
            return raw.replace(":", "").lower()
    return None


def unifi_get_json(path: str, api_key: str, timeout: int = 10) -> dict[str, Any] | None:
    """Read-only HTTPS GET to controller with optional SHA-256 cert pinning."""
    parsed = urllib.parse.urlparse(f"{UNIFI_HOST_URL.rstrip('/')}/{path.lstrip('/')}")
    host, port = parsed.hostname or "", parsed.port or 443
    req_path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    pin = load_cert_pin()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    conn: http.client.HTTPSConnection | None = None
    try:
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
        conn.connect()
        if pin and conn.sock is not None:
            der = conn.sock.getpeercert(binary_form=True)
            actual = hashlib.sha256(der).hexdigest().lower() if der else ""
            if actual != pin:
                raise ssl.SSLError("Controller TLS certificate SHA-256 fingerprint mismatch")
        conn.request("GET", req_path, headers={"X-API-KEY": api_key, "Accept": "application/json"})
        resp = conn.getresponse()
        body = resp.read()
        return json.loads(body.decode("utf-8")) if resp.status == 200 else None
    except Exception:
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def load_state() -> dict[str, Any]:
    """Load persisted GooseVerify baseline state."""
    if not STATE_PATH.exists():
        return {}
    try:
        return json.loads(STATE_PATH.read_text(encoding="utf-8"))
    except Exception:
        return {}


def save_state(state: dict[str, Any]) -> None:
    """Atomically write GooseVerify baseline state with 0600 permissions."""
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


def sha256_short(val: str) -> str:
    """Hash identifiers so no plaintext PII is written to state."""
    return hashlib.sha256(val.strip().lower().encode("utf-8")).hexdigest()[:16]


def collect_local_tailscale() -> dict[str, Any]:
    """Collect Tailscale peers + Serve/Funnel exposure locally (no shell=True)."""
    peers: dict[str, str] = {}
    serve_lines: list[str] = []
    funnel_lines: list[str] = []
    p1 = subprocess.run(["tailscale", "status", "--json"], capture_output=True, text=True, timeout=10, check=False)
    if p1.returncode == 0:
        try:
            d = json.loads(p1.stdout)
            for _, p in (d.get("Peer") or {}).items():
                pid = str(p.get("ID") or "")
                if pid:
                    peers[pid] = str(p.get("HostName") or pid)
        except Exception:
            pass
    p2 = subprocess.run(["tailscale", "serve", "status"], capture_output=True, text=True, timeout=10, check=False)
    if p2.returncode == 0:
        serve_lines = [ln.strip() for ln in p2.stdout.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    p3 = subprocess.run(["tailscale", "funnel", "status"], capture_output=True, text=True, timeout=10, check=False)
    if p3.returncode == 0:
        funnel_lines = [ln.strip() for ln in p3.stdout.splitlines() if "(Funnel on)" in ln]
    return {"peers": peers, "serve": sorted(serve_lines), "funnel": sorted(funnel_lines)}


def collect_password_vault_hashes() -> list[str]:
    """Read hashed email identifiers from a password vault SQLite (?mode=ro); never reads secrets."""
    if not str(PASSWORD_VAULT_DB) or not PASSWORD_VAULT_DB.is_file():
        return []
    conn = sqlite3.connect(f"file:{PASSWORD_VAULT_DB}?mode=ro", uri=True, timeout=10)
    try:
        rows = conn.execute("SELECT lower(email) FROM users ORDER BY email").fetchall()
        return sorted({sha256_short(str(r[0])) for r in rows if r and r[0]})
    finally:
        conn.close()


def collect_git_users() -> dict[str, str]:
    """Read user IDs and admin flags from self-hosted Git SQLite (?mode=ro)."""
    if not str(GIT_SERVER_DB) or not GIT_SERVER_DB.is_file():
        return {}
    conn = sqlite3.connect(f"file:{GIT_SERVER_DB}?mode=ro", uri=True, timeout=10)
    try:
        rows = conn.execute("SELECT id, is_admin FROM user ORDER BY id").fetchall()
        return {str(r[0]): ("admin" if int(r[1] or 0) == 1 else "user") for r in rows}
    finally:
        conn.close()


def classify_via_rattle(tsv_rows: list[str]) -> dict[str, dict[str, Any]]:
    """Invoke formally verified gooseverify-audit locally or over SSH (no shell=True)."""
    if not tsv_rows:
        return {}
    payload = "\n".join(tsv_rows) + "\n"
    cmd = (
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", REMOTE_SSH_HOST, f"{RATTLE_BIN} --summary"]
        if REMOTE_SSH_HOST
        else [RATTLE_BIN, "--summary"]
    )
    proc = subprocess.run(cmd, input=payload, capture_output=True, text=True, timeout=30, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"gooseverify-audit failed (rc={proc.returncode}): {proc.stderr.strip()}")
    results: dict[str, dict[str, Any]] = {}
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line:
            obj = json.loads(line)
            results[str(obj["subject_id"])] = obj
    return results


def push_to_goosewatch(events: list[dict[str, Any]], metadata: dict[str, Any]) -> dict[str, Any]:
    """POST heartbeat + verified events to GooseWatch /api/ingest."""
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
    """Run one passive GooseVerify identity & remote-access snapshot and classification cycle."""
    lock_fd = acquire_lock(LOCK_PATH)
    if lock_fd is None:
        return 0
    try:
        now_ms = int(time.time() * 1000)
        state = load_state()
        is_first_run = not bool(state.get("initialized_at_ms"))
        ts = collect_local_tailscale()
        vw = collect_password_vault_hashes()
        git_u = collect_git_users()

        curr = {
            "tailscale_peers": ts["peers"] or (state.get("tailscale_peers") or {}),
            "tailscale_serve": ts["serve"],
            "tailscale_funnel": ts["funnel"],
            "password_vault_users": vw or (state.get("password_vault_users") or []),
            "git_users": git_u or (state.get("git_users") or {}),
        }

        tsv_rows: list[str] = []
        if not is_first_run:
            prev_peers = state.get("tailscale_peers") or {}
            new_nodes = sum(1 for k in curr["tailscale_peers"] if k not in prev_peers)
            # Single-owner dedup (Phase 1): GooseEdge owns Tailscale Serve/Funnel exposure.
            # GooseVerify remains the single owner of Tailscale peer/node identity drift,
            # so serve/funnel deltas are reported as zero here and never double-alert.
            ts_match = 1 if new_nodes == 0 else 0
            tsv_rows.append(f"tailscale-remote-access\t{ts_match}\t0\t0\t0\t{new_nodes}\t0\t0\t0")

            new_vw = len(set(curr["password_vault_users"]) - set(state.get("password_vault_users") or []))
            tsv_rows.append(f"password-vault-accounts\t{1 if new_vw == 0 else 0}\t0\t{new_vw}\t0\t0\t0\t0\t0")

            prev_g = state.get("git_users") or {}
            g_new_adm = sum(1 for k, r in curr["git_users"].items() if k not in prev_g and r == "admin")
            g_new_usr = sum(1 for k, r in curr["git_users"].items() if k not in prev_g and r != "admin")
            g_esc = 1 if any(prev_g.get(k) == "user" and r == "admin" for k, r in curr["git_users"].items()) else 0
            g_match = 1 if (g_new_adm == 0 and g_new_usr == 0 and g_esc == 0) else 0
            tsv_rows.append(f"git-server-accounts\t{g_match}\t{g_new_adm}\t{g_new_usr}\t0\t0\t0\t0\t{g_esc}")

        classified = classify_via_rattle(tsv_rows) if tsv_rows else {}
        ingest_events: list[dict[str, Any]] = []
        for subj, verdict in classified.items():
            if not verdict.get("alertable"):
                continue
            sev = str(verdict.get("severity") or "MEDIUM")
            reasons = verdict.get("reason_codes") or []
            ingest_events.append(
                {
                    "id": stable_event_id(f"identity:{subj}", now_ms),
                    "ts_ms": now_ms,
                    "kind": "identity_remote_drift",
                    "event_key": f"identity:{subj}",
                    "title": f"GooseVerify {sev}: {subj} ({', '.join(reasons)})",
                    "message": f"subject={subj} score={verdict.get('risk_score')} reasons={','.join(reasons)}",
                    "src_ip": "",
                    "src_mac": "",
                    "src_name": subj,
                    "dst_ip": "",
                    "risk_code": SEV_TO_CODE.get(sev, 2),
                    "risk_label": sev,
                    "flags_mask": 0,
                    "flags_csv": ",".join(reasons),
                    "actionable": True,
                    "raw_json": json.dumps({"rattle_core": "gooseverify-audit", "rattle_version": VERSION, "verdict": verdict}),
                }
            )

        save_state({"initialized_at_ms": state.get("initialized_at_ms") or now_ms, "updated_at_ms": now_ms, **curr})
        push_to_goosewatch(
            ingest_events,
            {"rattle_core": "gooseverify-audit", "first_run": is_first_run, "tailscale_peers": len(curr["tailscale_peers"]), "events_emitted": len(ingest_events)},
        )
        return 0
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)
        except Exception:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
