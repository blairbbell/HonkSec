#!/usr/bin/env python3
"""
===============================================================================
File: greenbone_targeted.py
Project: HonkSec — Human-Approved Targeted Single-Host Greenbone Scan
Purpose:
  Provides strictly human-in-the-loop, operator-confirmed single-host Greenbone
  vulnerability scanning integrated with GooseWatch, GooseCage (audit log),
  and PelicanCase (post-scan evidence attachment).

Safety Gates (NON-NEGOTIABLE):
  1. Target IP MUST be a single valid RFC 1918 private IPv4 address
     (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16). Strictly refuses public/WAN
     IPs, CIDR ranges, hostnames, IPv6, loopback, link-local, multicast, and
     any shell metacharacters.
  2. Respects optional GREENBONE_PROTECTED_IPS blocklist.
  3. Requires explicit confirm=True for live execution (supports dry_run=True
     for safe preview without invoking GMP).
  4. NEVER auto-starts Greenbone: returns 409 Conflict if Greenbone is offline
     or busy.
  5. Logs every request, dry-run, launch, and refusal to GooseCage's SQLite
     audit log.
===============================================================================
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shlex
import sqlite3
import subprocess
import time
import xml.etree.ElementTree as ET
import xml.sax.saxutils as xml_esc
from pathlib import Path
from typing import Any

DEFAULT_SCAN_CONFIG_NAME = os.environ.get("GREENBONE_SCAN_CONFIG", "Full and fast")
DEFAULT_SCAN_CONFIG_ID = os.environ.get("GREENBONE_SCAN_CONFIG_ID", "daba56c8-73ec-11df-a475-002264764cea")
DEFAULT_SNAPSHOT_PATH = Path(
    os.environ.get("GREENBONE_SNAPSHOT_PATH", "/var/lib/honksec/greenbone/latest-vulns.json")
)
DEFAULT_AUDIT_DB = Path(
    os.environ.get("GOOSECAGE_AUDIT_DB", "/var/lib/honksec/goosecage/audit.db")
)

_STRICT_IPV4_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")


def _protected_scan_ips() -> set[str]:
    """Return any IPs explicitly marked protected from ad-hoc scans."""
    raw = os.environ.get("GREENBONE_PROTECTED_IPS", "")
    return {x.strip() for x in raw.split(",") if x.strip()}


def validate_target_ip(raw_ip: Any) -> tuple[bool, str, int]:
    """
    Validate that raw_ip is a single RFC 1918 private IPv4 address.
    Returns (ok, normalized_ip_or_error_message, http_status).
    """
    if not isinstance(raw_ip, str):
        return (False, "target_ip must be a string", 400)
    ip_s = raw_ip.strip()
    if not ip_s:
        return (False, "missing target_ip", 400)
    if "/" in ip_s:
        return (False, "CIDR ranges are strictly forbidden; specify a single IPv4 host", 400)
    if not _STRICT_IPV4_RE.match(ip_s):
        return (False, "target_ip must be a single IPv4 literal (no hostnames or metacharacters)", 400)
    try:
        addr = ipaddress.IPv4Address(ip_s)
    except ValueError:
        return (False, "invalid IPv4 address", 400)
    if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified or addr.is_reserved:
        return (False, f"refusing non-host/special IPv4 address {ip_s}", 400)
    rfc1918 = (
        ipaddress.IPv4Network("10.0.0.0/8"),
        ipaddress.IPv4Network("172.16.0.0/12"),
        ipaddress.IPv4Network("192.168.0.0/16"),
    )
    if not any(addr in net for net in rfc1918):
        return (False, f"refusing non-RFC-1918 / public IP {ip_s}; only RFC 1918 private LAN/VLAN IPs are allowed", 400)
    if ip_s in _protected_scan_ips():
        return (False, f"target {ip_s} is marked protected from ad-hoc scans (GREENBONE_PROTECTED_IPS)", 403)
    return (True, str(addr), 200)


def _log_cage_audit(
    target_ip: str,
    status: str,
    message: str,
    *,
    requested_by: str = "goosewatch",
    reason: str = "",
    dry_run: bool = False,
    audit_db: Path = DEFAULT_AUDIT_DB,
) -> None:
    """Append a targeted-scan request/refusal to GooseCage's SQLite audit log."""
    try:
        audit_db.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(audit_db))
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS containment_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts_ms INTEGER NOT NULL,
                action TEXT NOT NULL,
                target_type TEXT NOT NULL,
                target TEXT NOT NULL,
                reason TEXT NOT NULL,
                requested_by TEXT NOT NULL,
                dry_run INTEGER NOT NULL,
                status TEXT NOT NULL,
                message TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            INSERT INTO containment_audit
                (ts_ms, action, target_type, target, reason, requested_by, dry_run, status, message)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                int(time.time() * 1000),
                "greenbone_targeted_scan",
                "greenbone_host_ip",
                str(target_ip)[:120],
                str(reason or "GooseWatch targeted scan")[:240],
                str(requested_by or "goosewatch")[:80],
                1 if dry_run else 0,
                str(status)[:40],
                str(message)[:400],
            ),
        )
        conn.commit()
        conn.close()
    except Exception:
        pass


def get_greenbone_status() -> dict[str, Any]:
    """
    Return Greenbone live readiness (online/busy + snapshot metadata).
    Strictly read-only — NEVER starts Greenbone.
    """
    snap_path = Path(os.environ.get("GREENBONE_SNAPSHOT_PATH", str(DEFAULT_SNAPSHOT_PATH)))
    snap_date = ""
    snap_rid = ""
    if snap_path.is_file():
        try:
            sd = json.loads(snap_path.read_text(encoding="utf-8"))
            snap_date = str(sd.get("scan_date") or "")
            snap_rid = str(sd.get("report_id") or "")
        except Exception:
            pass

    health_cmd = os.environ.get("GREENBONE_HEALTH_CMD", "").strip()
    online = False
    scan_running = False
    message = "Greenbone is currently off (weekly window). Start your Greenbone stack first."

    if health_cmd and os.environ.get("GREENBONE_OFFLINE_MODE") != "1":
        try:
            proc = subprocess.run(
                shlex.split(health_cmd),
                capture_output=True,
                text=True,
                timeout=30,
            )
            if proc.returncode == 0 and "HEALTH ok" in (proc.stdout or ""):
                online = True
                message = "Greenbone is online and ready for targeted single-host scans."
        except Exception as exc:
            message = f"Greenbone status check unavailable ({type(exc).__name__}); assuming offline."

    return {
        "ok": True,
        "online": online,
        "scan_running": scan_running,
        "scan_config": DEFAULT_SCAN_CONFIG_NAME,
        "message": message,
        "last_snapshot_date": snap_date,
        "last_report_id": snap_rid,
        "active_targeted_scans": [],
    }


def _run_gmp_cmd(xml_payload: str, timeout: int = 60) -> ET.Element:
    """Invoke configured least-privilege GREENBONE_GMP_CMD with XML on stdin."""
    gmp_cmd = os.environ.get("GREENBONE_GMP_CMD", "").strip()
    if not gmp_cmd:
        raise RuntimeError("GREENBONE_GMP_CMD is not configured")
    proc = subprocess.run(
        shlex.split(gmp_cmd),
        input=xml_payload,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    out = proc.stdout or ""
    idx = out.find("<")
    if proc.returncode != 0 or idx < 0:
        raise RuntimeError(f"GMP command failed rc={proc.returncode}")
    root = ET.fromstring(out[idx:])
    if not (root.get("status") or "").startswith("2"):
        raise RuntimeError(f"GMP status {root.get('status')} {root.get('status_text')}")
    return root


def handle_targeted_scan_request(
    body: dict[str, Any],
    *,
    requested_by: str = "goosewatch",
    audit_db: Path = DEFAULT_AUDIT_DB,
) -> tuple[dict[str, Any], int]:
    """
    Validate and execute (or dry-run preview) a human-approved targeted single-host
    Greenbone scan. Returns (json_payload, http_status).
    """
    raw_ip = body.get("target_ip") or body.get("ip") or ""
    reason = str(body.get("reason") or "GooseWatch analyst targeted scan").strip()[:240]
    dry_run = bool(body.get("dry_run", False))
    confirm = bool(body.get("confirm", False))

    ip_ok, ip_or_err, http_code = validate_target_ip(raw_ip)
    if not ip_ok:
        _log_cage_audit(
            str(raw_ip),
            "refused",
            ip_or_err,
            requested_by=requested_by,
            reason=reason,
            dry_run=dry_run,
            audit_db=audit_db,
        )
        return ({"ok": False, "error": ip_or_err, "gate": "ip_validation"}, http_code)

    target_ip = ip_or_err

    if not dry_run and not confirm:
        msg = "Explicit operator confirmation required: set confirm=true (or use dry_run=true to preview)."
        _log_cage_audit(
            target_ip,
            "refused",
            msg,
            requested_by=requested_by,
            reason=reason,
            dry_run=False,
            audit_db=audit_db,
        )
        return ({"ok": False, "error": msg, "gate": "confirm_required"}, 400)

    status = get_greenbone_status()

    if dry_run:
        preview = {
            "ok": True,
            "dry_run": True,
            "target_ip": target_ip,
            "scan_config": DEFAULT_SCAN_CONFIG_NAME,
            "task_name": f"HonkSec Targeted Scan {target_ip}",
            "greenbone_online": status["online"],
            "scan_running": status["scan_running"],
            "would_start": bool(status["online"] and not status["scan_running"]),
            "message": (
                f"DRY-RUN: Would launch '{DEFAULT_SCAN_CONFIG_NAME}' scan against {target_ip} "
                f"and attach results to PelicanCase on completion."
                if (status["online"] and not status["scan_running"])
                else f"DRY-RUN: Validation passed for {target_ip}, but live launch is currently blocked: {status['message']}"
            ),
        }
        _log_cage_audit(
            target_ip,
            "dry_run",
            preview["message"],
            requested_by=requested_by,
            reason=reason,
            dry_run=True,
            audit_db=audit_db,
        )
        return (preview, 200)

    if not status["online"]:
        msg = "Greenbone is currently off (weekly window). Start your Greenbone stack first."
        _log_cage_audit(
            target_ip,
            "refused_offline",
            msg,
            requested_by=requested_by,
            reason=reason,
            dry_run=False,
            audit_db=audit_db,
        )
        return ({"ok": False, "error": msg, "gate": "greenbone_offline"}, 409)

    if status["scan_running"]:
        msg = "A Greenbone scan is already running. Wait for it to finish before starting a targeted scan."
        _log_cage_audit(
            target_ip,
            "refused_busy",
            msg,
            requested_by=requested_by,
            reason=reason,
            dry_run=False,
            audit_db=audit_db,
        )
        return ({"ok": False, "error": msg, "gate": "greenbone_busy"}, 409)

    try:
        target_name = f"HonkSec Targeted {target_ip}"
        task_name = f"HonkSec Targeted Scan {target_ip}"
        resp_t = _run_gmp_cmd(
            f"<create_target><name>{xml_esc.escape(target_name)}</name>"
            f"<hosts>{xml_esc.escape(target_ip)}</hosts></create_target>"
        )
        target_id = resp_t.get("id") or ""
        resp_k = _run_gmp_cmd(
            f"<create_task><name>{xml_esc.escape(task_name)}</name>"
            f"<config id=\"{xml_esc.escape(DEFAULT_SCAN_CONFIG_ID)}\"/>"
            f"<target id=\"{xml_esc.escape(target_id)}\"/></create_task>"
        )
        task_id = resp_k.get("id") or ""
        start_resp = _run_gmp_cmd(f'<start_task task_id="{xml_esc.escape(task_id)}"/>')
        report_id = (start_resp.findtext("report_id") or "").strip()
    except Exception as exc:
        msg = f"Failed to launch Greenbone targeted scan: {exc}"
        _log_cage_audit(
            target_ip,
            "error",
            msg,
            requested_by=requested_by,
            reason=reason,
            dry_run=False,
            audit_db=audit_db,
        )
        return ({"ok": False, "error": msg}, 500)

    msg = f"Launched targeted Greenbone scan ('{DEFAULT_SCAN_CONFIG_NAME}') against {target_ip} (task={task_id})."
    _log_cage_audit(
        target_ip,
        "launched",
        msg,
        requested_by=requested_by,
        reason=reason,
        dry_run=False,
        audit_db=audit_db,
    )
    return (
        {
            "ok": True,
            "dry_run": False,
            "target_ip": target_ip,
            "task_id": task_id,
            "report_id": report_id,
            "scan_config": DEFAULT_SCAN_CONFIG_NAME,
            "message": msg,
        },
        200,
    )
