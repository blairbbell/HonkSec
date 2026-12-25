#!/usr/bin/env python3
"""
===============================================================================
File: goosecage.py
Project: HonkSec — GooseCage Guarded Containment & Release Engine
Purpose:
  Provides human-gated, reversible containment and release actions for
  GooseWatch (designed to sit behind GooseWatch's admin IP allowlist, optional
  admin token, CSRF same-origin check, and explicit UI confirmation):
    1. UniFi client MAC block / unblock (cmd/stamgr block-sta / unblock-sta)
    2. Server Docker container docker pause / docker unpause over SSH
    3. CrowdSec local public-IP ban / unban (cscli decisions add/delete)

Hardcoded Non-Overridable Safety Blocklist:
  - Protected homelab infrastructure IPs (Local, Server, UniFi controller,
    gateway, admin workstation, Caddy) can NEVER be blocked via UniFi or CrowdSec.
  - Protected core containers (a generic default list of DNS, proxy, VPN,
    security, and monitoring containers, extendable through
    GOOSECAGE_PROTECTED_CONTAINERS) can NEVER be paused.
  - Protected infrastructure MACs (GOOSECAGE_PROTECTED_MACS) can NEVER be
    blocked by MAC address.
  - CrowdSec local ban strictly REJECTS all private RFC1918, Tailscale CGNAT
    (100.64.0.0/10), loopback, link-local, multicast, and reserved IPs so
    internal hosts can never be accidentally banned at the firewall/bouncer.

Audit & Dry-Run:
  - Every requested action (allowed, rejected-by-safety-blocklist, dry-run, or
    executed) is logged to a SQLite audit table.
  - Supports dry_run=True for safe unit testing and operator preview.
===============================================================================
"""

from __future__ import annotations

import ipaddress
import hashlib
import http.client
import json
import urllib.parse
import os
import sys
import re
import sqlite3
import ssl
import subprocess
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional

DEFAULT_AUDIT_DB = os.environ.get(
    "GOOSECAGE_AUDIT_DB", "/var/lib/honksec/goosecage/audit.db"
)
DEFAULT_UNIFI_BASE = os.environ.get(
    "GOOSECAGE_UNIFI_BASE", "https://192.0.2.35/proxy/network"
)
DEFAULT_UNIFI_KEY_PATH = os.path.expanduser(
    os.environ.get("GOOSECAGE_UNIFI_KEY_PATH", "~/.config/honksec/unifi-key")
)
DEFAULT_UNIFI_CA_BUNDLE = os.path.expanduser(
    os.environ.get("GOOSECAGE_UNIFI_CA_BUNDLE", "")
)
DEFAULT_SERVER_SSH = os.environ.get("GOOSECAGE_SERVER_SSH", "audit@192.0.2.34")

# ---------------------------------------------------------------------------
# HARDCODED, NON-OVERRIDABLE SAFETY BLOCKLIST
# ---------------------------------------------------------------------------
PROTECTED_INFRA_IPS: frozenset[str] = frozenset(
    {
        "127.0.0.1",
        "::1",
        "192.0.2.1",     # UniFi gateway / router
        "192.0.2.30",    # admin workstation
        "192.0.2.33",    # monitoring host (HonkSec / secondary Pi-hole)
        "192.0.2.34",    # server
        "192.0.2.35",   # UniFi controller
        "192.0.2.36",   # Caddy reverse proxy
    }
)

# Protected infrastructure MAC addresses (Phase 1). Devices listed here can never be
# blocked by MAC, even if their IP changes. Configure a comma-separated list with
# GOOSECAGE_PROTECTED_MACS (same variable as the goosecage-gate trial). The default is
# empty; add the MACs of critical devices such as admin workstations or managed laptops.
def _parse_mac_list(raw: str) -> frozenset[str]:
    """Normalize a comma-separated MAC list (colon or dash form) to lowercase colon form."""
    return frozenset(
        m.strip().lower().replace("-", ":")
        for m in raw.split(",")
        if m.strip()
    )


PROTECTED_INFRA_MACS: frozenset[str] = _parse_mac_list(
    os.environ.get("GOOSECAGE_PROTECTED_MACS", "")
)

# Generic core-infrastructure container names that can never be paused. Operators can
# replace or extend this list for their own stack with GOOSECAGE_PROTECTED_CONTAINERS
# (comma-separated). Names are matched exactly or as a "name-"/"-name" prefix/suffix.
_DEFAULT_PROTECTED_CONTAINERS: tuple[str, ...] = (
    "pihole",
    "caddy",
    "tailscale",
    "crowdsec",
)


def _load_protected_containers() -> frozenset[str]:
    """Return the generic defaults plus any names from GOOSECAGE_PROTECTED_CONTAINERS."""
    extra = {
        c.strip().lower()
        for c in os.environ.get("GOOSECAGE_PROTECTED_CONTAINERS", "").split(",")
        if c.strip()
    }
    return frozenset(_DEFAULT_PROTECTED_CONTAINERS) | frozenset(extra)


PROTECTED_CONTAINERS: frozenset[str] = _load_protected_containers()


def protected_container_notice() -> str:
    """List the containers GooseCage protects from being paused."""
    return (
        "goosecage: protected containers: " + ", ".join(sorted(PROTECTED_CONTAINERS))
        + ". Add others with GOOSECAGE_PROTECTED_CONTAINERS."
    )


# Printed at import so every run that loads GooseCage shows the protection state.
print(protected_container_notice(), file=sys.stderr)

TAILSCALE_CGNAT = ipaddress.ip_network("100.64.0.0/10")
MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
CONTAINER_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")
DURATION_RE = re.compile(r"^[1-9][0-9]{0,3}[mhd]$")


class SafetyBlocklistError(ValueError):
    """Raised when a containment request targets a protected host, container, or IP."""


@dataclass
class CageResult:
    """Structured result returned by every GooseCage action."""

    ok: bool
    action: str
    target: str
    dry_run: bool
    blocked_by_safety: bool
    message: str
    details: dict[str, Any]


def normalize_mac(mac: str) -> str:
    """Normalize a MAC address to lowercase colon-delimited format and validate it."""
    cleaned = mac.strip().lower().replace("-", ":")
    if not MAC_RE.match(cleaned):
        raise ValueError(f"Invalid MAC address format: {mac!r}")
    return cleaned


def validate_container_name(name: str) -> str:
    """Validate Docker container name syntax to prevent shell injection."""
    cleaned = name.strip()
    if not CONTAINER_NAME_RE.match(cleaned):
        raise ValueError(f"Invalid container name: {name!r}")
    return cleaned


def check_unifi_target_safe(
    mac: str,
    ip: Optional[str] = None,
    protected_macs: frozenset[str] = frozenset(),
) -> None:
    """Enforce the hardcoded safety blocklist before any UniFi MAC block action."""
    norm_mac = normalize_mac(mac)
    if norm_mac in (PROTECTED_INFRA_MACS | {m.lower() for m in protected_macs}):
        raise SafetyBlocklistError(
            f"Refused to block protected infrastructure MAC: {norm_mac}"
        )
    if ip:
        cleaned_ip = ip.strip()
        if cleaned_ip in PROTECTED_INFRA_IPS:
            raise SafetyBlocklistError(
                f"Refused to block protected infrastructure IP: {cleaned_ip} (MAC {norm_mac})"
            )


def check_container_safe(container_name: str) -> str:
    """Enforce the hardcoded safety blocklist before pausing a Server container."""
    cleaned = validate_container_name(container_name)
    low = cleaned.lower()
    for protected in PROTECTED_CONTAINERS:
        if low == protected or low.startswith(protected + "-") or low.endswith("-" + protected):
            raise SafetyBlocklistError(
                f"Refused to pause protected core container: {cleaned} (matched {protected})"
            )
    return cleaned


def check_crowdsec_ip_safe(ip_str: str) -> str:
    """
    Validate that an IP targeted for a CrowdSec local ban is a valid PUBLIC
    IPv4/IPv6 address and NEVER a private LAN, Tailscale, loopback, link-local,
    or protected infrastructure IP.
    """
    cleaned = ip_str.strip()
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: {ip_str!r}") from exc

    if cleaned in PROTECTED_INFRA_IPS:
        raise SafetyBlocklistError(f"Refused to ban protected infra IP: {cleaned}")
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        raise SafetyBlocklistError(f"Refused to ban non-public IP via CrowdSec: {cleaned}")
    if addr.version == 4 and addr in TAILSCALE_CGNAT:
        raise SafetyBlocklistError(f"Refused to ban Tailscale CGNAT IP via CrowdSec: {cleaned}")
    return str(addr)


def init_audit_db(db_path: str | Path = DEFAULT_AUDIT_DB) -> sqlite3.Connection:
    """Initialize the GooseCage SQLite audit trail database."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=15)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS goosecage_audit (
            id                INTEGER PRIMARY KEY AUTOINCREMENT,
            ts_ms             INTEGER NOT NULL,
            actor             TEXT NOT NULL,
            action            TEXT NOT NULL,
            target            TEXT NOT NULL,
            reason            TEXT NOT NULL DEFAULT '',
            dry_run           INTEGER NOT NULL DEFAULT 0,
            blocked_by_safety INTEGER NOT NULL DEFAULT 0,
            ok                INTEGER NOT NULL DEFAULT 0,
            message           TEXT NOT NULL DEFAULT '',
            details_json      TEXT NOT NULL DEFAULT '{}'
        );
        """
    )
    conn.commit()
    try:
        os.chmod(str(path), 0o600)
    except OSError:
        pass
    return conn


class GooseCage:
    """
    Guarded containment engine for HonkSec / GooseWatch.
    Supports dependency injection for HTTP/SSH runners so unit tests never touch
    live UniFi clients, Server containers, or CrowdSec decisions.
    """

    def __init__(
        self,
        audit_db: str | Path = DEFAULT_AUDIT_DB,
        unifi_base: str = DEFAULT_UNIFI_BASE,
        unifi_key_path: str = DEFAULT_UNIFI_KEY_PATH,
        unifi_ca_bundle: str = DEFAULT_UNIFI_CA_BUNDLE,
        server_ssh: str = DEFAULT_SERVER_SSH,
        protected_macs: frozenset[str] = frozenset(),
        unifi_runner: Optional[Callable[[str, dict[str, Any]], dict[str, Any]]] = None,
        ssh_runner: Optional[Callable[[list[str]], tuple[int, str, str]]] = None,
    ) -> None:
        self.audit_db = Path(audit_db)
        self.unifi_base = unifi_base.rstrip("/")
        self.unifi_key_path = unifi_key_path
        self.unifi_ca_bundle = unifi_ca_bundle
        self.server_ssh = server_ssh
        self.protected_macs = protected_macs
        self._unifi_runner = unifi_runner or self._default_unifi_post
        self._ssh_runner = ssh_runner or self._default_ssh_run

    def _record_audit(self, actor: str, reason: str, result: CageResult) -> None:
        """Persist every GooseCage decision to SQLite."""
        conn = init_audit_db(self.audit_db)
        try:
            conn.execute(
                """
                INSERT INTO goosecage_audit (
                    ts_ms, actor, action, target, reason, dry_run,
                    blocked_by_safety, ok, message, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    int(time.time() * 1000),
                    actor,
                    result.action,
                    result.target,
                    reason,
                    1 if result.dry_run else 0,
                    1 if result.blocked_by_safety else 0,
                    1 if result.ok else 0,
                    result.message,
                    json.dumps(result.details),
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def _default_unifi_post(self, endpoint: str, payload: dict[str, Any]) -> dict[str, Any]:
        """POST to the UniFi Controller API using X-API-KEY and SHA-256 cert pinning."""
        with open(self.unifi_key_path, "r", encoding="utf-8") as fh:
            api_key = fh.read().strip()
        pin_file = Path(os.environ.get("UNIFI_CERT_SHA256_FILE", os.path.expanduser("~/.config/honksec/unifi-cert-sha256")))
        expected_pin = os.environ.get("UNIFI_CERT_SHA256", "").strip().replace(":", "").lower()
        if not expected_pin and pin_file.exists():
            expected_pin = pin_file.read_text(encoding="utf-8").strip().replace(":", "").lower()

        parsed = urllib.parse.urlparse(f"{self.unifi_base}{endpoint}")
        ctx = ssl.create_default_context()
        if self.unifi_ca_bundle and os.path.exists(self.unifi_ca_bundle):
            ctx.load_verify_locations(cafile=self.unifi_ca_bundle)
        else:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

        conn = http.client.HTTPSConnection(parsed.hostname, parsed.port or 443, timeout=10, context=ctx)
        try:
            conn.connect()
            if expected_pin and conn.sock is not None:
                der = conn.sock.getpeercert(binary_form=True)
                actual = hashlib.sha256(der).hexdigest().lower()
                if actual != expected_pin:
                    raise ssl.SSLError("UniFi TLS cert SHA-256 pin mismatch")
            body = json.dumps(payload).encode("utf-8")
            path_q = parsed.path + (f"?{parsed.query}" if parsed.query else "")
            conn.request(
                "POST",
                path_q,
                body=body,
                headers={
                    "X-API-KEY": api_key,
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
            )
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw) if raw else {}
        finally:
            conn.close()

    def _default_ssh_run(self, remote_argv: list[str]) -> tuple[int, str, str]:
        """Execute a strictly parameterized command on Server over BatchMode SSH."""
        cmd = [
            "ssh",
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=8",
            self.server_ssh,
            "--",
            *remote_argv,
        ]
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()

    def unifi_quarantine_mac(
        self,
        mac: str,
        *,
        ip: Optional[str] = None,
        actor: str = "admin",
        reason: str = "",
        confirmed: bool = False,
        dry_run: bool = False,
    ) -> CageResult:
        """Block a LAN/IoT client MAC via UniFi cmd/stamgr block-sta."""
        action = "unifi_block_mac"
        if not confirmed:
            res = CageResult(False, action, mac, dry_run, False, "Explicit confirmation required", {})
            self._record_audit(actor, reason, res)
            return res
        try:
            norm_mac = normalize_mac(mac)
            check_unifi_target_safe(norm_mac, ip=ip, protected_macs=self.protected_macs)
        except SafetyBlocklistError as exc:
            res = CageResult(False, action, mac, dry_run, True, str(exc), {"ip": ip or ""})
            self._record_audit(actor, reason, res)
            return res
        except ValueError as exc:
            res = CageResult(False, action, mac, dry_run, False, str(exc), {})
            self._record_audit(actor, reason, res)
            return res

        payload = {"cmd": "block-sta", "mac": norm_mac}
        if dry_run:
            res = CageResult(True, action, norm_mac, True, False, "DRY-RUN: would block MAC on UniFi", payload)
            self._record_audit(actor, reason, res)
            return res

        resp = self._unifi_runner("/api/s/default/cmd/stamgr", payload)
        ok = resp.get("meta", {}).get("rc") == "ok"
        res = CageResult(ok, action, norm_mac, False, False, "UniFi block-sta completed" if ok else "UniFi block-sta failed", resp)
        self._record_audit(actor, reason, res)
        return res

    def unifi_release_mac(
        self,
        mac: str,
        *,
        actor: str = "admin",
        reason: str = "",
        confirmed: bool = False,
        dry_run: bool = False,
    ) -> CageResult:
        """Unblock a previously quarantined LAN/IoT client MAC via UniFi unblock-sta."""
        action = "unifi_unblock_mac"
        if not confirmed:
            res = CageResult(False, action, mac, dry_run, False, "Explicit confirmation required", {})
            self._record_audit(actor, reason, res)
            return res
        norm_mac = normalize_mac(mac)
        payload = {"cmd": "unblock-sta", "mac": norm_mac}
        if dry_run:
            res = CageResult(True, action, norm_mac, True, False, "DRY-RUN: would unblock MAC on UniFi", payload)
            self._record_audit(actor, reason, res)
            return res

        resp = self._unifi_runner("/api/s/default/cmd/stamgr", payload)
        ok = resp.get("meta", {}).get("rc") == "ok"
        res = CageResult(ok, action, norm_mac, False, False, "UniFi unblock-sta completed" if ok else "UniFi unblock-sta failed", resp)
        self._record_audit(actor, reason, res)
        return res

    def pause_container(
        self,
        container_name: str,
        *,
        actor: str = "admin",
        reason: str = "",
        confirmed: bool = False,
        dry_run: bool = False,
    ) -> CageResult:
        """Pause a misbehaving non-critical Docker container on Server."""
        action = "docker_pause"
        if not confirmed:
            res = CageResult(False, action, container_name, dry_run, False, "Explicit confirmation required", {})
            self._record_audit(actor, reason, res)
            return res
        try:
            safe_name = check_container_safe(container_name)
        except SafetyBlocklistError as exc:
            res = CageResult(False, action, container_name, dry_run, True, str(exc), {})
            self._record_audit(actor, reason, res)
            return res
        except ValueError as exc:
            res = CageResult(False, action, container_name, dry_run, False, str(exc), {})
            self._record_audit(actor, reason, res)
            return res

        if dry_run:
            res = CageResult(True, action, safe_name, True, False, f"DRY-RUN: would run docker pause {safe_name}", {})
            self._record_audit(actor, reason, res)
            return res

        rc, out, err = self._ssh_runner(["docker", "pause", safe_name])
        res = CageResult(rc == 0, action, safe_name, False, False, out or err or "docker pause completed", {"rc": rc, "stderr": err})
        self._record_audit(actor, reason, res)
        return res

    def unpause_container(
        self,
        container_name: str,
        *,
        actor: str = "admin",
        reason: str = "",
        confirmed: bool = False,
        dry_run: bool = False,
    ) -> CageResult:
        """Unpause a previously paused Docker container on Server."""
        action = "docker_unpause"
        if not confirmed:
            res = CageResult(False, action, container_name, dry_run, False, "Explicit confirmation required", {})
            self._record_audit(actor, reason, res)
            return res
        safe_name = validate_container_name(container_name)
        if dry_run:
            res = CageResult(True, action, safe_name, True, False, f"DRY-RUN: would run docker unpause {safe_name}", {})
            self._record_audit(actor, reason, res)
            return res

        rc, out, err = self._ssh_runner(["docker", "unpause", safe_name])
        res = CageResult(rc == 0, action, safe_name, False, False, out or err or "docker unpause completed", {"rc": rc, "stderr": err})
        self._record_audit(actor, reason, res)
        return res

    def crowdsec_ban_ip(
        self,
        ip_str: str,
        *,
        duration: str = "4h",
        actor: str = "admin",
        reason: str = "goosecage-manual-ban",
        confirmed: bool = False,
        dry_run: bool = False,
    ) -> CageResult:
        """Add a local CrowdSec ban decision for a PUBLIC external IP."""
        action = "crowdsec_ban_ip"
        if not confirmed:
            res = CageResult(False, action, ip_str, dry_run, False, "Explicit confirmation required", {})
            self._record_audit(actor, reason, res)
            return res
        if not DURATION_RE.match(duration.strip()):
            res = CageResult(False, action, ip_str, dry_run, False, f"Invalid duration: {duration!r}", {})
            self._record_audit(actor, reason, res)
            return res
        try:
            safe_ip = check_crowdsec_ip_safe(ip_str)
        except SafetyBlocklistError as exc:
            res = CageResult(False, action, ip_str, dry_run, True, str(exc), {})
            self._record_audit(actor, reason, res)
            return res
        except ValueError as exc:
            res = CageResult(False, action, ip_str, dry_run, False, str(exc), {})
            self._record_audit(actor, reason, res)
            return res

        safe_reason = re.sub(r"[^a-zA-Z0-9_.: -]", "_", reason or "goosecage-manual-ban")[:80]
        if dry_run:
            res = CageResult(
                True, action, safe_ip, True, False,
                f"DRY-RUN: would run cscli decisions add --ip {safe_ip} --duration {duration}",
                {"duration": duration, "reason": safe_reason},
            )
            self._record_audit(actor, reason, res)
            return res

        rc, out, err = self._ssh_runner(
            ["docker", "exec", "crowdsec", "cscli", "decisions", "add", "--ip", safe_ip, "--duration", duration, "--reason", safe_reason]
        )
        res = CageResult(rc == 0, action, safe_ip, False, False, out or err or "CrowdSec ban added", {"rc": rc, "stderr": err})
        self._record_audit(actor, reason, res)
        return res

    def crowdsec_unban_ip(
        self,
        ip_str: str,
        *,
        actor: str = "admin",
        reason: str = "",
        confirmed: bool = False,
        dry_run: bool = False,
    ) -> CageResult:
        """Remove a CrowdSec ban decision for a public IP."""
        action = "crowdsec_unban_ip"
        if not confirmed:
            res = CageResult(False, action, ip_str, dry_run, False, "Explicit confirmation required", {})
            self._record_audit(actor, reason, res)
            return res
        safe_ip = str(ipaddress.ip_address(ip_str.strip()))
        if dry_run:
            res = CageResult(True, action, safe_ip, True, False, f"DRY-RUN: would run cscli decisions delete --ip {safe_ip}", {})
            self._record_audit(actor, reason, res)
            return res

        rc, out, err = self._ssh_runner(
            ["docker", "exec", "crowdsec", "cscli", "decisions", "delete", "--ip", safe_ip]
        )
        res = CageResult(rc == 0, action, safe_ip, False, False, out or err or "CrowdSec ban removed", {"rc": rc, "stderr": err})
        self._record_audit(actor, reason, res)
        return res


try:
    import honksec_registry as _cage_registry
except Exception:
    _cage_registry = None  # type: ignore[assignment]


def build_contextual_suggestion(
    *,
    target_ip: str = "",
    target_mac: str = "",
    container: str = "",
    reason: str = "",
    henhouse_state: str = "/var/lib/honksec/henhouse/state.json",
) -> dict[str, Any]:
    """
    Build a strictly read-only, human-in-the-loop GooseCage containment
    suggestion enriched with Asset Registry role/criticality, safety-blocklist
    pre-check, and HenHouse backup health. Never executes any containment.
    """
    asset_ctx = (
        _cage_registry.load_registry().context_summary(ip=target_ip, mac=target_mac)
        if _cage_registry is not None
        else {"role": "unknown", "criticality": "low", "vlan_id": 0}
    )
    backup_degraded = False
    degraded_targets: list[str] = []
    if os.path.exists(henhouse_state):
        try:
            hs = json.loads(Path(henhouse_state).read_text(encoding="utf-8"))
            bh = hs.get("backup_health") or {}
            backup_degraded = bool(bh.get("degraded", False))
            degraded_targets = list(bh.get("degraded_targets") or [])
        except Exception:
            pass

    safety_err = ""
    if container:
        target_type = "docker_container"
        target = container
        try:
            check_container_safe(container)
        except Exception as exc:
            safety_err = str(exc)
    elif target_mac and ":" in target_mac:
        target_type = "unifi_mac"
        target = target_mac
        try:
            check_unifi_target_safe(target_mac, target_ip)
        except Exception as exc:
            safety_err = str(exc)
    elif target_ip:
        target_type = "crowdsec_ip"
        target = target_ip
        try:
            check_crowdsec_ip_safe(target_ip)
        except Exception as exc:
            safety_err = str(exc)
    else:
        target_type = "none"
        target = ""
        safety_err = "no target provided"

    return {
        "target_type": target_type,
        "target": target,
        "target_ip": target_ip,
        "target_mac": target_mac,
        "reason": reason or "High-severity incident triage",
        "allowed_by_safety_blocklist": safety_err == "",
        "safety_note": safety_err or "Eligible for human-confirmed quarantine",
        "asset_role": asset_ctx.get("role", "unknown"),
        "asset_criticality": asset_ctx.get("criticality", "low"),
        "asset_vlan": int(asset_ctx.get("vlan_id") or 0),
        "backup_degraded": backup_degraded,
        "degraded_backup_targets": degraded_targets,
        "requires_human_confirmation": True,
    }


def read_trial_ledger(limit: int = 25, audit_db: str = DEFAULT_AUDIT_DB) -> list[dict[str, Any]]:
    """Return recent record-only blocking trial ledger entries from audit.db."""
    p = Path(audit_db)
    if not p.exists():
        return []
    conn = sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=5)
    conn.row_factory = sqlite3.Row
    try:
        tbl = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='goosecage_trial_ledger'"
        ).fetchone()
        if not tbl:
            return []
        rows = conn.execute(
            "SELECT * FROM goosecage_trial_ledger ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()
