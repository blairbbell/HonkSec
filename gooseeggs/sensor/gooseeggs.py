#!/usr/bin/env python3
"""
===============================================================================
File: gooseeggs.py
Project: HonkSec — Plugin #12: GooseEggs (Asset & New-Device Watcher)
Purpose:
  Strictly passive, read-only LAN asset and new-device watcher.
  Reads GooseWatch's local SQLite clients table (?mode=ro) and UniFi's
  active/known client directory (with optional TLS SHA-256 certificate
  fingerprint pinning), diffs against its local baseline in
  /var/lib/honksec/gooseeggs/state.json, classifies every candidate through the
  formally verified #![total] Rattle binary gooseeggs-audit on Server via
  SSH, and posts heartbeat + verified events to GooseWatch /api/ingest.

Security & DevSecOps Invariants:
  - Read-only SQLite URI (?mode=ro) with parameterized SQL only.
  - Zero shell=True subprocess calls.
  - Single-instance O_NOFOLLOW 0600 lockfile with fcntl.flock.
  - Supports UniFi TLS certificate SHA-256 pinning via UNIFI_CERT_SHA256
    or ~/.config/honksec/unifi-cert-sha256 (fails closed on mismatch).
  - Atomic 0600 state file writes via temp file + os.replace.
  - Seeds current known assets on first run to avoid false-alarm storms.
===============================================================================
"""

from __future__ import annotations

import fcntl
import hashlib
import http.client
import json
import os
import re
import sqlite3
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

TOOL_ID = "gooseeggs"
DISPLAY_NAME = "GooseEggs"
VERSION = "1.1.0"
DESCRIPTION = (
    "Passive LAN asset & new-device watcher (first-seen MACs, VLAN jumps, "
    "vendor/hostname mismatches, rogue static/DHCP) backed by gooseeggs-audit."
)

GOOSEWATCH_DB_PATH = os.environ.get(
    "GOOSEEGGS_DB_PATH", "/var/lib/honksec/honeypot-audit/events.db"
)
GOOSEWATCH_INGEST_URL = os.environ.get(
    "GOOSEEGGS_INGEST_URL", "http://192.0.2.33:8095/api/ingest"
)
STATE_PATH = Path(
    os.environ.get("GOOSEEGGS_STATE_PATH", "/var/lib/honksec/gooseeggs/state.json")
)
LOCK_PATH = Path(
    os.environ.get("GOOSEEGGS_LOCK_PATH", "/var/lib/honksec/state/gooseeggs.lock")
)
UNIFI_BASE_URL = os.environ.get(
    "GOOSEEGGS_UNIFI_URL", "https://192.0.2.35/proxy/network"
)
UNIFI_KEY_PATH = Path(
    os.environ.get("GOOSEEGGS_UNIFI_KEY", "/etc/honksec/unifi-key")
)
UNIFI_CERT_PIN_PATH = Path(
    os.environ.get("UNIFI_CERT_SHA256_FILE", "/etc/honksec/unifi-cert-sha256")
)
SERVER_HOST = os.environ.get("GOOSEEGGS_SERVER_HOST", "audit@192.0.2.34")
RATTLE_BIN = os.environ.get("GOOSEEGGS_RATTLE_BIN", "/usr/local/bin/gooseeggs-audit")

# Sensitive / trusted VLAN IDs (default management VLAN = 1)
SENSITIVE_VLANS = {
    int(v.strip())
    for v in os.environ.get("GOOSEEGGS_SENSITIVE_VLANS", "1").split(",")
    if v.strip().isdigit()
}
# Neutral DHCP range last-octet bounds on the default subnet (192.0.2.100..200).
# These are placeholders, not a site range; set GOOSEEGGS_DHCP_MIN and
# GOOSEEGGS_DHCP_MAX to the real DHCP pool bounds for your network.
DHCP_MIN_OCTET = int(os.environ.get("GOOSEEGGS_DHCP_MIN", "100"))
DHCP_MAX_OCTET = int(os.environ.get("GOOSEEGGS_DHCP_MAX", "200"))

MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
SEV_TO_CODE = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

try:
    import honksec_registry as _registry
except Exception:
    _registry = None  # type: ignore[assignment]


def _enrich_asset_entry(info: dict[str, Any], prev: dict[str, Any] | None, now_ms: int) -> dict[str, Any]:
    """Merge historical IPs and deterministic role/criticality into a GooseEggs registry entry."""
    prev_ips = [str(x).strip() for x in ((prev or {}).get("ips_seen") or []) if str(x).strip()]
    prev_ip = str((prev or {}).get("ip") or "").strip()
    if prev_ip and prev_ip not in prev_ips:
        prev_ips.append(prev_ip)
    curr_ip = str(info.get("ip") or "").strip()
    if curr_ip and curr_ip not in prev_ips:
        prev_ips.append(curr_ip)
    if _registry is not None:
        role, crit, level = _registry.classify_role_and_criticality(info)
    else:
        vlan = int(info.get("vlan_id") or 0)
        role, crit, level = ("unknown", "low", 0)  # VLAN-number IoT classification needs the registry settings
    return {
        **info,
        "ips_seen": prev_ips[-16:],
        "role": role,
        "criticality": crit,
        "criticality_level": level,
        "first_seen_ms": int((prev or {}).get("first_seen_ms") or now_ms),
        "last_observed_ms": now_ms,
    }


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
    """Load optional UniFi TLS certificate SHA-256 hex fingerprint."""
    env_pin = os.environ.get("UNIFI_CERT_SHA256", "").strip()
    if env_pin:
        return env_pin.replace(":", "").lower()
    if UNIFI_CERT_PIN_PATH.exists():
        raw = UNIFI_CERT_PIN_PATH.read_text(encoding="utf-8").strip()
        if raw:
            return raw.replace(":", "").lower()
    return None


def unifi_get_json(rel_path: str, api_key: str, timeout: int = 10) -> dict[str, Any] | None:
    """Perform a read-only HTTPS GET to UniFi with optional SHA-256 cert pinning."""
    base = UNIFI_BASE_URL.rstrip("/")
    full_url = f"{base}/{rel_path.lstrip('/')}"
    parsed = urllib.parse.urlparse(full_url)
    host = parsed.hostname or ""
    port = parsed.port or 443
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
                raise ssl.SSLError("UniFi TLS certificate SHA-256 fingerprint mismatch")
        conn.request("GET", req_path, headers={"X-API-KEY": api_key, "Accept": "application/json"})
        resp = conn.getresponse()
        body = resp.read()
        if resp.status != 200:
            return None
        return json.loads(body.decode("utf-8"))
    except Exception as exc:
        print(f"[gooseeggs] warn: UniFi GET {rel_path} failed: {type(exc).__name__}", file=sys.stderr)
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def load_state() -> dict[str, Any]:
    """Load persisted asset baseline state from JSON."""
    if not STATE_PATH.exists():
        return {}
    try:
        return json.loads(STATE_PATH.read_text(encoding="utf-8"))
    except Exception:
        return {}


def save_state(state: dict[str, Any]) -> None:
    """Atomically write baseline state with 0600 permissions."""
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


def norm_mac(raw: str | None) -> str:
    """Normalize and validate a MAC address string."""
    m = (raw or "").strip().lower().replace("-", ":")
    return m if MAC_RE.match(m) else ""


def collect_db_clients() -> dict[str, dict[str, Any]]:
    """Passively read known clients from GooseWatch's events.db (?mode=ro)."""
    clients: dict[str, dict[str, Any]] = {}
    if not os.path.exists(GOOSEWATCH_DB_PATH):
        return clients
    conn = sqlite3.connect(f"file:{GOOSEWATCH_DB_PATH}?mode=ro", uri=True, timeout=10)
    try:
        cur = conn.execute(
            "SELECT mac, ip, name, hostname, vendor, network_name, vlan_id, is_wired, last_seen "
            "FROM clients"
        )
        for row in cur.fetchall():
            mac = norm_mac(row[0])
            if not mac:
                continue
            clients[mac] = {
                "mac": mac,
                "ip": (row[1] or "").strip(),
                "name": (row[2] or "").strip(),
                "hostname": (row[3] or "").strip(),
                "vendor": (row[4] or "").strip(),
                "network_name": (row[5] or "").strip(),
                "vlan_id": int(row[6] or 0),
                "is_wired": int(row[7] or 0),
                "last_seen": int(row[8] or 0),
                "use_fixedip": 0,
            }
    finally:
        conn.close()
    return clients


def collect_unifi_clients() -> tuple[dict[str, dict[str, Any]], bool]:
    """Passively read active & known clients from UniFi API."""
    if not UNIFI_KEY_PATH.exists():
        return {}, False
    api_key = UNIFI_KEY_PATH.read_text(encoding="utf-8").strip()
    if not api_key:
        return {}, False

    merged: dict[str, dict[str, Any]] = {}
    net_map: dict[str, tuple[str, int]] = {}
    nc_resp = unifi_get_json("api/s/default/rest/networkconf", api_key)
    if nc_resp and nc_resp.get("meta", {}).get("rc") == "ok":
        for n in nc_resp.get("data", []):
            nid = str(n.get("_id") or "")
            nname = str(n.get("name") or "")
            vlan = int(n.get("vlan") or (1 if n.get("purpose") == "corporate" else 0))
            if nid:
                net_map[nid] = (nname, vlan)

    user_resp = unifi_get_json("api/s/default/rest/user", api_key)
    sta_resp = unifi_get_json("api/s/default/stat/sta", api_key)
    ok = (user_resp is not None and user_resp.get("meta", {}).get("rc") == "ok") or (
        sta_resp is not None and sta_resp.get("meta", {}).get("rc") == "ok"
    )
    if not ok:
        return {}, False

    for src in ((user_resp or {}).get("data", []), (sta_resp or {}).get("data", [])):
        for item in src:
            mac = norm_mac(item.get("mac"))
            if not mac:
                continue
            nid = str(item.get("network_id") or "")
            nname, nvlan = net_map.get(nid, (str(item.get("network") or ""), int(item.get("vlan") or 0)))
            vlan_id = int(item.get("vlan") or nvlan or 0)
            prev = merged.get(mac, {})
            merged[mac] = {
                "mac": mac,
                "ip": str(item.get("ip") or item.get("fixed_ip") or prev.get("ip") or "").strip(),
                "name": str(item.get("name") or prev.get("name") or "").strip(),
                "hostname": str(item.get("hostname") or prev.get("hostname") or "").strip(),
                "vendor": str(item.get("oui") or prev.get("vendor") or "").strip(),
                "network_name": nname or str(prev.get("network_name") or ""),
                "vlan_id": vlan_id if vlan_id else int(prev.get("vlan_id") or 0),
                "is_wired": 1 if item.get("is_wired") else int(prev.get("is_wired") or 0),
                "last_seen": int(item.get("last_seen") or prev.get("last_seen") or 0),
                "use_fixedip": 1 if item.get("use_fixedip") else int(prev.get("use_fixedip") or 0),
            }
    return merged, True


def is_rogue_static_ip(ip: str, use_fixedip: int) -> bool:
    """Flag unconfigured static IPs outside normal DHCP range on default LAN."""
    if not ip or use_fixedip:
        return False
    parts = ip.split(".")
    if len(parts) != 4 or not all(p.isdigit() for p in parts):
        return False
    octets = [int(p) for p in parts]
    if octets[0] == 192 and octets[1] == 168 and octets[2] == 1:
        if octets[3] != 1 and (octets[3] < DHCP_MIN_OCTET or octets[3] > DHCP_MAX_OCTET):
            return True
    return False


def classify_via_rattle(tsv_rows: list[str]) -> dict[str, dict[str, Any]]:
    """Invoke formally verified gooseeggs-audit on Server via SSH (no shell=True)."""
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
        raise RuntimeError(f"gooseeggs-audit failed (rc={proc.returncode}): {proc.stderr.strip()}")
    results: dict[str, dict[str, Any]] = {}
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        obj = json.loads(line)
        results[str(obj["device_id"])] = obj
    return results


def push_to_goosewatch(events: list[dict[str, Any]], metadata: dict[str, Any]) -> dict[str, Any]:
    """POST heartbeat + verified asset events to GooseWatch /api/ingest."""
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
    """Run one passive GooseEggs collection, Rattle classification, and ingest cycle."""
    lock_fd = acquire_lock(LOCK_PATH)
    if lock_fd is None:
        print("[gooseeggs] skip: another instance is already running", file=sys.stderr)
        return 0

    if not SENSITIVE_VLANS:
        print("[gooseeggs] not checked: sensitive VLAN jumps (GOOSEEGGS_SENSITIVE_VLANS is empty)")
    try:
        now_ms = int(time.time() * 1000)
        state = load_state()
        is_first_run = not bool(state.get("initialized_at_ms"))
        known_assets: dict[str, dict[str, Any]] = dict(state.get("assets") or {})

        db_clients = collect_db_clients()
        unifi_clients, unifi_ok = collect_unifi_clients()

        current: dict[str, dict[str, Any]] = {}
        for mac, info in db_clients.items():
            current[mac] = dict(info)
        for mac, info in unifi_clients.items():
            if mac in current:
                merged = dict(current[mac])
                for k, v in info.items():
                    if v not in ("", 0, None):
                        merged[k] = v
                current[mac] = merged
            else:
                current[mac] = dict(info)

        if not current and known_assets:
            print("[gooseeggs] warn: empty client collection; preserving baseline", file=sys.stderr)
            return 0

        tsv_rows: list[str] = []
        candidates: dict[str, dict[str, Any]] = {}

        if is_first_run:
            for mac, info in current.items():
                known_assets[mac] = _enrich_asset_entry(info, None, now_ms)
        else:
            for mac, info in current.items():
                prev = known_assets.get(mac)
                is_known = 1 if prev is not None else 0
                is_new_mac = 1 if prev is None else 0
                prev_vlan = int((prev or {}).get("vlan_id") or 0)
                curr_vlan = int(info.get("vlan_id") or 0)
                vlan_jumped = 1 if (prev is not None and prev_vlan > 0 and curr_vlan > 0 and prev_vlan != curr_vlan) else 0
                to_sensitive_vlan = 1 if (vlan_jumped and curr_vlan in SENSITIVE_VLANS and prev_vlan not in SENSITIVE_VLANS) else 0

                prev_vendor = str((prev or {}).get("vendor") or "").strip().lower()
                curr_vendor = str(info.get("vendor") or "").strip().lower()
                vendor_mismatch = 1 if (prev is not None and prev_vendor and curr_vendor and prev_vendor != curr_vendor) else 0

                prev_host = str((prev or {}).get("hostname") or "").strip().lower()
                curr_host = str(info.get("hostname") or "").strip().lower()
                hostname_changed = 1 if (prev is not None and prev_host and curr_host and prev_host != curr_host) else 0

                rogue = 1 if (is_new_mac and is_rogue_static_ip(info.get("ip", ""), int(info.get("use_fixedip") or 0))) else 0
                is_wired = 1 if int(info.get("is_wired") or 0) else 0

                if is_new_mac or vlan_jumped or vendor_mismatch or hostname_changed or rogue:
                    tsv_rows.append(
                        f"{mac}\t{is_known}\t{is_new_mac}\t{vlan_jumped}\t{to_sensitive_vlan}\t"
                        f"{vendor_mismatch}\t{hostname_changed}\t{rogue}\t{is_wired}"
                    )
                    candidates[mac] = {
                        "info": info,
                        "prev": prev or {},
                        "flags": {
                            "is_new_mac": bool(is_new_mac),
                            "vlan_jumped": bool(vlan_jumped),
                            "to_sensitive_vlan": bool(to_sensitive_vlan),
                            "vendor_mismatch": bool(vendor_mismatch),
                            "hostname_changed": bool(hostname_changed),
                            "rogue_static_or_dhcp": bool(rogue),
                        },
                    }

                known_assets[mac] = _enrich_asset_entry(info, prev, now_ms)

        classified = classify_via_rattle(tsv_rows) if tsv_rows else {}
        ingest_events: list[dict[str, Any]] = []

        for mac, verdict in classified.items():
            if not verdict.get("alertable"):
                continue
            cand = candidates[mac]
            info = cand["info"]
            prev = cand["prev"]
            sev = str(verdict.get("severity") or "MEDIUM")
            risk_code = SEV_TO_CODE.get(sev, 2)
            reasons = verdict.get("reason_codes") or []
            display = info.get("name") or info.get("hostname") or mac
            if cand["flags"]["vlan_jumped"]:
                kind = "asset_vlan_jump"
                title = f"VLAN jump detected: {display} ({prev.get('vlan_id')} -> {info.get('vlan_id')})"
            elif cand["flags"]["is_new_mac"]:
                kind = "asset_new_device"
                title = f"New LAN device detected: {display} ({mac})"
            elif cand["flags"]["vendor_mismatch"]:
                kind = "asset_vendor_mismatch"
                title = f"MAC vendor mismatch: {display} ({prev.get('vendor')} -> {info.get('vendor')})"
            else:
                kind = "asset_drift"
                title = f"Asset drift detected: {display} ({mac})"

            enriched_entry = known_assets.get(mac) or {}
            msg = (
                f"MAC={mac} IP={info.get('ip') or 'unknown'} VLAN={info.get('vlan_id')} "
                f"Role={enriched_entry.get('role', 'unknown')} Crit={enriched_entry.get('criticality', 'low')} "
                f"Vendor={info.get('vendor') or 'unknown'} Wired={bool(info.get('is_wired'))} "
                f"Score={verdict.get('risk_score')} Reasons={','.join(reasons)}"
            )
            ingest_events.append(
                {
                    "id": stable_event_id(f"{kind}:{mac}", now_ms),
                    "ts_ms": now_ms,
                    "kind": kind,
                    "event_key": f"{kind}:{mac}",
                    "title": title,
                    "message": msg,
                    "src_ip": info.get("ip") or "",
                    "src_mac": mac,
                    "src_name": display,
                    "dst_ip": "",
                    "risk_code": risk_code,
                    "risk_label": sev,
                    "flags_mask": 0,
                    "flags_csv": ",".join(reasons),
                    "actionable": True,
                    "raw_json": json.dumps(
                        {
                            "rattle_core": "gooseeggs-audit",
                            "rattle_version": VERSION,
                            "verdict": verdict,
                            "current": info,
                            "previous": prev,
                        }
                    ),
                }
            )

        save_state(
            {
                "initialized_at_ms": state.get("initialized_at_ms") or now_ms,
                "updated_at_ms": now_ms,
                "assets": known_assets,
            }
        )

        metadata = {
            "rattle_core": "gooseeggs-audit",
            "first_run": is_first_run,
            "unifi_reachable": unifi_ok,
            "db_clients": len(db_clients),
            "unifi_clients": len(unifi_clients),
            "baseline_assets": len(known_assets),
            "candidates_scored": len(tsv_rows),
            "events_emitted": len(ingest_events),
        }
        resp = push_to_goosewatch(ingest_events, metadata)
        print(
            f"[gooseeggs] ok: baseline={len(known_assets)} db={len(db_clients)} "
            f"unifi={len(unifi_clients)} first_run={is_first_run} "
            f"scored={len(tsv_rows)} events={len(ingest_events)} ingest={resp}"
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
