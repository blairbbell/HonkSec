#!/usr/bin/env python3
"""
===============================================================================
File: honksec_registry.py
Project: HonkSec — Shared Read-Only Asset Registry ("Teammate Layer")
Purpose:
  Provides a zero-dependency, strictly read-only MAC-keyed Asset Registry
  consumed across HonkSec plugins (GooseEye, GooseBeacon, GooseSentinel,
  CobraChicken, GooseChain, GooseCage, PelicanCase, and GooseWatch).

  Reads GooseEggs' baseline (/var/lib/honksec/gooseeggs/state.json) with graceful
  read-only fallback to GooseWatch's SQLite clients table (?mode=ro). Tracks:
    - Canonical MAC address (primary entity key across DHCP IP changes)
    - Current IP + historical ips_seen list
    - VLAN ID, network name, vendor, hostname, friendly name, wired status
    - Role: infra | iot | workstation | guest | unknown
    - Criticality: high (2) | medium (1) | low (0)
    - First seen / last observed timestamps and is_new_mac (< 24h) flag

Security & Operational Invariants:
  - 100% read-only: never writes files, never modifies SQLite, never probes LAN.
  - Zero external dependencies (Python 3 stdlib only).
  - Configurable via environment variables so sanitized/public deployments
    supply their own subnet/VLAN/role mappings without hardcoded host details.
===============================================================================
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
from pathlib import Path
from typing import Any, Optional

DEFAULT_STATE_PATH = Path(
    os.environ.get("HONKSEC_ASSET_REGISTRY", "/var/lib/honksec/gooseeggs/state.json")
)
DEFAULT_EVENTS_DB = Path(
    os.environ.get("HONKSEC_EVENTS_DB", "/var/lib/honksec/honeypot-audit/events.db")
)

# Role & criticality classification defaults (overridable via env vars)
INFRA_IPS: set[str] = {
    ip.strip()
    for ip in os.environ.get(
        "HONKSEC_INFRA_IPS",
        "192.0.2.1,192.0.2.33,192.0.2.34,192.0.2.123,192.0.2.36,192.0.2.35",
    ).split(",")
    if ip.strip()
}
WORKSTATION_IPS: set[str] = {
    ip.strip()
    for ip in os.environ.get("HONKSEC_WORKSTATION_IPS", "192.0.2.30").split(",")
    if ip.strip()
}
IOT_VLANS: set[int] = {
    int(v.strip())
    for v in os.environ.get("HONKSEC_IOT_VLANS", "").split(",")
    if v.strip().isdigit()
}
GUEST_VLANS: set[int] = {
    int(v.strip())
    for v in os.environ.get("HONKSEC_GUEST_VLANS", "").split(",")
    if v.strip().isdigit()
}

INFRA_NAME_HINTS = (
    "server", "pihole", "nas",
    "unifi", "usg", "udm", "switch", "uap", "caddy", "bmc", "gateway",
)
IOT_NAME_HINTS = (
    "roku", "ring", "nest", "echo", "amazon-", "esp", "tuya", "kasa",
    "shelly", "hue", "sonos", "chromecast", "firetv", "smart", "cam", "plug",
)
WORKSTATION_NAME_HINTS = (
    "workstation", "macbook", "iphone", "ipad", "pixel",
    "desktop", "laptop", "workstation",
)

CRITICALITY_TO_LEVEL = {"low": 0, "medium": 1, "high": 2}
NEW_MAC_WINDOW_MS = 24 * 3600 * 1000


def classify_role_and_criticality(info: dict[str, Any]) -> tuple[str, str, int]:
    """
    Deterministically classify an asset's role and criticality from its IP,
    VLAN, network name, and hostname/friendly name.

    Returns:
      (role, criticality_label, criticality_level)
      role in {'infra', 'iot', 'workstation', 'guest', 'unknown'}
      criticality_label in {'high', 'medium', 'low'}
      criticality_level in {2, 1, 0}
    """
    ip = str(info.get("ip") or "").strip()
    vlan = int(info.get("vlan_id") or 0)
    net = str(info.get("network_name") or "").strip().lower()
    label = " ".join(
        str(info.get(k) or "") for k in ("name", "hostname", "vendor")
    ).lower()

    if ip in INFRA_IPS or any(h in label for h in INFRA_NAME_HINTS):
        return ("infra", "high", 2)
    if vlan in GUEST_VLANS or "guest" in net:
        return ("guest", "low", 0)
    if vlan in IOT_VLANS or "iot" in net or any(h in label for h in IOT_NAME_HINTS):
        return ("iot", "medium", 1)
    if ip in WORKSTATION_IPS or any(h in label for h in WORKSTATION_NAME_HINTS):
        return ("workstation", "medium", 1)
    if vlan == 1 and ip:
        return ("workstation", "medium", 1)
    return ("unknown", "low", 0)



DEFAULT_GREENBONE_PATH = os.environ.get("GREENBONE_SNAPSHOT_PATH", "/var/lib/honksec/greenbone/latest-vulns.json")


def _load_greenbone_hosts(snapshot_path: str | Path = DEFAULT_GREENBONE_PATH) -> dict[str, dict[str, Any]]:
    """Strictly read-only loader for per-host Greenbone snapshot fields (ports, OS, services, CVEs, diff)."""
    p = Path(snapshot_path)
    if not p.is_file():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        hosts = data.get("hosts")
        return hosts if isinstance(hosts, dict) else {}
    except Exception:
        return {}


def _compact_greenbone_entry(raw: dict[str, Any]) -> dict[str, Any]:
    """Return a compact, JSON-serializable Greenbone summary for an Asset Registry entry."""
    return {
        "os": str(raw.get("os") or ""),
        "os_cpe": str(raw.get("os_cpe") or ""),
        "open_ports": list(raw.get("open_ports") or [])[:25],
        "services": list(raw.get("services") or [])[:15],
        "apps": list(raw.get("apps") or [])[:15],
        "critical": int(raw.get("critical") or 0),
        "high": int(raw.get("high") or raw.get("high_count") or 0),
        "medium": int(raw.get("medium") or raw.get("medium_count") or 0),
        "low": int(raw.get("low") or raw.get("low_count") or 0),
        "max_cvss": float(raw.get("max_cvss") or 0.0),
        "cves": list(raw.get("cves") or [])[:25],
        "diff_vs_prev": raw.get("diff_vs_prev") if isinstance(raw.get("diff_vs_prev"), dict) else None,
    }


class AssetRegistry:
    """In-memory read-only view of the HonkSec MAC-keyed Asset Registry."""

    def __init__(self, assets_by_mac: dict[str, dict[str, Any]], now_ms: Optional[int] = None, greenbone_hosts: Optional[dict[str, dict[str, Any]]] = None) -> None:
        self.now_ms = int(now_ms if now_ms is not None else time.time() * 1000)
        self.by_mac: dict[str, dict[str, Any]] = {}
        self.by_ip: dict[str, dict[str, Any]] = {}
        self.by_name: dict[str, dict[str, Any]] = {}

        for raw_mac, raw in (assets_by_mac or {}).items():
            mac = str(raw_mac or raw.get("mac") or "").strip().lower()
            if not mac:
                continue
            rec = dict(raw)
            rec["mac"] = mac
            ip = str(rec.get("ip") or "").strip()
            ips_seen = [str(x).strip() for x in (rec.get("ips_seen") or []) if str(x).strip()]
            if ip and ip not in ips_seen:
                ips_seen.append(ip)
            rec["ips_seen"] = ips_seen[-16:]

            role = str(rec.get("role") or "").strip().lower()
            crit = str(rec.get("criticality") or "").strip().lower()
            if role not in ("infra", "iot", "workstation", "guest", "unknown") or crit not in CRITICALITY_TO_LEVEL:
                role, crit, level = classify_role_and_criticality(rec)
            else:
                level = CRITICALITY_TO_LEVEL.get(crit, 0)
            rec["role"] = role
            rec["criticality"] = crit
            rec["criticality_level"] = int(rec.get("criticality_level") if rec.get("criticality_level") is not None else level)

            first_seen = int(rec.get("first_seen_ms") or 0)
            rec["is_new_mac"] = bool(first_seen > 0 and (self.now_ms - first_seen) <= NEW_MAC_WINDOW_MS)

            gb_map = greenbone_hosts or {}
            gb_raw = gb_map.get(ip) if ip else None
            if gb_raw is None:
                for hist_ip in rec["ips_seen"]:
                    if hist_ip in gb_map:
                        gb_raw = gb_map[hist_ip]
                        break
            if isinstance(gb_raw, dict):
                rec["greenbone"] = _compact_greenbone_entry(gb_raw)
            elif not isinstance(rec.get("greenbone"), dict):
                rec["greenbone"] = None

            self.by_mac[mac] = rec
            if ip:
                self.by_ip[ip] = rec
            for hist_ip in rec["ips_seen"]:
                self.by_ip.setdefault(hist_ip, rec)
            for name_k in ("name", "hostname"):
                nv = str(rec.get(name_k) or "").strip().lower()
                if nv:
                    self.by_name.setdefault(nv, rec)

    def lookup(self, ip: str = "", mac: str = "", hostname: str = "") -> Optional[dict[str, Any]]:
        """Look up an asset record by MAC, IP (current or historical), or hostname."""
        if mac:
            m = mac.strip().lower()
            if m in self.by_mac:
                return self.by_mac[m]
        if ip:
            i = ip.strip()
            if i in self.by_ip:
                return self.by_ip[i]
        if hostname:
            h = hostname.strip().lower()
            if h in self.by_name:
                return self.by_name[h]
        return None

    def canonical_mac_for_ip(self, ip: str) -> str:
        """Return canonical lowercase MAC for an IP, or empty string if unknown."""
        rec = self.by_ip.get(ip.strip()) if ip else None
        return str(rec["mac"]) if rec else ""

    def context_summary(self, ip: str = "", mac: str = "", hostname: str = "") -> dict[str, Any]:
        """Return a compact, JSON-serializable asset context dict for any finding."""
        rec = self.lookup(ip=ip, mac=mac, hostname=hostname)
        if not rec:
            return {
                "known": False,
                "mac": mac.strip().lower(),
                "ip": ip.strip(),
                "name": hostname.strip(),
                "vlan_id": 0,
                "network_name": "",
                "role": "unknown",
                "criticality": "low",
                "criticality_level": 0,
                "is_new_mac": False,
                "ips_seen": [ip.strip()] if ip.strip() else [],
            }
        return {
            "known": True,
            "mac": rec.get("mac", ""),
            "ip": rec.get("ip", "") or ip.strip(),
            "name": rec.get("name") or rec.get("hostname") or hostname.strip(),
            "vlan_id": int(rec.get("vlan_id") or 0),
            "network_name": str(rec.get("network_name") or ""),
            "vendor": str(rec.get("vendor") or ""),
            "role": rec.get("role", "unknown"),
            "criticality": rec.get("criticality", "low"),
            "criticality_level": int(rec.get("criticality_level") or 0),
            "is_new_mac": bool(rec.get("is_new_mac", False)),
            "greenbone": rec.get("greenbone"),
            "ips_seen": list(rec.get("ips_seen") or []),
            "first_seen_ms": int(rec.get("first_seen_ms") or 0),
            "last_observed_ms": int(rec.get("last_observed_ms") or 0),
        }


def load_registry(
    state_path: str | Path = DEFAULT_STATE_PATH,
    events_db: str | Path = DEFAULT_EVENTS_DB,
) -> AssetRegistry:
    """
    Load the shared read-only Asset Registry from GooseEggs state.json,
    falling back to GooseWatch's SQLite clients table (?mode=ro) if needed.
    """
    assets: dict[str, dict[str, Any]] = {}
    sp = Path(state_path)
    if sp.is_file():
        try:
            data = json.loads(sp.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("assets"), dict):
                assets = dict(data["assets"])
        except Exception:
            assets = {}

    if not assets:
        dbp = Path(events_db)
        if dbp.is_file():
            try:
                conn = sqlite3.connect(f"file:{dbp}?mode=ro", uri=True, timeout=5)
                conn.row_factory = sqlite3.Row
                try:
                    for r in conn.execute("SELECT * FROM clients").fetchall():
                        mac = str(r["mac"] or "").strip().lower()
                        if not mac:
                            continue
                        assets[mac] = dict(r)
                finally:
                    conn.close()
            except Exception:
                pass

    return AssetRegistry(assets)
