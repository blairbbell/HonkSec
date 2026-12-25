#!/usr/bin/env python3
"""
===============================================================================
File: greenbone_exposure.py
Project: HonkSec — Read-Only Greenbone Exposure-Aware CVE Prioritization
Purpose:
  Cross-references Greenbone per-host vulnerability findings (from a local
  read-only JSON snapshot) against:
    1. GooseEdge perimeter & network exposure state (WAN port forwards, UPnP
       leases, reverse-proxy upstreams, and tunnel/funnel endpoints).
    2. GooseSupply container inventory & exposed service ports.
    3. Asset Registry role & VLAN context (flagging untrusted/sensitive VLANs
       such as IoT, Guest, or DMZ segments).

  Computes a deterministic Exposure-Weighted Priority tier per host:
    - EXPOSED-CRITICAL : Critical CVE (or CVSS >= 9.0) on an exposed/proxied/
                         sensitive-VLAN host, OR High CVE on an externally
                         reachable host.
    - EXPOSED-HIGH     : High or Medium CVE on an externally reachable,
                         reverse-proxied, or sensitive-VLAN host.
    - INTERNAL-HIGH    : Critical or High CVE on an internal-only host.
    - INTERNAL-LOW     : Medium or Low CVE on an internal-only host.
    - NONE             : No active vulnerabilities recorded.

Security & Operational Invariants:
  - 100% read-only: never connects to Greenbone, never starts containers, and
    works seamlessly while Greenbone is powered down.
  - Preserves GooseChain's #![total] Rattle single-tool non-escalation
    guarantee: provides contextual metadata/prioritization without mutating
    Rattle's multi-tool severity verdict.
===============================================================================
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Optional

DEFAULT_GREENBONE_PATH = os.environ.get(
    "GREENBONE_SNAPSHOT_PATH", "/var/lib/honksec/greenbone/latest-vulns.json"
)
DEFAULT_GOOSEEDGE_PATH = os.environ.get(
    "GOOSEEDGE_STATE_PATH", "/var/lib/honksec/gooseedge/state.json"
)
DEFAULT_GOOSESUPPLY_PATH = os.environ.get(
    "GOOSESUPPLY_STATE_PATH", "/var/lib/honksec/goosesupply/state.json"
)

TIER_RANK = {
    "EXPOSED-CRITICAL": 4,
    "EXPOSED-HIGH": 3,
    "INTERNAL-HIGH": 2,
    "INTERNAL-LOW": 1,
    "NONE": 0,
}

SENSITIVE_ROLES = {"iot", "guest", "dmz"}
SENSITIVE_VLANS = {
    int(v.strip())
    for v in os.environ.get("HONKSEC_SENSITIVE_VLANS", "").split(",")
    if v.strip().isdigit()
}

_UPSTREAM_HOSTPORT_RE = re.compile(
    r"(?:https?://)?(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?"
)


def _read_json_safe(path: str | Path) -> dict[str, Any]:
    """Read a JSON file strictly read-only, returning {} on missing/corrupt file."""
    p = Path(path)
    if not p.is_file():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _extract_port_num(port_str: str) -> Optional[int]:
    """Extract numeric port from strings like '443/tcp' or '8080'."""
    if not port_str:
        return None
    head = str(port_str).strip().split("/", 1)[0]
    return int(head) if head.isdigit() else None


def _build_edge_index(edge_state: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Build a per-IP index of GooseEdge external and reverse-proxy exposure signals."""
    index: dict[str, dict[str, Any]] = {}

    def _slot(ip: str) -> dict[str, Any]:
        return index.setdefault(
            ip,
            {
                "external_ports": set(),
                "proxied_ports": set(),
                "funnel_urls": [],
                "proxy_sites": [],
                "port_forwards": [],
                "upnp_leases": [],
            },
        )

    for _k, pf in (edge_state.get("port_forwards") or {}).items():
        if not isinstance(pf, dict):
            continue
        fwd_ip = str(pf.get("fwd_ip") or "").strip()
        if not fwd_ip:
            continue
        s = _slot(fwd_ip)
        pnum = _extract_port_num(str(pf.get("fwd_port") or ""))
        if pnum is not None:
            s["external_ports"].add(pnum)
        s["port_forwards"].append(
            f"WAN:{pf.get('dst_port', '?')}->{fwd_ip}:{pf.get('fwd_port', '?')}"
        )

    for _k, lease in (edge_state.get("upnp_leases") or {}).items():
        if not isinstance(lease, dict):
            continue
        lip = str(lease.get("int_ip") or lease.get("ip") or "").strip()
        if not lip:
            continue
        s = _slot(lip)
        pnum = _extract_port_num(str(lease.get("int_port") or lease.get("port") or ""))
        if pnum is not None:
            s["external_ports"].add(pnum)
        s["upnp_leases"].append(str(lease.get("desc") or lease.get("ext_port") or "upnp"))

    for site, route in (edge_state.get("caddy_routes") or {}).items():
        if not isinstance(route, dict):
            continue
        scope = str(route.get("scope") or "lan").lower()
        for up in route.get("upstreams") or []:
            m = _UPSTREAM_HOSTPORT_RE.search(str(up))
            if not m:
                continue
            uip = m.group(1)
            uport = int(m.group(2)) if m.group(2) and m.group(2).isdigit() else None
            s = _slot(uip)
            if uport is not None:
                s["proxied_ports"].add(uport)
                if scope in ("wan", "public", "external"):
                    s["external_ports"].add(uport)
            if site not in s["proxy_sites"]:
                s["proxy_sites"].append(str(site))

    for _k, ts in (edge_state.get("tailscale_endpoints") or {}).items():
        if not isinstance(ts, dict):
            continue
        is_funnel = bool(ts.get("funnel"))
        url = str(ts.get("url") or "")
        for tgt in ts.get("targets") or []:
            m = _UPSTREAM_HOSTPORT_RE.search(str(tgt))
            if m:
                tip = m.group(1)
                tport = int(m.group(2)) if m.group(2) and m.group(2).isdigit() else None
                s = _slot(tip)
                if tport is not None:
                    (s["external_ports"] if is_funnel else s["proxied_ports"]).add(tport)
                if is_funnel and url and url not in s["funnel_urls"]:
                    s["funnel_urls"].append(url)

    return index


def _build_supply_port_map(supply_state: dict[str, Any]) -> dict[int, list[dict[str, str]]]:
    """Build a port -> container metadata map from GooseSupply state.json."""
    by_port: dict[int, list[dict[str, str]]] = {}
    containers = supply_state.get("containers") or {}
    if not isinstance(containers, dict):
        return by_port
    for cname, cdata in containers.items():
        if not isinstance(cdata, dict):
            continue
        image = str(cdata.get("image") or cdata.get("image_ref") or "")
        for ep in cdata.get("exposed_ports") or []:
            m = re.search(r"(\d{1,5})(?:\s*->|/|$)", str(ep))
            if not m:
                continue
            pnum = int(m.group(1))
            by_port.setdefault(pnum, []).append({"container": str(cname), "image": image})
    return by_port


def evaluate_host_exposure(
    ip: str,
    gb_host: Optional[dict[str, Any]],
    *,
    edge_index: Optional[dict[str, dict[str, Any]]] = None,
    supply_by_port: Optional[dict[int, list[dict[str, str]]]] = None,
    asset_ctx: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Compute the Exposure-Weighted CVE Priority for a single host IP."""
    if not gb_host or not isinstance(gb_host, dict):
        return {
            "tier": "NONE",
            "rank": 0,
            "score": 0,
            "externally_reachable": False,
            "reverse_proxied": False,
            "sensitive_vlan": False,
            "reasons": [],
            "exposed_ports_matched": [],
            "container_services_matched": [],
        }

    crit = int(gb_host.get("critical") or 0)
    high = int(gb_host.get("high") or gb_host.get("high_count") or 0)
    med = int(gb_host.get("medium") or gb_host.get("medium_count") or 0)
    low = int(gb_host.get("low") or gb_host.get("low_count") or 0)
    max_cvss = float(gb_host.get("max_cvss") or 0.0)

    edge_info = (edge_index or {}).get(ip) or {}
    ext_ports: set[int] = set(edge_info.get("external_ports") or set())
    prox_ports: set[int] = set(edge_info.get("proxied_ports") or set())
    funnel_urls: list[str] = list(edge_info.get("funnel_urls") or [])
    proxy_sites: list[str] = list(edge_info.get("proxy_sites") or [])
    port_forwards: list[str] = list(edge_info.get("port_forwards") or [])
    upnp_leases: list[str] = list(edge_info.get("upnp_leases") or [])

    role = str((asset_ctx or {}).get("role") or "").lower()
    vlan_id = int((asset_ctx or {}).get("vlan_id") or 0)

    externally_reachable = bool(ext_ports or funnel_urls or port_forwards or upnp_leases)
    reverse_proxied = bool(prox_ports or proxy_sites)
    sensitive_vlan = bool(role in SENSITIVE_ROLES or vlan_id in SENSITIVE_VLANS)

    host_ports: set[int] = set()
    for p in gb_host.get("open_ports") or []:
        pn = _extract_port_num(str(p))
        if pn is not None:
            host_ports.add(pn)
    finding_ports: set[int] = set()
    for f in gb_host.get("findings") or []:
        pn = _extract_port_num(str(f.get("port") or ""))
        if pn is not None:
            finding_ports.add(pn)
            host_ports.add(pn)

    exposed_matched = sorted(host_ports & (ext_ports | prox_ports))
    containers_matched: list[str] = []
    if supply_by_port and (role == "infra" or len(host_ports) >= 5):
        seen_c: set[str] = set()
        for pn in sorted(finding_ports or host_ports):
            for cinfo in supply_by_port.get(pn, []):
                label = f"{cinfo['container']}:{pn}"
                if label not in seen_c:
                    seen_c.add(label)
                    containers_matched.append(label)

    reasons: list[str] = []
    if port_forwards:
        reasons.append(f"WAN port forward ({len(port_forwards)})")
    if upnp_leases:
        reasons.append(f"UPnP lease ({len(upnp_leases)})")
    if funnel_urls:
        reasons.append(f"Public tunnel endpoint ({len(funnel_urls)})")
    if proxy_sites:
        reasons.append(f"Reverse-proxied ({len(proxy_sites)} route(s))")
    if sensitive_vlan:
        reasons.append(f"Sensitive/untrusted segment (role={role or 'vlan'}, VLAN {vlan_id})")
    if exposed_matched:
        reasons.append(f"Exposed/proxied ports matched: {', '.join(str(p) for p in exposed_matched[:6])}")
    if containers_matched:
        reasons.append(f"GooseSupply container services: {', '.join(containers_matched[:5])}")

    is_exposed = externally_reachable or reverse_proxied or sensitive_vlan
    total_vulns = crit + high + med + low

    if total_vulns == 0:
        tier = "NONE"
        score = 0
    elif ((crit > 0 or max_cvss >= 9.0) and is_exposed) or (high > 0 and externally_reachable):
        tier = "EXPOSED-CRITICAL"
        score = min(100, 85 + crit * 5 + high * 3)
    elif (high > 0 or med > 0) and is_exposed:
        tier = "EXPOSED-HIGH"
        score = min(84, 60 + high * 6 + med * 3 + (10 if externally_reachable else 0))
    elif crit > 0 or high > 0:
        tier = "INTERNAL-HIGH"
        score = min(69, 45 + crit * 8 + high * 4 + med)
    else:
        tier = "INTERNAL-LOW"
        score = min(39, 10 + med * 5 + low * 2)

    return {
        "tier": tier,
        "rank": TIER_RANK[tier],
        "score": score,
        "externally_reachable": externally_reachable,
        "reverse_proxied": reverse_proxied,
        "sensitive_vlan": sensitive_vlan,
        "reasons": reasons,
        "exposed_ports_matched": [f"{p}/tcp" for p in exposed_matched[:10]],
        "container_services_matched": containers_matched[:10],
    }


def summarize_fleet_exposure(
    *,
    greenbone_path: str | Path = DEFAULT_GREENBONE_PATH,
    gooseedge_path: str | Path = DEFAULT_GOOSEEDGE_PATH,
    goosesupply_path: str | Path = DEFAULT_GOOSESUPPLY_PATH,
    registry: Any = None,
) -> dict[str, Any]:
    """Evaluate exposure-weighted CVE priority across every host in latest-vulns.json."""
    gb_data = _read_json_safe(greenbone_path)
    hosts = gb_data.get("hosts") or {}
    if not isinstance(hosts, dict) or not hosts:
        return {
            "available": False,
            "tier_counts": {k: 0 for k in TIER_RANK},
            "exposed_hosts": [],
            "internal_high_hosts": [],
            "by_ip": {},
        }

    edge_index = _build_edge_index(_read_json_safe(gooseedge_path))
    supply_by_port = _build_supply_port_map(_read_json_safe(goosesupply_path))

    tier_counts = {k: 0 for k in TIER_RANK}
    by_ip: dict[str, dict[str, Any]] = {}
    exposed_hosts: list[dict[str, Any]] = []
    internal_high_hosts: list[dict[str, Any]] = []

    for ip, hdata in hosts.items():
        if not isinstance(hdata, dict):
            continue
        asset_ctx = None
        if registry is not None:
            try:
                asset_ctx = registry.context_summary(ip=ip)
            except Exception:
                asset_ctx = None
        ev = evaluate_host_exposure(
            ip,
            hdata,
            edge_index=edge_index,
            supply_by_port=supply_by_port,
            asset_ctx=asset_ctx,
        )
        by_ip[ip] = ev
        tier = ev["tier"]
        tier_counts[tier] = tier_counts.get(tier, 0) + 1
        if tier in ("EXPOSED-CRITICAL", "EXPOSED-HIGH"):
            exposed_hosts.append(
                {
                    "ip": ip,
                    "hostname": hdata.get("hostname") or (asset_ctx or {}).get("name") or "",
                    "os": hdata.get("os") or "",
                    "tier": tier,
                    "score": ev["score"],
                    "critical": int(hdata.get("critical") or 0),
                    "high": int(hdata.get("high") or hdata.get("high_count") or 0),
                    "medium": int(hdata.get("medium") or hdata.get("medium_count") or 0),
                    "low": int(hdata.get("low") or hdata.get("low_count") or 0),
                    "max_cvss": float(hdata.get("max_cvss") or 0.0),
                    "reasons": ev["reasons"],
                    "exposed_ports_matched": ev["exposed_ports_matched"],
                    "container_services_matched": ev["container_services_matched"],
                }
            )
        elif tier == "INTERNAL-HIGH":
            internal_high_hosts.append(
                {
                    "ip": ip,
                    "hostname": hdata.get("hostname") or (asset_ctx or {}).get("name") or "",
                    "os": hdata.get("os") or "",
                    "tier": tier,
                    "score": ev["score"],
                    "critical": int(hdata.get("critical") or 0),
                    "high": int(hdata.get("high") or hdata.get("high_count") or 0),
                    "medium": int(hdata.get("medium") or hdata.get("medium_count") or 0),
                    "max_cvss": float(hdata.get("max_cvss") or 0.0),
                }
            )

    exposed_hosts.sort(key=lambda x: (-TIER_RANK[x["tier"]], -x["score"], -x["max_cvss"], x["ip"]))
    internal_high_hosts.sort(key=lambda x: (-x["score"], -x["max_cvss"], x["ip"]))

    return {
        "available": True,
        "scan_date": gb_data.get("scan_date", ""),
        "report_id": gb_data.get("report_id", ""),
        "tier_counts": tier_counts,
        "exposed_hosts": exposed_hosts[:15],
        "internal_high_hosts": internal_high_hosts[:15],
        "by_ip": by_ip,
    }


def get_host_exposure(
    ip: str,
    gb_host: Optional[dict[str, Any]] = None,
    *,
    asset_ctx: Optional[dict[str, Any]] = None,
    greenbone_path: str | Path = DEFAULT_GREENBONE_PATH,
    gooseedge_path: str | Path = DEFAULT_GOOSEEDGE_PATH,
    goosesupply_path: str | Path = DEFAULT_GOOSESUPPLY_PATH,
) -> dict[str, Any]:
    """Convenience single-host exposure evaluation (strictly read-only)."""
    if gb_host is None:
        gb_data = _read_json_safe(greenbone_path)
        gb_host = (gb_data.get("hosts") or {}).get(ip)
    edge_index = _build_edge_index(_read_json_safe(gooseedge_path))
    supply_by_port = _build_supply_port_map(_read_json_safe(goosesupply_path))
    return evaluate_host_exposure(
        ip,
        gb_host,
        edge_index=edge_index,
        supply_by_port=supply_by_port,
        asset_ctx=asset_ctx,
    )
