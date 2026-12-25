#!/usr/bin/env python3
"""
===============================================================================
File: pelicancase.py
Project: HonkSec — PelicanCase Read-Only Forensic Triage Bundle Collector
Purpose:
  Captures a point-in-time, strictly read-only forensic triage snapshot for a
  flagged host IP, MAC address, or Docker container before volatile state
  disappears. Writes a 0600-permissioned timestamped JSON bundle alongside a
  verifiable SHA-256 manifest under /var/lib/honksec/pelicancase/.

Collected Read-Only Artifacts:
  - Active processes (local ps or Server container docker top)
  - Open network sockets (ss -tunap)
  - Recent Pi-hole DNS queries for the target IP (read-only SQLite URI)
  - UniFi client metadata (read-only GET stat/sta)
  - BirdBrain behavioral profile (events.db birdbrain_profiles)
  - Recent GooseWatch security events (events.db events)
  - CrowdSec active decision cross-reference (read-only cscli decisions list)
  - Greenbone weekly CVE snapshot cross-reference (latest-vulns.json)

Security & Privacy Guarantees:
  - Strictly read-only: NEVER kills processes, pauses containers, or modifies
    any host or controller state.
  - Redacts secret-looking environment variables, API keys, passwords, Bearer
    tokens, and private-key material before persisting the JSON bundle.
  - Sets file mode 0600 on both bundle JSON and SHA-256 manifest.
===============================================================================
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import http.client
import json
import urllib.parse
import os
import re
import sqlite3
import ssl
import subprocess
import urllib.request
from pathlib import Path
from typing import Any, Optional

DEFAULT_OUT_DIR = os.environ.get("PELICANCASE_OUT_DIR", "/var/lib/honksec/pelicancase")
DEFAULT_GOOSEWATCH_DB = os.environ.get(
    "PELICANCASE_GOOSEWATCH_DB", "/var/lib/honksec/honeypot-audit/events.db"
)
DEFAULT_PIHOLE_DB = os.environ.get("PELICANCASE_PIHOLE_DB", "/etc/pihole/pihole-FTL.db")
DEFAULT_GREENBONE_JSON = os.environ.get(
    "PELICANCASE_GREENBONE_JSON", "/var/lib/honksec/greenbone/latest-vulns.json"
)
DEFAULT_UNIFI_BASE = os.environ.get(
    "PELICANCASE_UNIFI_BASE", "https://192.0.2.35/proxy/network"
)
DEFAULT_UNIFI_KEY_PATH = os.path.expanduser(
    os.environ.get("PELICANCASE_UNIFI_KEY_PATH", "~/.config/honksec/unifi-key")
)
DEFAULT_SERVER_SSH = os.environ.get("PELICANCASE_SERVER_SSH", "audit@192.0.2.34")
DEFAULT_SERVER_IP = os.environ.get("PELICANCASE_SERVER_IP", "192.0.2.34")
DEFAULT_SERVER_PIHOLE_DB = os.environ.get(
    "PELICANCASE_SERVER_PIHOLE_DB", "/var/lib/docker-appdata/pihole/etc-pihole/pihole-FTL.db"
)
DEFAULT_COBRACHICKEN_DB = os.environ.get(
    "PELICANCASE_COBRACHICKEN_DB", "/var/lib/honksec/cobrachicken/cobrachicken.db"
)
DEFAULT_HENHOUSE_STATE = os.environ.get(
    "PELICANCASE_HENHOUSE_STATE", "/var/lib/honksec/henhouse/state.json"
)
DEFAULT_OUTBOUND_INTEL = os.environ.get(
    "PELICANCASE_OUTBOUND_INTEL", "/var/lib/honksec/gooseintel/outbound_intel.json"
)

try:
    import honksec_registry as _pc_registry
except Exception:
    _pc_registry = None  # type: ignore[assignment]

# Patterns used to redact secrets from command lines, env vars, or logs
SECRET_KEY_RE = re.compile(
    r"(?i)\b([A-Z0-9_]*(?:PASSWORD|PASSWD|PASS|SECRET|TOKEN|API_KEY|APIKEY|AUTH|PRIVATE_KEY|CREDENTIAL)[A-Z0-9_]*)\s*([=:])\s*([^\s,;\x22\x27]+)"
)
BEARER_RE = re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}")
PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"
)


def redact_text(text: str) -> str:
    """Redact secret-looking key/value pairs, Bearer tokens, and PEM keys from text."""
    if not text:
        return text
    redacted = PRIVATE_KEY_BLOCK_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    redacted = BEARER_RE.sub(r"\1[REDACTED_TOKEN]", redacted)
    redacted = SECRET_KEY_RE.sub(r"\1\2[REDACTED]", redacted)
    return redacted


def redact_obj(obj: Any) -> Any:
    """Recursively redact secret-looking strings and sensitive dictionary keys."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, list):
        return [redact_obj(item) for item in obj]
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            key_s = str(k)
            if re.search(r"(?i)(password|passwd|secret|token|api_key|apikey|private_key)", key_s):
                out[key_s] = "[REDACTED]"
            else:
                out[key_s] = redact_obj(v)
        return out
    return obj


def _run_readonly_cmd(cmd: list[str], timeout: int = 10) -> dict[str, Any]:
    """Run a read-only local or SSH command with bounded output and timeout."""
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        lines = [redact_text(ln) for ln in (proc.stdout or "").splitlines()[:200]]
        return {"ok": proc.returncode == 0, "lines": lines, "error": redact_text(proc.stderr.strip()[:300])}
    except Exception as exc:
        return {"ok": False, "lines": [], "error": str(exc)}


def collect_processes(container: Optional[str] = None, server_ssh: Optional[str] = None) -> dict[str, Any]:
    """Capture active processes for a container, Server host (via read-only SSH), or local host."""
    if container and server_ssh:
        safe = re.sub(r"[^a-zA-Z0-9_.-]", "", container)
        return _run_readonly_cmd(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", server_ssh, "docker", "top", safe, "aux"],
            timeout=10,
        )
    if server_ssh:
        return _run_readonly_cmd(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", server_ssh, "ps", "-eo", "pid,ppid,user,%cpu,%mem,comm,args", "--sort=-%cpu"],
            timeout=10,
        )
    return _run_readonly_cmd(["ps", "-eo", "pid,ppid,user,%cpu,%mem,comm,args", "--sort=-%cpu"], timeout=10)


def collect_sockets(server_ssh: Optional[str] = None) -> dict[str, Any]:
    """Collect active listening/established sockets via ss -tunap (read-only)."""
    if server_ssh:
        return _run_readonly_cmd(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=6", server_ssh, "--", "ss", "-tunap"]
        )
    return _run_readonly_cmd(["ss", "-tunap"])


def collect_recent_pihole_dns(
    target_ip: str,
    pihole_db: str = DEFAULT_PIHOLE_DB,
    limit: int = 50,
    server_ssh: Optional[str] = DEFAULT_SERVER_SSH,
) -> dict[str, Any]:
    """
    Read recent Pi-hole DNS queries for target_ip using strictly read-only SQLite.
    Tries direct local URI first, then passwordless sudo sqlite3 (CLI/cron),
    then Server's primary Pi-hole DB over read-only SSH (works under NoNewPrivileges).
    """
    if not target_ip:
        return {"ok": False, "note": "no target_ip provided", "queries": []}
    if not re.fullmatch(r"[0-9a-fA-F:.]{2,64}", target_ip):
        return {"ok": False, "note": "invalid target_ip", "queries": []}

    if os.path.exists(pihole_db):
        try:
            conn = sqlite3.connect(f"file:{pihole_db}?mode=ro", uri=True, timeout=5)
            try:
                rows = conn.execute(
                    "SELECT timestamp, domain, type, status FROM queries WHERE client = ? ORDER BY timestamp DESC LIMIT ?",
                    (target_ip, limit),
                ).fetchall()
            finally:
                conn.close()
            return {
                "ok": True,
                "source": "local_direct",
                "queries": [
                    {"timestamp": r[0], "domain": r[1], "type": r[2], "status": r[3]}
                    for r in rows
                ],
            }
        except Exception:
            pass

    sql = (
        f"SELECT timestamp, domain, type, status FROM queries "
        f"WHERE client = '{target_ip}' ORDER BY timestamp DESC LIMIT {int(limit)};"
    )
    if os.path.exists(pihole_db):
        try:
            proc = subprocess.run(
                ["sudo", "-n", "sqlite3", "-separator", "\t", f"file:{pihole_db}?mode=ro", sql],
                capture_output=True, text=True, timeout=8, check=False,
            )
            if proc.returncode == 0:
                queries = []
                for ln in proc.stdout.splitlines():
                    p = ln.split("\t")
                    if len(p) >= 4:
                        queries.append({"timestamp": p[0], "domain": p[1], "type": p[2], "status": p[3]})
                return {"ok": True, "source": "local_sudo", "queries": queries}
        except Exception:
            pass

    if server_ssh and DEFAULT_SERVER_PIHOLE_DB:
        try:
            remote_cmd = f'sqlite3 -separator "\\t" "file:{DEFAULT_SERVER_PIHOLE_DB}?mode=ro" "{sql}"'
            proc = subprocess.run(
                ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", server_ssh, remote_cmd],
                capture_output=True, text=True, timeout=10, check=False,
            )
            if proc.returncode == 0:
                queries = []
                for ln in proc.stdout.splitlines():
                    p = ln.split("\t")
                    if len(p) >= 4:
                        queries.append({"timestamp": p[0], "domain": p[1], "type": p[2], "status": p[3]})
                return {"ok": True, "source": "server_primary_pihole", "queries": queries}
        except Exception as exc:
            return {"ok": False, "note": f"read-only query skipped: {exc}", "queries": []}

    return {"ok": False, "note": "Pi-hole DB unreadable on local and Server", "queries": []}


def collect_goosewatch_context(
    target_ip: str,
    target_mac: str = "",
    db_path: str = DEFAULT_GOOSEWATCH_DB,
    limit: int = 50,
) -> dict[str, Any]:
    """Fetch recent GooseWatch events and BirdBrain profile for target IP/MAC."""
    result: dict[str, Any] = {"ok": False, "events": [], "birdbrain_profile": None}
    if not os.path.exists(db_path):
        result["note"] = f"GooseWatch DB not found: {db_path}"
        return result

    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            if target_ip or target_mac:
                rows = conn.execute(
                    """
                    SELECT event_id, ts_ms, source_tool, kind, event_code, severity,
                           title, src_ip, src_mac, dst_ip, dst_port, risk_code,
                           risk_label, flags_csv, actionable
                    FROM events
                    WHERE (? != '' AND (src_ip = ? OR dst_ip = ?))
                       OR (? != '' AND lower(src_mac) = lower(?))
                    ORDER BY ts_ms DESC
                    LIMIT ?
                    """,
                    (target_ip, target_ip, target_ip, target_mac, target_mac, limit),
                ).fetchall()
                result["events"] = [dict(r) for r in rows]

            if target_ip:
                try:
                    bb = conn.execute(
                        "SELECT * FROM birdbrain_profiles WHERE host_ip = ? LIMIT 1",
                        (target_ip,),
                    ).fetchone()
                    if bb is not None:
                        result["birdbrain_profile"] = dict(bb)
                except sqlite3.OperationalError:
                    pass
        finally:
            conn.close()
        result["ok"] = True
    except Exception as exc:
        result["note"] = str(exc)
    return result


def collect_unifi_client(
    target_ip: str = "",
    target_mac: str = "",
    unifi_base: str = DEFAULT_UNIFI_BASE,
    unifi_key_path: str = DEFAULT_UNIFI_KEY_PATH,
) -> dict[str, Any]:
    """Fetch read-only UniFi client metadata for target IP or MAC."""
    if not os.path.exists(unifi_key_path):
        return {"ok": False, "client": None, "note": "UniFi API key unavailable"}
    try:
        with open(unifi_key_path, "r", encoding="utf-8") as fh:
            api_key = fh.read().strip()
        pin_file = Path(os.environ.get("UNIFI_CERT_SHA256_FILE", os.path.expanduser("~/.config/honksec/unifi-cert-sha256")))
        expected_pin = os.environ.get("UNIFI_CERT_SHA256", "").strip().replace(":", "").lower()
        if not expected_pin and pin_file.exists():
            expected_pin = pin_file.read_text(encoding="utf-8").strip().replace(":", "").lower()
        parsed = urllib.parse.urlparse(f"{unifi_base.rstrip('/')}/api/s/default/stat/sta")
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        hconn = http.client.HTTPSConnection(parsed.hostname, parsed.port or 443, timeout=8, context=ctx)
        try:
            hconn.connect()
            if expected_pin and hconn.sock is not None:
                der = hconn.sock.getpeercert(binary_form=True)
                actual = hashlib.sha256(der).hexdigest().lower()
                if actual != expected_pin:
                    return {"ok": False, "client": None, "note": "UniFi TLS certificate SHA-256 pin mismatch"}
            hconn.request("GET", parsed.path, headers={"X-API-KEY": api_key, "Accept": "application/json"})
            resp = hconn.getresponse()
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
        finally:
            hconn.close()
        for item in payload.get("data", []):
            ip_match = target_ip and str(item.get("ip") or "") == target_ip
            mac_match = target_mac and str(item.get("mac") or "").lower() == target_mac.lower()
            if ip_match or mac_match:
                return {
                    "ok": True,
                    "client": {
                        "mac": item.get("mac"),
                        "ip": item.get("ip"),
                        "name": item.get("name") or item.get("hostname"),
                        "oui": item.get("oui"),
                        "network": item.get("network") or item.get("essid"),
                        "vlan": item.get("vlan"),
                        "is_wired": item.get("is_wired"),
                        "tx_bytes": item.get("tx_bytes"),
                        "rx_bytes": item.get("rx_bytes"),
                        "uptime": item.get("uptime"),
                    },
                }
        return {"ok": True, "client": None, "note": "Target not in active UniFi station list"}
    except Exception as exc:
        return {"ok": False, "client": None, "note": str(exc)}


def collect_crowdsec_context(
    target_ip: str = "", server_ssh: Optional[str] = DEFAULT_SERVER_SSH
) -> dict[str, Any]:
    """Cross-reference target_ip against CrowdSec active decisions on Server (read-only)."""
    if not server_ssh:
        return {"ok": False, "banned": False, "decisions": [], "note": "No Server SSH target"}
    try:
        proc = subprocess.run(
            [
                "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=6",
                server_ssh, "--",
                "docker", "exec", "crowdsec", "cscli", "decisions", "list", "-o", "json",
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=12,
            check=False,
        )
        raw = (proc.stdout or "").strip()
        if proc.returncode != 0 or not raw or raw == "null":
            return {"ok": True, "banned": False, "decisions": []}
        parsed = json.loads(raw)
        matches = []
        if isinstance(parsed, list):
            for entry in parsed:
                decs = entry.get("decisions") if isinstance(entry.get("decisions"), list) else [entry]
                for d in decs:
                    val = str(d.get("value") or "").split("/")[0]
                    if target_ip and val == target_ip:
                        matches.append(
                            {
                                "value": val,
                                "type": d.get("type"),
                                "scenario": d.get("scenario"),
                                "duration": d.get("duration"),
                                "origin": d.get("origin"),
                            }
                        )
        return {"ok": True, "banned": bool(matches), "decisions": matches}
    except Exception as exc:
        return {"ok": False, "banned": False, "decisions": [], "note": str(exc)}


def collect_greenbone_cves(
    target_ip: str, greenbone_json: str = DEFAULT_GREENBONE_JSON
) -> dict[str, Any]:
    """Cross-reference target_ip against Greenbone weekly CVE snapshot."""
    if not target_ip or not os.path.exists(greenbone_json):
        return {"ok": False, "host_summary": None, "note": "Greenbone snapshot unavailable"}
    try:
        with open(greenbone_json, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        hosts = data.get("hosts") or {}
        host_entry = hosts.get(target_ip) if isinstance(hosts, dict) else None
        if not host_entry:
            return {
                "ok": True,
                "scan_date": data.get("scan_date"),
                "host_summary": None,
                "note": "No Greenbone findings recorded for target IP",
            }
        return {
            "ok": True,
            "scan_date": data.get("scan_date"),
            "host_summary": {
                "ip": host_entry.get("ip", target_ip),
                "hostname": host_entry.get("hostname", ""),
                "critical": host_entry.get("critical", 0),
                "high": host_entry.get("high", host_entry.get("high_count", 0)),
                "medium": host_entry.get("medium", host_entry.get("medium_count", 0)),
                "low": host_entry.get("low", host_entry.get("low_count", 0)),
                "max_cvss": host_entry.get("max_cvss", 0.0),
                "open_ports": host_entry.get("open_ports", []),
                "top_findings": (host_entry.get("findings") or [])[:15],
            },
        }
    except Exception as exc:
        return {"ok": False, "host_summary": None, "note": str(exc)}


def write_bundle_and_manifest(
    bundle: dict[str, Any],
    out_dir: str | Path = DEFAULT_OUT_DIR,
    target_label: str = "host",
) -> tuple[Path, Path, str]:
    """
    Write the redacted triage bundle JSON and its SHA-256 manifest to out_dir
    with strict 0600 permissions. Returns (bundle_path, manifest_path, sha256_hex).
    """
    dest = Path(out_dir)
    dest.mkdir(parents=True, exist_ok=True)
    ts_slug = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    safe_label = re.sub(r"[^a-zA-Z0-9._-]", "_", target_label)[:48] or "target"

    bundle_path = dest / f"pelicancase-{ts_slug}-{safe_label}.json"
    manifest_path = dest / f"pelicancase-{ts_slug}-{safe_label}.sha256"

    redacted = redact_obj(bundle)
    serialized = json.dumps(redacted, indent=2, sort_keys=True) + "\n"
    raw_bytes = serialized.encode("utf-8")
    digest = hashlib.sha256(raw_bytes).hexdigest()

    fd = os.open(bundle_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(raw_bytes)
    os.chmod(bundle_path, 0o600)

    manifest_line = f"{digest}  {bundle_path.name}\n"
    mfd = os.open(manifest_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(mfd, "w", encoding="utf-8") as mfh:
        mfh.write(manifest_line)
    os.chmod(manifest_path, 0o600)

    return bundle_path, manifest_path, digest


def verify_bundle_manifest(bundle_path: str | Path, manifest_path: str | Path) -> bool:
    """Verify a PelicanCase bundle JSON file against its SHA-256 manifest."""
    bp = Path(bundle_path)
    mp = Path(manifest_path)
    if not bp.is_file() or not mp.is_file():
        return False
    expected = mp.read_text(encoding="utf-8").strip().split()[0]
    actual = hashlib.sha256(bp.read_bytes()).hexdigest()
    return expected == actual



def collect_cobrachicken_context(
    db_path: str = DEFAULT_COBRACHICKEN_DB, limit: int = 20
) -> dict[str, Any]:
    """Read recent alertable CobraChicken EDR process events (read-only SQLite)."""
    if not os.path.exists(db_path):
        return {"ok": False, "note": "cobrachicken.db not found", "events": []}
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(
                """
                SELECT event_id, ts_ms, host, container_name, binary, parent_binary,
                       arguments, severity, risk_score, reason_codes_json
                FROM cobrachicken_events
                WHERE alertable = 1
                ORDER BY ts_ms DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        finally:
            conn.close()
        return {"ok": True, "events": [dict(r) for r in rows]}
    except Exception as exc:
        return {"ok": False, "note": str(exc), "events": []}


def collect_henhouse_context(state_path: str = DEFAULT_HENHOUSE_STATE) -> dict[str, Any]:
    """Read HenHouse backup integrity status from state.json (read-only)."""
    if not os.path.exists(state_path):
        return {"ok": False, "degraded": False, "note": "henhouse state not found"}
    try:
        data = json.loads(Path(state_path).read_text(encoding="utf-8"))
        bh = data.get("backup_health") or {}
        return {
            "ok": True,
            "degraded": bool(bh.get("degraded", False)),
            "degraded_targets": list(bh.get("degraded_targets") or []),
            "target_severities": dict(bh.get("target_severities") or {}),
            "backrest_total_ops": int(data.get("backrest_total_ops") or 0),
        }
    except Exception as exc:
        return {"ok": False, "degraded": False, "note": str(exc)}


def collect_gooseintel_context(
    target_ip: str,
    db_path: str = DEFAULT_GOOSEWATCH_DB,
    outbound_path: str = DEFAULT_OUTBOUND_INTEL,
) -> dict[str, Any]:
    """Read matching GooseIntel external dossier + passive outbound intel for target_ip."""
    out: dict[str, Any] = {"ok": True, "external_dossier": None, "outbound_intel": None}
    if target_ip and os.path.exists(db_path):
        try:
            conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
            conn.row_factory = sqlite3.Row
            try:
                row = conn.execute(
                    "SELECT ip, category, severity, risk_score, asn, org, country, is_tor, blocklist_count, verdict_text FROM intel_dossiers WHERE ip = ? LIMIT 1",
                    (target_ip,),
                ).fetchone()
                if row is not None:
                    out["external_dossier"] = dict(row)
            finally:
                conn.close()
        except Exception:
            pass
    if target_ip and os.path.exists(outbound_path):
        try:
            odata = json.loads(Path(outbound_path).read_text(encoding="utf-8"))
            by_ip = odata.get("by_client_ip") or {}
            if target_ip in by_ip:
                out["outbound_intel"] = by_ip[target_ip]
        except Exception:
            pass
    return out


def auto_stage_for_incident(
    *,
    alert_id: str,
    target_ip: str = "",
    target_mac: str = "",
    container: str = "",
    out_dir: str | Path = DEFAULT_OUT_DIR,
    goosewatch_db: str = DEFAULT_GOOSEWATCH_DB,
    pihole_db: str = DEFAULT_PIHOLE_DB,
    greenbone_json: str = DEFAULT_GREENBONE_JSON,
    server_ssh: Optional[str] = DEFAULT_SERVER_SSH,
) -> dict[str, Any]:
    """
    Deduplicated, strictly read-only auto-staging of a PelicanCase triage bundle
    when GooseChain, CobraChicken, or GooseTrap emits a HIGH/CRITICAL incident.
    """
    if not alert_id or not (target_ip or target_mac or container):
        return {"staged": False, "reason": "missing_alert_or_target"}
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    index_path = out_path / ".staged_alerts.json"
    staged_map: dict[str, str] = {}
    if index_path.is_file():
        try:
            staged_map = json.loads(index_path.read_text(encoding="utf-8"))
            if not isinstance(staged_map, dict):
                staged_map = {}
        except Exception:
            staged_map = {}

    if alert_id in staged_map:
        return {"staged": False, "reason": "already_staged", "bundle_path": staged_map[alert_id]}

    res = collect_triage_bundle(
        target_ip=target_ip,
        target_mac=target_mac,
        container=container,
        alert_id=alert_id,
        out_dir=out_path,
        goosewatch_db=goosewatch_db,
        pihole_db=pihole_db,
        greenbone_json=greenbone_json,
        server_ssh=server_ssh,
    )
    staged_map[alert_id] = str(res.get("bundle_path", ""))
    # Keep last 200 entries bounded
    if len(staged_map) > 200:
        for old_k in list(staged_map.keys())[:-200]:
            staged_map.pop(old_k, None)
    tmp = index_path.with_suffix(".json.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(staged_map, fh, indent=2, sort_keys=True)
    os.replace(tmp, index_path)
    return {"staged": True, **res}


def collect_triage_bundle(
    *,
    target_ip: str = "",
    target_mac: str = "",
    container: str = "",
    alert_id: str = "",
    out_dir: str | Path = DEFAULT_OUT_DIR,
    goosewatch_db: str = DEFAULT_GOOSEWATCH_DB,
    pihole_db: str = DEFAULT_PIHOLE_DB,
    greenbone_json: str = DEFAULT_GREENBONE_JSON,
    server_ssh: Optional[str] = DEFAULT_SERVER_SSH,
    include_unifi: bool = True,
) -> dict[str, Any]:
    """Orchestrate full read-only forensic triage collection and persist bundle."""
    label = container or target_ip or target_mac or "local"
    is_server_target = bool(container or (target_ip and target_ip.strip() == DEFAULT_SERVER_IP))
    remote_ssh = server_ssh if is_server_target else None
    asset_ctx = (
        _pc_registry.load_registry().context_summary(ip=target_ip, mac=target_mac)
        if _pc_registry is not None
        else {"known": False, "role": "unknown", "criticality": "low"}
    )
    bundle = {
        "schema_version": "1.1.0",
        "tool": "pelicancase",
        "read_only": True,
        "collected_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "target": {
            "ip": target_ip,
            "mac": target_mac,
            "container": container,
            "alert_id": alert_id,
            "host_scope": "server" if is_server_target else "local_or_lan",
        },
        "asset_registry": asset_ctx,
        "processes": collect_processes(container=container or None, server_ssh=remote_ssh),
        "sockets": collect_sockets(server_ssh=remote_ssh),
        "pihole_dns": collect_recent_pihole_dns(target_ip, pihole_db=pihole_db, server_ssh=server_ssh),
        "goosewatch": collect_goosewatch_context(target_ip, target_mac, db_path=goosewatch_db),
        "cobrachicken": collect_cobrachicken_context(),
        "henhouse": collect_henhouse_context(),
        "gooseintel": collect_gooseintel_context(target_ip, db_path=goosewatch_db),
        "unifi": collect_unifi_client(target_ip, target_mac) if include_unifi else {"ok": False, "note": "skipped"},
        "crowdsec": collect_crowdsec_context(target_ip, server_ssh=server_ssh),
        "greenbone_cves": collect_greenbone_cves(target_ip, greenbone_json=greenbone_json),
    }

    bpath, mpath, digest = write_bundle_and_manifest(bundle, out_dir=out_dir, target_label=label)
    return {
        "ok": True,
        "bundle_path": str(bpath),
        "manifest_path": str(mpath),
        "sha256": digest,
        "verified": verify_bundle_manifest(bpath, mpath),
    }


def main(argv: Optional[list[str]] = None) -> int:
    """CLI entry point for PelicanCase."""
    parser = argparse.ArgumentParser(
        description="PelicanCase — HonkSec read-only Forensic Triage Bundle collector"
    )
    parser.add_argument("--ip", default="", help="Target IP address")
    parser.add_argument("--mac", default="", help="Target MAC address")
    parser.add_argument("--container", default="", help="Target Server Docker container name")
    parser.add_argument("--out-dir", default=DEFAULT_OUT_DIR, help="Output directory for 0600 bundles")
    parser.add_argument("--no-unifi", action="store_true", help="Skip UniFi API lookup")
    parser.add_argument("--no-server-ssh", action="store_true", help="Skip Server SSH lookups")
    args = parser.parse_args(argv)

    res = collect_triage_bundle(
        target_ip=args.ip,
        target_mac=args.mac,
        container=args.container,
        out_dir=args.out_dir,
        server_ssh=None if args.no_server_ssh else DEFAULT_SERVER_SSH,
        include_unifi=not args.no_unifi,
    )
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
