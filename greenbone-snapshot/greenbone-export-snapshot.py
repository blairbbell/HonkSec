#!/usr/bin/env python3
"""
greenbone-export-snapshot.py - Export a compact, read-only Greenbone (GVM)
weekly LAN vulnerability snapshot to disk for HonkSec plugins.

What / why:
  Greenbone/OpenVAS is heavy enough that many homelabs only power it on during
  a weekly scan window. This script queries GMP strictly read-only right after
  a scan completes and writes a compact JSON snapshot (~40 KB) to
  $GREENBONE_SNAPSHOT_PATH (default: /var/lib/honksec/greenbone/latest-vulns.json)
  plus a rolling 12-week history archive. HonkSec plugins (GooseChain,
  BirdBrain, PelicanBrief, GooseWatch) then consume that read-only file all
  week with zero RAM overhead while Greenbone stays powered off.

Configuration (environment variables):
  GREENBONE_GMP_CMD        Shell command that accepts GMP XML on stdin and
                           prints GMP XML on stdout (e.g. a wrapper invoking
                           gvm-cli as a least-privilege read-only user).
  GREENBONE_TASK_NAME      Scan task name (default: "Full and fast").
  GREENBONE_SNAPSHOT_PATH  Output JSON path
                           (default: /var/lib/honksec/greenbone/latest-vulns.json).
  GREENBONE_HISTORY_DIR    Archive directory
                           (default: /var/lib/honksec/greenbone/history).
  HONKSEC_TZ               IANA timezone (default: UTC).

Dependencies:
  Python 3 standard library only.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import shlex
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

TZ = ZoneInfo(os.environ.get("HONKSEC_TZ", "UTC"))
DEFAULT_TASK_NAME = os.environ.get("GREENBONE_TASK_NAME", "Full and fast")
DEFAULT_OUTPUT = Path(
    os.environ.get("GREENBONE_SNAPSHOT_PATH", "/var/lib/honksec/greenbone/latest-vulns.json")
)
DEFAULT_HISTORY_DIR = Path(
    os.environ.get("GREENBONE_HISTORY_DIR", "/var/lib/honksec/greenbone/history")
)
DEFAULT_KEEP_HISTORY = 12
MIN_QOD = 70
NON_SERVICE_PORT_RE = re.compile(r"^general/", re.IGNORECASE)


def run_gmp(xml_payload: str, timeout: int = 300) -> ET.Element:
    """Send a read-only GMP XML query via GREENBONE_GMP_CMD and parse the XML response."""
    gmp_cmd = os.environ.get("GREENBONE_GMP_CMD", "").strip()
    if not gmp_cmd:
        raise RuntimeError(
            "GREENBONE_GMP_CMD is not set (configure a least-privilege gvm-cli wrapper)."
        )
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
        raise RuntimeError(f"GMP command failed rc={proc.returncode}: {(out or proc.stderr).strip()[-200:]}")
    root = ET.fromstring(out[idx:])
    if not root.get("status", "").startswith("2"):
        raise RuntimeError(f"GMP status {root.get('status')} {root.get('status_text')}")
    return root


def parse_float(val: str | None, default: float = 0.0) -> float:
    """Safely parse a CVSS/severity string to float."""
    if val is None or not str(val).strip():
        return default
    try:
        return float(str(val).strip())
    except ValueError:
        return default


def parse_iso_to_local(ts: str | None) -> tuple[str | None, str | None]:
    """Convert an ISO-8601 UTC timestamp into (iso_local, YYYY-MM-DD)."""
    if not ts:
        return None, None
    try:
        dt = datetime.datetime.fromisoformat(ts.strip().replace("Z", "+00:00")).astimezone(TZ)
        return dt.isoformat(timespec="seconds"), dt.strftime("%Y-%m-%d")
    except Exception:
        return ts.strip(), None


def is_overridden(threat: str, orig_threat: str, cvss: float, orig_cvss: float) -> bool:
    """Return True when an active Greenbone override changed a finding's severity."""
    if orig_threat and threat and orig_threat != threat:
        return True
    return abs(orig_cvss - cvss) > 0.001


def compact_solution(raw: str | None, max_len: int = 180) -> str:
    """Collapse whitespace and truncate a solution string."""
    if not raw:
        return ""
    cleaned = re.sub(r"\s+", " ", raw).strip()
    return cleaned if len(cleaned) <= max_len else cleaned[: max_len - 1].rstrip() + "…"


def list_completed_reports(task_name: str) -> list[dict[str, Any]]:
    """Return completed reports for task_name sorted newest-first by scan_start."""
    root = run_gmp('<get_reports filter="rows=-1"/>')
    reports: list[dict[str, Any]] = []
    for r in root.findall("report"):
        rid = r.get("id") or ""
        tname = (r.findtext("task/name") or "").strip()
        if task_name and tname != task_name:
            continue
        inner = r.find("report")
        if inner is None:
            continue
        status = (inner.findtext("scan_run_status") or "").strip()
        hosts_count = int(inner.findtext("hosts/count") or "0")
        result_full = int(inner.findtext("result_count/full") or "0")
        if status not in ("Done", "Stopped") or hosts_count <= 0:
            continue
        if status == "Stopped" and result_full < 50:
            continue
        reports.append(
            {
                "id": rid,
                "task_name": tname,
                "status": status,
                "hosts_count": hosts_count,
                "scan_start": (inner.findtext("scan_start") or "").strip(),
            }
        )
    reports.sort(key=lambda item: item["scan_start"], reverse=True)
    return reports


def fetch_report_xml(report_id: str) -> ET.Element:
    """Fetch full report details with overrides applied and QoD >= MIN_QOD."""
    query = (
        f'<get_reports report_id="{report_id}" details="1" ignore_pagination="1" '
        f'filter="levels=chmlgf rows=-1 min_qod={MIN_QOD} apply_overrides=1 first=1"/>'
    )
    resp = run_gmp(query)
    rep = resp.find("report/report")
    if rep is None:
        rep = resp.find("report")
    if rep is None:
        raise RuntimeError(f"No <report> element returned for report_id={report_id}")
    return rep


def parse_report(report_id: str, rep: ET.Element, task_name: str) -> dict[str, Any]:
    """Parse a Greenbone <report> XML element into a compact HonkSec snapshot dict."""
    scan_start_utc = (rep.findtext("scan_start") or "").strip()
    scan_end_utc = (rep.findtext("scan_end") or "").strip()
    scan_start_local, scan_date = parse_iso_to_local(scan_start_utc)
    scan_end_local, _ = parse_iso_to_local(scan_end_utc)
    scan_status = (rep.findtext("scan_run_status") or "Done").strip()

    hosts_map: dict[str, dict[str, Any]] = {}
    for h in rep.findall("host"):
        ip = (h.findtext("ip") or "").strip()
        if not ip:
            continue
        hostname = ""
        for d in h.findall("detail"):
            if (d.findtext("name") or "").strip() == "hostname":
                val = (d.findtext("value") or "").strip()
                if val and val != ip:
                    hostname = val
                    break
        hosts_map[ip] = {
            "ip": ip, "hostname": hostname,
            "critical": 0, "high": 0, "high_count": 0,
            "medium": 0, "medium_count": 0, "low": 0, "low_count": 0,
            "overridden_count": 0, "max_cvss": 0.0,
            "open_ports": set(), "findings": [],
        }

    for p in rep.findall("ports/port"):
        host_el = p.find("host")
        if host_el is None:
            continue
        ip = (host_el.text or "").strip()
        port_str = (host_el.tail or p.text or "").strip()
        if not ip or not port_str or NON_SERVICE_PORT_RE.match(port_str):
            continue
        entry = hosts_map.setdefault(
            ip,
            {
                "ip": ip, "hostname": "",
                "critical": 0, "high": 0, "high_count": 0,
                "medium": 0, "medium_count": 0, "low": 0, "low_count": 0,
                "overridden_count": 0, "max_cvss": 0.0,
                "open_ports": set(), "findings": [],
            },
        )
        entry["open_ports"].add(port_str)

    totals = {"critical": 0, "high": 0, "medium": 0, "low": 0, "log": 0, "false_positive": 0, "overridden": 0}
    raw_totals = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    overridden_items: list[dict[str, Any]] = []
    active_key_map: dict[tuple[str, str, str], dict[str, Any]] = {}

    for res in rep.findall("results/result"):
        host_el = res.find("host")
        ip = ((host_el.text if host_el is not None else "") or "").strip()
        if not ip:
            continue
        hn = (res.findtext("host/hostname") or "").strip()
        port_str = (res.findtext("port") or "").strip()
        threat = (res.findtext("threat") or "").strip()
        orig_threat = (res.findtext("original_threat") or threat).strip()
        cvss = parse_float(res.findtext("severity"), 0.0)
        orig_cvss = parse_float(res.findtext("original_severity"), cvss)
        qod = int(parse_float(res.findtext("qod/value"), 0.0))
        name = (res.findtext("name") or "").strip()
        nvt_el = res.find("nvt")
        nvt_oid = (nvt_el.get("oid") if nvt_el is not None else "") or ""
        cves = sorted({
            (rf.get("id") or "").strip()
            for rf in res.findall("nvt/refs/ref")
            if (rf.get("type") or "").lower() == "cve" and rf.get("id")
        })
        sol = compact_solution(res.findtext("nvt/solution"))
        ov = is_overridden(threat, orig_threat, cvss, orig_cvss)

        entry = hosts_map.setdefault(
            ip,
            {
                "ip": ip, "hostname": hn if hn and hn != ip else "",
                "critical": 0, "high": 0, "high_count": 0,
                "medium": 0, "medium_count": 0, "low": 0, "low_count": 0,
                "overridden_count": 0, "max_cvss": 0.0,
                "open_ports": set(), "findings": [],
            },
        )
        if hn and hn != ip and not entry["hostname"]:
            entry["hostname"] = hn
        if port_str and not NON_SERVICE_PORT_RE.match(port_str):
            entry["open_ports"].add(port_str)

        if orig_threat.lower() in raw_totals:
            raw_totals[orig_threat.lower()] += 1
        th_key = threat.lower().replace(" ", "_")
        if th_key in totals:
            totals[th_key] += 1

        if ov:
            totals["overridden"] += 1
            entry["overridden_count"] += 1
            if orig_threat in ("Critical", "High", "Medium"):
                overridden_items.append({
                    "host": ip, "hostname": entry["hostname"], "port": port_str,
                    "name": name, "original_severity": orig_threat,
                    "original_cvss": round(orig_cvss, 1),
                    "effective_severity": threat, "effective_cvss": round(cvss, 1),
                    "cves": cves[:8],
                })

        if threat == "Critical":
            entry["critical"] += 1; entry["high_count"] += 1
        elif threat == "High":
            entry["high"] += 1; entry["high_count"] += 1
        elif threat == "Medium":
            entry["medium"] += 1; entry["medium_count"] += 1
        elif threat == "Low":
            entry["low"] += 1; entry["low_count"] += 1

        if threat in ("Critical", "High", "Medium", "Low") and cvss > entry["max_cvss"]:
            entry["max_cvss"] = round(cvss, 1)

        if threat in ("Critical", "High", "Medium"):
            entry["findings"].append({
                "name": name, "nvt_oid": nvt_oid, "port": port_str,
                "cvss": round(cvss, 1), "severity": threat,
                "cves": cves[:10], "qod": qod, "overridden": ov,
                "solution_summary": sol,
            })
            active_key_map[(ip, port_str, nvt_oid or name)] = {
                "host": ip, "hostname": entry["hostname"], "port": port_str,
                "severity": threat, "cvss": round(cvss, 1), "name": name,
                "cves": cves[:6],
            }

    def port_sort_key(p: str) -> tuple[int, str]:
        num_part = p.split("/", 1)[0]
        return (int(num_part) if num_part.isdigit() else 99999, p)

    final_hosts: dict[str, dict[str, Any]] = {}
    for ip in sorted(hosts_map.keys(), key=lambda x: [int(o) if o.isdigit() else 0 for o in x.split(".")]):
        h = hosts_map[ip]
        h["open_ports"] = sorted(h["open_ports"], key=port_sort_key)
        h["findings"].sort(key=lambda f: (-f["cvss"], f["port"], f["name"]))
        final_hosts[ip] = h

    return {
        "report_id": report_id,
        "task_name": task_name,
        "scan_status": scan_status,
        "scan_start": scan_start_local or scan_start_utc,
        "scan_end": scan_end_local or scan_end_utc,
        "scan_date": scan_date or datetime.datetime.now(TZ).strftime("%Y-%m-%d"),
        "hosts_scanned": int(rep.findtext("hosts/count") or str(len(final_hosts))),
        "hosts_with_findings": sum(1 for h in final_hosts.values() if (h["high_count"] + h["medium_count"] + h["low_count"]) > 0),
        "hosts_with_high_or_med": sum(1 for h in final_hosts.values() if (h["high_count"] + h["medium_count"]) > 0),
        "totals": totals,
        "raw_totals": raw_totals,
        "overridden_findings": overridden_items,
        "hosts": final_hosts,
        "_active_key_map": active_key_map,
    }


def compute_diff(curr: dict[str, Any], prev: dict[str, Any] | None) -> dict[str, Any]:
    """Compute week-over-week diff of active Critical/High/Medium findings."""
    if prev is None:
        return {
            "available": False, "prev_report_id": None, "prev_report_date": None,
            "prev_totals": None, "new_count": 0, "resolved_count": 0,
            "unchanged_count": len(curr["_active_key_map"]),
            "new_findings": [], "resolved_findings": [],
        }
    ck = set(curr["_active_key_map"].keys())
    pk = set(prev["_active_key_map"].keys())
    new_f = sorted([curr["_active_key_map"][k] for k in (ck - pk)], key=lambda f: (-f["cvss"], f["host"], f["port"]))
    res_f = sorted([prev["_active_key_map"][k] for k in (pk - ck)], key=lambda f: (-f["cvss"], f["host"], f["port"]))
    return {
        "available": True,
        "prev_report_id": prev["report_id"],
        "prev_report_date": prev["scan_date"],
        "prev_totals": {k: prev["totals"][k] for k in ("critical", "high", "medium", "low", "overridden")},
        "new_count": len(new_f),
        "resolved_count": len(res_f),
        "unchanged_count": len(ck & pk),
        "new_findings": new_f[:50],
        "resolved_findings": res_f[:50],
    }


def atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    """Write JSON atomically via temporary file + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, sort_keys=False)
        fh.write("\n")
    os.replace(tmp, path)


def main() -> int:
    parser = argparse.ArgumentParser(description="Export Greenbone scan report to compact JSON for HonkSec.")
    parser.add_argument("--report", help="Explicit Greenbone report UUID.")
    parser.add_argument("--prev", help="Explicit previous report UUID for diffing.")
    parser.add_argument("--task", default=DEFAULT_TASK_NAME, help="Task name.")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="Output latest-vulns.json path.")
    parser.add_argument("--history-dir", type=Path, default=DEFAULT_HISTORY_DIR, help="History archive dir.")
    parser.add_argument("--keep-history", type=int, default=DEFAULT_KEEP_HISTORY, help="Max archives to keep.")
    parser.add_argument("--dry-run", action="store_true", help="Print summary without writing.")
    args = parser.parse_args()

    completed = list_completed_reports(args.task)
    target_id = args.report or (completed[0]["id"] if completed else None)
    if not target_id:
        print(f"ERROR: no completed reports found for task {args.task!r}", file=sys.stderr)
        return 1

    prev_id = args.prev
    if not prev_id:
        for idx, item in enumerate(completed):
            if item["id"] == target_id and idx + 1 < len(completed):
                prev_id = completed[idx + 1]["id"]
                break

    curr = parse_report(target_id, fetch_report_xml(target_id), args.task)
    prev = parse_report(prev_id, fetch_report_xml(prev_id), args.task) if prev_id and prev_id != target_id else None
    diff_vs_prev = compute_diff(curr, prev)
    curr.pop("_active_key_map", None)

    snapshot = {
        "schema_version": "1.0.0",
        "generated_at": datetime.datetime.now(TZ).isoformat(timespec="seconds"),
        "source": "greenbone-gmp-readonly",
        "min_qod": MIN_QOD,
        "overrides_applied": True,
        **curr,
        "diff_vs_prev": diff_vs_prev,
    }
    if args.dry_run:
        print(json.dumps({k: v for k, v in snapshot.items() if k != "hosts"}, indent=2))
        return 0

    atomic_write_json(args.output, snapshot)
    hist_path = args.history_dir / f"{snapshot['scan_date']}.json"
    atomic_write_json(hist_path, snapshot)
    files = sorted(args.history_dir.glob("*.json"))
    if args.keep_history > 0 and len(files) > args.keep_history:
        for old in files[:-args.keep_history]:
            old.unlink(missing_ok=True)
    print(f"Exported {snapshot['report_id']} ({snapshot['scan_date']}) -> {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
