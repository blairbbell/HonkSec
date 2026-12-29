#!/usr/bin/env python3
"""
===============================================================================
File: goosesupply_weekly_summary.py
Project: HonkSec - GooseSupply weekly Trivy report summary
Purpose:
  Turns a scheduled Trivy scan of a Docker host's container images into a quiet
  GooseWatch feed:
    1. Reads the newest saved weekly report folder, either on this machine or
       through one read-only SSH command to the Docker host. The host reduces
       the reports with jq to a compact summary (image, ids, scan time and one
       row per vulnerability), so large raw reports never cross the network.
    2. Ranks the findings with goosesupply_prioritize.py: internet-facing
       containers first, then CISA KEV, then EPSS, then severity.
    3. Posts ONE low-severity summary event to GooseWatch per new weekly report.
    4. Raises an alert only for actionable findings:
         - a NEW fixable CRITICAL (not in the previous weekly report) in a
           running, internet-facing container, or
         - a fixable CRITICAL or HIGH listed in CISA KEV, in a running
           container (new, or newly added to KEV).
       Stopped containers and internal-only containers never raise on their
       own; they appear in the summary's ranked list. Containers whose names or
       images match GOOSESUPPLY_TRIVY_LOW_PRIORITY are left out of the
       "fix first" list.
  The first run records a baseline and raises nothing.

Safety:
  - Read-only except its own state, summary copy and feed cache.
  - KEV and EPSS are downloaded whole and cached for 24 h, so no CVE or
    container name leaves this machine. A feed problem never fails the run.
  - Sends no notifications.
  - State advances only after GooseWatch accepted the ingest, so a failed
    ingest is retried on the next run without losing or duplicating alerts.

Configuration (environment variables):
  GOOSESUPPLY_DATA_DIR              state folder (default ~/.local/share/goosesupply)
  GOOSESUPPLY_STATE_PATH            GooseSupply inventory state.json
  GOOSEEDGE_STATE_PATH              GooseEdge state.json
  GOOSESUPPLY_EXPOSED_CONTAINERS    comma-separated internet-facing containers
  GOOSESUPPLY_HOST_IP               Docker host LAN address(es), comma-separated
  GOOSESUPPLY_TRIVY_LOW_PRIORITY    comma-separated name fragments to leave out of "fix first"
  GOOSESUPPLY_TRIVY_SSH             SSH target of the Docker host (unset: read locally)
  GOOSESUPPLY_TRIVY_SUMMARY_CMD     remote command that prints the compact summary
  GOOSESUPPLY_TRIVY_REPORT_ROOT     local report root (default ./trivy-reports)
  GOOSEWATCH_INGEST_URL             GooseWatch ingest URL (default http://127.0.0.1:8080/api/ingest)
  GOOSESUPPLY_TRIVY_PAUSE           pause file (default ~/.config/honksec/trivy-summary.pause)

Usage:
  goosesupply_weekly_summary.py [--dry-run] [--offline] [--summary FILE]
===============================================================================
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any, Optional

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import goosesupply_prioritize as gp  # noqa: E402

TOOL_ID = "goosesupply"
DISPLAY_NAME = "GooseSupply"
VERSION = "1.1.0"


def env(name: str, default: str = "") -> str:
    """Read an environment variable, treating an empty value as unset."""
    return os.environ.get(name, "").strip() or default


DATA_DIR = Path(env("GOOSESUPPLY_DATA_DIR", str(Path.home() / ".local" / "share" / "goosesupply"))).expanduser()
STATE_PATH = Path(env("TRIVY_HONKSEC_STATE", str(DATA_DIR / "trivy-summary-state.json"))).expanduser()
SUMMARY_COPY = DATA_DIR / "trivy-reports" / "summary.json"
RANKED_COPY = DATA_DIR / "trivy-summary-ranked.json"
FEED_CACHE = DATA_DIR / "feeds"
SUPPLY_STATE = env("GOOSESUPPLY_STATE_PATH", str(DATA_DIR / "state.json"))
EDGE_STATE = env("GOOSEEDGE_STATE_PATH", "/var/lib/gooseedge/state.json")
PAUSE_FILE = Path(env("GOOSESUPPLY_TRIVY_PAUSE", "~/.config/honksec/trivy-summary.pause")).expanduser()
GOOSEWATCH_INGEST_URL = env("GOOSEWATCH_INGEST_URL", "http://127.0.0.1:8080/api/ingest")
REMOTE_SSH = env("GOOSESUPPLY_TRIVY_SSH")
REMOTE_SUMMARY_CMD = env("GOOSESUPPLY_TRIVY_SUMMARY_CMD", "bash ./trivy-compact-summary.sh")
LOCAL_REPORT_ROOT = env("GOOSESUPPLY_TRIVY_REPORT_ROOT", "./trivy-reports")
HOST_LABEL = env("GOOSESUPPLY_HOST_LABEL", "docker-host")
EXPOSED = [p.strip() for p in env("GOOSESUPPLY_EXPOSED_CONTAINERS").split(",") if p.strip()]
HOST_IPS = {h.strip() for h in env("GOOSESUPPLY_HOST_IP", "127.0.0.1").split(",") if h.strip()}
LOW_PRIORITY = [p.strip().lower() for p in env("GOOSESUPPLY_TRIVY_LOW_PRIORITY").split(",") if p.strip()]
STALE_REPORT_DAYS = 9  # weekly scan plus a couple of days of slack
MAX_LISTED = 8  # findings named in a message


def log(msg: str) -> None:
    """Print one timestamped log line."""
    print(f"{datetime.datetime.now():%F %T} [trivy-summary] {msg}", flush=True)


# ---------------------------------------------------------------------------
# Inputs
# ---------------------------------------------------------------------------
def fetch_summary() -> dict[str, Any]:
    """
    Get the compact summary of the newest weekly report.
    With GOOSESUPPLY_TRIVY_SSH set, run the summary command on that host over SSH;
    otherwise run it locally against GOOSESUPPLY_TRIVY_REPORT_ROOT.
    """
    if REMOTE_SSH:
        argv = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", REMOTE_SSH, REMOTE_SUMMARY_CMD]
        proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=180, check=False)
    else:
        script = HERE / "trivy-compact-summary.sh"
        proc = subprocess.run(["bash", str(script)], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              timeout=180, check=False, env={**os.environ, "TRIVY_REPORT_ROOT": LOCAL_REPORT_ROOT})
    if proc.returncode != 0 or not proc.stdout.strip():
        raise RuntimeError(f"summary failed (exit {proc.returncode}): {(proc.stderr or '').strip()[:200]}")
    data = json.loads(proc.stdout)
    if not isinstance(data, dict) or data.get("schema") != gp.COMPACT_SCHEMA:
        raise RuntimeError("summary has an unexpected format")
    return data


def atomic_write_json(path: Path, obj: Any) -> None:
    """Write JSON through a temporary file and rename, so readers never see a partial file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(obj, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def load_state() -> dict[str, Any]:
    """Load this job's state; {} on the first run or if the file is damaged."""
    try:
        data = json.loads(STATE_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def read_json(path: str) -> dict[str, Any]:
    """Read a JSON object, or {} when missing or unreadable."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


# ---------------------------------------------------------------------------
# Ranking and decisions
# ---------------------------------------------------------------------------
def running_containers() -> dict[str, bool]:
    """Container name -> running flag, from GooseSupply's saved inventory."""
    containers = read_json(SUPPLY_STATE).get("containers")
    if not isinstance(containers, dict):
        return {}
    return {str(name): bool(c.get("running")) for name, c in containers.items() if isinstance(c, dict)}


def finding_key(f: dict[str, Any]) -> str:
    """Stable identity of one finding: container plus CVE."""
    return f"{f.get('container') or f.get('image')}\u0000{f.get('cve_id')}"


def is_low_priority(f: dict[str, Any]) -> bool:
    """True when the container or image matches a configured low-priority fragment."""
    text = (str(f.get("container") or "") + " " + str(f.get("image") or "")).lower()
    return any(fragment in text for fragment in LOW_PRIORITY)


def classify(
    findings: list[dict[str, Any]],
    previous_keys: Optional[set[str]],
    previous_kev: set[str],
    running: dict[str, bool],
) -> dict[str, Any]:
    """
    Decide which findings are actionable. Pure function, so it is easy to test.
    previous_keys is None on the first run (baseline: nothing is "new").
    """
    actionable: list[dict[str, Any]] = []
    for f in findings:
        name = str(f.get("container") or "")
        is_running = running.get(name, True) if name else True
        f["running"] = is_running
        if not is_running or previous_keys is None:
            continue
        key = finding_key(f)
        is_new = key not in previous_keys
        sev = f.get("severity")
        fixable = bool(f.get("fix_available"))
        kev = f.get("kev") is True
        newly_kev = kev and f.get("cve_id") not in previous_kev
        reason = ""
        if fixable and sev == "CRITICAL" and f.get("exposure") == gp.INTERNET_FACING and is_new:
            reason = "new fixable CRITICAL in an internet-facing container"
        elif fixable and sev in ("CRITICAL", "HIGH") and kev and (is_new or newly_kev):
            reason = "fixable " + str(sev) + " listed in CISA KEV"
        if reason:
            actionable.append({**f, "reason": reason})
    return {"actionable": actionable, "baseline": previous_keys is None}


def describe(f: dict[str, Any]) -> str:
    """Short plain-English description of one finding."""
    bits = [f"{f.get('container') or f.get('image')}: {f.get('cve_id')} {f.get('severity')}"]
    if f.get("kev") is True:
        bits.append("KEV")
    if f.get("epss") is not None:
        bits.append(f"EPSS {round(float(f['epss']) * 100)}%")
    if f.get("exposure") == gp.INTERNET_FACING:
        bits.append("internet-facing")
    if not f.get("running", True):
        bits.append("stopped")
    return ", ".join(bits)


def build_summary_event(report_date: str, ranked: dict[str, Any], decision: dict[str, Any],
                        now_ms: int, stale_days: Optional[int]) -> dict[str, Any]:
    """One LOW (or INFO on the baseline run) summary event for a weekly report."""
    findings = ranked["findings"]
    crit = [f for f in findings if f.get("severity") == "CRITICAL"]
    high = [f for f in findings if f.get("severity") == "HIGH"]
    kev = [f for f in findings if f.get("kev") is True]
    exposed_crit = [f for f in crit if f.get("exposure") == gp.INTERNET_FACING and f.get("running", True)]
    top = [f for f in findings if f.get("running", True) and not is_low_priority(f)][:MAX_LISTED]
    feeds = ranked.get("feeds", {})
    parts = [
        f"Weekly Trivy report {report_date}: {ranked['totals'].get('reports', 0)} images, "
        f"{len(findings)} fixable HIGH/CRITICAL findings ({len(crit)} critical, {len(high)} high).",
        f"Running internet-facing containers with critical findings: {len(exposed_crit)}.",
        f"CISA KEV matches: {len(kev) if ranked['totals'].get('kev') is not None else 'unknown (feed unavailable)'}.",
        f"Actionable new findings: {len(decision['actionable'])}"
        + (" (first run: baseline recorded, nothing raised)." if decision["baseline"] else "."),
    ]
    if top:
        parts.append("Fix first: " + "; ".join(describe(f) for f in top) + ".")
    if stale_days is not None and stale_days > STALE_REPORT_DAYS:
        parts.append(f"The newest weekly report is {stale_days} days old.")
    parts.append(f"Feeds: KEV {feeds.get('kev', {}).get('status', '?')}, EPSS {feeds.get('epss', {}).get('status', '?')}.")
    parts.append("Summary only; nothing was changed.")
    return {
        "id": f"goosesupply:trivy-summary:{report_date}",
        "ts_ms": now_ms,
        "kind": "supply",
        "event_key": "trivy_weekly_summary",
        "title": f"Trivy weekly summary {report_date}: {len(crit)} critical, {len(kev)} KEV, "
                 f"{len(decision['actionable'])} actionable",
        "message": " ".join(parts),
        "src_ip": "",
        "src_name": HOST_LABEL,
        "risk_code": 0 if decision["baseline"] else 1,
        "risk_label": "INFO" if decision["baseline"] else "LOW",
        "flags_mask": 0,
        "flags_csv": "trivy_weekly_summary",
        "actionable": 0,
        "known_noise": 0,
        "raw_json": json.dumps({
            "report_date": report_date,
            "totals": ranked.get("totals"),
            "feeds": feeds,
            "top": [{k: f.get(k) for k in ("container", "image", "cve_id", "severity", "kev", "epss", "exposure", "running")}
                    for f in top],
        }),
    }


def build_alert_events(report_date: str, actionable: list[dict[str, Any]], now_ms: int) -> list[dict[str, Any]]:
    """One alert per container that has actionable findings (grouped, so one container is one alert)."""
    by_container: dict[str, list[dict[str, Any]]] = {}
    for f in actionable:
        by_container.setdefault(str(f.get("container") or f.get("image")), []).append(f)
    events = []
    for name, items in sorted(by_container.items()):
        kev_any = any(i.get("kev") is True for i in items)
        events.append({
            "id": f"goosesupply:trivy-actionable:{report_date}:{name}",
            "ts_ms": now_ms,
            "kind": "supply",
            "event_key": "trivy_actionable_finding",
            "title": f"Trivy: {len(items)} actionable finding(s) in {name}" + (" (CISA KEV)" if kev_any else ""),
            "message": (
                f"Weekly Trivy report {report_date}: " + "; ".join(
                    describe(i) + " - " + i["reason"] for i in items[:MAX_LISTED])
                + ". Update the image when a fixed version is available."
            ),
            "src_ip": "",
            "src_name": name,
            "risk_code": 3 if kev_any else 2,
            "risk_label": "HIGH" if kev_any else "MEDIUM",
            "flags_mask": 0,
            "flags_csv": "trivy_actionable_finding",
            "actionable": 1,
            "known_noise": 0,
            "raw_json": json.dumps({"report_date": report_date, "findings": items[:50]}),
        })
    return events


def post_events(events: list[dict[str, Any]], metadata: dict[str, Any]) -> dict[str, Any]:
    """POST events to GooseWatch under the GooseSupply tool feed."""
    payload = {
        "tool_id": TOOL_ID,
        "display_name": DISPLAY_NAME,
        "version": VERSION,
        "description": "Container supply-chain and image integrity auditor",
        "metadata": metadata,
        "events": events,
    }
    req = urllib.request.Request(GOOSEWATCH_INGEST_URL, data=json.dumps(payload).encode("utf-8"),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8") or "{}")


def report_age_days(report_date: str) -> Optional[int]:
    """Age of a YYYY-MM-DD report in days, or None if the date is unreadable."""
    try:
        day = datetime.date.fromisoformat(report_date)
    except ValueError:
        return None
    return (datetime.date.today() - day).days


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main(argv: Optional[list[str]] = None) -> int:
    """Fetch, rank, decide, and post. Returns 0 on success or a quiet skip, 1 on failure."""
    ap = argparse.ArgumentParser(description="Feed weekly Trivy reports into GooseWatch")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--summary", help="local compact summary file")
    args = ap.parse_args(argv)

    if PAUSE_FILE.exists():
        log("paused")
        return 0

    try:
        if args.summary:
            summary = json.loads(Path(args.summary).read_text(encoding="utf-8"))
        else:
            summary = fetch_summary()
    except Exception as exc:  # host unreachable or bad output: skip, state kept
        log(f"skipped: could not get the weekly summary ({type(exc).__name__}: {str(exc)[:200]})")
        return 1

    if args.summary:
        summary_path = Path(args.summary)
    else:
        summary_path = SUMMARY_COPY if not args.dry_run else DATA_DIR / "trivy-reports" / "summary.dryrun.json"
        atomic_write_json(summary_path, summary)

    report_date = str(summary.get("report_date") or "")
    ranked = gp.prioritize(
        [str(summary_path)],
        state_path=SUPPLY_STATE,
        edge_state_path=EDGE_STATE,
        exposed_patterns=EXPOSED,
        host_ips=set(HOST_IPS),
        cache_dir=FEED_CACHE,
        kev_urls=gp.split_list(gp.env("GOOSESUPPLY_KEV_URLS", gp.DEFAULT_KEV_URLS), None),
        epss_urls=gp.split_list(gp.env("GOOSESUPPLY_EPSS_URLS", gp.DEFAULT_EPSS_URLS), None),
        max_age_sec=gp.max_age_seconds(),
        offline=args.offline,
    )
    running = running_containers()
    for f in ranked["findings"]:
        name = str(f.get("container") or "")
        f["running"] = running.get(name, True) if name else True

    state = load_state()
    first_run = not state.get("initialized")
    previous_keys = None if first_run else set(state.get("finding_keys") or [])
    previous_kev = set(state.get("kev_ids") or [])
    decision = classify(ranked["findings"], previous_keys, previous_kev, running)
    now_ms = int(time.time() * 1000)

    events: list[dict[str, Any]] = []
    new_report = state.get("report_date") != report_date
    if new_report or first_run:
        events.append(build_summary_event(report_date, ranked, decision, now_ms, report_age_days(report_date)))
        events.extend(build_alert_events(report_date, decision["actionable"], now_ms))
    elif decision["actionable"]:
        # Same weekly report, but a CVE was newly added to KEV since the last run.
        posted = set(state.get("alerted_keys") or [])
        fresh = [f for f in decision["actionable"] if finding_key(f) not in posted]
        events.extend(build_alert_events(report_date, fresh, now_ms))

    counts = {
        "report_date": report_date,
        "findings": len(ranked["findings"]),
        "actionable": len(decision["actionable"]),
        "baseline": decision["baseline"],
        "events": len(events),
    }
    if args.dry_run:
        print(json.dumps({"counts": counts, "warnings": ranked.get("warnings"), "feeds": ranked.get("feeds"),
                          "events": events,
                          "top": [describe(f) for f in ranked["findings"][:15]],
                          "actionable": [describe(f) + " - " + f["reason"] for f in decision["actionable"]]},
                         indent=1))
        if summary_path.name == "summary.dryrun.json":
            summary_path.unlink(missing_ok=True)
        return 0

    if events:
        try:
            resp = post_events(events, {"trivy_weekly": counts})
        except Exception as exc:
            log(f"GooseWatch ingest failed ({type(exc).__name__}: {str(exc)[:160]}); state kept, retried next run")
            return 1
    else:
        resp = "no new events"

    alerted = set(state.get("alerted_keys") or []) if not new_report else set()
    alerted.update(finding_key(f) for f in decision["actionable"])
    atomic_write_json(STATE_PATH, {
        "initialized": True,
        "report_date": report_date,
        "updated_at_ms": now_ms,
        "finding_keys": sorted(finding_key(f) for f in ranked["findings"]),
        "kev_ids": sorted({f["cve_id"] for f in ranked["findings"] if f.get("kev") is True}),
        "alerted_keys": sorted(alerted),
    })
    atomic_write_json(RANKED_COPY, {"report_date": report_date, "generated_at": ranked.get("generated_at"),
                                    "feeds": ranked.get("feeds"), "totals": ranked.get("totals"),
                                    "findings": ranked["findings"][:500]})
    log(f"ok report={report_date} findings={counts['findings']} actionable={counts['actionable']} "
        f"baseline={counts['baseline']} events={counts['events']} ingest={resp}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
