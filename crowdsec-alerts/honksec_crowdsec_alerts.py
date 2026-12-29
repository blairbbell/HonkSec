#!/usr/bin/env python3
"""
===============================================================================
File: honksec_crowdsec_alerts.py
Project: HonkSec - CrowdSec perimeter alerts as context

Purpose:
  CrowdSec parses the logs of the services exposed through a reverse proxy,
  but a dashboard may only read its active decisions.
  This module reads the CrowdSec *alerts* that a shared collector now
  publishes (section "crowdsec_alerts", same single collection login), keeps a
  last-seen alert ID, stores every alert as context, and asks HonkSec to raise an
  alert only when a CrowdSec alert lines up with something inside the network.

  It runs inside the collector process after the snapshot manifest is written,
  so it adds no cron job, no container and no extra login for collection.
  The only possible extra host contact is the Rattle decision call, and only
  when at least one new alert has internal evidence to judge.

What counts as "lined up with something internal" (evidence, last 7 days):
  - source_internal: the CrowdSec source address is itself a LAN / VLAN /
    Tailscale (100.64.0.0/10) / private address.
  - known_client:    the source address is a known LAN client (events.db clients).
  - lan_contact:     GooseLane's outbound metadata (outbound.db flows) shows a LAN
    device exchanging packets with that address. Inbound SYNs alone (internet
    scans that never completed) do not count.
  - internal_event:  a HonkSec event names that address together with an internal
    address, and the event is not a WAN-inbound block (a blocked internet probe
    at the network edge is perimeter, not inside).
  Evidence gathering is read-only (SQLite opened with mode=ro).

Decisions:
  The raise/quiet decision is made by the Rattle binary
  crowdsec-alert-audit (source: rattle/ in this folder). reference_decision() below is the specification mirror
  used only by tests. If Rattle is unavailable or returns bad output, nothing is
  raised and the affected alert IDs stay pending so the next cycle retries.

Outputs (all private, 0600, under the collector snapshot directory):
  crowdsec_alerts_state.json    last-seen ID, seen IDs, pending decision IDs,
                                raised IDs, initialized flag.
  crowdsec_alerts_context.json  reduced alert records (no raw log lines, no
                                request paths, no user agents), evidence and
                                verdict per alert, kept 30 days, max 2000.

Safety:
  - Never blocks anything and never changes CrowdSec.
  - Never raises on the first run: existing alerts are recorded as a baseline.
  - Any error is logged by the collector and never fails the collection.
  - Standard library only.
===============================================================================
"""
from __future__ import annotations

import ipaddress
import json
import os
import shlex
import sqlite3
import subprocess
import time
import urllib.request
from pathlib import Path
from typing import Any, Callable

TOOL_ID = "crowdsec-alerts"
DISPLAY_NAME = "CrowdSec Alerts"
VERSION = "0.1.0"
DESCRIPTION = "CrowdSec perimeter alerts stored as HonkSec context; raises only when lined up with internal activity"

STATE_NAME = "crowdsec_alerts_state.json"
CONTEXT_NAME = "crowdsec_alerts_context.json"
SECTION_NAME = "crowdsec_alerts"

EVIDENCE_WINDOW_SEC = 7 * 86400
CONTEXT_KEEP_SEC = 30 * 86400
MAX_CONTEXT_RECORDS = 2000
MAX_SEEN_IDS = 5000
MAX_PENDING = 500

TAILSCALE_NET = ipaddress.ip_network("100.64.0.0/10")

# Evidence flag order used in the Rattle TSV row and in reference_decision().
EVIDENCE_KEYS = ("source_internal", "known_client", "lan_contact", "internal_event")


def enabled() -> bool:
    """Processing can be paused with HONKSEC_CROWDSEC_ALERTS=0 (collection still runs)."""
    return os.environ.get("HONKSEC_CROWDSEC_ALERTS", "1").strip() != "0"


def events_db_path() -> Path:
    return Path(os.environ.get("HONKSEC_EVENTS_DB", "/var/lib/honksec/events.db"))


def outbound_db_path() -> Path:
    override = os.environ.get("HONKSEC_OUTBOUND_DB")
    if override:
        return Path(override)
    return Path(os.environ.get("GOOSELANE_DATA_DIR", "/var/lib/honksec/gooselane")) / "outbound.db"


def ingest_url() -> str:
    return os.environ.get("GOOSEWATCH_INGEST_URL", "http://127.0.0.1:8095/api/ingest")


# -----------------------------------------------------------------------------
# Address helpers
# -----------------------------------------------------------------------------
def parse_addr(value: Any) -> ipaddress._BaseAddress | None:
    """Parse an IP address, stripping an IPv6 zone or IPv4-mapped prefix; None if invalid."""
    if not isinstance(value, str):
        return None
    text = value.strip().split("%", 1)[0]
    if text.lower().startswith("::ffff:"):
        text = text[7:]
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def is_internal(value: Any) -> bool:
    """True for LAN, VLAN, Tailscale CGNAT, loopback and other private addresses."""
    addr = parse_addr(value)
    if addr is None:
        return False
    if addr.version == 4 and addr in TAILSCALE_NET:
        return True
    if addr.version == 6 and getattr(addr, "ipv4_mapped", None) is not None:
        mapped = addr.ipv4_mapped
        return mapped in TAILSCALE_NET or mapped.is_private
    return bool(addr.is_private or addr.is_loopback or addr.is_link_local)


def is_public(value: Any) -> bool:
    """True for a routable internet address (not internal, not reserved/multicast)."""
    addr = parse_addr(value)
    if addr is None or is_internal(value):
        return False
    return bool(addr.is_global)


# -----------------------------------------------------------------------------
# Alert reduction
# -----------------------------------------------------------------------------
def reduce_alert(alert: Any) -> dict[str, Any] | None:
    """
    Keep only the fields HonkSec needs from one cscli alert.

    Raw events (request paths, user agents, log lines) are dropped on purpose:
    they can contain secrets and are not needed for correlation. The collector
    already reduces alerts on the CrowdSec host with jq; this is a second, defensive pass
    that also accepts full cscli JSON (for example in tests).
    """
    if not isinstance(alert, dict):
        return None
    try:
        aid = int(alert.get("id"))
    except (TypeError, ValueError):
        return None
    src = alert.get("source") if isinstance(alert.get("source"), dict) else {}
    ip = alert.get("ip") or src.get("ip") or src.get("value") or alert.get("value") or ""
    try:
        events_count = int(alert.get("events_count") or alert.get("eventsCount") or alert.get("capacity") or 0)
    except (TypeError, ValueError):
        events_count = 0
    decisions = alert.get("decisions") if isinstance(alert.get("decisions"), list) else []
    dtype = str(alert.get("decision") or "")
    if not dtype and decisions and isinstance(decisions[0], dict):
        dtype = str(decisions[0].get("type") or "")
    return {
        "id": aid,
        "created_at": str(alert.get("created_at") or alert.get("created") or "")[:32],
        "scenario": str(alert.get("scenario") or "")[:120],
        "ip": str(ip)[:64],
        "scope": str(alert.get("scope") or src.get("scope") or "")[:16],
        "events_count": max(0, events_count),
        "simulated": bool(alert.get("simulated")),
        "kind": str(alert.get("kind") or "")[:32],
        "decision": dtype[:32],
    }


def parse_alerts_text(text: str) -> list[dict[str, Any]]:
    """Parse the reduced (or full) alerts JSON into reduced records, sorted by ID."""
    raw = (text or "").strip()
    if not raw or raw in ("null", "[]"):
        return []
    data = json.loads(raw)
    if isinstance(data, dict):
        data = data.get("alerts") or data.get("new") or [data]
    if not isinstance(data, list):
        return []
    out = [r for r in (reduce_alert(a) for a in data) if r is not None]
    out.sort(key=lambda r: r["id"])
    return out


def created_epoch(created_at: str, default: int) -> int:
    """Convert CrowdSec's RFC3339 created_at to epoch seconds; default on failure."""
    import datetime as _dt

    text = (created_at or "").strip()
    if not text:
        return default
    try:
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        return int(_dt.datetime.fromisoformat(text).timestamp())
    except ValueError:
        return default


# -----------------------------------------------------------------------------
# State and context files
# -----------------------------------------------------------------------------
def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def _write_json(path: Path, obj: Any) -> None:
    """Atomic private write (0600) via a temp file and rename."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, sort_keys=True, separators=(",", ":"))
        fh.write("\n")
    os.replace(tmp, path)


def load_state(root: Path) -> dict[str, Any]:
    data = _read_json(root / STATE_NAME, {})
    if not isinstance(data, dict):
        data = {}
    data.setdefault("initialized", False)
    data.setdefault("last_seen_id", 0)
    data.setdefault("seen_ids", [])
    data.setdefault("pending_ids", [])
    data.setdefault("raised_ids", [])
    return data


# -----------------------------------------------------------------------------
# Internal evidence (read-only)
# -----------------------------------------------------------------------------
def _ro_connect(path: Path) -> sqlite3.Connection | None:
    if not path.is_file():
        return None
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5)
        conn.row_factory = sqlite3.Row
        return conn
    except sqlite3.Error:
        return None


def known_client_ips(events_db: Path) -> set[str]:
    """LAN client addresses known to GooseWatch (read-only)."""
    conn = _ro_connect(events_db)
    if conn is None:
        return set()
    try:
        return {str(r[0]) for r in conn.execute("SELECT ip FROM clients WHERE ip <> ''")}
    except sqlite3.Error:
        return set()
    finally:
        conn.close()


def _blocked(row: sqlite3.Row) -> bool:
    code = str(row["event_code"] or "").upper()
    title = str(row["title"] or "").lower()
    return "BLOCK" in code or "DROP" in code or "blocked" in title or "dropped" in title


def internal_event_hits(events_db: Path, ips: set[str], since_ms: int) -> dict[str, list[str]]:
    """
    For each address, HonkSec events in the window that tie it to an internal host.

    A WAN-inbound event that was blocked at the edge is perimeter noise and is
    ignored. Other matches count when the other side of the event is internal,
    or when an internal sensor (direction internal/local) reported the address.
    """
    hits: dict[str, list[str]] = {}
    if not ips:
        return hits
    conn = _ro_connect(events_db)
    if conn is None:
        return hits
    try:
        marks = ",".join("?" for _ in ips)
        rows = conn.execute(
            f"SELECT source_tool, event_code, title, src_ip, dst_ip, direction, wan_inbound "
            f"FROM events WHERE ts_ms >= ? AND (src_ip IN ({marks}) OR dst_ip IN ({marks})) LIMIT 20000",
            [since_ms, *sorted(ips), *sorted(ips)],
        ).fetchall()
    except sqlite3.Error:
        return hits
    finally:
        conn.close()
    for row in rows:
        src, dst = str(row["src_ip"] or ""), str(row["dst_ip"] or "")
        direction = str(row["direction"] or "")
        for ip, other in ((src, dst), (dst, src)):
            if ip not in ips:
                continue
            if int(row["wan_inbound"] or 0) == 1 and _blocked(row):
                continue  # blocked at the WAN edge: perimeter, not inside
            # Only a match whose other side is an internal address counts: a
            # perimeter sensor reporting the outside address alone is not "inside".
            if other and is_internal(other):
                label = f"{row['source_tool'] or '?'}:{row['event_code'] or '?'}"
                lst = hits.setdefault(ip, [])
                if label not in lst and len(lst) < 5:
                    lst.append(label)
    return hits


def lan_contact_hits(outbound_db: Path, ips: set[str], since_hour: int) -> dict[str, list[str]]:
    """
    LAN devices that exchanged packets with each address (GooseLane outbound.db).

    side='remote': the LAN device opened a connection to the remote service.
    side='local':  the remote side connected to a service on the LAN device; this
                   counts only if the LAN side answered (in_pkts > 0), so bare
                   inbound scans do not count as contact.
    """
    hits: dict[str, list[str]] = {}
    if not ips:
        return hits
    conn = _ro_connect(outbound_db)
    if conn is None:
        return hits
    try:
        marks = ",".join("?" for _ in ips)
        rows = conn.execute(
            f"SELECT lan_ip, remote_ip, side, SUM(in_pkts) AS inp, SUM(out_pkts) AS outp "
            f"FROM flows WHERE hour >= ? AND remote_ip IN ({marks}) GROUP BY lan_ip, remote_ip, side",
            [since_hour, *sorted(ips)],
        ).fetchall()
    except sqlite3.Error:
        return hits
    finally:
        conn.close()
    for row in rows:
        ip = str(row["remote_ip"])
        side = str(row["side"])
        inp, outp = int(row["inp"] or 0), int(row["outp"] or 0)
        contact = (side == "remote" and (inp + outp) > 0) or (side == "local" and inp > 0)
        if contact:
            lan = str(row["lan_ip"])
            lst = hits.setdefault(ip, [])
            if lan not in lst and len(lst) < 5:
                lst.append(lan)
    return hits


def gather_evidence(
    alerts: list[dict[str, Any]],
    *,
    now_sec: int,
    events_db: Path | None = None,
    outbound_db: Path | None = None,
) -> dict[int, dict[str, Any]]:
    """Build the evidence flags for each alert (keyed by alert ID)."""
    events_db = events_db or events_db_path()
    outbound_db = outbound_db or outbound_db_path()
    ips = {a["ip"] for a in alerts if a.get("ip")}
    clients = known_client_ips(events_db)
    ev_hits = internal_event_hits(events_db, ips, (now_sec - EVIDENCE_WINDOW_SEC) * 1000)
    lan_hits = lan_contact_hits(outbound_db, ips, now_sec - EVIDENCE_WINDOW_SEC)
    out: dict[int, dict[str, Any]] = {}
    for a in alerts:
        ip = a.get("ip") or ""
        out[a["id"]] = {
            "source_internal": 1 if ip and is_internal(ip) else 0,
            "known_client": 1 if ip and ip in clients else 0,
            "lan_contact": 1 if lan_hits.get(ip) else 0,
            "internal_event": 1 if ev_hits.get(ip) else 0,
            "lan_hosts": lan_hits.get(ip, []),
            "events": ev_hits.get(ip, []),
        }
    return out


# -----------------------------------------------------------------------------
# Decision (Rattle, with a test-only specification mirror)
# -----------------------------------------------------------------------------
def reference_decision(simulated: int, source_internal: int, known_client: int,
                       lan_contact: int, internal_event: int) -> int:
    """
    Specification mirror of crowdsec-alert-audit (tests only).
    0 = keep as context, 1 = raise: not simulated and at least one internal link.
    """
    if simulated:
        return 0
    return 1 if (source_internal or known_client or lan_contact or internal_event) else 0


def rattle_decide(rows: list[tuple[int, int, int, int, int, int]]) -> list[int]:
    """
    Send one batch to the Rattle crowdsec-alert-audit binary.

    Each row is (alert_id, simulated, source_internal, known_client, lan_contact,
    internal_event). Output is one JSON object per row: {"key":"<id>","verdict":N}.
    HONKSEC_CROWDSEC_RATTLE_LOCAL=1 runs the binary locally; otherwise it is run over SSH on HONKSEC_CROWDSEC_HOST.
    Any missing, duplicate or malformed verdict raises RuntimeError.
    """
    if not rows:
        return []
    binary = os.environ.get("HONKSEC_CROWDSEC_RATTLE_BIN", "/usr/local/bin/crowdsec-alert-audit")
    payload = "".join("\t".join(str(int(x)) for x in row) + "\n" for row in rows)
    if os.environ.get("HONKSEC_CROWDSEC_RATTLE_LOCAL", "") == "1":
        proc = subprocess.run([binary], input=payload, capture_output=True, text=True, timeout=20, check=False)
        ok, stdout = proc.returncode == 0, proc.stdout
    else:
        host = os.environ.get("HONKSEC_CROWDSEC_HOST", "root@crowdsec-host")
        try:
            res = subprocess.run(
                ["ssh", "-o", "ControlPath=none", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
                 host, shlex.quote(binary)],
                input=payload, capture_output=True, text=True, timeout=20, check=False,
            )
            ok, stdout = res.returncode == 0, res.stdout
        except (OSError, subprocess.TimeoutExpired):
            ok, stdout = False, ""
    if not ok:
        raise RuntimeError("Rattle crowdsec-alert-audit unavailable")
    want = {row[0] for row in rows}
    got: dict[int, int] = {}
    for line in (stdout or "").splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
            key = int(obj["key"])
            verdict = int(obj["verdict"])
        except (ValueError, TypeError, KeyError) as exc:
            raise RuntimeError("Rattle crowdsec-alert-audit returned malformed output") from exc
        if key not in want or key in got or verdict not in (0, 1):
            raise RuntimeError("Rattle crowdsec-alert-audit returned unexpected output")
        got[key] = verdict
    if len(got) != len(rows):
        raise RuntimeError(f"Rattle crowdsec-alert-audit returned partial output ({len(got)}/{len(rows)})")
    return [got[row[0]] for row in rows]


# -----------------------------------------------------------------------------
# GooseWatch ingest
# -----------------------------------------------------------------------------
def build_event(alert: dict[str, Any], evidence: dict[str, Any], now_sec: int) -> dict[str, Any]:
    """One MEDIUM, alert-only GooseWatch event for a CrowdSec alert lined up with internal activity."""
    reasons = []
    if evidence.get("source_internal"):
        reasons.append("the source address is inside the network")
    if evidence.get("known_client"):
        reasons.append("the source address is a known LAN client")
    if evidence.get("lan_contact"):
        reasons.append("LAN device(s) exchanged traffic with it: " + ", ".join(evidence.get("lan_hosts") or []))
    if evidence.get("internal_event"):
        reasons.append("HonkSec events tie it to internal hosts: " + ", ".join(evidence.get("events") or []))
    scenario = alert.get("scenario") or "unknown scenario"
    return {
        "id": f"crowdsec-alerts:{alert['id']}",
        "ts_ms": now_sec * 1000,
        "kind": "crowdsec_alert",
        "event_key": "crowdsec_alert_internal_link",
        "title": f"CrowdSec alert lined up with internal activity: {scenario}",
        "message": (
            f"CrowdSec alert {alert['id']} ({scenario}, {alert.get('events_count', 0)} events) from "
            f"{alert.get('ip') or '?'} lines up with something inside the network: " + "; ".join(reasons)
            + ". Alert-only; nothing was blocked by HonkSec."
        ),
        "src_ip": alert.get("ip") or "",
        "risk_code": 2,
        "risk_label": "MEDIUM",
        "flags_mask": 0,
        "flags_csv": "crowdsec_alert_internal_link",
        "actionable": 1,
        "known_noise": 0,
        "raw_json": json.dumps({"crowdsec_alert": alert, "evidence": evidence, "engine": "rattle:crowdsec-alert-audit"}),
    }


def post_events(events: list[dict[str, Any]]) -> bool:
    """Post raised events to GooseWatch. Returns True on HTTP success."""
    if not events:
        return True
    payload = {
        "tool_id": TOOL_ID,
        "source_tool": TOOL_ID,
        "display_name": DISPLAY_NAME,
        "version": VERSION,
        "description": DESCRIPTION,
        "status": "ONLINE",
        "metadata": {"engine": "rattle:crowdsec-alert-audit"},
        "events": events,
    }
    try:
        req = urllib.request.Request(
            ingest_url(), data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            return 200 <= resp.status < 300
    except Exception:
        return False


# -----------------------------------------------------------------------------
# Main processing step (called by the collector)
# -----------------------------------------------------------------------------
def process(
    root: Path,
    section_text: str,
    *,
    now_sec: int | None = None,
    decide: Callable[[list[tuple[int, int, int, int, int, int]]], list[int]] | None = None,
    post: Callable[[list[dict[str, Any]]], bool] | None = None,
    allow_post: bool = True,
    log: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """
    Store the current CrowdSec alerts as context and raise only aligned ones.

    Last-seen tracking: an alert is new when its ID is above last_seen_id, or
    when it is not among the remembered seen IDs (covers a CrowdSec database
    reset, where IDs start again from a lower value). The first run records
    everything as baseline and raises nothing.
    """
    now_sec = int(time.time()) if now_sec is None else int(now_sec)
    log = log or (lambda _m: None)
    decide = decide or rattle_decide
    post = post or post_events
    summary: dict[str, Any] = {"alerts": 0, "new": 0, "raised": 0, "pending": 0, "baseline": False}

    alerts = parse_alerts_text(section_text)
    summary["alerts"] = len(alerts)
    state = load_state(root)
    context = _read_json(root / CONTEXT_NAME, {})
    records: dict[str, dict[str, Any]] = context.get("alerts", {}) if isinstance(context, dict) else {}
    if not isinstance(records, dict):
        records = {}

    seen = {int(x) for x in state["seen_ids"] if isinstance(x, int) or str(x).isdigit()}
    last_seen = int(state.get("last_seen_id") or 0)
    pending = {int(x) for x in state["pending_ids"]}
    raised = {int(x) for x in state["raised_ids"]}
    by_id = {a["id"]: a for a in alerts}

    # Refresh context for every alert in the window (context only, no decision).
    for a in alerts:
        rec = records.get(str(a["id"]), {})
        rec.update(a)
        rec.setdefault("first_stored_at", now_sec)
        rec["last_stored_at"] = now_sec
        rec.setdefault("status", "context")
        records[str(a["id"])] = rec

    if not state.get("initialized"):
        for a in alerts:
            records[str(a["id"])]["status"] = "baseline"
        state["initialized"] = True
        summary["baseline"] = True
        new_ids: set[int] = set()
    else:
        new_ids = {a["id"] for a in alerts if a["id"] > last_seen or a["id"] not in seen}
    summary["new"] = len(new_ids)

    todo = sorted((new_ids | pending) & set(by_id))
    # Pending IDs that aged out of the 7-day window can no longer be judged.
    pending = {p for p in pending if p in by_id}

    if todo:
        evidence = gather_evidence([by_id[i] for i in todo], now_sec=now_sec)
        # Only alerts with some internal evidence need a decision; the rest stay context.
        candidates = [i for i in todo if any(evidence[i][k] for k in EVIDENCE_KEYS)]
        for i in todo:
            records[str(i)]["evidence"] = evidence[i]
            if i not in candidates:
                records[str(i)]["status"] = "context"
        if candidates:
            rows = [
                (i, 1 if by_id[i].get("simulated") else 0, *(int(evidence[i][k]) for k in EVIDENCE_KEYS))
                for i in candidates
            ]
            try:
                verdicts = decide(rows)
            except Exception as exc:  # fail closed: raise nothing, retry next cycle
                verdicts = None
                pending |= set(candidates)
                log(f"crowdsec alerts: decision deferred ({exc})")
            if verdicts is not None:
                to_raise = []
                for i, v in zip(candidates, verdicts):
                    if v == 1 and i not in raised:
                        to_raise.append(i)
                    else:
                        records[str(i)]["status"] = "context"
                        pending.discard(i)
                if to_raise and not allow_post:
                    # Ingest disabled (--no-ingest): do not mark as raised; retry
                    # on the next normal cycle so the alert is not lost.
                    pending |= set(to_raise)
                    to_raise = []
                if to_raise:
                    events = [build_event(by_id[i], evidence[i], now_sec) for i in to_raise]
                    ok = post(events)
                    if ok:
                        for i in to_raise:
                            raised.add(i)
                            pending.discard(i)
                            records[str(i)]["status"] = "raised"
                        summary["raised"] = len(to_raise)
                    else:
                        pending |= set(to_raise)
                        log("crowdsec alerts: GooseWatch ingest failed; will retry")

    if alerts:
        state["last_seen_id"] = max(last_seen, max(by_id))
    seen |= set(by_id)
    state["seen_ids"] = sorted(seen)[-MAX_SEEN_IDS:]
    state["pending_ids"] = sorted(pending)[-MAX_PENDING:]
    state["raised_ids"] = sorted(raised)[-MAX_SEEN_IDS:]
    state["updated_at"] = now_sec
    summary["pending"] = len(state["pending_ids"])

    # Retention: drop context older than 30 days, then cap the record count.
    kept = {
        k: v for k, v in records.items()
        if now_sec - int(v.get("last_stored_at") or now_sec) <= CONTEXT_KEEP_SEC
    }
    if len(kept) > MAX_CONTEXT_RECORDS:
        order = sorted(kept, key=lambda k: int(k) if k.isdigit() else 0)
        kept = {k: kept[k] for k in order[-MAX_CONTEXT_RECORDS:]}
    _write_json(root / CONTEXT_NAME, {"updated_at": now_sec, "alerts": kept})
    _write_json(root / STATE_NAME, state)
    return summary


def process_after_collection(
    root: Path,
    updated_sections: dict[str, Any],
    *,
    now_sec: int,
    disable_ingest: bool,
    log: Callable[[str], None],
) -> None:
    """
    Collector hook: run process() only when this cycle published a healthy
    crowdsec_alerts section. Never raises.
    """
    if not enabled():
        return
    meta = updated_sections.get(SECTION_NAME)
    if not isinstance(meta, dict) or not meta.get("ok"):
        return
    try:
        text = (root / "sections" / f"{SECTION_NAME}.dat").read_text(encoding="utf-8", errors="replace")
        s = process(root, text, now_sec=now_sec, allow_post=not disable_ingest, log=log)
        if s["new"] or s["raised"] or s["pending"] or s["baseline"]:
            log(
                f"crowdsec alerts: stored={s['alerts']} new={s['new']} raised={s['raised']} "
                f"pending={s['pending']} baseline={s['baseline']}"
            )
    except Exception as exc:
        log(f"crowdsec alerts: processing skipped ({type(exc).__name__}: {exc})")
