#!/usr/bin/env python3
"""
================================================================================
File: goosewatch/web/goosewatch_context.py
Project: GooseWatch (part of HonkSec)
Purpose:
  Puts one event in context for the dashboard, from data that is already stored:

  - event_context():     events of every tool around it, how often this kind of
                         event happens, what is known about its source and target,
                         and the GooseChain incidents and burst it belongs to.
  - activity():          event counts per day for a whole page of rows, for the
                         Trend column.
  - link_brief_chains(): which stored event each GooseChain row of an archived
                         PelicanBrief stands for.

How it works:
  - Read-only. The number of queries never depends on the number of rows.
  - goosewatch-web.py passes in its own grouping rules (Rules), so that a source
    or a burst means the same here as in the event list.
  - honksec_common/entity_lookup.py is optional. Whatever cannot be looked up is
    None, which the page shows as "unknown", never as safe.
  - Each part of event_context() can fail alone. It is then None, and the others
    still arrive.

Install next to goosewatch-web.py. Without this file the dashboard still works,
without the parts above. Standard library only. No network access, no file writes.
================================================================================
"""

from __future__ import annotations

import ipaddress
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, NamedTuple, Optional

HERE = Path(__file__).resolve().parent
# honksec_common sits in the repository's root, or next to this file when copied elsewhere.
for _folder in (HERE, HERE.parent.parent):
    if (_folder / "honksec_common").is_dir() and str(_folder) not in sys.path:
        sys.path.append(str(_folder))
try:
    from honksec_common.entity_lookup import EntityLookup
except ImportError:
    EntityLookup = None  # type: ignore[assignment,misc]

DAY_MS = 86400 * 1000
RELATED_WINDOW_MS = DAY_MS   # related events are searched this far before and after
RELATED_LIMIT = 20           # related events listed at most, before and after together
TREND_DAYS = 7
CHAIN_IDS_STORED = 10        # GooseChain keeps at most this many source event ids per incident
CHAIN_SCAN_MAX = 500         # newest GooseChain incidents searched for an event's id
BURST_SCAN_MAX = 5000        # events read in each direction to find where a burst ends

# GooseSentinel and GooseSupply put the container's name in src_name for these events, and
# the Docker host's address in src_ip. CobraChicken uses src_device = "container:<name>".
CONTAINER_NAME_CODES = (
    "GOOSESENTINEL_NEW_PRIVILEGED_CONTAINER",
    "GOOSESENTINEL_CONTAINER_PRIV_DRIFT",
    "supply_container_added",
    "supply_image_drift",
    "trivy_actionable_finding",
)

# GooseDown has one status row per VPN group. src_device is the VPN container's plain name, and
# "containers" in raw_json lists it with every container that must use the VPN. A recovery is a
# row of its own, whose src_device is the group's name and not a container.
GOOSEDOWN = "goosedown"
GOOSEDOWN_RECOVERED = "goosedown_recovered"
VPN_GROUP_MAX = 100  # containers read from one group

# Wording for the tiers of greenbone_exposure.py.
EXPOSURE_TEXT = {
    "EXPOSED-CRITICAL": "exposed, with critical flaws",
    "EXPOSED-HIGH": "exposed, with serious flaws",
    "INTERNAL-HIGH": "no outside exposure found, serious flaws",
    "INTERNAL-LOW": "no outside exposure found, minor flaws",
    "NONE": "no exposure signals recorded",
}

Row = Mapping[str, Any]
Key = tuple[str, str]


class Rules(NamedTuple):
    """What goosewatch-web.py decides, so that it is decided in one place."""

    source_key: Callable[[Any], Key]        # event_source_key()
    group_key: Callable[[Any], Key]         # incident_group()
    group_sql: Mapping[str, str]            # INCIDENT_GROUP_SQL, for "events e"
    gap_ms: int                             # INCIDENT_GAP_MS
    in_place_tools: frozenset[str]          # tools that rewrite one row, so it has no history
    history_codes: frozenset[str]           # event codes of those tools that do add a row each time
    format_ts: Callable[[int], str]         # format_ts_local()
    explain: Any                            # the goosewatch_explain module, or None
    greenbone: Callable[[], dict[str, Any]]  # read_greenbone_snapshot()
    host_exposure: Callable[[str, dict[str, Any]], Optional[dict[str, Any]]]


# -----------------------------------------------------------------------------
# Related events
# -----------------------------------------------------------------------------
def container_name(ev: Row) -> str:
    """Return the container that an event is about, or ""."""
    device = str(ev["src_device"] or "")
    if device.startswith("container:"):
        return device[len("container:"):]
    if ev["source_tool"] == GOOSEDOWN:
        return "" if ev["event_code"] == GOOSEDOWN_RECOVERED else device
    return str(ev["src_name"] or "") if ev["event_code"] in CONTAINER_NAME_CODES else ""


def _vpn_group(ev: Row) -> tuple[str, list[str]]:
    """Return a GooseDown event's status row id and the containers it names; ("", []) for others."""
    if ev["source_tool"] != GOOSEDOWN:
        return "", []
    status_id = str(ev["event_id"])
    if ev["event_code"] == GOOSEDOWN_RECOVERED:
        return status_id.rpartition(":recovered:")[0], []
    names = _details(ev["raw_json"]).get("containers")
    names = [n for n in names if isinstance(n, str) and n] if isinstance(names, list) else []
    return status_id, list(dict.fromkeys([container_name(ev), *names]))[:VPN_GROUP_MAX]


def _container_sql(names: list[str]) -> tuple[str, list[Any]]:
    """SQL for the events of every tool that are about one of these containers."""
    marks = ",".join("?" * len(CONTAINER_NAME_CODES))
    listed = "IN (SELECT value FROM json_each(?))"
    return (f"(e.src_device {listed} OR (e.src_name {listed} AND e.event_code IN ({marks})) "
            f"OR (e.source_tool = ? AND e.event_code <> ? AND e.src_device {listed}))",
            [json.dumps([f"container:{n}" for n in names]), json.dumps(names), *CONTAINER_NAME_CODES,
             GOOSEDOWN, GOOSEDOWN_RECOVERED, json.dumps(names)])


def _vpn_matcher(ev: Row, name: str) -> tuple[str, list[Any]]:
    """SQL for the events of this event's VPN group, or of the group that has this container."""
    status_id, members = _vpn_group(ev)
    if not status_id:
        # CASE keeps SQLite from reading the JSON of other tools, or JSON that is malformed.
        return ("CASE WHEN e.source_tool = ? AND e.event_code <> ? AND json_valid(e.raw_json) THEN EXISTS "
                "(SELECT 1 FROM json_each(e.raw_json, '$.containers') WHERE value = ?) ELSE 0 END",
                [GOOSEDOWN, GOOSEDOWN_RECOVERED, name])
    prefix = f"{status_id}:recovered:"
    sql = "(e.source_tool = ? AND (e.event_id = ? OR substr(e.event_id, 1, ?) = ?))"
    params: list[Any] = [GOOSEDOWN, status_id, len(prefix), prefix]
    others = [n for n in members if n != name]
    if others:
        other_sql, other_params = _container_sql(others)
        sql, params = f"({sql} OR {other_sql})", params + other_params
    return sql, params


def _useful_target(ip: str) -> bool:
    """False for no address and for addresses that stand for everybody, such as broadcast."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return bool(ip)
    return not (address.is_multicast or address.is_unspecified or ip == "255.255.255.255")


def _matchers(ev: Row, rules: Rules) -> list[tuple[str, str, list[Any]]]:
    """
    Return (reason, SQL, parameters) for each way in which another event can be related.
    A field that this event lacks gives no matcher, so two events never match on an empty one.
    """
    out: list[tuple[str, str, list[Any]]] = []
    column, value = rules.source_key(ev)
    if value:
        sql, params = rules.group_sql[column], [value]
        if column == "src_mac" and ev["src_ip"]:
            # Plugins often know a LAN device only by its address.
            sql = f"(({sql}) OR (e.src_ip = ? AND e.src_mac = '' AND e.wan_inbound = 0))"
            params.append(ev["src_ip"])
        elif column == "src_ip":
            sql = "e.src_ip = ?"
        out.append(("source", sql, params))
    if _useful_target(str(ev["dst_ip"] or "")):
        out.append(("target", "e.dst_ip = ?", [ev["dst_ip"]]))
    name = container_name(ev)
    if name:
        out.append(("container", *_container_sql([name])))
    if name or ev["source_tool"] == GOOSEDOWN:
        out.append(("vpn_group", *_vpn_matcher(ev, name)))
    elif ev["src_device"]:
        out.append(("device", "e.src_device = ?", [ev["src_device"]]))
    return out


def related_events(conn: sqlite3.Connection, ev: Row, rules: Rules) -> dict[str, Any]:
    """
    List the events nearest in time that share this event's source, target or container.

    Oldest first, without the event itself. Both sides share RELATED_LIMIT, so a quiet side
    leaves room for the other. more_before and more_after count what was left out.
    """
    reply: dict[str, Any] = {"events": [], "more_before": 0, "more_after": 0,
                             "window_hours": RELATED_WINDOW_MS // 3600000}
    matchers = _matchers(ev, rules)
    if not matchers:
        return reply
    ts, event_id = int(ev["ts_ms"]), ev["event_id"]
    # One row per event whatever the number of reasons, so nothing is listed twice.
    reasons = ", ".join(f"({sql}) AS why_{name}" for name, sql, _ in matchers)
    params = [p for _, _, values in matchers for p in values]
    where = " OR ".join(f"({sql})" for _, sql, _ in matchers)
    # Events of the same millisecond are ordered by id, so each is on exactly one side.
    sides = {
        "before": ("e.ts_ms >= ? AND (e.ts_ms < ? OR (e.ts_ms = ? AND e.event_id < ?))", "DESC",
                   [ts - RELATED_WINDOW_MS, ts, ts, event_id]),
        "after": ("e.ts_ms <= ? AND (e.ts_ms > ? OR (e.ts_ms = ? AND e.event_id > ?))", "ASC",
                  [ts + RELATED_WINDOW_MS, ts, ts, event_id]),
    }
    found: dict[str, list[dict[str, Any]]] = {}
    total: dict[str, int] = {}
    for side, (bounds, order, limits) in sides.items():
        found[side] = [dict(row) for row in conn.execute(
            f"""
            SELECT e.event_id, e.ts_ms, e.source_tool, e.title, e.message, e.event_code, e.risk_label,
                   e.known_noise, {reasons}
            FROM events e WHERE {bounds} AND ({where})
            ORDER BY e.ts_ms {order}, e.event_id {order} LIMIT ?
            """,
            params + limits + params + [RELATED_LIMIT],
        )]
        total[side] = len(found[side])
        if total[side] == RELATED_LIMIT:
            total[side] = conn.execute(
                f"SELECT COUNT(*) FROM events e WHERE {bounds} AND ({where})", limits + params).fetchone()[0]
    half = RELATED_LIMIT // 2
    before = min(len(found["before"]), max(half, RELATED_LIMIT - len(found["after"])))
    after = min(len(found["after"]), RELATED_LIMIT - before)
    for row in found["before"][:before][::-1] + found["after"][:after]:
        reply["events"].append({
            "event_id": row["event_id"],
            "ts_ms": row["ts_ms"],
            "ts_local": rules.format_ts(int(row["ts_ms"])),
            "source_tool": row["source_tool"],
            "title": row["title"] or row["message"] or row["event_code"] or "Untitled event",
            "risk_label": row["risk_label"],
            "known_noise": row["known_noise"],
            "why": [name for name, _, _ in matchers if row[f"why_{name}"]],
        })
    reply["more_before"], reply["more_after"] = total["before"] - before, total["after"] - after
    return reply


# -----------------------------------------------------------------------------
# Repeats and trends
# -----------------------------------------------------------------------------
def _new_tally() -> dict[str, Any]:
    return {"days": [0] * TREND_DAYS, "older": 0, "first_ms": 0, "last_ms": 0, "in_place": False}


def _count_events(conn: sqlite3.Connection, tallies: dict[Any, dict[str, Any]], rules: Rules, now_ms: int,
                  when: str = "", *cutoff: int) -> None:
    """Add the stored events of these (type, group) items to their tallies, with one query."""
    wanted: dict[str, set[str]] = {}
    for _, (column, value) in tallies:
        wanted.setdefault(column, set()).add(value)
    if not wanted:
        return
    where = " OR ".join(f"e.{column} IN (SELECT value FROM json_each(?))" for column in wanted)
    for row in conn.execute(
        f"""
        SELECT e.source_tool, e.kind, COALESCE(e.event_code, '') AS event_code, e.src_mac, e.src_ip,
               e.src_device, e.wan_inbound, MIN(?, MAX(0, ? - e.ts_ms) / ?) AS age_days,
               COUNT(*) AS hits, MIN(e.ts_ms) AS first_ms, MAX(e.ts_ms) AS last_ms
        FROM events e WHERE ({where}) {when}
        GROUP BY 1, 2, 3, 4, 5, 6, 7, 8
        """,
        [TREND_DAYS, now_ms, DAY_MS] + [json.dumps(sorted(values)) for values in wanted.values()] + list(cutoff),
    ):
        group = rules.group_key(row)
        for kind in ((row["source_tool"], row["kind"], row["event_code"]), None):
            tally = tallies.get((kind, group))
            if tally is None:
                continue
            if row["age_days"] >= TREND_DAYS:
                tally["older"] += row["hits"]
            else:
                tally["days"][TREND_DAYS - 1 - row["age_days"]] += row["hits"]
            tally["first_ms"] = min(tally["first_ms"] or row["first_ms"], row["first_ms"])
            tally["last_ms"] = max(tally["last_ms"], row["last_ms"])


def activity(conn: sqlite3.Connection, items: Iterable[tuple[Optional[tuple[str, str, str]], Key]],
             rules: Rules, now_ms: int, recent_only: bool = False) -> list[Optional[dict[str, Any]]]:
    """
    Count stored events for many rows with one or two queries and one scorer call.

    An item is (type, group). `type` is (source_tool, kind, event_code), or None for every
    event of the source, and `group` is what incident_group() returns. An answer has days
    (TREND_DAYS counts, oldest first; the last is the last 24 hours), older, total,
    first_ms, last_ms and trend. It is None for an event without a source, because such
    events have nothing in common. A tool that rewrites its rows in place has trend "".

    recent_only is for a page of rows. It reads the last TREND_DAYS days, and older events
    only for items that would otherwise look new, so older, total and first_ms are then
    not complete. days and trend are the same either way.
    """
    items = list(items)
    tallies = {item: _new_tally() for item in items if item[1][0] != "source_tool"}
    if recent_only:
        cutoff = now_ms - TREND_DAYS * DAY_MS
        _count_events(conn, tallies, rules, now_ms, "AND e.ts_ms > ?", cutoff)
        maybe_new = {item: tally for item, tally in tallies.items() if not any(tally["days"][:-1])}
        _count_events(conn, maybe_new, rules, now_ms, "AND e.ts_ms <= ?", cutoff)
    else:
        _count_events(conn, tallies, rules, now_ms)
    for (kind, _), tally in tallies.items():
        tally["total"] = sum(tally["days"]) + tally["older"]
        tally["in_place"] = (bool(kind) and kind[0] in rules.in_place_tools
                             and kind[2] not in rules.history_codes)
        tally["trend"] = ""
    moving = [tally for tally in tallies.values() if not tally["in_place"]]
    if rules.explain is not None and moving:
        batch = rules.explain.trend_counts([
            {"recent": t["days"][-1], "previous": t["days"][-2], "older": t["older"] + sum(t["days"][:-2])}
            for t in moving
        ])
        for tally, result in zip(moving, batch.results):
            tally["trend"] = result["trend"] if result else ""
    return [tallies.get(item) for item in items]


def event_item(ev: Row, rules: Rules) -> tuple[tuple[str, str, str], Key]:
    """The activity() item for events of the same type, from the same tool and source."""
    return (ev["source_tool"], ev["kind"], ev["event_code"] or ""), rules.group_key(ev)


def type_summary(conn: sqlite3.Connection, ev: Row, rules: Rules, now_ms: int) -> Optional[dict[str, Any]]:
    """Say how often this type of event comes from this tool and source; None without a source."""
    tally = activity(conn, [event_item(ev, rules)], rules, now_ms)[0]
    if tally is None:
        return None
    return {
        "is_first": tally["first_ms"] == int(ev["ts_ms"]),
        "first_ms": tally["first_ms"],
        "last_ms": tally["last_ms"],
        "hits_24h": tally["days"][-1],
        "hits_previous_24h": tally["days"][-2],
        "hits_total": tally["total"],
        "days": tally["days"],
        "trend": tally["trend"],
        "in_place": tally["in_place"],
    }


# -----------------------------------------------------------------------------
# GooseChain incidents and bursts
# -----------------------------------------------------------------------------
def _details(raw_json: Any) -> dict[str, Any]:
    """Read an event's raw_json; malformed details count as empty."""
    try:
        details = json.loads(raw_json or "{}")
    except (ValueError, TypeError):
        return {}
    return details if isinstance(details, dict) else {}


def _source_ids(details: dict[str, Any]) -> list[str]:
    """The event ids that a GooseChain incident lists."""
    ids = details.get("source_event_ids")
    return [str(i) for i in ids if isinstance(i, (str, int))] if isinstance(ids, list) else []


def _short(row: Row, rules: Rules) -> dict[str, Any]:
    """The fields that the page needs to link to an event."""
    return {"event_id": row["event_id"], "ts_ms": row["ts_ms"], "ts_local": rules.format_ts(int(row["ts_ms"])),
            "source_tool": row["source_tool"], "title": row["title"] or "Untitled event",
            "risk_label": row["risk_label"]}


SHORT_COLUMNS = "event_id, ts_ms, source_tool, title, risk_label"


def chain_links(conn: sqlite3.Connection, ev: Row, rules: Rules) -> dict[str, Any]:
    """
    Link an event to GooseChain, in either direction.

    For a GooseChain incident: the stored events it lists, how many of those are gone, and
    whether the list may be incomplete. For any other event: the incidents that list it.
    """
    if ev["source_tool"] == "goosechain":
        details = _details(ev["raw_json"])
        ids = list(dict.fromkeys(_source_ids(details)))[:100]
        rows = conn.execute(
            f"SELECT {SHORT_COLUMNS} FROM events WHERE event_id IN (SELECT value FROM json_each(?)) "
            "ORDER BY ts_ms, event_id", (json.dumps(ids),)).fetchall()
        try:
            counted = int(details.get("event_count_24h") or 0)
        except (ValueError, TypeError):
            counted = 0
        return {
            "role": "incident",
            "events": [_short(row, rules) for row in rows],
            "missing": len(ids) - len(rows),
            "event_count": counted,
            "maybe_incomplete": not ids or len(ids) >= CHAIN_IDS_STORED or counted > len(ids),
        }
    incidents = []
    scanned = 0
    for row in conn.execute(
        f"SELECT {SHORT_COLUMNS}, raw_json FROM events WHERE source_tool = 'goosechain' "
        "ORDER BY ts_ms DESC LIMIT ?", (CHAIN_SCAN_MAX,)):
        scanned += 1
        if ev["event_id"] in _source_ids(_details(row["raw_json"])):
            incidents.append(_short(row, rules))
    # An incident with a full list may cover this event without naming it.
    return {"role": "event", "events": incidents[:10], "scanned": scanned}


def find_burst(conn: sqlite3.Connection, ev: Row, rules: Rules) -> Optional[dict[str, Any]]:
    """
    Find the burst of the Incidents view that holds this event: its source's events with no
    gap over gap_ms. Like that view, it leaves out suppressed events, unless this is one.
    None for an event without a source: such events only share a tool.
    """
    column, value = rules.group_key(ev)
    if column == "source_tool":
        return None
    where = rules.group_sql[column] + ("" if ev["known_noise"] else " AND e.known_noise = 0")
    ts = int(ev["ts_ms"])
    hits, edges, capped = 0, {}, False
    for name, op, order in (("first_ms", "<=", "DESC"), ("last_ms", ">", "ASC")):
        edge, read = ts, 0
        for (other,) in conn.execute(
            f"SELECT e.ts_ms FROM events e WHERE {where} AND e.ts_ms {op} ? ORDER BY e.ts_ms {order} LIMIT ?",
            (value, ts, BURST_SCAN_MAX)):
            if abs(other - edge) > rules.gap_ms:
                break
            edge, read = other, read + 1
        edges[name] = edge
        hits += read
        capped = capped or read >= BURST_SCAN_MAX
    return {"group": f"{column}={value}", **edges, "hits": hits, "capped": capped,
            "suppressed": bool(ev["known_noise"])}


def link_brief_chains(conn: sqlite3.Connection, report: Any) -> None:
    """
    Add `link` to each GooseChain row of an archived brief: {"state", "event_id"}.

    Briefs do not store event ids, so rows are matched by title and entity. "exact" has the
    same time too. "updated" is the same incident with a newer time, because GooseChain
    rewrites its row while an incident goes on. "gone" means that nothing stored matches.
    """
    chains = report.get("kill_chain_incidents") if isinstance(report, dict) else None
    chains = [c for c in chains if isinstance(c, dict)][:200] if isinstance(chains, list) else []
    if not chains:
        return
    stored: dict[tuple[str, str], list[tuple[int, str]]] = {}
    titles = sorted({str(c.get("title") or "") for c in chains} - {""})
    for row in conn.execute(
        "SELECT event_id, ts_ms, title, COALESCE(NULLIF(src_name, ''), src_ip) AS entity FROM events "
        "WHERE source_tool = 'goosechain' AND title IN (SELECT value FROM json_each(?)) ORDER BY ts_ms",
        (json.dumps(titles),)):
        stored.setdefault((row["title"], row["entity"]), []).append((row["ts_ms"], row["event_id"]))
    for chain in chains:
        found = stored.get((str(chain.get("title") or ""), str(chain.get("entity") or "")), [])
        exact = [event_id for ts, event_id in found if ts == chain.get("ts_ms")]
        chain["link"] = {"state": "exact" if exact else "updated" if found else "gone",
                         "event_id": (exact or [event_id for _, event_id in found] or [""])[-1]}


# -----------------------------------------------------------------------------
# What is already known about the source and the target
# -----------------------------------------------------------------------------
_lookups: dict[str, Any] = {}


def _lookup(db_path: str) -> Any:
    """The shared EntityLookup, which remembers its answers for 5 minutes, or None."""
    if EntityLookup is None:
        return None
    if db_path not in _lookups:
        _lookups.clear()
        _lookups[db_path] = EntityLookup(events_db=db_path)
    return _lookups[db_path]


def _fact(value: str = "", recorded: Any = None, tone: str = "") -> dict[str, Any]:
    """One cell. An empty value is unknown. `recorded` is epoch milliseconds, or a date as text."""
    return {"value": value or None, "recorded": recorded or None if value else None, "tone": tone}


def _counts(found: Mapping[str, Any]) -> str:
    """Write vulnerability counts as "1 critical, 0 high, ..."; levels without a number are left out."""
    parts = []
    for level in ("critical", "high", "medium", "low"):
        number = found.get(level, found.get(f"{level}_count"))
        if isinstance(number, (int, float)):
            parts.append(f"{int(number)} {level}")
    return ", ".join(parts)


def _safely(read: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Return a cached lookup's answer, or None if it fails for any reason."""
    try:
        return read(*args, **kwargs)
    except Exception as exc:  # another tool's files: one unreadable file must not hide the rest
        print(f"[goosewatch] a cached lookup failed: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        return None


def _describe_device(device: Mapping[str, Any]) -> str:
    """One line about a LAN device."""
    parts = [device.get("name"), device.get("vendor")]
    if device.get("vlan_id"):
        parts.append(f"VLAN {device['vlan_id']}")
    if device.get("role") not in (None, "", "unknown"):
        parts.append(f"role {device['role']}")
    if device.get("criticality"):
        parts.append(f"{device['criticality']} criticality")
    if device.get("is_new_mac"):
        parts.append("first seen less than 24 hours ago")
    return ", ".join(str(p) for p in parts if p) or "listed without a name"


def _describe_dossier(dossier: Mapping[str, Any]) -> str:
    """One line about an internet address, from GooseIntel's stored lookups."""
    parts = [dossier.get("org"), dossier.get("asn"), dossier.get("country")]
    if dossier.get("risk_score") is not None:
        parts.append(f"risk {dossier['risk_score']}/100")
    parts += [text for name, text in (("is_tor", "Tor exit"), ("is_scanner", "known scanner"),
                                      ("crowdsec_banned", "banned by CrowdSec")) if dossier.get(name)]
    if dossier.get("blocklists"):
        parts.append("on " + ", ".join(map(str, dossier["blocklists"][:4])))
    noise = dossier.get("greynoise")
    if noise and noise.get("classification"):
        parts.append(f"GreyNoise: {noise['classification']}")
    return ", ".join(str(p) for p in parts if p) or "stored, without details"


def _known_side(conn: sqlite3.Connection, lookup: Any, rules: Rules, ip: str, mac: str, container: str,
                outside: bool) -> Optional[dict[str, Any]]:
    """The four facts about one side of an event, or None if it names nothing."""
    if not (ip or mac or container):
        return None
    identity = exposure = vulnerabilities = intelligence = _fact()
    if container:
        identity = _fact(f"container {container}")
        found = _safely(lookup.get_container, container) if lookup else None
        if found:
            state = "running" if found["running"] else "not running"
            identity = _fact(", ".join(p for p in (f"container {container}", found["image"], state) if p))
            if found["exposed_to_wan"] is not None:
                exposure = _fact("reachable from the internet: " + "; ".join(found["exposure_reasons"])
                                 if found["exposed_to_wan"] else "no public route seen by GooseEdge",
                                 tone="warn" if found["exposed_to_wan"] else "")
            cves = found["cves"]
            if cves:
                vulnerabilities = _fact(
                    _counts(cves) + (" (scanned before the image changed)" if cves["image_changed"] else ""),
                    cves["scanned_at"] * 1000, "warn" if cves["critical"] or cves["high"] else "")
    else:
        if not outside:
            device = _safely(lookup.get_device, mac=mac, ip=ip) if lookup else None
            if device:
                seen = _safely(conn.execute, "SELECT MAX(last_seen) FROM clients WHERE LOWER(mac) = ?",
                               (device["mac"],))
                identity = _fact(_describe_device(device), (seen.fetchone()[0] or 0) * 1000 if seen else None,
                                 "warn" if device.get("is_new_mac") else "")
        snapshot = _safely(rules.greenbone) or {}
        hosts = snapshot.get("hosts")
        host = hosts.get(ip) if ip and isinstance(hosts, dict) else None
        if isinstance(host, dict):
            scanned = str(snapshot.get("scan_date") or "")
            counts = _counts(host)
            vulnerabilities = _fact(counts, scanned, "warn" if host.get("critical") or host.get("high") else "")
            seen_exposure = _safely(rules.host_exposure, ip, host)
            if seen_exposure and seen_exposure.get("tier"):
                tier = str(seen_exposure["tier"])
                why = "; ".join(map(str, (seen_exposure.get("reasons") or [])[:3]))
                exposure = _fact(EXPOSURE_TEXT.get(tier, tier.lower()) + (f" ({why})" if why else ""), scanned,
                                 "warn" if tier.startswith("EXPOSED") else "")
        dossier = _safely(lookup.get_ip_dossier, ip) if lookup and ip else None
        if dossier:
            intelligence = _fact(_describe_dossier(dossier), (dossier["cached_at"] or 0) * 1000,
                                 "warn" if (dossier.get("risk_score") or 0) >= 60 or dossier.get("blocklists") else "")
    return {"label": f"container {container}" if container else ip or mac,
            "facts": {"identity": identity, "exposure": exposure, "vulnerabilities": vulnerabilities,
                      "intelligence": intelligence}}


def _is_outside(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def known_facts(conn: sqlite3.Connection, ev: Row, rules: Rules, db_path: str) -> dict[str, Any]:
    """What other tools have stored about the source and the target, and when they recorded it."""
    lookup = _safely(_lookup, db_path)
    src_ip, dst_ip = str(ev["src_ip"] or ""), str(ev["dst_ip"] or "")
    outside = bool(ev["wan_inbound"]) or _is_outside(src_ip)
    return {
        # The MAC on inbound internet traffic is the gateway's, so it says nothing about the source.
        "source": _known_side(conn, lookup, rules, src_ip, "" if outside else str(ev["src_mac"] or ""),
                              container_name(ev), outside),
        "target": _known_side(conn, lookup, rules, dst_ip, "", "", _is_outside(dst_ip)),
        "lookup_installed": lookup is not None,
    }


# -----------------------------------------------------------------------------
# Everything for the event drawer
# -----------------------------------------------------------------------------
def event_context(conn: sqlite3.Connection, ev: Row, rules: Rules, db_path: str, now_ms: int) -> dict[str, Any]:
    """Collect every part for one stored event. A part that fails is None."""
    return {
        "event_id": ev["event_id"],
        "now_ms": now_ms,
        "related": _safely(related_events, conn, ev, rules),
        # {"summary": None} is an event without a source; None is a failed lookup.
        "repeats": _safely(lambda: {"summary": type_summary(conn, ev, rules, now_ms)}),
        "known": _safely(known_facts, conn, ev, rules, db_path),
        "chain": _safely(chain_links, conn, ev, rules),
        "burst": _safely(find_burst, conn, ev, rules),
    }
