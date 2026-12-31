#!/usr/bin/env python3
"""
===============================================================================
File: goosedown/sensor/goosedown.py
Project: HonkSec - GooseDown (VPN-only container watch), round 1
Purpose:
  Decide, passively and without changing anything, whether every container that
  the owner says must use a VPN still shares its VPN container's network, and
  whether that VPN container is up and healthy while its dependents run.

  Round 1 covers three things:
    1. Policy: an owner-written list of VPN groups (one VPN container and the
       containers that must share its network). Nothing is discovered or
       re-baselined automatically, so a drifted state can never become "normal".
    2. Attachment: each dependent's network mode must point at the current VPN
       container (by name, full id or short id, or a Compose "service:" name),
       and while both run they must actually be in the same network namespace.
    3. VPN health: while a dependent runs, its VPN container must be running,
       not restarting, not unhealthy, and (when asked) have its tunnel
       interface present.

  Direct public egress and kill-switch checks, GooseWatch reporting and ntfy
  come in later rounds. This program sends nothing anywhere.

Inputs:
  --config    policy file (JSON), see goosedown/config.example.json
  --snapshot  collector output file, or "-" for stdin. Without it, the
              collector is run over SSH (--ssh TARGET) or locally (--local).
  --state     optional small JSON file that remembers how many runs in a row a
              health problem was seen, so a single bad sample does not alert.

Output:
  A JSON report on stdout with one result per group and per dependent. Every
  check is "ok", "alert", "warning", "couldnt_check" or "not_applicable".
  Missing, stale, truncated or unreadable data is always "couldnt_check",
  never "ok".

Exit status:
  0 = every check ok / not applicable / warning only
  1 = at least one alert
  2 = no alert, but at least one check could not be done
  3 = the configuration itself is invalid

Safety:
  Read-only. The only remote command it can run is the fixed collector script.
===============================================================================
"""
from __future__ import annotations

import argparse
import json
import os.path
import os
import re
import shlex
import subprocess
import sys
import time
from datetime import datetime
from typing import Any, Optional

VERSION = "0.2.0"

# Round 2 checks live in a sibling module so round 1 stays readable.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import goosedown_round2 as r2mod  # noqa: E402

# Result states, worst last. Used to roll several checks up into one verdict.
OK = "ok"
NOT_APPLICABLE = "not_applicable"
WARNING = "warning"
COULDNT_CHECK = "couldnt_check"
ALERT = "alert"
SEVERITY = {OK: 0, NOT_APPLICABLE: 0, WARNING: 1, COULDNT_CHECK: 2, ALERT: 3}

# A snapshot older than this (or from the future by more than the clock slack) is stale.
DEFAULT_MAX_AGE_SEC = 900
FUTURE_SLACK_SEC = 120

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
HEX_RE = re.compile(r"^[0-9a-f]{12,64}$")
IFACE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")

# Network modes that mean "this container has its own or the host's network",
# i.e. it is definitely not sharing the VPN container's network.
STANDALONE_MODES = {"bridge", "host", "none", "default"}


class ConfigError(ValueError):
    """The policy file cannot be used."""


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------
def load_config(path: str) -> dict[str, Any]:
    """Read and validate the policy file. Raises ConfigError with a clear reason."""
    try:
        with open(path, encoding="utf-8") as fh:
            cfg = json.load(fh)
    except OSError as exc:
        raise ConfigError(f"cannot read config: {exc.strerror}") from exc
    except ValueError as exc:
        raise ConfigError(f"config is not valid JSON: {exc}") from exc
    return validate_config(cfg)


def validate_config(cfg: Any) -> dict[str, Any]:
    """Check the policy structure and fill in defaults. Returns a normalized copy."""
    if not isinstance(cfg, dict):
        raise ConfigError("config must be a JSON object")
    if cfg.get("version", 1) != 1:
        raise ConfigError("unsupported config version (expected 1)")
    groups_in = cfg.get("groups")
    if not isinstance(groups_in, list) or not groups_in:
        raise ConfigError("config needs a non-empty 'groups' list")

    confirm = cfg.get("health_confirmations", 2)
    if not isinstance(confirm, int) or not 1 <= confirm <= 10:
        raise ConfigError("'health_confirmations' must be a whole number from 1 to 10")
    max_age = cfg.get("max_snapshot_age_sec", DEFAULT_MAX_AGE_SEC)
    if not isinstance(max_age, int) or max_age < 30:
        raise ConfigError("'max_snapshot_age_sec' must be a whole number of at least 30")

    groups: list[dict[str, Any]] = []
    seen_groups: set[str] = set()
    seen_dependents: dict[str, str] = {}
    for i, g in enumerate(groups_in):
        where = f"groups[{i}]"
        if not isinstance(g, dict):
            raise ConfigError(f"{where} must be an object")
        name = g.get("name")
        vpn = g.get("vpn")
        deps = g.get("dependents")
        if not isinstance(name, str) or not NAME_RE.match(name):
            raise ConfigError(f"{where}.name must be a simple name")
        if name in seen_groups:
            raise ConfigError(f"{where}.name '{name}' is listed twice")
        seen_groups.add(name)
        if not isinstance(vpn, str) or not NAME_RE.match(vpn):
            raise ConfigError(f"{where}.vpn must be a container name")
        if not isinstance(deps, list) or not deps:
            raise ConfigError(f"{where}.dependents must be a non-empty list")
        clean_deps: list[str] = []
        for d in deps:
            if not isinstance(d, str) or not NAME_RE.match(d):
                raise ConfigError(f"{where}.dependents entries must be container names")
            if d == vpn:
                raise ConfigError(f"{where}: the VPN container cannot depend on itself")
            if d in seen_dependents:
                raise ConfigError(f"dependent '{d}' is listed in two groups "
                                  f"('{seen_dependents[d]}' and '{name}')")
            seen_dependents[d] = name
            clean_deps.append(d)
        ifaces = g.get("tunnel_interfaces", ["tun0"])
        if not isinstance(ifaces, list) or not all(isinstance(x, str) and IFACE_RE.match(x) for x in ifaces):
            raise ConfigError(f"{where}.tunnel_interfaces must be a list of interface names")
        require_tunnel = g.get("require_tunnel", True)
        if not isinstance(require_tunnel, bool):
            raise ConfigError(f"{where}.require_tunnel must be true or false")
        groups.append({
            "name": name,
            "vpn": vpn,
            "dependents": clean_deps,
            "tunnel_interfaces": list(ifaces),
            "require_tunnel": require_tunnel,
        })
    try:
        round2 = r2mod.validate_round2(cfg, groups)
    except r2mod.ConfigError as exc:
        raise ConfigError(str(exc)) from exc
    return {"version": 1, "health_confirmations": confirm,
            "max_snapshot_age_sec": max_age, "groups": groups, "round2": round2}


# ---------------------------------------------------------------------------
# Snapshot parsing
# ---------------------------------------------------------------------------
CONTAINER_FIELDS = {"name", "id", "mode", "status", "running", "restarting", "health",
                    "pid", "started_at", "compose_project", "compose_service"}


def parse_snapshot(text: str) -> dict[str, Any]:
    """
    Parse collector output. Returns a dict with:
      problems:   list of reasons the snapshot cannot be trusted (empty = usable)
      collected:  epoch seconds from the collector, or None
      containers: name -> container record
      netns:      name -> {"inode": str|None, "tunnels": list[str]|None}
      conntrack:  readability word (for round 2)
    Any structural problem makes the whole snapshot untrusted: partial data is
    never evaluated as if it were complete.
    """
    snap: dict[str, Any] = {"problems": [], "collected": None, "containers": {},
                            "netns": {}, "conntrack": "unknown", "docker": None}
    problems: list[str] = snap["problems"]
    lines = text.splitlines()
    if not lines or lines[0].strip() not in ("#GOOSEDOWN-COLLECT v1", "#GOOSEDOWN-COLLECT v2", "#GOOSEDOWN-COLLECT v3"):
        problems.append("not a GooseDown collector snapshot (missing header)")
        return snap
    version2 = lines[0].strip() in ("#GOOSEDOWN-COLLECT v2", "#GOOSEDOWN-COLLECT v3")

    declared_count: Optional[int] = None
    end_count: Optional[int] = None
    saw_end = False
    n_records = 0
    for raw in lines[1:]:
        line = raw.rstrip("\n")
        if saw_end and line.strip():
            problems.append("data found after the end marker")
            break
        if line.startswith("#COLLECTED "):
            try:
                snap["collected"] = int(line.split()[1])
            except (IndexError, ValueError):
                problems.append("unreadable collection time")
        elif line.startswith("#DOCKER "):
            snap["docker"] = line[len("#DOCKER "):].strip()
        elif line.startswith("#COUNT "):
            try:
                declared_count = int(line.split()[1])
            except (IndexError, ValueError):
                problems.append("unreadable container count")
        elif version2 and (line.split()[:1] in (["A"], ["F"], ["W"], ["R"], ["P"], ["D"], ["#PROXY"])):
            continue  # round 2 records, parsed by goosedown_round2.parse_round2_sections
        elif line.startswith("#CONNTRACK "):
            snap["conntrack"] = line.split()[1] if len(line.split()) > 1 else "unknown"
        elif line.startswith("#END"):
            saw_end = True
            parts = line.split()
            try:
                end_count = int(parts[1])
            except (IndexError, ValueError):
                problems.append("end marker has no container count")
        elif line.startswith("C "):
            n_records += 1
            try:
                rec = json.loads(line[2:])
            except ValueError:
                problems.append("unreadable container record")
                continue
            if not isinstance(rec, dict) or not CONTAINER_FIELDS <= set(rec):
                problems.append("container record is missing fields")
                continue
            name = rec.get("name")
            if not isinstance(name, str) or not name:
                problems.append("container record has no name")
                continue
            if name in snap["containers"]:
                problems.append("duplicate container record")
                continue
            snap["containers"][name] = rec
        elif line.startswith("N "):
            parts = line.split()
            if len(parts) != 4:
                problems.append("unreadable namespace record")
                continue
            _, name, inode, ifaces = parts
            tunnels: Optional[list[str]]
            if ifaces == "?":
                tunnels = None          # collector could not look inside the namespace
            elif ifaces == "-":
                tunnels = []
            else:
                tunnels = [x for x in ifaces.split(",") if x]
            snap["netns"][name] = {"inode": None if inode == "-" else inode, "tunnels": tunnels}
        elif line.strip() == "":
            continue
        else:
            problems.append("unexpected line in snapshot")

    if snap["docker"] is None:
        problems.append("missing Docker status line")
    elif snap["docker"] != "ok":
        problems.append(f"Docker could not be read on the host ({snap['docker']})")
    if not saw_end:
        problems.append("snapshot is truncated (no end marker)")
    if declared_count is None:
        problems.append("missing container count")
    elif declared_count != n_records or (end_count is not None and end_count != n_records):
        problems.append("snapshot is incomplete (container count does not match)")
    if snap["collected"] is None and "unreadable collection time" not in problems:
        problems.append("missing collection time")
    snap["round2"] = r2mod.parse_round2_sections(text) if version2 else None
    return snap


def snapshot_freshness_problem(snap: dict[str, Any], now: float, max_age: int) -> Optional[str]:
    """Return a reason if the snapshot is too old or dated in the future, else None."""
    collected = snap.get("collected")
    if collected is None:
        return "missing collection time"
    age = now - collected
    if age > max_age:
        return f"snapshot is stale ({int(age)} s old, limit {max_age} s)"
    if age < -FUTURE_SLACK_SEC:
        return "snapshot time is in the future (clock mismatch)"
    return None


# ---------------------------------------------------------------------------
# Lookups
# ---------------------------------------------------------------------------
def is_running(rec: Optional[dict[str, Any]]) -> bool:
    """True when Docker reports the container as running."""
    return bool(rec) and bool(rec.get("running")) and rec.get("status") == "running"


def find_by_ref(containers: dict[str, dict[str, Any]], ref: str) -> tuple[Optional[dict[str, Any]], str]:
    """
    Resolve a "container:<ref>" reference. Docker accepts a name, a full id or a
    short id prefix. Returns (record or None, "found" | "missing" | "ambiguous").
    """
    ref = ref.lstrip("/")
    if ref in containers:
        return containers[ref], "found"
    if HEX_RE.match(ref) or (len(ref) >= 12 and re.fullmatch(r"[0-9a-f]+", ref)):
        matches = [c for c in containers.values() if str(c.get("id", "")).startswith(ref)]
        if len(matches) == 1:
            return matches[0], "found"
        if len(matches) > 1:
            return None, "ambiguous"
    return None, "missing"


def find_compose_service(containers: dict[str, dict[str, Any]], dependent: dict[str, Any],
                         service: str) -> tuple[Optional[dict[str, Any]], str]:
    """
    Resolve a Compose "service:<name>" network mode: the container in the same
    Compose project whose service label matches. Without a project label on the
    dependent, a single host-wide match is accepted; several matches are ambiguous.
    """
    project = dependent.get("compose_project")
    matches = [c for c in containers.values()
               if c.get("compose_service") == service
               and (project is None or c.get("compose_project") == project)]
    if len(matches) == 1:
        return matches[0], "found"
    if len(matches) > 1:
        return None, "ambiguous"
    return None, "missing"


def parse_time(value: Any) -> Optional[float]:
    """Parse a Docker RFC 3339 timestamp (nanoseconds trimmed) to epoch seconds."""
    if not isinstance(value, str) or not value or value.startswith("0001-"):
        return None
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(Z|[+-]\d{2}:\d{2})$", value)
    if not m:
        return None
    tz = "+00:00" if m.group(2) == "Z" else m.group(2)
    try:
        return datetime.fromisoformat(m.group(1) + tz).timestamp()
    except ValueError:
        return None


def check(state: str, reason: str, **extra: Any) -> dict[str, Any]:
    """Build one check result."""
    out = {"state": state, "reason": reason}
    out.update(extra)
    return out


def worst(states: list[str]) -> str:
    """Roll several states up to the most serious one."""
    if not states:
        return NOT_APPLICABLE
    return max(states, key=lambda s: SEVERITY.get(s, 2))


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------
def check_attachment(dep_name: str, dep: dict[str, Any], vpn_name: str,
                     vpn: Optional[dict[str, Any]], snap: dict[str, Any]) -> dict[str, Any]:
    """
    Is the dependent attached to the expected VPN container?

    Compares the configured network mode (resolving names, ids and Compose
    service references to a container) and, when both containers run, the
    network namespaces they actually use.
    """
    containers = snap["containers"]
    mode = str(dep.get("mode") or "")
    running = is_running(dep)
    # A drift on a stopped dependent cannot leak anything yet: report it as a warning.
    drift_state = ALERT if running else WARNING
    suffix = "" if running else " (dependent is stopped)"

    target: Optional[dict[str, Any]] = None
    how = ""
    if mode.startswith("container:"):
        ref = mode.split(":", 1)[1]
        target, how = find_by_ref(containers, ref)
        if how == "missing":
            return check(drift_state, f"network mode points at '{ref[:12]}', which no longer "
                                      f"exists; expected {vpn_name}{suffix}", drift="stale_reference")
        if how == "ambiguous":
            return check(COULDNT_CHECK, f"network mode reference '{ref[:12]}' matches more than one container")
    elif mode.startswith("service:"):
        service = mode.split(":", 1)[1]
        target, how = find_compose_service(containers, dep, service)
        if how == "missing":
            return check(drift_state, f"network mode 'service:{service}' does not match any "
                                      f"container; expected {vpn_name}{suffix}", drift="stale_reference")
        if how == "ambiguous":
            return check(COULDNT_CHECK, f"network mode 'service:{service}' matches more than one container")
    elif mode in STANDALONE_MODES or mode.startswith("container:") is False:
        label = mode if mode in STANDALONE_MODES else f"network '{mode}'"
        return check(drift_state, f"{dep_name} uses {label} instead of sharing {vpn_name}'s "
                                  f"network{suffix}", drift="not_shared")

    assert target is not None
    if target.get("name") != vpn_name:
        return check(drift_state, f"{dep_name} shares the network of {target.get('name')}, "
                                  f"not {vpn_name}{suffix}", drift="other_container")
    if vpn is None:
        return check(COULDNT_CHECK, f"expected VPN container {vpn_name} does not exist")

    # Both run: the configured mode can be right while the live namespace is stale,
    # for example when the VPN container was recreated and the dependent kept the old one.
    if running and is_running(vpn):
        a = snap["netns"].get(dep_name, {}).get("inode")
        b = snap["netns"].get(vpn_name, {}).get("inode")
        if not a or not b:
            return check(COULDNT_CHECK, f"could not read the network namespace of "
                                        f"{dep_name if not a else vpn_name}")
        if a != b:
            return check(ALERT, f"{dep_name} is configured to share {vpn_name}'s network but runs "
                                f"in a different network namespace (stale after a {vpn_name} recreate?)",
                         drift="stale_namespace")
    return check(OK, f"{dep_name} shares {vpn_name}'s network")


def check_vpn_health(group: dict[str, Any], vpn: Optional[dict[str, Any]],
                     running_deps: list[str], snap: dict[str, Any]) -> dict[str, Any]:
    """
    Is the VPN container able to carry its dependents' traffic?

    Only matters while at least one dependent runs. Looks at the container
    state, its health check (if it has one), whether it was started after a
    running dependent (which leaves that dependent on an old namespace), and
    whether the tunnel interface exists inside its namespace.
    """
    vpn_name = group["vpn"]
    if not running_deps:
        return check(NOT_APPLICABLE, "no dependent is running")
    if vpn is None:
        return check(ALERT, f"VPN container {vpn_name} does not exist while "
                            f"{', '.join(running_deps)} run(s)")
    status = vpn.get("status")
    if vpn.get("restarting") or status == "restarting":
        return check(ALERT, f"VPN container {vpn_name} is restarting while "
                            f"{', '.join(running_deps)} run(s)", pending_ok=True)
    if not is_running(vpn):
        return check(ALERT, f"VPN container {vpn_name} is {status} while "
                            f"{', '.join(running_deps)} run(s)")
    health = vpn.get("health")
    if health == "unhealthy":
        return check(ALERT, f"VPN container {vpn_name} is unhealthy while "
                            f"{', '.join(running_deps)} run(s)", pending_ok=True)
    if health == "starting":
        return check(WARNING, f"VPN container {vpn_name} health check is still starting",
                     pending_ok=True)

    notes = []
    if health is None:
        notes.append("no health check configured")

    if group["require_tunnel"]:
        ns = snap["netns"].get(vpn_name)
        if ns is None or ns.get("tunnels") is None:
            return check(COULDNT_CHECK, f"could not list network interfaces inside {vpn_name}")
        wanted = set(group["tunnel_interfaces"])
        if not wanted & set(ns["tunnels"]):
            return check(ALERT, f"VPN container {vpn_name} has no tunnel interface "
                                f"({', '.join(sorted(wanted))}) while {', '.join(running_deps)} run(s)")
    reason = f"VPN container {vpn_name} is running" + (" and healthy" if health == "healthy" else "")
    if notes:
        reason += f" ({'; '.join(notes)})"
    return check(OK, reason)


def apply_confirmations(key: str, result: dict[str, Any], state: dict[str, Any],
                        needed: int) -> dict[str, Any]:
    """
    Require a health problem to be seen on consecutive runs before it alerts.

    Only results marked pending_ok (restarting, unhealthy, health starting) are
    debounced; a stopped or missing VPN container alerts at once. A run that
    could not check leaves the counter unchanged.
    """
    counters = state.setdefault("health_streak", {})
    if result["state"] == COULDNT_CHECK:
        return result
    if result["state"] in (ALERT, WARNING) and result.get("pending_ok"):
        n = int(counters.get(key, 0)) + 1
        counters[key] = n
        if n < needed:
            return check(WARNING, result["reason"] + f" (seen {n} of {needed} runs before alerting)",
                         pending=True)
        return result
    counters.pop(key, None)
    return result


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Round 2: direct egress, kill switch, proxy clients, scoring
# ---------------------------------------------------------------------------
RISK_LABELS = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")


def _addrs(r2snap: dict[str, Any], name: str) -> Optional[dict[str, list[str]]]:
    """Addresses of a running container, or None if they could not be read."""
    a = r2snap["addrs"].get(name)
    if a is None or a["v4"] is None or a["v6"] is None:
        return None
    return {"v4": a["v4"], "v6": a["v6"]}


def _addrs_partial(r2snap: dict[str, Any], name: str) -> tuple[dict[str, list[str]], bool]:
    """
    Readable addresses of a container, per family, and whether any family was unreadable.

    Unlike _addrs, one unreadable family does not hide the other family.
    """
    a = r2snap["addrs"].get(name)
    if a is None:
        return {"v4": [], "v6": []}, True
    unread = a["v4"] is None or a["v6"] is None
    return {"v4": list(a["v4"] or []), "v6": list(a["v6"] or [])}, unread


def _has_ipv6(r2snap: dict[str, Any], name: str) -> Optional[bool]:
    """False only when the IPv6 addresses were read and there are none (global scope)."""
    a = r2snap["addrs"].get(name)
    if a is None or a["v6"] is None:
        return None
    return bool(a["v6"])


def _keep_found(found: dict[str, Any], fallback: dict[str, Any]) -> dict[str, Any]:
    """An egress alert or warning already found wins over a later couldn't-check reason."""
    if found["state"] in (ALERT, WARNING):
        return found
    return fallback


def _merge(dst: dict[str, list[str]], src: dict[str, list[str]]) -> None:
    """Add addresses from src into dst without duplicates."""
    for fam in ("v4", "v6"):
        for a in src[fam]:
            if a not in dst[fam]:
                dst[fam].append(a)


def _resolve_host(host: str, containers: dict[str, dict[str, Any]], r2snap: dict[str, Any]) -> set:
    """Addresses a proxy host can refer to: an IP literal, or a container's addresses."""
    ip = r2mod.parse_ip(host)
    if ip is not None:
        return {ip}
    if host not in containers:
        return set()
    a = _addrs(r2snap, host)
    if not a:
        return set()
    return {x for x in (r2mod.parse_ip(v) for v in a["v4"] + a["v6"]) if x is not None}


def _shares_namespace(rec: Optional[dict[str, Any]]) -> bool:
    """True when the container's network mode joins another container's namespace."""
    mode = str((rec or {}).get("mode") or "")
    return mode.startswith("container:") or mode.startswith("service:")


def namespace_owner(name: str, snap: dict[str, Any]) -> tuple[Optional[str], str]:
    """
    Find the container that owns the network namespace a container runs in.

    A container with network mode "container:<ref>" or "service:<name>" uses the
    namespace of another container. The owner is resolved from that reference
    (container name, id or id prefix; Compose service in the same project), and
    failing that from the network namespace inode: among the containers with the
    same inode, the one that does not itself join another namespace owns it.
    Chains of shared namespaces are followed to the final owner.

    Returns (owner name, "own" | "shared" | "unresolved"). "own" means the
    container has its own namespace. "unresolved" means it shares a namespace
    whose owner could not be identified, so its network driver is unknown.
    """
    containers = snap["containers"]
    seen: set[str] = set()
    current = name
    shared = False
    while True:
        if current in seen:
            return None, "unresolved"
        seen.add(current)
        rec = containers.get(current)
        if rec is None:
            return None, "unresolved"
        owner: Optional[dict[str, Any]] = None
        mode = str(rec.get("mode") or "")
        if mode.startswith("container:"):
            owner, how = find_by_ref(containers, mode.split(":", 1)[1])
            if how != "found":
                owner = None
        elif mode.startswith("service:"):
            owner, how = find_compose_service(containers, rec, mode.split(":", 1)[1])
            if how != "found":
                owner = None
        if owner is not None:
            mine = (snap.get("netns", {}).get(current) or {}).get("inode")
            theirs = (snap.get("netns", {}).get(owner.get("name")) or {}).get("inode")
            if mine and theirs and mine != theirs:
                # The referenced container restarted or is not running. Use the
                # container that actually has this inode, if there is one.
                owner = None
            elif not is_running(owner) and owner.get("name") != current:
                return None, "unresolved"
        if owner is None:
            inode = (snap.get("netns", {}).get(current) or {}).get("inode")
            peers = []
            if inode:
                peers = [n for n, info in snap.get("netns", {}).items()
                         if n != current and info.get("inode") == inode and n in containers
                         and not _shares_namespace(containers[n])]
            if len(peers) == 1:
                owner = containers[peers[0]]
            elif _shares_namespace(rec) or "shared" in ((snap.get("round2") or {}).get("drivers", {}).get(current) or []):
                return None, "unresolved"
            else:
                return current, "shared" if shared else "own"
        if owner.get("name") == current:
            return None, "unresolved"
        shared = True
        current = owner["name"]


def hidden_driver_containers_resolved(snap: dict[str, Any], names: list[str]) -> tuple[list[str], list[str]]:
    """
    Like goosedown_round2.hidden_driver_containers, but a container that shares
    another container's network namespace is judged by the namespace owner's
    drivers, because its traffic leaves through the owner's networks.
    """
    r2snap = snap.get("round2")
    hidden: list[str] = []
    unknown: list[str] = []
    if r2snap is None or not r2snap.get("drivers_reported"):
        return hidden, unknown
    for n in names:
        owner, how = namespace_owner(n, snap)
        if owner is None:
            unknown.append(n)
            continue
        # Check the container itself and, when it shares a namespace, the owner too.
        h, u = r2mod.hidden_driver_containers(r2snap, [n] if owner == n else [n, owner])
        d = r2snap["drivers"].get(owner)
        if h:
            hidden.append(n)
        elif u or (d is not None and "shared" in d):
            # The owner is itself unresolved, or still marked shared without an owner.
            unknown.append(n)
    return hidden, unknown


def round2_group(g: dict[str, Any], snap: dict[str, Any], cfg: dict[str, Any],
                 deps_out: list[dict[str, Any]], proxy_apps: Optional[list[str]] = None) -> dict[str, Any]:
    """
    Round 2 checks (kill switch and direct egress) for one shared-network VPN group.

    proxy_apps: running proxy clients that use this group. They count as dependents,
    so the VPN container's own direct egress is checked while only they run.
    """
    r2 = cfg["round2"]
    r2snap = snap.get("round2")
    containers = snap["containers"]
    vpn = containers.get(g["vpn"])
    proxy_apps = list(proxy_apps or [])
    if r2snap is None:
        cc = check(COULDNT_CHECK, "collector output has no round 2 data (needs collector v2)")
        return {"egress": cc, "killswitch": cc, "endpoints_inferred": 0}

    running_deps = [d["name"] for d in deps_out if d.get("status") == "running"]
    fw_endpoints: list[dict[str, Any]] = []
    if vpn is not None and is_running(vpn):
        kill, fw_endpoints = r2mod.killswitch_check(g["vpn"], r2snap, set(g["tunnel_interfaces"]),
                                                    _has_ipv6(r2snap, g["vpn"]))
    elif running_deps or proxy_apps:
        kill = check(COULDNT_CHECK, f"VPN container {g['vpn']} is not running; its live firewall cannot be read")
    else:
        kill = check(NOT_APPLICABLE, "VPN container is not running and no dependent runs")
    # Endpoints learned from firewall rules are only used when the owner pinned none.
    if r2["vpn_endpoints"].get(g["name"]):
        fw_endpoints = []

    if not running_deps and not proxy_apps:
        egress = check(NOT_APPLICABLE, "no dependent is running")
    else:
        sources: dict[str, list[str]] = {"v4": [], "v6": []}
        unreadable: list[str] = []
        host_net: list[str] = []
        checked_names: list[str] = []
        if vpn is not None and is_running(vpn):
            a, unread = _addrs_partial(r2snap, g["vpn"])
            _merge(sources, a)
            checked_names.append(g["vpn"])
            if unread:
                unreadable.append(g["vpn"])
        for d in deps_out:
            if d.get("status") != "running":
                continue
            dep = containers.get(d["name"], {})
            if str(dep.get("mode")) == "host":
                host_net.append(d["name"])
                continue
            a, unread = _addrs_partial(r2snap, d["name"])
            _merge(sources, a)
            checked_names.append(d["name"])
            if unread:
                unreadable.append(d["name"])
        owners = [g["vpn"]] + g["dependents"]
        if sources["v4"] or sources["v6"]:
            egress = r2mod.egress_check(sources, r2snap, r2, g["name"], owners, fw_endpoints,
                                        f"group {g['name']}")
        else:
            egress = check(COULDNT_CHECK, f"could not read the addresses of group {g['name']}")
        # Reasons that make the check incomplete never hide a leak already found.
        if host_net:
            egress = _keep_found(egress, check(
                COULDNT_CHECK, f"{', '.join(host_net)} use(s) host networking and share(s) the "
                               f"host's addresses, so direct egress cannot be attributed"))
        if unreadable:
            egress = _keep_found(egress, check(
                COULDNT_CHECK, "could not read all addresses of " + ", ".join(unreadable)))
        hidden, drv_unknown = hidden_driver_containers_resolved(snap, checked_names)
        if hidden:
            egress = _keep_found(egress, check(
                COULDNT_CHECK, f"{', '.join(hidden)} use(s) a macvlan or ipvlan network, whose traffic "
                               f"does not pass through the host connection table"))
        elif drv_unknown:
            egress = _keep_found(egress, check(
                COULDNT_CHECK, "could not read the network driver of " + ", ".join(drv_unknown)))
    return {"egress": egress, "killswitch": kill, "endpoints_inferred": len(fw_endpoints)}


def round2_proxy_clients(cfg: dict[str, Any], snap: dict[str, Any],
                         groups_out: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Check every proxy client in the policy."""
    r2 = cfg["round2"]
    r2snap = snap.get("round2")
    containers = snap["containers"]
    out = []
    for pc in r2["proxy_clients"]:
        app = containers.get(pc["app"])
        res: dict[str, Any] = {"app": pc["app"], "group": pc["group"]}
        if app is None:
            cc = check(COULDNT_CHECK, f"proxy client {pc['app']} does not exist on the host")
            res.update(proxy_setting=cc, vpn_group=cc, bypass=cc)
        elif not is_running(app):
            na = check(NOT_APPLICABLE, f"{pc['app']} is not running")
            res.update(proxy_setting=na, vpn_group=na, bypass=na)
        else:
            # 1. The proxy setting still points at the expected proxy.
            if r2snap is None or not r2snap["proxy_ok"]:
                ps = check(COULDNT_CHECK, "proxy settings were not collected")
            else:
                entries = r2snap["proxies"].get(pc["app"], [])
                if not entries:
                    ps = check(ALERT, f"{pc['app']} has no proxy setting; expected the configured proxy")
                else:
                    bad = [e for e in entries if e["host"] != pc["proxy_host"]
                           or not (e["port"] == pc["proxy_port"]
                                   or (e["port"] == "default" and pc["proxy_port"] in (80, 443)))]
                    if bad:
                        ps = check(ALERT, f"{pc['app']} proxy setting does not point at the expected proxy")
                    else:
                        ps = check(OK, f"{pc['app']} proxy setting points at the expected proxy")
            # 2. The VPN group must be up while the app runs.
            grp = next((x for x in groups_out if x["name"] == pc["group"]), None)
            gcfg = next(x for x in cfg["groups"] if x["name"] == pc["group"])
            vpn = containers.get(gcfg["vpn"])
            if vpn is None or not is_running(vpn):
                vg = check(ALERT, f"VPN container {gcfg['vpn']} is not running while {pc['app']} runs")
            elif grp is not None and grp["vpn_health"]["state"] in (ALERT, WARNING):
                vg = check(grp["vpn_health"]["state"], f"VPN group {pc['group']}: {grp['vpn_health']['reason']}")
            elif vpn.get("health") == "unhealthy":
                vg = check(ALERT, f"VPN container {gcfg['vpn']} is unhealthy while {pc['app']} runs")
            elif grp is None or grp["vpn_health"]["state"] == COULDNT_CHECK:
                why = grp["vpn_health"]["reason"] if grp is not None else "VPN group was not evaluated"
                vg = check(COULDNT_CHECK, f"VPN group {pc['group']} could not be checked: {why}")
            elif grp["vpn_health"]["state"] == NOT_APPLICABLE:
                vg = check(COULDNT_CHECK, f"VPN group {pc['group']} was not checked while {pc['app']} runs")
            else:
                vg = check(OK, f"VPN group {pc['group']} is up")
            # 3. Direct public connections from the app that bypass the proxy.
            if r2snap is None:
                bp = check(COULDNT_CHECK, "collector output has no round 2 data (needs collector v2)")
            elif str(app.get("mode")) == "host":
                bp = check(COULDNT_CHECK, f"{pc['app']} uses host networking; its connections cannot be attributed")
            else:
                a, unread = _addrs_partial(r2snap, pc["app"])
                # Connections made by any container in one network namespace use the
                # same addresses. Include the namespace owner's addresses so a leak
                # seen only under the owner is still found.
                ns_owner, ns_how = namespace_owner(pc["app"], snap)
                ns_problem = None
                if ns_how == "shared" and ns_owner is not None:
                    owner_addrs, owner_unread = _addrs_partial(r2snap, ns_owner)
                    _merge(a, owner_addrs)
                    owner_rec = containers.get(ns_owner) or {}
                    owner_drivers = r2snap.get("drivers", {}).get(ns_owner) or []
                    if str(owner_rec.get("mode")) == "host" or "host" in owner_drivers:
                        ns_problem = (f"{pc['app']} shares the host network namespace through {ns_owner}; "
                                      f"its connections cannot be attributed")
                    elif owner_unread:
                        ns_problem = f"could not read all addresses of {ns_owner}, whose network namespace {pc['app']} shares"
                elif ns_how == "unresolved":
                    ns_problem = f"could not resolve the network namespace shared by {pc['app']}"
                if not a["v4"] and not a["v6"]:
                    bp = check(COULDNT_CHECK, f"could not read the addresses of {pc['app']}")
                else:
                    proxy_ips = _resolve_host(pc["proxy_host"], containers, r2snap)
                    excl = (proxy_ips, pc["proxy_port"]) if proxy_ips else None
                    bp = r2mod.egress_check(a, r2snap, r2, pc["group"], [pc["app"]], [],
                                            f"proxy client {pc['app']}", exclude_proxy=excl)
                    if unread:
                        bp = _keep_found(bp, check(COULDNT_CHECK, f"could not read all addresses of {pc['app']}"))
                    if ns_problem:
                        bp = _keep_found(bp, check(COULDNT_CHECK, ns_problem))
                    # A proxy client that joins another container's namespace (network mode
                    # "container:<id>" or "service:<name>", reported as driver "shared") is
                    # checked through the container that owns that namespace.
                    hidden, drv_unknown = hidden_driver_containers_resolved(snap, [pc["app"]])
                    if hidden:
                        bp = _keep_found(bp, check(
                            COULDNT_CHECK, f"{pc['app']} uses a macvlan or ipvlan network (directly or "
                                           f"through a shared network namespace), whose traffic "
                                           f"does not pass through the host connection table"))
                    elif drv_unknown:
                        bp = _keep_found(bp, check(
                            COULDNT_CHECK, f"could not read the network driver of {pc['app']} or of the "
                                           f"container whose network namespace it shares"))
            res.update(proxy_setting=ps, vpn_group=vg, bypass=bp)
        res["state"] = worst([res["proxy_setting"]["state"], res["vpn_group"]["state"], res["bypass"]["state"]])
        states = [res["proxy_setting"]["state"], res["bypass"]["state"]]
        res["_flags"] = r2mod.score_inputs([], NOT_APPLICABLE, NOT_APPLICABLE, 0, NOT_APPLICABLE, states,
                                          app is not None and is_running(app))
        # An unanswered bypass attempt scores like an unanswered attempt in a group (MEDIUM).
        if res["bypass"]["state"] == WARNING:
            res["_flags"]["egress_unanswered"] = 1
        if res["vpn_group"]["state"] == ALERT:
            res["_flags"]["health_alert"] = 1
        elif res["vpn_group"]["state"] == WARNING:
            res["_flags"]["health_warning"] = 1
        elif res["vpn_group"]["state"] == COULDNT_CHECK:
            res["_flags"]["couldnt_check"] = 1
        out.append(res)
    return out


def run_scorer(rows: list, classifier_cmd: Optional[str]) -> tuple:
    """Run the Rattle scorer; fall back to the identical Python rule if it is missing or fails."""
    if not rows:
        return {}, "none"
    if classifier_cmd:
        try:
            data = "".join(key + "\t" + "\t".join(str(f[k]) for k in r2mod.FLAG_ORDER) + "\n" for key, f in rows)
            proc = subprocess.run(shlex.split(classifier_cmd), input=data, capture_output=True,
                                  text=True, timeout=20, check=False)
            if proc.returncode == 0:
                out: dict[str, int] = {}
                for line in proc.stdout.splitlines():
                    obj = json.loads(line)
                    rc = obj.get("risk_code")
                    if isinstance(rc, int) and 0 <= rc <= 4:
                        out[str(obj.get("key"))] = rc
                if all(k in out for k, _ in rows):
                    return out, "rattle"
        except (OSError, ValueError, subprocess.TimeoutExpired):
            pass
    return {k: r2mod.python_risk(f) for k, f in rows}, "python-fallback"


def score_report(report: dict[str, Any], classifier_cmd: Optional[str]) -> None:
    """Add a risk code per group and proxy client."""
    rows = []
    targets = []
    for g in report["groups"]:
        flags = g.pop("_flags", None)
        if flags is not None:
            rows.append(("group:" + g["name"], flags))
            targets.append(g)
    for pc in report.get("proxy_clients", []):
        flags = pc.pop("_flags", None)
        if flags is not None:
            rows.append(("proxy:" + pc["app"], flags))
            targets.append(pc)
    results, engine = run_scorer(rows, classifier_cmd)
    for tgt, (key, flags) in zip(targets, rows):
        risk = results.get(key, r2mod.python_risk(flags))
        tgt["risk_code"] = risk
        tgt["risk_label"] = RISK_LABELS[risk]
    report["scorer"] = engine


def evaluate(cfg: dict[str, Any], snap: Optional[dict[str, Any]], state: dict[str, Any],
             now: Optional[float] = None, source_problem: Optional[str] = None,
             classifier_cmd: Optional[str] = None) -> dict[str, Any]:
    """Evaluate every group in the policy against one snapshot and return the report."""
    now = time.time() if now is None else now
    report: dict[str, Any] = {"tool": "goosedown", "version": VERSION, "round": 2,
                              "generated": int(now), "groups": [], "proxy_clients": []}
    maint = r2mod.maintenance_active(cfg["round2"], now)
    # Maintenance windows only delay notifications (round 3); they never change a result.
    report["notifications"] = {"maintenance_active": maint, "delay": maint}

    problem = source_problem
    if problem is None and snap is not None:
        if snap["problems"]:
            problem = "; ".join(dict.fromkeys(snap["problems"]))
        else:
            problem = snapshot_freshness_problem(snap, now, cfg["max_snapshot_age_sec"])
    if snap is None and problem is None:
        problem = "no snapshot"

    if problem is not None:
        # Nothing can be judged: every group and dependent is "couldn't check".
        for g in cfg["groups"]:
            report["groups"].append({
                "name": g["name"], "vpn": g["vpn"],
                "vpn_health": check(COULDNT_CHECK, problem),
                "dependents": [{"name": d, "attachment": check(COULDNT_CHECK, problem)}
                               for d in g["dependents"]],
                "state": COULDNT_CHECK,
            })
        for pc in cfg["round2"]["proxy_clients"]:
            cc = check(COULDNT_CHECK, problem)
            report["proxy_clients"].append({"app": pc["app"], "group": pc["group"], "proxy_setting": cc,
                                            "vpn_group": cc, "bypass": cc, "state": COULDNT_CHECK})
        report["snapshot"] = {"usable": False, "problem": problem}
        report["overall"] = COULDNT_CHECK
        return report

    assert snap is not None
    containers = snap["containers"]
    report["snapshot"] = {"usable": True, "collected": snap["collected"],
                          "containers": len(containers), "conntrack": snap["conntrack"]}
    all_states: list[str] = []
    for g in cfg["groups"]:
        vpn = containers.get(g["vpn"])
        deps_out = []
        running_deps = []
        for d in g["dependents"]:
            dep = containers.get(d)
            if dep is None:
                att = check(COULDNT_CHECK, f"protected container {d} does not exist on the host")
                dep_running = False
            else:
                dep_running = is_running(dep)
                att = check_attachment(d, dep, g["vpn"], vpn, snap)
            if dep_running:
                running_deps.append(d)
            deps_out.append({"name": d, "status": dep.get("status") if dep else "missing",
                             "attachment": att})
        # Running proxy clients of this group depend on it too, so they count for VPN health.
        proxy_apps = [pc["app"] for pc in cfg["round2"]["proxy_clients"] if pc["group"] == g["name"]
                      and is_running(containers.get(pc["app"]))]
        health = check_vpn_health(g, vpn, running_deps + [a for a in proxy_apps if a not in running_deps], snap)
        health = apply_confirmations(g["name"], health, state, cfg["health_confirmations"])

        states = [health["state"]] + [x["attachment"]["state"] for x in deps_out]
        if not running_deps and all(x["status"] != "missing" for x in deps_out):
            group_note = "whole group stopped" if (vpn is None or not is_running(vpn)) else "dependents stopped"
        else:
            group_note = ""
        group_state = worst(states)
        if group_state in (OK, NOT_APPLICABLE) and not running_deps:
            group_state = NOT_APPLICABLE if group_state == NOT_APPLICABLE else OK
        r2g = round2_group(g, snap, cfg, deps_out, proxy_apps)
        states += [r2g["egress"]["state"], r2g["killswitch"]["state"]]
        group_state = worst(states)
        flags = r2mod.score_inputs([x["attachment"]["state"] for x in deps_out], health["state"],
                                   r2g["egress"]["state"], r2g["egress"].get("answered", 0),
                                   r2g["killswitch"]["state"], [], bool(running_deps))
        report["groups"].append({"name": g["name"], "vpn": g["vpn"],
                                 "vpn_status": vpn.get("status") if vpn else "missing",
                                 "vpn_health": health, "dependents": deps_out,
                                 "egress": r2g["egress"], "killswitch": r2g["killswitch"],
                                 "endpoints_inferred": r2g["endpoints_inferred"],
                                 "state": group_state, "note": group_note, "_flags": flags})
        all_states.extend(states)
    report["proxy_clients"] = round2_proxy_clients(cfg, snap, report["groups"])
    for pc in report["proxy_clients"]:
        all_states.append(pc["state"])
    overall = worst(all_states)
    # "not_applicable" only means nothing needed checking; that is a healthy outcome.
    report["overall"] = OK if overall == NOT_APPLICABLE else overall
    score_report(report, classifier_cmd)
    return report


def exit_code(report: dict[str, Any]) -> int:
    """Map the overall state to the process exit status."""
    return {ALERT: 1, COULDNT_CHECK: 2}.get(report["overall"], 0)


# ---------------------------------------------------------------------------
# State and sources
# ---------------------------------------------------------------------------
def load_state(path: Optional[str]) -> dict[str, Any]:
    """Load the small run-to-run state; a missing or broken file starts empty."""
    if not path or not os.path.exists(path):
        return {}
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(path: Optional[str], state: dict[str, Any]) -> None:
    """Write state atomically, and only if it changed, to limit writes on slow storage."""
    if not path:
        return
    new = json.dumps(state, sort_keys=True)
    try:
        with open(path, encoding="utf-8") as fh:
            if fh.read() == new:
                return
    except OSError:
        pass
    tmp = f"{path}.tmp{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(new)
    os.replace(tmp, path)


def run_collector(collector: str, ssh_target: Optional[str], timeout: int = 45) -> tuple[Optional[str], Optional[str]]:
    """
    Run the fixed collector locally or over SSH. Returns (output, problem).
    Any SSH or collector failure returns a problem instead of partial output.
    """
    try:
        with open(collector, encoding="utf-8") as fh:
            script = fh.read()
    except OSError:
        return None, "collector script not found"
    if ssh_target:
        cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", ssh_target, "bash -s"]
    else:
        cmd = ["bash", "-s"]
    try:
        proc = subprocess.run(cmd, input=script, capture_output=True, text=True,
                              timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return None, "collector timed out"
    except OSError as exc:
        return None, f"could not start collector: {exc.strerror}"
    if proc.returncode != 0:
        # ssh uses 255 for connection/authentication failures.
        why = "SSH connection failed" if ssh_target and proc.returncode == 255 else \
              f"collector exited with status {proc.returncode}"
        return None, why
    return proc.stdout, None


def summarize(report: dict[str, Any]) -> str:
    """One short line per group and dependent, for people reading a terminal."""
    lines = [f"GooseDown round 2: overall {report['overall']} (scorer: {report.get('scorer', 'none')})"]
    if not report["snapshot"].get("usable"):
        lines.append(f"  snapshot: {report['snapshot'].get('problem')}")
    for g in report["groups"]:
        note = f" [{g['note']}]" if g.get("note") else ""
        lines.append(f"  group {g['name']} (vpn {g['vpn']}): {g['state']}{note}")
        h = g["vpn_health"]
        lines.append(f"    vpn health: {h['state']} - {h['reason']}")
        for d in g["dependents"]:
            a = d["attachment"]
            lines.append(f"    {d['name']}: {a['state']} - {a['reason']}")
        for k in ("egress", "killswitch"):
            if k in g:
                lines.append(f"    {k}: {g[k]['state']} - {g[k]['reason']}")
        if "risk_label" in g:
            lines.append(f"    risk: {g['risk_label']}")
    for pc in report.get("proxy_clients", []):
        lines.append(f"  proxy client {pc['app']} (group {pc['group']}): {pc['state']}")
        for k in ("proxy_setting", "vpn_group", "bypass"):
            lines.append(f"    {k}: {pc[k]['state']} - {pc[k]['reason']}")
        if "risk_label" in pc:
            lines.append(f"    risk: {pc['risk_label']}")
    return "\n".join(lines)


def main(argv: Optional[list[str]] = None) -> int:
    """Command-line entry point."""
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description="GooseDown rounds 1-2: VPN attachment, health, direct egress, kill switch and proxy clients (read-only).")
    ap.add_argument("--config", required=True, help="policy JSON file")
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--snapshot", help="collector output file, or - for stdin")
    src.add_argument("--ssh", help="SSH target that runs the fixed collector (for example a restricted key)")
    src.add_argument("--local", action="store_true", help="run the collector on this host")
    ap.add_argument("--collector", default=os.path.join(here, "..", "collector", "goosedown-collect.sh"))
    ap.add_argument("--state", help="optional state file for consecutive-run confirmation")
    ap.add_argument("--text", action="store_true", help="print a short text summary instead of JSON")
    ap.add_argument("--classifier-cmd", default=os.environ.get("GOOSEDOWN_CLASSIFIER_CMD", ""),
                    help="verified Rattle scorer command (goosedown-audit); Python fallback if unavailable")
    ap.add_argument("--now", type=float, help=argparse.SUPPRESS)  # tests only
    args = ap.parse_args(argv)

    try:
        cfg = load_config(args.config)
    except ConfigError as exc:
        print(json.dumps({"tool": "goosedown", "error": str(exc)}))
        return 3

    text: Optional[str] = None
    problem: Optional[str] = None
    if args.snapshot:
        try:
            if args.snapshot == "-":
                text = sys.stdin.read()
            else:
                with open(args.snapshot, encoding="utf-8") as fh:
                    text = fh.read()
        except OSError as exc:
            problem = f"cannot read snapshot: {exc.strerror}"
    elif args.ssh or args.local:
        text, problem = run_collector(args.collector, args.ssh)
    else:
        problem = "no snapshot source given (use --snapshot, --ssh or --local)"

    snap = parse_snapshot(text) if text is not None else None
    state = load_state(args.state)
    report = evaluate(cfg, snap, state, now=args.now, source_problem=problem,
                      classifier_cmd=args.classifier_cmd or None)
    if report["snapshot"].get("usable"):
        # Do not advance confirmation counters on unusable data.
        save_state(args.state, state)
    print(summarize(report) if args.text else json.dumps(report, indent=2, sort_keys=True))
    return exit_code(report)


if __name__ == "__main__":
    sys.exit(main())
