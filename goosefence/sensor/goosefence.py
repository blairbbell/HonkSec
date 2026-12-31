#!/usr/bin/env python3
"""
===============================================================================
File: goosefence.py
Project: HonkSec / GooseFence - passive VLAN rule checker
Purpose:
  Compares the flows a gateway exports (NetFlow v5/v9, IPFIX) with rules such
  as "the guest VLAN cannot reach 192.0.2.10 on TCP port 22" and reports the
  flows that break them. Alert-only: it never blocks anything.

  Who does what:
    netflow.py        receives and decodes export datagrams
    active.py         opens one test connection (probe command only)
    this file         loads the policy, maps addresses to VLANs, matches rules
                      mechanically (address, protocol, port), stores and
                      presents results
    goosefence-audit  the verified Rattle core: decides every verdict, severity,
                      alert and baseline candidate

  There is deliberately no Python fallback for the core. If the binary is
  missing, slow or gives an unusable answer, the run says "couldn't check" and
  exits with status 3; no flow is ever reported as allowed without it.

  Learning mode records observed flows and proposes a baseline. It never edits
  the policy, and only the separate freeze command puts a baseline into effect.

  Listening and replaying send no network traffic. The only exception in this
  tool is the opt-in probe command. It is off by default and needs both
  "enabled": true in the policy and --active on the command line. The optional
  GooseWatch file is only written to disk, for another process to submit.
  With --probe-results, passive runs mark exactly those connections as known.

Exit status: 0 = checked (read the report's status and findings), 2 = bad
  policy, settings or input file, 3 = the verified core could not be used,
  4 = a probe run was refused (not enabled, too soon, or one is running).
===============================================================================
"""
from __future__ import annotations

import argparse
import contextlib
import dataclasses
import fcntl
import hashlib
import ipaddress
import json
import math
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from collections import Counter
from collections.abc import Collection, Iterable, Iterator
from pathlib import Path
from typing import Any, Optional, Union

import active
import netflow

TOOL_ID = "goosefence"
VERSION = "1.1.0"

MAX_POLICY_BYTES = 1024 * 1024
MAX_EXPORTERS, MAX_VLANS, MAX_CIDRS, MAX_RULES = 32, 256, 32, 1000
MAX_MINUTES = 24 * 60
MAX_PROBES = 500  # listed in a policy, for all VLANs together
MAX_BASELINE_FLOWS = 5000
MAX_BASELINE_BYTES = 4 * 1024 * 1024
MAX_FINDINGS = 1000  # listed in a report; the counts always cover everything
MAX_EVENTS = 500     # written to the GooseWatch file
# How an exported flow of a test connection may differ from its record. Times are those of the
# export, which follows the connection; the volume leaves room for repeated packets, not for data.
TEST_FLOW_BEFORE_MS, TEST_FLOW_AFTER_MS = 60_000, 15 * 60_000
TEST_FLOW_MAX_PACKETS, TEST_FLOW_MAX_BYTES = 20, 2000
MAX_MESSAGE = 4000   # longest event text that GooseWatch shows well

DEFAULT_SENSITIVE_PORTS = "22,23,135,139,445,2375,2376,3306,3389,5432,5900,5985,5986,6379,8080,8443"

PROTOCOLS = {"tcp": 6, "udp": 17, "sctp": 132, "icmp": 1, "icmpv6": 58}
PROTOCOL_NAMES = {number: name for name, number in PROTOCOLS.items()}

# Column order of goosefence-audit; must match rattle/src/main.rt.
FLAGS = ("addresses_known", "endpoints_mapped", "same_vlan", "service_known", "deny_match", "allow_match",
         "default_deny", "mirror_allow_match", "mirror_deny_match", "restricted_source", "sensitive_port",
         "unprivileged_port", "learning", "baseline_frozen", "in_baseline")

VERDICTS = ("OUT_OF_SCOPE", "SAME_VLAN", "ALLOWED", "LIKELY_REPLY", "ALLOWED_NEW", "BLOCKED_BY_DEFAULT",
            "DENY_VIOLATION", "COULD_NOT_CHECK")
SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
EXPECTED = ("NONE", "REACHABLE", "BLOCKED")
DECISIONS = ("NOT_ENABLED", "SEND", "WOULD_SEND", "HONEYPOT", "NOT_LISTED", "WRONG_SOURCE", "NO_EXPECTATION",
             "CONTRADICTION", "LIMIT_REACHED")
OUTCOMES = ("NOT_ATTEMPTED", "CONNECTED", "TIMED_OUT", "REFUSED", "UNREACHABLE", "ERROR")
HEALTH = ("MISSING", "UP", "DOWN", "STALE")
PROBE_VERDICTS = ("COULD_NOT_TEST", "HOLDS", "VIOLATION", "PATH_UNAVAILABLE")
PROBE_REPORTS = ("NONE", "EVENT", "SUMMARY")  # not at all, as its own event, in the summary event

# Column order of goosefence-audit --plan; must match rattle/src/main.rt.
PLAN_COLUMNS = ("endpoints_mapped", "same_vlan", "deny_match", "allow_match", "default_deny", "policy_enabled",
                "command_enabled", "dry_run", "honeypot", "target_listed", "source_matches", "limits_remaining",
                "written")
# Column order of goosefence-audit --known.
KNOWN_COLUMNS = ("exact_connection", "in_time", "without_data")
# Column order of goosefence-audit --result.
RESULT_COLUMNS = ("endpoints_mapped", "same_vlan", "deny_match", "allow_match", "default_deny", "restricted_source",
                  "sensitive_port", "outcome", "probe_health", "target_health")

EXPLAIN = {  # verdict name -> what it means, for people
    "ALLOWED_NEW": "The policy allows this, but it is not in the frozen baseline.",
    "BLOCKED_BY_DEFAULT": "No rule allows this and the default between VLANs is deny.",
    "DENY_VIOLATION": "An explicit deny rule says this must not happen.",
    "COULD_NOT_CHECK": "The flow record lacks an address, protocol or port, so it could not be checked.",
}

EXPLAIN_PROBE = {  # the same for test connections
    "HOLDS": "The test connection went as the policy expects.",
    "VIOLATION": "The policy blocks this path, but the test connection succeeded.",
    "PATH_UNAVAILABLE": "The policy allows this path and both ends were up, but the test connection failed.",
    "COULD_NOT_TEST": "The test gave no clear answer. This is not a pass.",
}

NOT_SENT = {  # decision -> why there was no connection, for people
    "NOT_ENABLED": "test connections were switched off",
    "HONEYPOT": "the target is on the never-probe list",
    "WRONG_SOURCE": "the source address did not belong to the probe machine",
    "CONTRADICTION": "the written expectation contradicts the rules",
    "LIMIT_REACHED": "a limit of the run was reached",
}

Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
BaselineKey = tuple[str, str, str, int, Optional[int]]  # VLAN names, destination, protocol, port
FlowKey = tuple[Optional[str], Optional[str], Optional[int], Optional[int], Optional[int]]


class GooseFenceError(ValueError):
    """A problem with the policy, the settings or an input file. Exit status 2."""


class RefusedError(RuntimeError):
    """A probe run is not allowed now. Exit status 4."""


class ScorerError(RuntimeError):
    """The verified core could not be used. Exit status 3."""


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------
@dataclasses.dataclass(frozen=True)
class Settings:
    """Environment settings; see config.example.env."""

    data_dir: Path
    policy: Path
    rattle_bin: str
    rattle_timeout: int
    bind: str
    port: int
    sensitive_ports: frozenset[int]
    max_flows: int


def _env_int(name: str, default: int, low: int, high: int) -> int:
    """Read a whole number from the environment and refuse values out of range."""
    text = os.environ.get(name, "").strip() or str(default)
    if not re.fullmatch(r"[0-9]{1,9}", text) or not low <= int(text) <= high:
        raise GooseFenceError(f"{name} must be a whole number from {low} to {high}")
    return int(text)


def load_settings() -> Settings:
    """Read and check the GOOSEFENCE_ environment variables."""
    data_dir = Path(os.environ.get("GOOSEFENCE_DATA_DIR") or Path.home() / ".local/share/honksec/goosefence")
    bind = os.environ.get("GOOSEFENCE_BIND") or "0.0.0.0"
    try:
        ipaddress.ip_address(bind)
    except ValueError:
        raise GooseFenceError("GOOSEFENCE_BIND must be an IP address") from None
    ports = os.environ.get("GOOSEFENCE_SENSITIVE_PORTS") or DEFAULT_SENSITIVE_PORTS
    sensitive = [p.strip() for p in ports.split(",") if p.strip()]
    if not all(re.fullmatch(r"[0-9]{1,5}", p) and 0 < int(p) <= 65535 for p in sensitive):
        raise GooseFenceError("GOOSEFENCE_SENSITIVE_PORTS must be a comma-separated list of ports")
    return Settings(
        data_dir=data_dir,
        policy=Path(os.environ.get("GOOSEFENCE_POLICY") or data_dir / "policy.json"),
        rattle_bin=os.environ.get("GOOSEFENCE_RATTLE_BIN") or "/usr/local/bin/goosefence-audit",
        rattle_timeout=_env_int("GOOSEFENCE_RATTLE_TIMEOUT_SEC", 30, 1, 600),
        bind=bind,
        port=_env_int("GOOSEFENCE_PORT", netflow.DEFAULT_PORT, 1, 65535),
        sensitive_ports=frozenset(map(int, sensitive)),
        max_flows=_env_int("GOOSEFENCE_MAX_FLOWS", 50_000, 1, 500_000),
    )


# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------
def read_json(path: Path, what: str, max_bytes: int) -> Any:
    """Read a JSON file, refusing oversized files, repeated keys and NaN."""
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        """Refuse repeated keys: json would silently keep only the last one."""
        out = dict(pairs)
        if len(out) != len(pairs):
            raise ValueError("a key appears twice in one object")
        return out

    def no_constant(name: str) -> None:
        """Refuse NaN and Infinity, which are not JSON."""
        raise ValueError(f"{name} is not allowed")

    try:
        with path.open("rb") as fh:
            data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError(f"larger than {max_bytes} bytes")
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique, parse_constant=no_constant)
    except OSError as exc:
        raise GooseFenceError(f"cannot read the {what}: {exc.strerror}") from None
    except (ValueError, RecursionError) as exc:
        raise GooseFenceError(f"the {what} is not usable JSON: {exc}") from None


def write_json(path: Path, value: Any) -> None:
    """Write a JSON file in one step, readable by its owner only (it lists addresses)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)  # created with mode 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(value, fh, indent=1)
            fh.write("\n")
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------
@dataclasses.dataclass(frozen=True)
class Vlan:
    """One declared VLAN."""

    name: str
    id: int
    restricted: bool
    networks: tuple[Network, ...]


@dataclasses.dataclass(frozen=True)
class Rule:
    """One directional rule. None means "any" for the network, protocol and ports."""

    id: str
    action: str
    src_vlan: str
    dst_vlan: str
    network: Optional[Network]
    protocol: Optional[int]
    ports: Optional[frozenset[int]]

    def matches(self, dst_ip: str, protocol: Optional[int], port: Optional[int]) -> bool:
        """Compare the fields, nothing more; the caller has compared the VLANs. A field that
        the rule names and the record lacks is no match: whether that matters is for the
        verified core to decide."""
        return (
            (self.protocol is None or self.protocol == protocol)
            and (self.ports is None or port in self.ports)
            and (self.network is None or ipaddress.ip_address(dst_ip) in self.network)
        )


@dataclasses.dataclass(frozen=True)
class Probe:
    """One listed test connection: one source, one target address, one TCP port."""

    id: str
    src_vlan: str
    src: str
    dst_vlan: str
    dst: str
    port: int
    expect: int  # what the operator wrote: an index into EXPECTED, 0 if nothing

    @property
    def connection(self) -> tuple[str, str, int]:
        """What goes over the network. Two probes with the same value are duplicates."""
        return self.src, self.dst, self.port


@dataclasses.dataclass(frozen=True)
class ActiveChecks:
    """The active_checks section of a policy."""

    enabled: bool
    probes: tuple[Probe, ...]
    duplicates: tuple[str, ...]  # ids of probes that repeat an earlier one and are left out
    never_networks: tuple[Network, ...]
    never_ports: frozenset[int]
    max_connections: int
    seconds_between: int
    timeout_seconds: int
    max_runtime_seconds: int
    minutes_between_runs: int
    health_max_age_minutes: int

    def excluded(self, address: str, port: int) -> bool:
        """True if the never-probe list (honeypots and the like) names the target."""
        return port in self.never_ports or any(ipaddress.ip_address(address) in n for n in self.never_networks)


@dataclasses.dataclass(frozen=True)
class Policy:
    """A checked policy file."""

    exporters: frozenset[str]
    vlans: dict[str, Vlan]
    default_deny: bool
    rules: tuple[Rule, ...]
    learning: bool
    digest: str
    active: Optional[ActiveChecks] = None

    def vlan_of(self, address: str) -> Optional[Vlan]:
        """Return the VLAN whose CIDR holds the address. CIDRs never overlap."""
        ip = ipaddress.ip_address(address)
        return next((v for v in self.vlans.values() if any(ip in n for n in v.networks)), None)


def _fields(value: Any, where: str, required: str, optional: str = "") -> dict[str, Any]:
    """Check that value is an object with all required fields and no unknown ones."""
    if not isinstance(value, dict):
        raise GooseFenceError(f"{where} must be an object")
    missing = set(required.split()) - set(value)
    unknown = set(value) - set(required.split()) - set(optional.split())
    if missing:
        raise GooseFenceError(f"{where} lacks: {', '.join(sorted(missing))}")
    if unknown:
        raise GooseFenceError(f"{where} has unknown fields: {', '.join(sorted(map(repr, unknown)))}")
    return value


def _list(value: Any, where: str, high: int, low: int = 1) -> list[Any]:
    """Check that value is a list of an acceptable length."""
    if not isinstance(value, list) or not low <= len(value) <= high:
        raise GooseFenceError(f"{where} must be a list with {low} to {high} entries")
    return value


def _name(value: Any, where: str) -> str:
    """Check a VLAN name or rule id. The plain character set keeps reports readable."""
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", value):
        raise GooseFenceError(f"{where} must be 1 to 64 letters, digits, '.', '_' or '-'")
    return value


def _choice(value: Any, where: str, choices: Iterable[str]) -> str:
    """Check that value is one of a few words."""
    if not isinstance(value, str) or value not in choices:
        raise GooseFenceError(f"{where} must be one of: {', '.join(choices)}")
    return value


def _flag(value: Any, where: str) -> bool:
    """Accept only a real JSON true or false."""
    if not isinstance(value, bool):
        raise GooseFenceError(f"{where} must be true or false")
    return value


def _number(value: Any, where: str, low: int, high: int) -> int:
    """Check a whole number. Python counts true as 1, so booleans are refused here."""
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise GooseFenceError(f"{where} must be a whole number from {low} to {high}")
    return value


def _cidr(value: Any, where: str) -> Network:
    """Check a CIDR. Host bits must be zero, so that a typo is not silently widened."""
    try:
        if not isinstance(value, str) or "/" not in value:
            raise ValueError("write it as address/prefix")
        network = ipaddress.ip_network(value)
    except ValueError as exc:
        raise GooseFenceError(f"{where} is not a valid CIDR: {exc}") from None
    if network.version == 6 and network.network_address.ipv4_mapped and network.prefixlen >= 96:
        raise GooseFenceError(f"{where}: write IPv4 ranges as IPv4, not as ::ffff:0:0/96")
    return network


def parse_vlans(value: Any) -> dict[str, Vlan]:
    """Check the VLAN list. Names, ids and address ranges must all be distinct."""
    vlans: dict[str, Vlan] = {}
    seen: list[tuple[Network, str]] = []
    for i, raw in enumerate(_list(value, "vlans", MAX_VLANS)):
        where = f"vlans[{i}]"
        _fields(raw, where, "name id restricted cidrs")
        name = _name(raw["name"], f"{where}.name")
        vlan_id = _number(raw["id"], f"{where}.id", 1, 4094)
        if name in vlans or any(v.id == vlan_id for v in vlans.values()):
            raise GooseFenceError(f"{where}: another VLAN has the same name or id")
        networks = []
        for j, text in enumerate(_list(raw["cidrs"], f"{where}.cidrs", MAX_CIDRS)):
            network = _cidr(text, f"{where}.cidrs[{j}]")
            for other, owner in seen:
                if other.version == network.version and other.overlaps(network):  # type: ignore[arg-type]
                    raise GooseFenceError(f"{where}.cidrs[{j}]: {network} overlaps {other} of VLAN {owner}")
            seen.append((network, name))
            networks.append(network)
        vlans[name] = Vlan(name, vlan_id, _flag(raw["restricted"], f"{where}.restricted"), tuple(networks))
    return vlans


def parse_rule(raw: Any, where: str, vlans: dict[str, Vlan]) -> Rule:
    """Check one rule. A rule that could never match is refused, because the operator
    would believe in a check that does nothing."""
    _fields(raw, where, "id action src_vlan dst_vlan protocol", "dst ports")
    rule_id = _name(raw["id"], f"{where}.id")
    action = _choice(raw["action"], f"{where}.action", ("allow", "deny"))
    for side in ("src_vlan", "dst_vlan"):
        if not isinstance(raw[side], str) or raw[side] not in vlans:
            raise GooseFenceError(f"{where}.{side} is not a declared VLAN")
    if raw["src_vlan"] == raw["dst_vlan"]:
        raise GooseFenceError(f"{where}: rules are between two different VLANs")
    network = None
    if "dst" in raw:
        network = _cidr(raw["dst"], f"{where}.dst")
        if not any(n.version == network.version and network.subnet_of(n)  # type: ignore[arg-type]
                   for n in vlans[raw["dst_vlan"]].networks):
            raise GooseFenceError(f"{where}.dst is not inside VLAN {raw['dst_vlan']}")
    protocol = PROTOCOLS.get(_choice(raw["protocol"], f"{where}.protocol", (*PROTOCOLS, "any")))
    ports = None
    if "ports" in raw:
        if protocol not in netflow.PORT_PROTOCOLS:
            raise GooseFenceError(f"{where}.ports needs protocol tcp, udp or sctp")
        ports = frozenset(_number(p, f"{where}.ports", 1, 65535)
                          for p in _list(raw["ports"], f"{where}.ports", 1024))
    return Rule(rule_id, action, raw["src_vlan"], raw["dst_vlan"], network, protocol, ports)


def _address(value: Any, where: str, vlan: Vlan) -> str:
    """Check a literal host address inside a VLAN. Names would need a lookup, and ranges
    would be a scan, so both are refused. So are addresses that do not name one host."""
    try:
        if not isinstance(value, str) or "%" in value:
            raise ValueError
        ip = ipaddress.ip_address(netflow.canonical_ip(value))
    except ValueError:
        raise GooseFenceError(f"{where} must be one literal IP address, not a name or a range") from None
    if ip.is_unspecified or ip.is_multicast or ip.is_loopback or str(ip) == "255.255.255.255":
        raise GooseFenceError(f"{where} is not the address of a single host")
    network = next((n for n in vlan.networks if ip in n), None)
    if network is None:
        raise GooseFenceError(f"{where} is not inside VLAN {vlan.name}")
    # The first address of an IPv6 network means "any router" and the last IPv4 one "everyone".
    if network.num_addresses > 2 and (
            ip == network.network_address or (ip.version == 4 and ip == network.broadcast_address)):
        raise GooseFenceError(f"{where} is a network or broadcast address")
    return str(ip)


def parse_active(raw: Any, vlans: dict[str, Vlan]) -> ActiveChecks:
    """Check the active_checks section. It is checked in full even while it is disabled, and
    the hard limits cannot be raised by any setting."""
    where = "active_checks"
    limits = {  # name -> (default, lowest, highest)
        "max_connections": (20, 1, 50),
        "seconds_between": (1, 1, 60),
        "timeout_seconds": (2, 1, 5),
        "max_runtime_seconds": (300, 1, 900),
        "minutes_between_runs": (60, 15, 7 * 24 * 60),
        "health_max_age_minutes": (10, 1, 60),
    }
    _fields(raw, where, "enabled probes never_probe", " ".join(limits))
    values = {name: _number(raw.get(name, default), f"{where}.{name}", low, high)
              for name, (default, low, high) in limits.items()}

    never = _fields(raw["never_probe"], f"{where}.never_probe", "addresses ports")
    never_networks = []
    for i, text in enumerate(_list(never["addresses"], f"{where}.never_probe.addresses", 256, low=0)):
        spot = f"{where}.never_probe.addresses[{i}]"
        if isinstance(text, str) and "/" not in text:  # a single address is the usual case
            text += "/128" if ":" in text else "/32"
        never_networks.append(_cidr(text, spot))
    never_ports = frozenset(_number(p, f"{where}.never_probe.ports", 1, 65535)
                            for p in _list(never["ports"], f"{where}.never_probe.ports", 1024, low=0))

    probes: dict[tuple[str, str, int], Probe] = {}
    ids: set[str] = set()
    duplicates = []
    for i, item in enumerate(_list(raw["probes"], f"{where}.probes", MAX_PROBES, low=0)):
        spot = f"{where}.probes[{i}]"
        _fields(item, spot, "id src_vlan src dst_vlan dst port", "expect")
        probe_id = _name(item["id"], f"{spot}.id")
        if probe_id in ids:
            raise GooseFenceError(f"{spot}: another probe has the same id")
        ids.add(probe_id)
        for side in ("src_vlan", "dst_vlan"):
            if not isinstance(item[side], str) or item[side] not in vlans:
                raise GooseFenceError(f"{spot}.{side} is not a declared VLAN")
        if item["src_vlan"] == item["dst_vlan"]:
            raise GooseFenceError(f"{spot}: a probe is between two different VLANs")
        probe = Probe(
            probe_id,
            item["src_vlan"], _address(item["src"], f"{spot}.src", vlans[item["src_vlan"]]),
            item["dst_vlan"], _address(item["dst"], f"{spot}.dst", vlans[item["dst_vlan"]]),
            _number(item["port"], f"{spot}.port", 1, 65535),
            0 if "expect" not in item else
            EXPECTED.index(_choice(item["expect"], f"{spot}.expect", ("reachable", "blocked")).upper()),
        )
        if (":" in probe.src) != (":" in probe.dst):
            raise GooseFenceError(f"{spot}: src and dst must both be IPv4 or both be IPv6")
        first = probes.setdefault(probe.connection, probe)
        if first is not probe:
            if first.expect != probe.expect:
                raise GooseFenceError(f"{spot} repeats probe {first.id} with another expectation")
            duplicates.append(probe_id)

    section = ActiveChecks(_flag(raw["enabled"], f"{where}.enabled"), tuple(probes.values()), tuple(duplicates),
                           tuple(never_networks), never_ports, **values)
    for probe in section.probes:
        if section.excluded(probe.dst, probe.port):
            raise GooseFenceError(f"{where}: probe {probe.id} is aimed at a target on the never_probe list")
    # Silently leaving out what does not fit would look like a check that passed.
    for name in vlans:
        if sum(p.src_vlan == name for p in section.probes) > section.max_connections:
            raise GooseFenceError(f"{where}: VLAN {name} has more probes than max_connections")
    return section


def parse_policy(raw: Any) -> Policy:
    """Check a whole policy. Anything unclear is an error, never a permission."""
    _fields(raw, "the policy", "exporters vlans rules", "default_inter_vlan learning active_checks")
    exporters = set()
    for i, text in enumerate(_list(raw["exporters"], "exporters", MAX_EXPORTERS)):
        try:
            if not isinstance(text, str):
                raise ValueError
            exporters.add(netflow.canonical_ip(text))
        except ValueError:
            raise GooseFenceError(f"exporters[{i}] must be an IP address") from None
    vlans = parse_vlans(raw["vlans"])
    rules = tuple(parse_rule(r, f"rules[{i}]", vlans)
                  for i, r in enumerate(_list(raw["rules"], "rules", MAX_RULES, low=0)))
    if len({r.id for r in rules}) != len(rules):
        raise GooseFenceError("two rules have the same id")
    default = _choice(raw.get("default_inter_vlan", "deny"), "default_inter_vlan", ("deny", "allow"))
    if default == "allow" and not any(r.action == "deny" for r in rules):
        raise GooseFenceError("default_inter_vlan is allow and there is no deny rule, so nothing would be checked")
    learning = _fields(raw.get("learning", {"enabled": False}), "learning", "enabled")
    digest = hashlib.sha256(json.dumps(raw, sort_keys=True).encode()).hexdigest()
    return Policy(frozenset(exporters), vlans, default == "deny", rules,
                  _flag(learning["enabled"], "learning.enabled"), digest,
                  parse_active(raw["active_checks"], vlans) if "active_checks" in raw else None)


def load_policy(path: Path) -> Policy:
    """Read and check the policy file."""
    return parse_policy(read_json(path, "policy", MAX_POLICY_BYTES))


# ---------------------------------------------------------------------------
# Collecting flows
# ---------------------------------------------------------------------------
class FlowTable:
    """Adds up flow records in memory, up to a fixed number of distinct flows."""

    def __init__(self, max_flows: int) -> None:
        """Start empty."""
        self.max_flows = max_flows
        self.flows: dict[FlowKey, dict[str, Any]] = {}
        self.dropped_records = 0
        self.first_ms: Optional[int] = None
        self.last_ms: Optional[int] = None

    def add(self, ts_ms: int, record: netflow.FlowRecord) -> None:
        """Count one record. Source ports are part of the key because the check for
        replies needs the exact mirrored flow."""
        key = (record["src"], record["dst"], record["proto"], record["sport"], record["dport"])
        entry = self.flows.get(key)
        if entry is None:
            if len(self.flows) >= self.max_flows:
                self.dropped_records += 1
                return
            entry = self.flows[key] = {"records": 0, "bytes": 0, "packets": 0, "counted": True,
                                       "first_ms": ts_ms, "last_ms": ts_ms}
        entry["records"] += 1
        entry["bytes"] += record["bytes"] or 0
        entry["packets"] += record["pkts"] or 0
        entry["counted"] = entry["counted"] and None not in (record["bytes"], record["pkts"])
        entry["first_ms"] = min(entry["first_ms"], ts_ms)
        entry["last_ms"] = max(entry["last_ms"], ts_ms)
        self.first_ms = ts_ms if self.first_ms is None else min(self.first_ms, ts_ms)
        self.last_ms = ts_ms if self.last_ms is None else max(self.last_ms, ts_ms)


# ---------------------------------------------------------------------------
# Learning and the frozen baseline
# ---------------------------------------------------------------------------
class Baseline:
    """A bounded set of known inter-VLAN flows, stored as a JSON file.

    Three files use this format in the data folder:
      learned.json            what learning mode has seen so far
      baseline.proposed.json  a copy for the operator to review and edit
      baseline.json           the frozen baseline, written only by the freeze command

    The source is remembered as a VLAN and not as an address. Changing client
    addresses, such as IPv6 privacy addresses, would otherwise look new every day."""

    LEARNED, PROPOSED, FROZEN = "learned.json", "baseline.proposed.json", "baseline.json"

    def __init__(self, max_flows: int = MAX_BASELINE_FLOWS) -> None:
        """Start empty."""
        self.max_flows = max_flows
        self.flows: dict[BaselineKey, dict[str, Any]] = {}
        self.dropped = 0

    def add(self, key: BaselineKey, verdict: str, flow: dict[str, Any]) -> None:
        """Record one observed flow. A full table drops new flows, which can only cause
        more alerts after freezing, never fewer."""
        entry = self.flows.get(key)
        if entry is None:
            if len(self.flows) >= self.max_flows:
                self.dropped += 1
                return
            entry = self.flows[key] = {"records": 0, "first_ms": flow["first_ms"], "last_ms": flow["last_ms"]}
        entry["verdict"] = verdict
        entry["records"] += flow["records"]
        entry["first_ms"] = min(entry["first_ms"], flow["first_ms"])
        entry["last_ms"] = max(entry["last_ms"], flow["last_ms"])

    def to_json(self, kind: str) -> dict[str, Any]:
        """The file content; kind says which of the three files it is."""
        flows = [
            {"src_vlan": src, "dst_vlan": dst, "dst": ip, "protocol": protocol_name(proto), "port": port, **entry}
            for (src, dst, ip, proto, port), entry in self.flows.items()
        ]
        flows.sort(key=lambda f: (f["src_vlan"], f["dst_vlan"], f["dst"], f["protocol"], f["port"] or 0))
        return {"version": 1, "kind": kind, "dropped": self.dropped, "flows": flows}

    @classmethod
    def load(cls, path: Path, kinds: Collection[str], max_flows: int = MAX_BASELINE_FLOWS) -> Baseline:
        """Read a file strictly: a damaged baseline is an error and not an empty one. The
        kind is checked so that a proposal copied over baseline.json is not taken for a
        frozen baseline."""
        what = path.name
        raw = _fields(read_json(path, what, MAX_BASELINE_BYTES), what, "version kind dropped flows")
        _number(raw["version"], f"{what}: version", 1, 1)
        _choice(raw["kind"], f"{what}: kind", kinds)
        baseline = cls(max_flows)
        baseline.dropped = _number(raw["dropped"], f"{what}: dropped", 0, 2**53)
        for i, item in enumerate(_list(raw["flows"], f"{what}: flows", max_flows, low=0)):
            where = f"{what}: flows[{i}]"
            _fields(item, where, "src_vlan dst_vlan dst protocol port", "verdict records first_ms last_ms")
            try:
                if not isinstance(item["dst"], str):
                    raise ValueError
                dst = netflow.canonical_ip(item["dst"])
            except ValueError:
                raise GooseFenceError(f"{where}.dst must be an IP address") from None
            text = item["protocol"]
            if not isinstance(text, str) or not (text in PROTOCOLS or re.fullmatch(r"[0-9]{1,3}", text)):
                raise GooseFenceError(f"{where}.protocol is not known")
            proto = _number(PROTOCOLS.get(text) or int(text), f"{where}.protocol", 0, 255)
            port = item["port"]
            if port is not None or proto in netflow.PORT_PROTOCOLS:
                _number(port, f"{where}.port", 1, 65535)
            key = (_name(item["src_vlan"], f"{where}.src_vlan"), _name(item["dst_vlan"], f"{where}.dst_vlan"),
                   dst, proto, port)
            if key in baseline.flows:
                raise GooseFenceError(f"{where} appears twice")
            baseline.flows[key] = {
                "verdict": _choice(item.get("verdict", "ALLOWED"), f"{where}.verdict", VERDICTS),
                **{name: _number(item.get(name, 0), f"{where}.{name}", 0, 2**63)
                   for name in ("records", "first_ms", "last_ms")},
            }
        return baseline


@contextlib.contextmanager
def data_lock(data_dir: Path) -> Iterator[None]:
    """Keep two runs from updating the files in the data folder at the same time."""
    data_dir.mkdir(parents=True, exist_ok=True)
    with (data_dir / "goosefence.lock").open("w") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        yield


def load_learned(data_dir: Path) -> Baseline:
    """What learning mode has recorded so far; empty before the first run."""
    path = data_dir / Baseline.LEARNED
    return Baseline.load(path, ("learned",)) if path.exists() else Baseline()


def load_frozen(data_dir: Path) -> Optional[Baseline]:
    """The frozen baseline, or None if the operator has not frozen one."""
    path = data_dir / Baseline.FROZEN
    return Baseline.load(path, ("frozen",)) if path.exists() else None


def freeze(proposal: Path, data_dir: Path, policy: Policy, replace: bool) -> int:
    """Put a reviewed proposal into effect and return its number of flows."""
    with data_lock(data_dir):
        target = data_dir / Baseline.FROZEN
        if target.exists() and not replace:
            raise GooseFenceError("a frozen baseline exists; use --replace to replace it")
        baseline = Baseline.load(proposal, ("proposed",))
        unknown = {name for key in baseline.flows for name in key[:2]} - set(policy.vlans)
        if unknown:
            raise GooseFenceError(f"the proposal names VLANs that the policy lacks: {', '.join(sorted(unknown))}")
        write_json(target, baseline.to_json("frozen"))
    return len(baseline.flows)


# ---------------------------------------------------------------------------
# From flows to flags, and to the verified core
# ---------------------------------------------------------------------------
class Matcher:
    """Turns flows into the 0/1 flags of goosefence-audit. Mechanical comparisons only."""

    def __init__(self, policy: Policy, flows: dict[FlowKey, dict[str, Any]], sensitive_ports: frozenset[int],
                 frozen: Optional[Baseline] = None) -> None:
        """flows is the whole run, so that a flow's mirror image can be found."""
        self.policy = policy
        self.frozen = frozen
        self.flows = flows
        self.sensitive_ports = sensitive_ports
        self._vlans: dict[str, Optional[Vlan]] = {}
        self._rules: dict[tuple[str, str, str], list[Rule]] = {}
        for rule in policy.rules:
            self._rules.setdefault((rule.action, rule.src_vlan, rule.dst_vlan), []).append(rule)

    def vlan(self, address: Optional[str]) -> Optional[Vlan]:
        """VLAN of an address, remembered because addresses repeat a lot."""
        if address is None:
            return None
        if address not in self._vlans:
            self._vlans[address] = self.policy.vlan_of(address)
        return self._vlans[address]

    def rules(self, key: FlowKey, action: str) -> list[str]:
        """Ids of the matching rules; none unless the flow is between two declared VLANs."""
        src, dst, proto, _sport, dport = key
        a, b = self.vlan(src), self.vlan(dst)
        if a is None or b is None or a is b:
            return []
        return [r.id for r in self._rules.get((action, a.name, b.name), ())
                if r.matches(dst, proto, dport)]  # type: ignore[arg-type]

    def baseline_key(self, key: FlowKey) -> Optional[BaselineKey]:
        """How a baseline names this flow; None if it is incomplete or not between VLANs."""
        src, dst, proto, _sport, dport = key
        a, b = self.vlan(src), self.vlan(dst)
        if a is None or b is None or a is b or proto is None or (proto in netflow.PORT_PROTOCOLS and dport is None):
            return None
        return a.name, b.name, dst, proto, dport  # type: ignore[return-value]

    def flags(self, key: FlowKey) -> dict[str, bool]:
        """All flags of one flow, by name."""
        src, dst, proto, sport, dport = key
        a, b = self.vlan(src), self.vlan(dst)
        mirror = (dst, src, proto, dport, sport)
        mirrored = None not in key and mirror in self.flows  # ICMP and the like have no ports: no mirror
        return {
            "addresses_known": src is not None and dst is not None,
            "endpoints_mapped": a is not None and b is not None,
            "same_vlan": a is not None and a is b,
            "service_known": proto is not None and (proto not in netflow.PORT_PROTOCOLS or dport is not None),
            "deny_match": bool(self.rules(key, "deny")),
            "allow_match": bool(self.rules(key, "allow")),
            "default_deny": self.policy.default_deny,
            "mirror_allow_match": mirrored and bool(self.rules(mirror, "allow")),
            "mirror_deny_match": mirrored and bool(self.rules(mirror, "deny")),
            "restricted_source": a is not None and a.restricted,
            "sensitive_port": dport in self.sensitive_ports,
            "unprivileged_port": dport is not None and dport >= 1024,
            "learning": self.policy.learning,
            "baseline_frozen": self.frozen is not None,
            "in_baseline": self.frozen is not None and self.baseline_key(key) in self.frozen.flows,
        }


# What an answer of goosefence-audit looks like in each mode: field -> its type, or the
# tuple of names for a code, which must come with a matching "<field>_name".
FLOW_ANSWER = {"verdict": VERDICTS, "severity": SEVERITIES, "alert": bool, "deviates": bool, "learn": bool}
PLAN_ANSWER = {"expected": EXPECTED, "decision": DECISIONS}
KNOWN_ANSWER = {"known": bool}
RESULT_ANSWER = {"expected": EXPECTED, "verdict": PROBE_VERDICTS, "severity": SEVERITIES, "report": PROBE_REPORTS}


def _check_answer(raw: Any, shape: dict[str, Any]) -> dict[str, Any]:
    """Refuse an answer that does not look exactly like one from goosefence-audit."""
    kinds: dict[str, type] = {"key": str}
    for name, kind in shape.items():
        kinds[name] = int if isinstance(kind, tuple) else kind
        if isinstance(kind, tuple) and name != "severity":  # the severity comes without a name
            kinds[f"{name}_name"] = str
    if not isinstance(raw, dict) or set(raw) != set(kinds) or any(type(raw[k]) is not t for k, t in kinds.items()):
        raise ScorerError("goosefence-audit returned a malformed result")
    for name, kind in shape.items():
        if isinstance(kind, tuple) and not (
                0 <= raw[name] < len(kind) and raw.get(f"{name}_name", kind[raw[name]]) == kind[raw[name]]):
            raise ScorerError("goosefence-audit returned an unknown verdict or severity")
    return raw


def ask_core(rows: list[dict[str, int]], columns: tuple[str, ...], shape: dict[str, Any], binary: str, timeout: int,
             mode: Optional[str] = None) -> list[dict[str, Any]]:
    """Ask the verified core about every row. Exactly one valid answer per row, or ScorerError."""
    text = "".join("\t".join([f"f{i}", *(str(int(row[c])) for c in columns)]) + "\n" for i, row in enumerate(rows))
    try:
        proc = subprocess.run([binary, mode] if mode else [binary], input=text, capture_output=True, text=True,
                              timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        raise ScorerError(f"goosefence-audit took longer than {timeout} s") from None
    except (OSError, UnicodeError) as exc:
        reason = exc.strerror if isinstance(exc, OSError) else "unreadable output"
        raise ScorerError(f"goosefence-audit could not be used: {reason}") from None
    if proc.returncode != 0:
        raise ScorerError(f"goosefence-audit failed (exit status {proc.returncode})")
    answers: dict[str, dict[str, Any]] = {}
    for line in proc.stdout.splitlines():
        try:
            answer = _check_answer(json.loads(line), shape)
        except (ValueError, RecursionError):
            raise ScorerError("goosefence-audit returned a malformed result") from None
        if answer["key"] in answers:
            raise ScorerError("goosefence-audit returned two results for one row")
        answers[answer["key"]] = answer
    if set(answers) != {f"f{i}" for i in range(len(rows))}:
        raise ScorerError("goosefence-audit did not return exactly one result per row")
    return [answers[f"f{i}"] for i in range(len(rows))]


def score(rows: list[dict[str, bool]], binary: str, timeout: int) -> list[dict[str, Any]]:
    """The core's verdicts on observed flows."""
    return ask_core(rows, FLAGS, FLOW_ANSWER, binary, timeout)


# ---------------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------------
def protocol_name(number: Optional[int]) -> Optional[str]:
    """Name of a protocol number, or the number itself as text."""
    return None if number is None else PROTOCOL_NAMES.get(number, str(number))


def build_findings(matcher: Matcher, keys: list[FlowKey], answers: list[dict[str, Any]],
                   known: dict[FlowKey, str]) -> list[dict[str, Any]]:
    """Merge alerting flows that differ only in the source port, most severe first. The
    verdict and severity are the core's and are part of the grouping key, so merging
    cannot change them. Known test connections stay apart from real traffic and come last,
    so that they cannot push it out of a full list."""
    groups: dict[tuple, dict[str, Any]] = {}
    for key, answer in zip(keys, answers):
        if not answer["alert"]:
            continue
        src, dst, proto, _sport, dport = key
        flow = matcher.flows[key]
        group = (src, dst, proto, dport, answer["verdict"], answer["severity"], answer["deviates"],
                 known.get(key))
        found = groups.get(group)
        if found is None:
            a, b = matcher.vlan(src), matcher.vlan(dst)
            found = groups[group] = {
                "verdict": answer["verdict_name"],
                "severity": answer["severity"],
                "severity_label": SEVERITIES[answer["severity"]],
                "deviates_from_baseline": answer["deviates"],
                "known_test": known.get(key),
                "src": src, "src_vlan": a.name if a else None, "src_vlan_id": a.id if a else None,
                "dst": dst, "dst_vlan": b.name if b else None, "dst_vlan_id": b.id if b else None,
                "protocol": protocol_name(proto), "port": dport,
                "rules": matcher.rules(key, "deny") if answer["verdict_name"] == "DENY_VIOLATION" else [],
                "meaning": EXPLAIN[answer["verdict_name"]],
                "flows": 0, "records": 0, "bytes": 0, "packets": 0,
                "first_ms": flow["first_ms"], "last_ms": flow["last_ms"],
            }
        found["flows"] += 1
        for name in ("records", "bytes", "packets"):
            found[name] += flow[name]
        found["first_ms"] = min(found["first_ms"], flow["first_ms"])
        found["last_ms"] = max(found["last_ms"], flow["last_ms"])
    return sorted(groups.values(), key=lambda f: (f["known_test"] is not None, -f["severity"], -f["last_ms"],
                                                  str(f["src"]), str(f["dst"]), str(f["protocol"]), f["port"] or 0))


def _event(finding: dict[str, Any]) -> dict[str, Any]:
    """One finding as a GooseWatch event."""
    service = finding["protocol"].upper() if finding["protocol"] else "unknown protocol"
    if finding["port"]:
        service += f"/{finding['port']}"
    source = f"{finding['src'] or 'unknown'} ({finding['src_vlan'] or 'no declared VLAN'})"
    target = f"{finding['dst'] or 'unknown'} ({finding['dst_vlan'] or 'no declared VLAN'})"
    known = finding["known_test"]
    identity = json.dumps([finding[k] for k in ("src", "dst", "protocol", "port", "verdict", "first_ms")]
                          + [known] * bool(known))
    rules = f" Rule: {', '.join(finding['rules'])}." if finding["rules"] else ""
    test = f" This is GooseFence's own test connection {known}." if known else ""
    return {
        # The same flows give the same id, so submitting a file twice adds no events.
        "id": f"{TOOL_ID}:{hashlib.sha256(identity.encode()).hexdigest()[:24]}",
        "ts_ms": finding["last_ms"],
        "kind": "vlan_policy",
        "event_key": f"GOOSEFENCE_{finding['verdict']}",
        "title": f"VLAN rule check: {finding['src_vlan'] or 'unknown'} to {finding['dst_vlan'] or 'unknown'},"
                 f" {service}",
        "message": f"{source} to {target}, {service}, {finding['records']} flow record(s)."
                   f" {finding['meaning']}{rules}{test} Alert only, nothing was blocked.",
        "src_ip": finding["src"] or "", "src_vlan": finding["src_vlan_id"] or 0,
        "src_network": finding["src_vlan"] or "",
        "dst_ip": finding["dst"] or "", "dst_vlan": finding["dst_vlan_id"] or 0,
        "dst_network": finding["dst_vlan"] or "", "dst_port": finding["port"] or 0,
        "proto": (finding["protocol"] or "").upper(),
        "risk_code": finding["severity"], "risk_label": finding["severity_label"],
        "flags_mask": 0,  # GooseWatch gives the bits meanings that do not apply here
        "flags_csv": ",".join([finding["verdict"].lower()] + ["new_to_baseline"] * finding["deviates_from_baseline"]
                              + ["known_test"] * bool(known)),
        "actionable": int(not known), "known_noise": int(bool(known)),
        **({"noise_reason": f"goosefence test connection {known}"} if known else {}),
    }


def ingest_payload(report: dict[str, Any]) -> dict[str, Any]:
    """The report as a POST /api/ingest body ("GooseWatch Commander Plugin Contract")."""
    metadata = {k: report[k] for k in ("mode", "window", "exports", "flows", "verdicts", "findings_total",
                                       "known_tests")}
    metadata["learning"] = report["learning"]["enabled"]
    metadata["baseline_frozen"] = report["learning"]["baseline_frozen"]
    metadata["events_omitted"] = max(0, report["findings_total"] - MAX_EVENTS)
    events = [_event(f) for f in report["findings"][:MAX_EVENTS]]
    return _payload(report, metadata, events, report["flows"]["distinct"])


def _payload(report: dict[str, Any], metadata: dict[str, Any], events: list[dict[str, Any]],
             rows: int) -> dict[str, Any]:
    """Wrap events the way POST /api/ingest expects them."""
    metadata["run_summary"] = {
        "status": report["status"], "engine": "rattle", "rows_processed": rows,
        "duration_ms": report["duration_ms"], "error": "; ".join(report["problems"])[:300],
    }
    return {
        "tool_id": TOOL_ID, "display_name": "GooseFence", "version": VERSION,
        "description": "Check of declared rules between VLANs", "metadata": metadata, "events": events,
    }


# ---------------------------------------------------------------------------
# One run
# ---------------------------------------------------------------------------
class Run:
    """Collects exports from one source and turns them into one report."""

    def __init__(self, policy: Policy, settings: Settings, mode: str, probe_results: Collection[str] = ()) -> None:
        """mode is "listen" or "replay" and only labels the report. probe_results names the
        files that say which test connections to recognize; they are read at the end."""
        self.probe_results = probe_results
        self.policy, self.settings, self.mode = policy, settings, mode
        self.started = time.monotonic()
        self.decoder = netflow.Decoder()
        self.exporters = netflow.ExporterFilter(set(policy.exporters))
        self.table = FlowTable(settings.max_flows)
        self.source_stats: dict[str, int] = {}
        self.capture: Optional[netflow.CaptureWriter] = None
        self.frozen = load_frozen(settings.data_dir)
        if policy.learning:
            load_learned(settings.data_dir)  # find a damaged file now, not after hours of listening
        self.interrupted = False

    def collect(self, datagrams: Iterable[tuple[int, str, bytes]]) -> None:
        """Decode and add up everything the source yields. Ctrl-C ends a run early, but
        what was collected is still checked."""
        try:
            for ts_ms, exporter, data in datagrams:
                if not self.exporters.accept(exporter):
                    continue
                records = self.decoder.decode(data, exporter)
                if self.capture:
                    self.capture.add(ts_ms, exporter, data, self.decoder.capture_safe)
                for record in records:
                    self.table.add(ts_ms, record)
        except KeyboardInterrupt:
            self.interrupted = True

    def problems(self) -> list[str]:
        """Everything that made this run see less than it should have."""
        stats, out = self.decoder.stats, []
        if not self.exporters.accepted:
            out.append("no export arrived from a listed exporter, so nothing was checked")
        if self.interrupted:
            out.append("the run was stopped early")
        for count, text in (
            (self.exporters.refused_total, "datagram(s) came from senders that are not listed exporters"),
            (stats["sets_without_template"], "data set(s) arrived before their template and are unknown"),
            (stats["templates_dropped"], "template(s) were dropped because the template table is full"),
            (stats["templates_malformed"] + stats["malformed_sets"] + stats["malformed_datagrams"],
             "damaged part(s) of exports could not be read"),
            (self.table.dropped_records, "flow record(s) were dropped because the flow table is full"),
            (self.source_stats.get("capture_truncated", 0), "capture file ended in the middle of an entry"),
        ):
            if count:
                out.append(f"{count} {text}")
        return out

    def known_tests(self, problems: list[str]) -> dict[FlowKey, str]:
        """The flows that are recorded test connections, with the probe's id. An unusable file
        is a problem, and its connections are then reported like any other traffic."""
        records: dict[FlowKey, list[tuple[str, int]]] = {}
        for name in self.probe_results:
            try:
                results = load_results(Path(name), self.policy)["results"].values()
            except GooseFenceError as exc:
                problems.append(f"no test connection was recognized from a result file: {exc}")
                continue
            for r in results:
                if r["src_port"] is not None:
                    tcp = PROTOCOLS["tcp"]
                    for key in ((r["src"], r["dst"], tcp, r["src_port"], r["port"]),
                                (r["dst"], r["src"], tcp, r["port"], r["src_port"])):  # and the answers to it
                        records.setdefault(key, []).append((r["id"], r["ts_ms"]))
        found = [(key, probe_id, ts_ms) for key, tests in records.items() if key in self.table.flows
                 for probe_id, ts_ms in tests]
        if not found:
            return {}
        rows = []
        for key, _probe_id, ts_ms in found:
            flow = self.table.flows[key]
            rows.append({
                "exact_connection": True,  # looked up by both addresses and both ports
                "in_time": ts_ms - TEST_FLOW_BEFORE_MS <= flow["first_ms"]
                and flow["last_ms"] <= ts_ms + TEST_FLOW_AFTER_MS,
                "without_data": flow["counted"] and 0 < flow["packets"] <= TEST_FLOW_MAX_PACKETS
                and 0 < flow["bytes"] <= TEST_FLOW_MAX_BYTES,
            })
        answers = ask_core(rows, KNOWN_COLUMNS, KNOWN_ANSWER, self.settings.rattle_bin, self.settings.rattle_timeout,
                           "--known")
        return {key: probe_id for (key, probe_id, _ts_ms), answer in zip(found, answers) if answer["known"]}

    def learn(self, matcher: Matcher, keys: list[FlowKey], answers: list[dict[str, Any]],
              known: dict[FlowKey, str]) -> dict[str, Any]:
        """Add the flows that the core released for learning, and write a new proposal. Test
        connections are left out: the first real use of their path should still be noticed.
        The policy and the frozen baseline are not touched."""
        data_dir = self.settings.data_dir
        with data_lock(data_dir):
            learned = load_learned(data_dir)
            before = len(learned.flows), learned.dropped
            for key, answer in zip(keys, answers):
                name = matcher.baseline_key(key)
                if answer["learn"] and name is not None and key not in known:
                    learned.add(name, answer["verdict_name"], matcher.flows[key])
            write_json(data_dir / Baseline.LEARNED, learned.to_json("learned"))
            write_json(data_dir / Baseline.PROPOSED, learned.to_json("proposed"))
        return {"known_flows": len(learned.flows), "new_flows": len(learned.flows) - before[0],
                "dropped": learned.dropped - before[1]}

    def report(self) -> tuple[dict[str, Any], int]:
        """Have the verified core judge the flows and build the report and exit status."""
        keys = list(self.table.flows)
        matcher = Matcher(self.policy, self.table.flows, self.settings.sensitive_ports, self.frozen)
        learning = {"enabled": self.policy.learning, "baseline_frozen": self.frozen is not None}
        problems, status = self.problems(), 0
        findings: list[dict[str, Any]] = []
        verdicts = dict.fromkeys(VERDICTS, 0)
        try:
            answers = score([matcher.flags(k) for k in keys], self.settings.rattle_bin, self.settings.rattle_timeout)
            known = self.known_tests(problems)
            findings = build_findings(matcher, keys, answers, known)
            verdicts.update(Counter(a["verdict_name"] for a in answers))
            if verdicts["COULD_NOT_CHECK"]:
                problems.append(f"{verdicts['COULD_NOT_CHECK']} flow(s) lack a field and could not be checked")
            if self.policy.learning:
                learning.update(self.learn(matcher, keys, answers, known))
                if learning["dropped"]:
                    problems.append(f"{learning['dropped']} new flow(s) were not learned because the state is full")
        except ScorerError as exc:
            # Say so for every flow. Guessing here could report a violation as allowed.
            problems.insert(0, f"couldn't check any flow: {exc}")
            verdicts["COULD_NOT_CHECK"] = len(keys)
            status = 3
        if len(findings) > MAX_FINDINGS:
            problems.append(f"{len(findings) - MAX_FINDINGS} finding(s) are counted but not listed")
        report = {
            "tool": TOOL_ID, "version": VERSION, "mode": self.mode,
            "status": "error" if status else "degraded" if problems else "ok",
            "problems": problems,
            "policy_sha256": self.policy.digest,
            "window": {"first_ms": self.table.first_ms, "last_ms": self.table.last_ms},
            "duration_ms": int((time.monotonic() - self.started) * 1000),
            "exports": {"accepted": self.exporters.accepted, "refused_total": self.exporters.refused_total,
                        "refused": self.exporters.refused, **self.decoder.stats},
            "flows": {"distinct": len(keys), "records": sum(f["records"] for f in self.table.flows.values()),
                      "dropped_records": self.table.dropped_records},
            "verdicts": verdicts,
            "learning": learning,
            "findings_total": len(findings),
            "known_tests": sum(f["known_test"] is not None for f in findings),
            "findings": findings[:MAX_FINDINGS],
            "note": "Only traffic that the gateway exports is seen."
                    " No violation does not prove that a path is blocked.",
        }
        if self.capture:
            report["capture"] = self.capture.stats
        return report, status


# ---------------------------------------------------------------------------
# Opt-in test connections
# ---------------------------------------------------------------------------
def probe_flags(policy: Policy, settings: Settings, probe: Probe) -> dict[str, bool]:
    """How the policy sees a probe's connection, matched by the same code as observed flows."""
    matcher = Matcher(policy, {}, settings.sensitive_ports)
    flags = matcher.flags((probe.src, probe.dst, PROTOCOLS["tcp"], None, probe.port))
    return {name: flags[name] for name in ("endpoints_mapped", "same_vlan", "deny_match", "allow_match", "default_deny",
                                           "restricted_source", "sensitive_port")}


def plan_probes(policy: Policy, settings: Settings, probes: Collection[Probe],
                **switches: bool) -> list[dict[str, Any]]:
    """Ask the verified core whether each probe may be sent. switches are the flags that
    do not follow from the policy text."""
    section = policy.active
    rows = [{
        **probe_flags(policy, settings, probe),
        "honeypot": section is None or section.excluded(probe.dst, probe.port),
        "target_listed": section is not None and probe in section.probes,
        "written": probe.expect,
        **switches,
    } for probe in probes]
    return ask_core(rows, PLAN_COLUMNS, PLAN_ANSWER, settings.rattle_bin, settings.rattle_timeout, "--plan")


def describe_probe(probe: Probe) -> dict[str, Any]:
    """A probe as it appears in result files and reports."""
    return {name: getattr(probe, name) for name in ("id", "src_vlan", "src", "dst_vlan", "dst", "port")}


def dry_run(policy: Policy, settings: Settings, probes: Collection[Probe]) -> dict[str, Any]:
    """List what a run would do. This opens no socket at all, so it cannot tell whether the
    source addresses belong to this machine; a real run checks that."""
    assert policy.active is not None
    plans = plan_probes(policy, settings, probes, policy_enabled=policy.active.enabled, command_enabled=False,
                        dry_run=True, source_matches=True, limits_remaining=True)
    listed = [{**describe_probe(p), "expected": a["expected_name"], "decision": a["decision_name"]}
              for p, a in zip(probes, plans)]
    return {
        "tool": TOOL_ID, "mode": "dry-run", "enabled_in_policy": policy.active.enabled,
        "duplicates_left_out": list(policy.active.duplicates),
        "connections": [x for x in listed if x["decision"] == "WOULD_SEND"],
        "refused": [x for x in listed if x["decision"] != "WOULD_SEND"],
    }


def run_probe(args: argparse.Namespace, policy: Policy, settings: Settings) -> int:
    """The probe command."""
    if policy.active is None:
        raise GooseFenceError("the policy has no active_checks section")
    probes = [p for p in policy.active.probes if p.src_vlan == args.vlan]
    if not probes:
        raise GooseFenceError("the policy lists no probe from this VLAN")
    if args.dry_run:
        print(json.dumps(dry_run(policy, settings, probes), indent=1))
        return 0

    # Ask before anything else happens: without both enable steps no socket is even created.
    first = plan_probes(policy, settings, probes, policy_enabled=still_enabled(policy, settings),
                        command_enabled=args.active, dry_run=False, source_matches=True, limits_remaining=True)
    if any(a["decision_name"] == "NOT_ENABLED" for a in first):
        raise RefusedError("test connections are off; they need \"enabled\": true in the policy's active_checks,"
                           f" --active on the command line, and no {STOP_FILE} file in the data folder")
    with probe_lock(settings.data_dir):
        check_interval(settings.data_dir, policy.active.minutes_between_runs)
        results, status = send_probes(policy, settings, probes, args.active)
        path = Path(args.results) if args.results else settings.data_dir / "probe-results.json"
        write_json(path, {"version": 1, "kind": "probe_results", "policy_sha256": policy.digest, "vlan": args.vlan,
                          **results})
    sent = sum(r["outcome"] != "NOT_ATTEMPTED" for r in results["results"])
    print(f"goosefence: {sent} of {len(probes)} connection(s) tried"
          + (f"; stopped: {results['stopped']}" if results["stopped"] else ""))
    return status


STOP_FILE = "probes.disabled"  # an empty file with this name in the data folder stops all probes


def still_enabled(policy: Policy, settings: Settings) -> bool:
    """Read the switches again: the stop file, and the policy file itself. Any change to the
    policy during a run also counts as off, because the run no longer matches it."""
    if (settings.data_dir / STOP_FILE).exists() or policy.active is None or not policy.active.enabled:
        return False
    try:
        return load_policy(settings.policy).digest == policy.digest
    except GooseFenceError:
        return False


@contextlib.contextmanager
def probe_lock(data_dir: Path) -> Iterator[None]:
    """Allow one probe run at a time. Refuses instead of waiting, so runs cannot queue up."""
    data_dir.mkdir(parents=True, exist_ok=True)
    with (data_dir / "goosefence-probe.lock").open("w") as fh:
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RefusedError("another probe run is active") from None
        yield


def check_interval(data_dir: Path, minutes: int) -> None:
    """Refuse a run that comes too soon after the last one, and note the start of this one.
    A start time in the future (a clock that was wrong) refuses as well."""
    path = data_dir / "probe-last-run.json"
    now = int(time.time() * 1000)
    if path.exists():
        raw = _fields(read_json(path, path.name, 4096), path.name, "started_ms")
        last = _number(raw["started_ms"], f"{path.name}: started_ms", 0, 2**53)
        if now - last < minutes * 60_000:
            raise RefusedError(f"the last probe run started less than {minutes} minutes ago")
    write_json(path, {"started_ms": now})


def send_probes(policy: Policy, settings: Settings, probes: list[Probe], command_enabled: bool
                ) -> tuple[dict[str, Any], int]:
    """Open the listed connections one after another. The core is asked again right before
    each one, with the switches, the source address and the limits as they are then."""
    section = policy.active
    assert section is not None
    results = [{**describe_probe(p), "src_port": None, "ts_ms": None, "decision": None, "outcome": "NOT_ATTEMPTED"}
               for p in probes]
    started_ms, started = int(time.time() * 1000), time.monotonic()
    connections, stopped, status = 0, None, 0

    def time_left() -> float:
        """Seconds until the limit for the whole run."""
        return section.max_runtime_seconds - (time.monotonic() - started)

    try:
        for probe, result in zip(probes, results):
            if connections:
                time.sleep(min(section.seconds_between, max(0.0, time_left())))
            enabled = still_enabled(policy, settings)
            answer = plan_probes(
                policy, settings, [probe], policy_enabled=enabled, command_enabled=command_enabled, dry_run=False,
                source_matches=enabled and active.can_bind(probe.src),
                limits_remaining=connections < section.max_connections and time_left() >= section.timeout_seconds,
            )[0]
            if answer["decision_name"] != "SEND":
                result["decision"] = answer["decision_name"]
            if answer["decision_name"] == "NOT_ENABLED":
                stopped = "test connections were switched off or the policy changed"
                break
            if answer["decision_name"] != "SEND":
                continue
            if time_left() < section.timeout_seconds:  # the core itself took too long to answer
                result["decision"] = "LIMIT_REACHED"
                continue
            connections += 1
            # Set together, and before connecting: an interrupted connection is on record as ERROR.
            result.update(ts_ms=int(time.time() * 1000), decision="SEND", outcome="ERROR")
            result["outcome"], result["src_port"] = active.connect_once(probe.src, probe.dst, probe.port,
                                                                        section.timeout_seconds)
    except KeyboardInterrupt:
        stopped = "interrupted"
    except ScorerError as exc:
        stopped, status = f"couldn't check: {exc}", 3
    return {"started_ms": started_ms, "ended_ms": int(time.time() * 1000), "stopped": stopped,
            "results": results}, status


# ---------------------------------------------------------------------------
# Evaluating collected results
# ---------------------------------------------------------------------------
def load_results(path: Path, policy: Policy) -> dict[str, Any]:
    """Read one result file. Every result must belong to a probe that this policy lists in
    exactly the same way: results that fit nothing are an error and not silently ignored."""
    what = path.name
    raw = _fields(read_json(path, what, MAX_BASELINE_BYTES), what,
                  "version kind policy_sha256 vlan started_ms ended_ms stopped results")
    _number(raw["version"], f"{what}: version", 1, 1)
    _choice(raw["kind"], f"{what}: kind", ("probe_results",))
    for name in ("started_ms", "ended_ms"):
        _number(raw[name], f"{what}: {name}", 0, 2**53)
    if raw["stopped"] is not None and not isinstance(raw["stopped"], str):
        raise GooseFenceError(f"{what}: stopped must be text or null")
    listed = {p.id: p for p in policy.active.probes if p.src_vlan == raw["vlan"]} if policy.active else {}
    if not listed:
        raise GooseFenceError(f"{what}: the policy lists no probe from this VLAN")
    found: dict[str, dict[str, Any]] = {}
    for i, item in enumerate(_list(raw["results"], f"{what}: results", MAX_PROBES, low=0)):
        where = f"{what}: results[{i}]"
        _fields(item, where, "id src_vlan src src_port dst_vlan dst port ts_ms decision outcome")
        probe = listed.get(item["id"]) if isinstance(item["id"], str) else None
        if probe is None or describe_probe(probe) != {k: item[k] for k in describe_probe(probe)}:
            raise GooseFenceError(f"{where} is not a probe of this policy")
        if probe.id in found:
            raise GooseFenceError(f"{where} appears twice")
        _choice(item["outcome"], f"{where}.outcome", OUTCOMES)
        attempted = item["outcome"] != "NOT_ATTEMPTED"
        if item["decision"] is not None:
            _choice(item["decision"], f"{where}.decision", DECISIONS)
        if attempted != (item["decision"] == "SEND") or attempted != (item["ts_ms"] is not None):
            raise GooseFenceError(f"{where} contradicts itself")
        if attempted:
            _number(item["ts_ms"], f"{where}.ts_ms", 0, 2**53)
        if item["src_port"] is not None:
            _number(item["src_port"], f"{where}.src_port", 1, 65535)
        if (item["src_port"] is not None) != attempted and item["outcome"] != "ERROR":
            raise GooseFenceError(f"{where}.src_port does not fit the outcome")
        found[probe.id] = item
    raw["results"] = found
    return raw


class HealthSnapshot:
    """What the operator's own monitoring says about probes and targets, with times."""

    def __init__(self, path: Optional[Path], max_age_minutes: int) -> None:
        """Read the snapshot strictly. Without a file everything counts as missing."""
        self.max_age_ms = max_age_minutes * 60_000
        self.entries: dict[tuple, tuple[bool, int]] = {}
        if path is None:
            return
        what = path.name
        raw = _fields(read_json(path, what, MAX_BASELINE_BYTES), what, "version probes targets")
        _number(raw["version"], f"{what}: version", 1, 1)
        for kind, names in (("probes", "src"), ("targets", "dst port")):
            for i, item in enumerate(_list(raw[kind], f"{what}: {kind}", 5000, low=0)):
                where = f"{what}: {kind}[{i}]"
                _fields(item, where, f"{names} up checked_ms")
                address = item["src" if kind == "probes" else "dst"]
                try:
                    if not isinstance(address, str):
                        raise ValueError
                    key: tuple = (netflow.canonical_ip(address),)
                except ValueError:
                    raise GooseFenceError(f"{where} needs a literal IP address") from None
                if kind == "targets":
                    key += (_number(item["port"], f"{where}.port", 1, 65535),)
                if key in self.entries:
                    raise GooseFenceError(f"{where} appears twice")
                self.entries[key] = (_flag(item["up"], f"{where}.up"),
                                     _number(item["checked_ms"], f"{where}.checked_ms", 0, 2**53))

    def at(self, key: tuple, ts_ms: Optional[int]) -> str:
        """State of a probe (address,) or target (address, port) at the time of a connection.
        Information from long before or long after that moment says nothing about it."""
        if key not in self.entries or ts_ms is None:
            return "MISSING"
        up, checked_ms = self.entries[key]
        if abs(ts_ms - checked_ms) > self.max_age_ms:
            return "STALE"
        return "UP" if up else "DOWN"


def evaluate_results(files: list[dict[str, Any]], health: HealthSnapshot, policy: Policy, settings: Settings
                     ) -> tuple[dict[str, Any], int]:
    """Have the verified core judge collected results and build the report and exit status."""
    section = policy.active
    assert section is not None
    begun, now = time.monotonic(), int(time.time() * 1000)
    problems, status = [], 0
    checks: list[dict[str, Any]] = []
    rows: list[dict[str, int]] = []
    by_vlan = {data["vlan"]: data for data in files}
    for name in sorted({p.src_vlan for p in section.probes}):
        data = by_vlan.get(name)
        if data is None:
            problems.append(f"there are no results from VLAN {name}")
        else:
            if data["stopped"]:
                problems.append(f"the run in VLAN {name} was stopped early")
            if data["policy_sha256"] != policy.digest:
                problems.append(f"the probe in VLAN {name} used another version of the policy")
            if not -5 * 60_000 <= now - data["ended_ms"] <= 2 * section.minutes_between_runs * 60_000:
                problems.append(f"the results from VLAN {name} are not current")
        for probe in (p for p in section.probes if p.src_vlan == name):
            # A listed probe without a result is judged as well, so that it cannot go unnoticed.
            result = {"ts_ms": None, "decision": None, "outcome": "NOT_ATTEMPTED"}
            missing = "there is no result file from this VLAN" if data is None else None
            if data is not None:
                result = data["results"].get(probe.id, result)
                missing = None if probe.id in data["results"] else "it is not in the result file"
            states = (health.at((probe.src,), result["ts_ms"]),
                      health.at((probe.dst, probe.port), result["ts_ms"]))
            checks.append({**describe_probe(probe), "src_vlan_id": policy.vlans[probe.src_vlan].id,
                           "dst_vlan_id": policy.vlans[probe.dst_vlan].id,
                           "ts_ms": result["ts_ms"], "run_ended_ms": data["ended_ms"] if data else None,
                           "decision": result["decision"], "outcome": result["outcome"],
                           "probe_health": states[0], "target_health": states[1], "missing": missing})
            rows.append({**probe_flags(policy, settings, probe), "outcome": OUTCOMES.index(result["outcome"]),
                         "probe_health": HEALTH.index(states[0]), "target_health": HEALTH.index(states[1])})

    verdicts = dict.fromkeys(PROBE_VERDICTS, 0)
    try:
        answers = ask_core(rows, RESULT_COLUMNS, RESULT_ANSWER, settings.rattle_bin, settings.rattle_timeout,
                           "--result")
        for check, answer in zip(checks, answers):
            verdict = answer["verdict_name"]
            verdicts[verdict] += 1
            check.update(expected=answer["expected_name"], verdict=verdict, severity=answer["severity"],
                         severity_label=SEVERITIES[answer["severity"]], reported_as=answer["report_name"],
                         meaning=EXPLAIN_PROBE[verdict])
            missing = check.pop("missing")
            if answer["report_name"] == "SUMMARY":
                check["reason"] = missing or untested_reason(check)
        checks.sort(key=lambda c: -c["severity"])
        if verdicts["COULD_NOT_TEST"]:
            problems.append(f"{verdicts['COULD_NOT_TEST']} connection(s) could not be tested")
    except ScorerError as exc:
        problems.insert(0, f"couldn't check any result: {exc}")
        verdicts["COULD_NOT_TEST"], checks, status = len(rows), [], 3
    return {
        "tool": TOOL_ID, "version": VERSION, "mode": "active",
        "status": "error" if status else "degraded" if problems else "ok",
        "problems": problems, "policy_sha256": policy.digest,
        "duration_ms": int((time.monotonic() - begun) * 1000),
        "verdicts": verdicts,
        "findings_total": sum(c["reported_as"] == "EVENT" for c in checks),
        "untested_total": sum(c["reported_as"] == "SUMMARY" for c in checks),
        "checks": checks,
        "note": "Only the listed connections were tested, at the time shown.",
    }, status


def untested_reason(check: dict[str, Any]) -> str:
    """Why a path could not be tested, in words. This explains the core's verdict and has no
    influence on it."""
    if check["outcome"] == "NOT_ATTEMPTED":
        return NOT_SENT.get(check["decision"], "the run ended before this connection")
    if check["outcome"] == "ERROR":
        return "the probe machine had a local error or the run was interrupted"
    if check["expected"] == "BLOCKED" and check["outcome"] in ("REFUSED", "UNREACHABLE"):
        return f"{check['outcome'].lower()}, and the firewall or the target may have answered"
    states = [f"{side} health is {check[f'{side}_health'].lower()}" for side in ("probe", "target")
              if check[f"{side}_health"] != "UP"]
    return f"{check['outcome'].lower().replace('_', ' ')}, but " + " and ".join(states)


def _untested_event(checks: list[dict[str, Any]]) -> dict[str, Any]:
    """One event for all paths of this evaluation that could not be tested. The message names
    as many as fit; raw_json always holds the complete list."""
    paths = [{**{k: c[k] for k in ("id", "src_vlan", "src", "dst_vlan", "dst", "port", "ts_ms", "run_ended_ms")},
              "reason": c["reason"]} for c in checks]
    worst = max(checks, key=lambda c: c["severity"])  # the core gives all of them the same severity
    message = f"GooseFence could not test {len(paths)} listed path(s). This is not a pass."
    for i, path in enumerate(paths):
        line = f" {path['id']}: {path['src']} to {path['dst']}, TCP/{path['port']}: {path['reason']}."
        if len(message) + len(line) > MAX_MESSAGE - 100:
            message += f" {len(paths) - i} more are in the report."
            break
        message += line
    identity = json.dumps(paths, sort_keys=True)
    return {
        # The same files give the same id, so submitting an evaluation twice adds no events.
        "id": f"{TOOL_ID}:untested:{hashlib.sha256(identity.encode()).hexdigest()[:24]}",
        "ts_ms": max(p["ts_ms"] or p["run_ended_ms"] or 0 for p in paths) or int(time.time() * 1000),
        "kind": "vlan_policy",
        "event_key": "GOOSEFENCE_PROBE_COULD_NOT_TEST",
        "title": f"VLAN test connections: {len(paths)} path(s) could not be tested",
        "message": message + " Alert only, no firewall rule was changed.",
        "risk_code": worst["severity"], "risk_label": worst["severity_label"],
        "flags_mask": 0, "flags_csv": "test_connection,could_not_test",
        "actionable": 1, "known_noise": 0,
        "raw_json": json.dumps({"untested": paths}),
    }


def _probe_event(check: dict[str, Any]) -> dict[str, Any]:
    """One judged test connection as a GooseWatch event."""
    ts_ms = check["ts_ms"]
    identity = json.dumps([check[k] for k in ("id", "src", "dst", "port", "verdict")] + [ts_ms])
    return {
        "id": f"{TOOL_ID}:probe:{hashlib.sha256(identity.encode()).hexdigest()[:24]}",
        "ts_ms": ts_ms,
        "kind": "vlan_policy",
        "event_key": f"GOOSEFENCE_PROBE_{check['verdict']}",
        "title": f"VLAN test connection: {check['src_vlan']} to {check['dst_vlan']}, TCP/{check['port']}",
        "message": f"GooseFence's own test {check['id']} from {check['src']} ({check['src_vlan']}) to {check['dst']}"
                   f" ({check['dst_vlan']}), TCP/{check['port']}: {check['outcome'].lower().replace('_', ' ')}."
                   f" {check['meaning']} Alert only, no firewall rule was changed.",
        "src_ip": check["src"], "src_vlan": check["src_vlan_id"], "src_network": check["src_vlan"],
        "dst_ip": check["dst"], "dst_vlan": check["dst_vlan_id"], "dst_network": check["dst_vlan"],
        "dst_port": check["port"], "proto": "TCP",
        "risk_code": check["severity"], "risk_label": check["severity_label"],
        "flags_mask": 0, "flags_csv": f"test_connection,{check['verdict'].lower()}",
        "actionable": 1, "known_noise": 0,
    }


def run_evaluate(args: argparse.Namespace, policy: Policy, settings: Settings) -> int:
    """The evaluate command: import result files and judge them. Opens no connection."""
    if policy.active is None:
        raise GooseFenceError("the policy has no active_checks section")
    files = [load_results(Path(name), policy) for name in args.files]
    if len({data["vlan"] for data in files}) != len(files):
        raise GooseFenceError("two result files come from the same VLAN")
    health = HealthSnapshot(Path(args.health) if args.health else None, policy.active.health_max_age_minutes)
    report, status = evaluate_results(files, health, policy, settings)
    events = [_probe_event(c) for c in report["checks"] if c["reported_as"] == "EVENT"]
    untested = [c for c in report["checks"] if c["reported_as"] == "SUMMARY"]
    if untested:
        events.append(_untested_event(untested))  # always fits: MAX_PROBES is not above MAX_EVENTS
    metadata = {k: report[k] for k in ("mode", "verdicts", "findings_total", "untested_total")}
    deliver(args, report, _payload(report, metadata, events[:MAX_EVENTS], len(report["checks"])))
    return status


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------
def _minutes(text: str) -> float:
    """Listening time: bounded, so that a run always ends."""
    value = float(text)
    if not math.isfinite(value) or not 0 < value <= MAX_MINUTES:
        raise argparse.ArgumentTypeError(f"must be more than 0 and at most {MAX_MINUTES}")
    return value


def build_parser() -> argparse.ArgumentParser:
    """Define the commands."""
    parser = argparse.ArgumentParser(prog="goosefence.py",
                                     description="Alert-only check of rules between VLANs")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check-policy", help="check the policy and settings, then stop")
    listen = commands.add_parser("listen", help="receive flow exports for a limited time and check them")
    listen.add_argument("--minutes", type=_minutes, default=10, help="how long to listen (default 10)")
    listen.add_argument("--capture", metavar="FILE", help="also save the exports to a new file for a later replay")
    replay = commands.add_parser("replay", help="check the exports in a capture file")
    replay.add_argument("file")
    for command in (listen, replay):
        command.add_argument("--probe-results", metavar="FILE", action="append", default=[],
                             help="mark the test connections recorded in this probe result file as known (repeatable)")
    freeze_command = commands.add_parser("freeze", help="put a reviewed baseline proposal into effect")
    freeze_command.add_argument("--proposal", metavar="FILE",
                                help=f"the reviewed file (default: {Baseline.PROPOSED} in the data folder)")
    freeze_command.add_argument("--replace", action="store_true", help="replace an existing frozen baseline")
    probe = commands.add_parser("probe", help="test the listed connections from one VLAN (opt-in, off by default)")
    probe.add_argument("--vlan", required=True, metavar="NAME", help="the VLAN that this machine is in")
    probe.add_argument("--dry-run", action="store_true", help="only list the connections; opens none")
    probe.add_argument("--active", action="store_true",
                       help="really open the connections; also needs \"enabled\": true in the policy")
    probe.add_argument("--results", metavar="FILE", help="result file (default: probe-results.json in the data folder)")
    evaluate = commands.add_parser("evaluate", help="judge collected probe result files; opens no connection")
    evaluate.add_argument("files", nargs="+", metavar="RESULTS")
    evaluate.add_argument("--health", metavar="FILE", help="snapshot that says which probes and targets were up")
    for command in (listen, replay, evaluate):
        command.add_argument("--report", metavar="FILE", help="write the report here instead of to standard output")
        command.add_argument("--ingest-file", metavar="FILE",
                             help="also write a GooseWatch /api/ingest body here (nothing is sent)")
    return parser


def run_check(args: argparse.Namespace, policy: Policy, settings: Settings) -> int:
    """The listen and replay commands."""
    run = Run(policy, settings, args.command, args.probe_results)
    try:
        if args.command == "replay":
            run.collect(netflow.read_capture(args.file, run.source_stats))
        else:
            if args.capture:
                run.capture = netflow.CaptureWriter(args.capture)
            try:
                score([], settings.rattle_bin, settings.rattle_timeout)
            except ScorerError:
                pass  # do not listen for hours in vain; report() below meets the same error and explains it
            else:
                run.collect(netflow.receive(settings.bind, settings.port, args.minutes * 60))
    finally:
        if run.capture:
            run.capture.close()
    report, status = run.report()
    deliver(args, report, ingest_payload(report))
    return status


def deliver(args: argparse.Namespace, report: dict[str, Any], payload: dict[str, Any]) -> None:
    """Write the report and, if asked for, the GooseWatch file. Nothing is sent."""
    if args.ingest_file:
        write_json(Path(args.ingest_file), payload)
    if args.report:
        write_json(Path(args.report), report)
        print(f"goosefence: {report['status']}, {report['findings_total']} finding(s)")
    else:
        print(json.dumps(report, indent=1))
    for problem in report["problems"]:
        print(f"goosefence: {problem}", file=sys.stderr)


def main(argv: Optional[list[str]] = None) -> int:
    """Run one command and return the exit status."""
    args = build_parser().parse_args(argv)
    try:
        settings = load_settings()
        policy = load_policy(settings.policy)
        if args.command == "check-policy":
            print(f"goosefence: the policy is valid: {len(policy.vlans)} VLAN(s), {len(policy.rules)} rule(s)")
            return 0
        if args.command == "freeze":
            proposal = Path(args.proposal) if args.proposal else settings.data_dir / Baseline.PROPOSED
            count = freeze(proposal, settings.data_dir, policy, args.replace)
            print(f"goosefence: froze a baseline with {count} flow(s)")
            return 0
        if args.command == "probe":
            return run_probe(args, policy, settings)
        if args.command == "evaluate":
            return run_evaluate(args, policy, settings)
        return run_check(args, policy, settings)
    except ScorerError as exc:
        print(f"goosefence: couldn't check: {exc}", file=sys.stderr)
        return 3
    except RefusedError as exc:
        print(f"goosefence: refused: {exc}", file=sys.stderr)
        return 4
    except (GooseFenceError, netflow.CaptureError) as exc:
        print(f"goosefence: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"goosefence: {exc.strerror or type(exc).__name__}", file=sys.stderr)
        return 2


def _stop(_signal: int, _frame: Any) -> None:
    """Treat a polite stop request like Ctrl-C, so that the report is still written."""
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, _stop)
    sys.exit(main())
