"""
===============================================================================
File: goosedown/sensor/goosedown_round2.py
Project: HonkSec - GooseDown (VPN-only container watch), round 2
Purpose:
  Adds three passive checks on top of round 1 (attachment and VPN health):

    1. Direct public egress. Reads the host connection-tracking table (IPv4 and
       IPv6) and looks for connections that a protected container, or the VPN
       group it shares a network with, started towards a public address outside
       the tunnel. Only the original direction counts, so replies to incoming
       connections are never mistaken for egress. Answered and unanswered
       attempts are counted separately. Traffic from containers that share one
       network namespace cannot be told apart, so it is attributed to the VPN
       group. A dependent on host networking shares the host's addresses, so
       its egress is "couldn't check" (the attachment drift is reported by
       round 1).

    2. Kill switch. Reads the IPv4 and IPv6 filter OUTPUT rules inside each VPN
       container's network namespace, from both iptables backends (legacy and
       nf_tables). The default "iptables" command can be the unused backend and
       show an empty ACCEPT policy, so a backend only counts when it has rules
       or a DROP policy. The kill switch is present when the OUTPUT policy is
       DROP, or the last OUTPUT rule is an unconditional DROP/REJECT. ACCEPT
       rules that let traffic leave through a non-tunnel interface towards a
       public destination are flagged.

    3. Proxy clients. For apps that use a VPN group as an HTTP proxy instead of
       sharing its network: the app's proxy setting must still point at the
       expected proxy host and port, the VPN group must be up while the app
       runs, and connections the app starts directly to public addresses
       (not to its proxy) are flagged as bypassing the proxy.

  Allowlists decide which destinations are not leaks: loopback, owner-listed
  private LAN/Docker subnets (public ranges are refused there), the VPN
  endpoint (pinned, or learned only from a narrow single-host firewall rule),
  and narrow per-container exceptions. Nothing is learned automatically from
  traffic.

  Reports never contain destination addresses: only counts, address family and
  protocol. Maintenance windows are reported so that later notification rounds
  can delay notifications; they never change a check result.

Safety:
  Pure analysis of collector output. No network, no commands, no writes.
===============================================================================
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from typing import Any, Optional

OK = "ok"
NOT_APPLICABLE = "not_applicable"
WARNING = "warning"
COULDNT_CHECK = "couldnt_check"
ALERT = "alert"

# Documentation ranges stand in for public addresses in tests and examples.
DOC_NETS = [ipaddress.ip_network(n) for n in
            ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
# Ranges that are never "public internet" destinations.
NON_PUBLIC = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "192.0.0.0/24", "198.18.0.0/15",
    "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
)]
PRIVATE_OK = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128",
)]
# Common tunnel interface names, used in addition to the names the policy lists in
# tunnel_interfaces. The suffix may contain letters (some tunnel drivers name
# interfaces that way), and "tunl0" (an IPIP device, not a VPN tunnel) is not matched.
TUNNEL_IFACE_RE = re.compile(r"^(tun[0-9]+|wg[0-9]+|tailscale[0-9]+|zt[0-9a-z]+)$")
# Network drivers whose containers do not pass through the host connection table.
HIDDEN_DRIVERS = {"macvlan", "ipvlan"}
# Private ranges that private_subnets can restrict (loopback is always allowed).
LAN_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7",
)]


class ConfigError(ValueError):
    """The round 2 part of the policy cannot be used."""


def check(state: str, reason: str, **extra: Any) -> dict[str, Any]:
    """Build one check result."""
    out = {"state": state, "reason": reason}
    out.update(extra)
    return out


# ---------------------------------------------------------------------------
# Addresses
# ---------------------------------------------------------------------------
def parse_ip(text: str) -> Optional[Any]:
    """Parse an IP address, unmapping IPv4-mapped IPv6; None if invalid."""
    try:
        ip = ipaddress.ip_address(text.strip("[]"))
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


def is_public(ip: Any) -> bool:
    """True for addresses that are reachable on the public internet (documentation ranges count)."""
    if any(ip in n for n in DOC_NETS if n.version == ip.version):
        return True
    if any(ip in n for n in NON_PUBLIC if n.version == ip.version):
        return False
    return bool(ip.is_global)


def family(ip: Any) -> str:
    return "ipv4" if ip.version == 4 else "ipv6"


# ---------------------------------------------------------------------------
# Policy (round 2 fields)
# ---------------------------------------------------------------------------
def _network(text: Any, where: str) -> Any:
    if not isinstance(text, str):
        raise ConfigError(f"{where} must be a CIDR string")
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError as exc:
        raise ConfigError(f"{where} is not a valid network") from exc


def _is_private_net(net: Any) -> bool:
    return any(net.version == p.version and net.subnet_of(p) for p in PRIVATE_OK)


def _endpoint(item: Any, where: str) -> dict[str, Any]:
    if not isinstance(item, dict):
        raise ConfigError(f"{where} must be an object")
    ip = parse_ip(str(item.get("address", "")))
    if ip is None:
        raise ConfigError(f"{where}.address must be a single IP address")
    proto = str(item.get("proto", "")).lower()
    if proto not in ("tcp", "udp"):
        raise ConfigError(f"{where}.proto must be tcp or udp")
    port = item.get("port")
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ConfigError(f"{where}.port must be 1..65535")
    return {"address": ip, "proto": proto, "port": port}


def _time(text: Any, where: str) -> float:
    if not isinstance(text, str):
        raise ConfigError(f"{where} must be an ISO 8601 time with a zone")
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ConfigError(f"{where} is not a valid time") from exc
    if dt.tzinfo is None:
        raise ConfigError(f"{where} must include a time zone")
    return dt.timestamp()


def validate_round2(cfg: dict[str, Any], groups: list[dict[str, Any]]) -> dict[str, Any]:
    """Validate and normalize the round 2 policy fields. Missing fields mean defaults."""
    raw_allow = cfg.get("allowlists", {})
    if not isinstance(raw_allow, dict):
        raise ConfigError("'allowlists' must be an object")
    private = []
    for i, item in enumerate(raw_allow.get("private_subnets", [])):
        net = _network(item, f"allowlists.private_subnets[{i}]")
        if not _is_private_net(net):
            # A public range here would silently allow leaks.
            raise ConfigError(f"allowlists.private_subnets[{i}] is not a private range")
        private.append(net)

    group_names = {g["name"] for g in groups}
    endpoints: dict[str, list[dict[str, Any]]] = {}
    raw_eps = raw_allow.get("vpn_endpoints", {})
    if not isinstance(raw_eps, dict):
        raise ConfigError("'allowlists.vpn_endpoints' must map group names to lists")
    for gname, items in raw_eps.items():
        if gname not in group_names:
            raise ConfigError("allowlists.vpn_endpoints names an unknown group")
        if not isinstance(items, list):
            raise ConfigError("allowlists.vpn_endpoints entries must be lists")
        endpoints[gname] = [_endpoint(x, f"allowlists.vpn_endpoints.{gname}[{i}]") for i, x in enumerate(items)]

    exceptions: dict[str, list[dict[str, Any]]] = {}
    raw_exc = raw_allow.get("exceptions", [])
    if not isinstance(raw_exc, list):
        raise ConfigError("'allowlists.exceptions' must be a list")
    for i, item in enumerate(raw_exc):
        where = f"allowlists.exceptions[{i}]"
        if not isinstance(item, dict) or not isinstance(item.get("container"), str):
            raise ConfigError(f"{where} needs a container")
        net = _network(item.get("destination"), f"{where}.destination")
        # Narrow: a single host, or at most a /24 (IPv4) or /64 (IPv6).
        limit = 24 if net.version == 4 else 64
        if net.prefixlen < limit:
            raise ConfigError(f"{where}.destination is too broad (minimum /{limit})")
        proto = str(item.get("proto", "")).lower()
        port = item.get("port")
        if proto not in ("tcp", "udp") or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ConfigError(f"{where} needs proto (tcp/udp) and port")
        exceptions.setdefault(item["container"], []).append({"net": net, "proto": proto, "port": port})

    clients = []
    raw_clients = cfg.get("proxy_clients", [])
    if not isinstance(raw_clients, list):
        raise ConfigError("'proxy_clients' must be a list")
    for i, item in enumerate(raw_clients):
        where = f"proxy_clients[{i}]"
        if not isinstance(item, dict):
            raise ConfigError(f"{where} must be an object")
        app, grp = item.get("app"), item.get("group")
        host, port = item.get("proxy_host"), item.get("proxy_port")
        if not isinstance(app, str) or not app:
            raise ConfigError(f"{where}.app must be a container name")
        if grp not in group_names:
            raise ConfigError(f"{where}.group must name a policy group")
        if not isinstance(host, str) or not host:
            raise ConfigError(f"{where}.proxy_host must be a host name")
        if not isinstance(port, int) or not 1 <= port <= 65535:
            raise ConfigError(f"{where}.proxy_port must be 1..65535")
        clients.append({"app": app, "group": grp, "proxy_host": host.lower(), "proxy_port": port})

    windows = []
    raw_windows = cfg.get("maintenance_windows", [])
    if not isinstance(raw_windows, list):
        raise ConfigError("'maintenance_windows' must be a list")
    for i, item in enumerate(raw_windows):
        where = f"maintenance_windows[{i}]"
        if not isinstance(item, dict):
            raise ConfigError(f"{where} must be an object")
        start = _time(item.get("start"), f"{where}.start")
        end = _time(item.get("end"), f"{where}.end")
        if end <= start:
            raise ConfigError(f"{where} must end after it starts")
        if end - start > 24 * 3600:
            raise ConfigError(f"{where} may last at most 24 hours")
        windows.append({"start": start, "end": end})

    # When private_subnets is given, it is the list of private ranges that are not leaks;
    # other private LAN destinations then count. When it is absent, every private range is fine.
    private_limited = "private_subnets" in raw_allow
    return {"private_subnets": private, "private_limited": private_limited,
            "vpn_endpoints": endpoints, "exceptions": exceptions,
            "proxy_clients": clients, "maintenance_windows": windows}


def maintenance_active(r2: dict[str, Any], now: float) -> bool:
    """True while a maintenance window is open. Windows expire by themselves at their end time."""
    return any(w["start"] <= now < w["end"] for w in r2["maintenance_windows"])


# ---------------------------------------------------------------------------
# Snapshot sections (round 2)
# ---------------------------------------------------------------------------
def parse_round2_sections(text: str) -> dict[str, Any]:
    """
    Parse the round 2 records of a collector snapshot:
      addrs[name] = {"v4": [..]|None, "v6": [..]|None}
      conntrack = list of parsed flows; conntrack_ok = bool
      fw[(name, family, backend)] = {"ok": bool, "rules": [..]}
      proxies[name] = list of {"var", "host", "port"}; proxy_ok = bool
      version = collector format version
    """
    out: dict[str, Any] = {"addrs": {}, "drivers": {}, "drivers_reported": False,
                           "conntrack": [], "conntrack_ok": False, "conntrack_count": None,
                           "fw": {}, "proxies": {}, "proxy_ok": False, "version": 1, "problems": []}
    lines = text.splitlines()
    if lines and lines[0].startswith("#GOOSEDOWN-COLLECT v"):
        try:
            out["version"] = int(lines[0].rsplit("v", 1)[1])
        except ValueError:
            out["version"] = 0
    f_count = 0
    for line in lines:
        parts = line.split()
        if not parts:
            continue
        tag = parts[0]
        if tag == "A" and len(parts) == 4:
            def lst(v: str) -> Optional[list[str]]:
                if v == "?":
                    return None
                if v == "-":
                    return []
                return v.split(",")
            out["addrs"][parts[1]] = {"v4": lst(parts[2]), "v6": lst(parts[3])}
        elif tag == "D" and len(parts) == 3:
            # D <name> <drivers csv|-> ; "?" means the drivers could not be read.
            out["drivers_reported"] = True
            out["drivers"][parts[1]] = None if parts[2] == "?" else [d for d in parts[2].split(",") if d != "-"]
        elif tag == "#CONNTRACK" or line.startswith("#CONNTRACK"):
            if len(parts) >= 2 and parts[1] == "readable":
                out["conntrack_ok"] = True
                if len(parts) >= 3 and parts[2].isdigit():
                    out["conntrack_count"] = int(parts[2])
        elif tag == "F":
            f_count += 1
            flow = parse_conntrack_line(line[2:])
            if flow:
                out["conntrack"].append(flow)
        elif tag == "W" and len(parts) == 5:
            out["fw"][(parts[1], parts[2], parts[3])] = {"ok": parts[4] == "ok", "rules": []}
        elif tag == "R" and len(parts) >= 5:
            key = (parts[1], parts[2], parts[3])
            out["fw"].setdefault(key, {"ok": True, "rules": []})["rules"].append(" ".join(parts[4:]))
        elif line.startswith("#PROXY"):
            out["proxy_ok"] = len(parts) >= 2 and parts[1] == "ok"
        elif tag == "P" and len(parts) == 5:
            port: Any = parts[4]
            if port.isdigit():
                port = int(port)
            out["proxies"].setdefault(parts[1], []).append({"var": parts[2], "host": parts[3].lower(), "port": port})
    if out["conntrack_ok"] and out["conntrack_count"] is not None and out["conntrack_count"] != f_count:
        out["conntrack_ok"] = False
        out["problems"].append("connection table is incomplete")
    return out


_SRC = re.compile(r"\bsrc=(\S+)")
_DST = re.compile(r"\bdst=(\S+)")
_DPORT = re.compile(r"\bdport=(\d+)")


def parse_conntrack_line(line: str) -> Optional[dict[str, Any]]:
    """Parse one conntrack line, keeping the ORIGINAL direction tuple (initiator -> responder)."""
    f = line.split()
    if len(f) < 3 or f[0] not in ("ipv4", "ipv6"):
        return None
    proto = f[2]
    srcs, dsts, dps = _SRC.findall(line), _DST.findall(line), _DPORT.findall(line)
    if not srcs or not dsts:
        return None
    src, dst = parse_ip(srcs[0]), parse_ip(dsts[0])
    if src is None or dst is None:
        return None
    return {"proto": proto, "src": src, "dst": dst, "dport": int(dps[0]) if dps else 0,
            "unreplied": "[UNREPLIED]" in line}


# ---------------------------------------------------------------------------
# Direct egress
# ---------------------------------------------------------------------------
def destination_allowed(dst: Any, proto: str, dport: int, r2: dict[str, Any], group: str,
                        owners: list[str], fw_endpoints: list[dict[str, Any]]) -> bool:
    """True when a public destination is explicitly allowed for this group/container."""
    if dst.is_loopback:
        return True
    if any(dst.version == n.version and dst in n for n in r2["private_subnets"]):
        return True
    eps = list(r2["vpn_endpoints"].get(group, [])) + fw_endpoints
    if any(dst == e["address"] and proto == e["proto"] and dport == e["port"] for e in eps):
        return True
    for owner in owners:
        for ex in r2["exceptions"].get(owner, []):
            if dst.version == ex["net"].version and dst in ex["net"] and proto == ex["proto"] and dport == ex["port"]:
                return True
    return False


def unlisted_private(dst: Any, r2: dict[str, Any]) -> bool:
    """
    True when private_subnets was configured and dst is a private LAN address outside it.

    Without private_subnets in the policy every private destination is fine, as before.
    """
    if not r2.get("private_limited"):
        return False
    if not any(dst.version == n.version and dst in n for n in LAN_NETS):
        return False
    return not any(dst.version == n.version and dst in n for n in r2["private_subnets"])


def hidden_driver_containers(r2snap: dict[str, Any], names: list[str]) -> tuple[list[str], list[str]]:
    """
    Containers whose traffic the host connection table cannot see.

    Returns (containers on a macvlan/ipvlan network, containers whose drivers are unknown).
    Empty lists when the collector did not report drivers (older collector).
    """
    hidden, unknown = [], []
    if not r2snap.get("drivers_reported"):
        return hidden, unknown
    for n in names:
        d = r2snap["drivers"].get(n)
        if d is None:
            unknown.append(n)
        elif HIDDEN_DRIVERS & set(d):
            hidden.append(n)
    return hidden, unknown


def egress_check(sources: dict[str, list[str]], r2snap: dict[str, Any], r2: dict[str, Any], group: str,
                 owners: list[str], fw_endpoints: list[dict[str, Any]], label: str,
                 exclude_proxy: Optional[tuple[set, int]] = None) -> dict[str, Any]:
    """
    Look for connections started from any of the source addresses towards public destinations.

    sources: family -> list of source addresses. exclude_proxy: (proxy addresses, port) that
    are the legitimate proxy connection for a proxy client.
    """
    if not r2snap["conntrack_ok"]:
        return check(COULDNT_CHECK, "connection table is not readable or incomplete")
    src_set = {parse_ip(a) for fam in sources.values() for a in fam}
    src_set.discard(None)
    if not src_set:
        return check(COULDNT_CHECK, f"could not read the addresses of {label}")
    answered = unanswered = 0
    fams: set[str] = set()
    protos: set[str] = set()
    for fl in r2snap["conntrack"]:
        if fl["src"] not in src_set:
            continue                      # not started by this group (includes incoming replies)
        dst = fl["dst"]
        if exclude_proxy and dst in exclude_proxy[0] and fl["dport"] == exclude_proxy[1]:
            continue                      # the app talking to its proxy
        if not is_public(dst):
            if not unlisted_private(dst, r2):
                continue
        elif destination_allowed(dst, fl["proto"], fl["dport"], r2, group, owners, fw_endpoints):
            continue
        if fl["unreplied"]:
            unanswered += 1
        else:
            answered += 1
        fams.add(family(dst))
        protos.add(fl["proto"])
    detail = {"answered": answered, "unanswered": unanswered,
              "families": sorted(fams), "protocols": sorted(protos)}
    if answered:
        return check(ALERT, f"{label}: {answered} answered and {unanswered} unanswered direct "
                            f"connection(s) to public addresses outside the tunnel", **detail)
    if unanswered:
        return check(WARNING, f"{label}: {unanswered} unanswered attempt(s) to reach public "
                              f"addresses outside the tunnel", **detail)
    return check(OK, f"{label}: no direct public connections seen", **detail)


# ---------------------------------------------------------------------------
# Kill switch
# ---------------------------------------------------------------------------
def _rule_tokens(rule: str) -> list[str]:
    return rule.split()


def _opt(tokens: list[str], *names: str) -> Optional[str]:
    for i, t in enumerate(tokens[:-1]):
        if t in names:
            return tokens[i + 1]
    return None


def _negated(tokens: list[str], name: str) -> bool:
    for i, t in enumerate(tokens[:-1]):
        if t == name:
            return i > 0 and tokens[i - 1] == "!"
    return False


# Verdicts a chain walk can reach for a "dangerous" packet: a new connection to a
# public destination that leaves through a non-tunnel, non-loopback interface.
_TERMINAL_SAFE = ("DROP", "REJECT")
_NEUTRAL_TARGETS = ("LOG", "NFLOG", "MARK", "CONNMARK", "TRACE", "NOTRACK", "CT", "TCPMSS",
                    "DSCP", "TOS", "TTL", "HL", "CLASSIFY", "CHECKSUM", "AUDIT")
_MAX_CHAIN_DEPTH = 16


def parse_filter_table(rules: list[str]) -> dict[str, Any]:
    """Split iptables -S output into chain policies, user chains and their rules."""
    policies: dict[str, str] = {}
    chains: dict[str, list[list[str]]] = {}
    for r in rules:
        t = _rule_tokens(r)
        if len(t) >= 3 and t[0] == "-P":
            policies[t[1]] = t[2]
        elif len(t) >= 2 and t[0] == "-N":
            chains.setdefault(t[1], [])
        elif len(t) >= 3 and t[0] == "-A":
            chains.setdefault(t[1], []).append(t)
    return {"policies": policies, "chains": chains}


def _is_tunnel(name: str, tunnels: set) -> bool:
    """A tunnel interface: named in the policy, or a common tunnel name."""
    name = name.rstrip("+")
    return name in tunnels or bool(TUNNEL_IFACE_RE.match(name))


def _dest_is_private_only(dst: str) -> bool:
    """True when the WHOLE destination range is inside non-public ranges."""
    try:
        net = ipaddress.ip_network(dst, strict=False)
    except ValueError:
        return False
    if any(net.version == d.version and net.overlaps(d) for d in DOC_NETS):
        return False
    return any(net.version == p.version and net.subnet_of(p) for p in NON_PUBLIC)


def rule_match(t: list[str], tunnels: set) -> str:
    """
    How a rule relates to dangerous packets: "none" (cannot match any), "all"
    (matches every one) or "some" (may match some of them).

    Negated matches are handled conservatively: a negated condition is treated as
    able to match dangerous packets unless it clearly cannot.
    """
    conds = []          # per-condition: none / all / some
    i = 2               # skip "-A CHAIN"
    neg = False
    while i < len(t):
        tok = t[i]
        if tok == "!":
            neg = True
            i += 1
            continue
        nxt = t[i + 1] if i + 1 < len(t) else None
        if tok in ("-j", "-g"):
            break
        if tok == "-o" and nxt is not None:
            if not neg:
                conds.append("none" if (nxt == "lo" or _is_tunnel(nxt, tunnels)) else "some")
            else:
                # "! -o tun0" still lets traffic leave through every other interface.
                conds.append("all" if _is_tunnel(nxt, tunnels) else "some")
            i += 2
            neg = False
            continue
        if tok == "-d" and nxt is not None:
            if not neg:
                conds.append("none" if _dest_is_private_only(nxt) else "some")
            else:
                conds.append("some")
            i += 2
            neg = False
            continue
        if tok in ("--ctstate", "--state") and nxt is not None:
            states = set(x.upper() for x in nxt.split(","))
            if not neg:
                # Replies to established connections are not new egress.
                conds.append("none" if states and states <= {"RELATED", "ESTABLISHED"} else "some")
            else:
                # "! --ctstate RELATED,ESTABLISHED" matches new connections.
                conds.append("all" if states and states <= {"RELATED", "ESTABLISHED"} else "some")
            i += 2
            neg = False
            continue
        if tok in ("-s", "-p", "--sport", "--dport", "-m", "-i", "--dports", "--sports"):
            # Other restrictions can only narrow the match.
            conds.append("some")
            i += 2 if nxt is not None and not nxt.startswith("-") else 1
            neg = False
            continue
        # Module parameters (for example "-m addrtype --dst-type LOCAL"): narrowing.
        if tok.startswith("-") and tok not in ("-A",):
            conds.append("some")
        i += 1
        neg = False
    if "none" in conds:
        return "none"
    if all(c == "all" for c in conds):
        return "all"
    return "some"


def _rule_target(t: list[str]) -> tuple[Optional[str], Optional[str]]:
    for i, tok in enumerate(t[:-1]):
        if tok in ("-j", "-g"):
            return tok, t[i + 1]
    return None, None


class _Walk:
    """Result of following OUTPUT: can a dangerous packet be accepted, and was anything unclear."""

    def __init__(self) -> None:
        self.accepted = 0
        self.unknown: list[str] = []
        self.endpoints: list[dict[str, Any]] = []


def _endpoint_rule(t: list[str]) -> Optional[dict[str, Any]]:
    """A narrow single-host public ACCEPT with proto and port is a VPN endpoint rule."""
    dst = _opt(t, "-d")
    if not dst or _negated(t, "-d"):
        return None
    try:
        net = ipaddress.ip_network(dst, strict=False)
    except ValueError:
        return None
    if _dest_is_private_only(dst):
        return None
    proto = _opt(t, "-p")
    port = _opt(t, "--dport")
    if net.prefixlen == net.max_prefixlen and proto in ("tcp", "udp") and port and port.isdigit() \
            and not _negated(t, "-p") and not _negated(t, "--dport"):
        return {"address": net.network_address, "proto": proto, "port": int(port)}
    return None


def _policy_fate(chain: str, table: dict[str, Any], res: _Walk) -> str:
    """
    What the policy of a built-in chain does with a packet that reaches it.

    Only DROP and REJECT are safe. ACCEPT lets the packet out. Any other or
    missing policy cannot be judged, so it is "unknown".
    """
    policy = table["policies"].get(chain)
    if policy in _TERMINAL_SAFE:
        return "drop"
    if policy == "ACCEPT":
        return "accept"
    res.unknown.append(f"policy of {chain} is not understood")
    return "unknown"


def _walk(chain: str, table: dict[str, Any], tunnels: set, res: _Walk, depth: int,
          stack: tuple[str, ...] = ()) -> set[str]:
    """
    Follow one chain for dangerous packets, modelling iptables/nftables control flow.

    Returns the set of fates that dangerous packets entering the chain can meet:
      "drop"    the packet is dropped or rejected;
      "accept"  the packet is accepted (it can leave outside the tunnel);
      "return"  the packet leaves a user-defined chain without a verdict, so the
                caller decides (only possible for user-defined chains);
      "unknown" the rules could not be followed with certainty.

    Control flow:
      * -j CHAIN (jump) enters CHAIN; packets that leave CHAIN without a verdict
        come back to the rule after the jump.
      * -g CHAIN (goto) enters CHAIN; packets that leave CHAIN without a verdict
        do not come back here. They continue where this chain itself would
        return to: the caller of this chain, or this chain's policy if it is
        built-in.
      * RETURN, or running off the end, leaves a user-defined chain without a
        verdict; in a built-in chain it applies that chain's policy.
      * A rule that may match only some dangerous packets ("some") splits the
        flow: the matching part takes the rule's action and the rest continues
        with the next rule.
    """
    builtin = chain in table["policies"]
    if depth > _MAX_CHAIN_DEPTH or chain in stack:
        res.unknown.append("chain nesting too deep or a chain loop")
        return {"unknown"}
    stack = stack + (chain,)

    def leave() -> str:
        """Fate of a packet that leaves this chain without a verdict."""
        return _policy_fate(chain, table, res) if builtin else "return"

    outcomes: set[str] = set()
    for t in table["chains"].get(chain, []):
        m = rule_match(t, tunnels)
        if m == "none":
            continue
        kind, tgt = _rule_target(t)
        if tgt is None:
            continue
        # Fates of the dangerous packets that match this rule.
        taken: set[str] = set()
        continues = False          # matching packets carry on with the next rule
        ends_chain = False         # matching packets leave this chain (goto semantics)
        if tgt == "ACCEPT":
            ep = _endpoint_rule(t)
            if ep is not None:
                res.endpoints.append(ep)       # narrow endpoint: allowed, not permissive
                taken.add("drop")              # allowed on purpose: safe for the packets it matches
            else:
                res.accepted += 1
                taken.add("accept")
        elif tgt in _TERMINAL_SAFE:
            taken.add("drop")
        elif tgt == "RETURN":
            taken.add(leave())
        elif tgt in _NEUTRAL_TARGETS:
            continues = True
        elif tgt in table["policies"] and tgt != chain:
            # Jump or goto to another built-in chain is unusual in OUTPUT; be cautious.
            res.unknown.append(f"jump to built-in chain {tgt}")
            taken.add("unknown")
        elif tgt in table["chains"]:
            sub = _walk(tgt, table, tunnels, res, depth + 1, stack)
            taken |= sub - {"return"}
            if "return" in sub:
                if kind == "-g":
                    ends_chain = True
                else:
                    continues = True
        else:
            res.unknown.append(f"unsupported target {tgt}")
            taken.add("unknown")
        if ends_chain:
            taken.add(leave())
        outcomes |= taken
        if m == "all" and not continues:
            return outcomes
        # Otherwise some dangerous packets (those that did not match, or that came
        # back from a jump) reach the next rule.
    outcomes.add(leave())
    return outcomes


def analyze_backend(rules: list[str], tunnels: Optional[set] = None) -> dict[str, Any]:
    """
    Judge one backend's filter table for one family by following OUTPUT, including
    jumps and gotos into user-defined chains.

    Returns in_use, default_deny, permissive (count of rules that can accept a new
    public connection outside the tunnel), endpoints (narrow single-host public
    ACCEPT rules with proto and port) and unknown (reasons the rules could not be
    judged, which makes the check "couldn't check" rather than healthy).
    """
    tunnels = set(tunnels or ())
    table = parse_filter_table(rules)
    policy = table["policies"].get("OUTPUT")
    all_rules = [t for ch in table["chains"].values() for t in ch]
    in_use = bool(all_rules) or policy == "DROP" or any(v == "DROP" for v in table["policies"].values())
    res = _Walk()
    outcomes = _walk("OUTPUT", table, tunnels, res, 0)
    # Default-deny only when every dangerous packet provably ends in DROP or REJECT.
    # Anything that could be accepted, or could not be followed, is not default-deny;
    # an "unknown" fate is also recorded so the check becomes "couldn't check".
    if "return" in outcomes:
        # OUTPUT is built-in, so a "return" should already be resolved to its policy.
        res.unknown.append("OUTPUT ended without a verdict")
    if "unknown" in outcomes:
        res.unknown.append("some paths through OUTPUT could not be followed")
    # No dangerous packet may be accepted. Paths that could not be followed are
    # recorded above, and killswitch_check reports those as "couldn't check".
    default_deny = "accept" not in outcomes
    return {"in_use": in_use, "default_deny": default_deny, "permissive": res.accepted,
            "endpoints": res.endpoints, "unknown": sorted(set(res.unknown))}


def killswitch_check(vpn_name: str, r2snap: dict[str, Any], tunnels: Optional[set] = None,
                     has_ipv6: Optional[bool] = None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """
    Check the kill switch of one running VPN container. Returns (result, inferred endpoints).

    has_ipv6 False means the container's addresses were read and it has no global IPv6
    address, so the IPv6 half is not applicable.
    """
    inferred: list[dict[str, Any]] = []
    problems: list[str] = []
    unknown: list[str] = []
    notes: list[str] = []
    for fam in ("v4", "v6"):
        if fam == "v6" and has_ipv6 is False:
            notes.append("no IPv6 address, IPv6 not applicable")
            continue
        backends = []
        readable = 0
        for be in ("legacy", "nft"):
            entry = r2snap["fw"].get((vpn_name, fam, be))
            if entry and entry["ok"]:
                readable += 1
                a = analyze_backend(entry["rules"], tunnels)
                if a["in_use"]:
                    backends.append((be, a))
        if readable == 0:
            unknown.append(f"{fam} rules unreadable")
            continue
        if not backends:
            problems.append(f"{fam} OUTPUT is not default-deny in any backend")
            continue
        for be, a in backends:
            if not a["default_deny"]:
                problems.append(f"{fam} ({be}) OUTPUT is not default-deny")
            if a["permissive"]:
                problems.append(f"{fam} ({be}) has {a['permissive']} rule(s) allowing public traffic outside the tunnel")
            if a["unknown"] and a["default_deny"] and not a["permissive"]:
                unknown.append(f"{fam} ({be}) rules not fully understood: " + ", ".join(a["unknown"]))
            inferred.extend(a["endpoints"])
    if problems:
        return check(ALERT, f"kill switch on {vpn_name}: " + "; ".join(problems)), inferred
    if unknown:
        return check(COULDNT_CHECK, f"kill switch on {vpn_name}: " + "; ".join(unknown)), inferred
    suffix = f" ({'; '.join(notes)})" if notes else ""
    fams = "IPv4" if notes else "IPv4 and IPv6"
    return check(OK, f"kill switch on {vpn_name} is default-deny for {fams}{suffix}"), inferred


# ---------------------------------------------------------------------------
# Scoring inputs
# ---------------------------------------------------------------------------
def score_inputs(attachment_states: list[str], health_state: str, egress_state: str,
                 egress_answered: int, kill_state: str, proxy_states: list[str],
                 any_running: bool) -> dict[str, int]:
    """Turn check states into the 0/1 flags the scorer uses."""
    states = attachment_states + [health_state, egress_state, kill_state] + proxy_states
    return {
        "attachment_alert": int(any(s == ALERT for s in attachment_states)),
        "attachment_warning": int(any(s == WARNING for s in attachment_states)),
        "health_alert": int(health_state == ALERT),
        "health_warning": int(health_state == WARNING),
        "egress_answered": int(egress_state == ALERT and egress_answered > 0),
        "egress_unanswered": int(egress_state == WARNING),
        "killswitch_alert": int(kill_state == ALERT),
        "proxy_alert": int(any(s == ALERT for s in proxy_states)),
        "couldnt_check": int(any(s == COULDNT_CHECK for s in states)),
        "any_running": int(any_running),
    }


FLAG_ORDER = ["attachment_alert", "attachment_warning", "health_alert", "health_warning",
              "egress_answered", "egress_unanswered", "killswitch_alert", "proxy_alert",
              "couldnt_check", "any_running"]


def python_risk(f: dict[str, int]) -> int:
    """
    Fallback scorer, identical to the verified Rattle core goosedown-audit.
    Risk codes: 0 INFO, 1 LOW, 2 MEDIUM, 3 HIGH, 4 CRITICAL.
    """
    leak = f["attachment_alert"] or f["egress_answered"] or f["proxy_alert"]
    if leak and (f["killswitch_alert"] or (f["attachment_alert"] and f["egress_answered"])):
        return 4
    if leak or f["health_alert"] or f["killswitch_alert"]:
        return 3
    if f["egress_unanswered"] or f["couldnt_check"]:
        return 2
    if f["attachment_warning"] or f["health_warning"]:
        return 1
    return 0
