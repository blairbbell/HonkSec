"""
===============================================================================
File: honksec_common/entity_lookup.py
Project: HonkSec (homelab security toolkit)
Purpose:
  Read-only answers to "what does another plugin already know about this?", so
  that no plugin looks up the same device, container or IP address again:
    get_device()      GooseWatch's client list and GooseEggs' asset baseline
    get_container()   GooseSupply's inventory, GooseEdge's routes, Trivy reports
    get_ip_dossier()  GooseIntel's dossiers and its cached GreyNoise answers

  Every plugin is optional. Without its files the answer is None, or that part
  of the answer is None. A file that exists but cannot be read does the same and
  adds a line to `warnings`. None always means "not known", never "no".

  Nothing is written, no network call is made and no container is contacted.

Configuration (environment variables that the other plugins already use; each
has an argument of EntityLookup with the same meaning):
  GOOSEWATCH_DB_PATH       events.db (default: /var/lib/honksec/honeypot-audit/events.db)
  GOOSEEGGS_STATE_PATH     (default: /var/lib/honksec/gooseeggs/state.json)
  GOOSESUPPLY_STATE_PATH   (default: ~/.local/share/goosesupply/state.json)
  GOOSEEDGE_STATE_PATH     (default: $GOOSEEDGE_STATE_DIR/state.json, or
                           /var/lib/gooseedge/state.json)
  GOOSEINTEL_STATE_DIR     (default: /var/lib/honksec/state/gooseintel)
  GOOSESUPPLY_TRIVY_REPORT_PATHS, GOOSESUPPLY_HOST_IP, GOOSESUPPLY_EXPOSED_CONTAINERS
                           Same as for goosesupply-trivy/goosesupply_prioritize.py
===============================================================================
"""

from __future__ import annotations

import contextlib
import copy
import importlib.util
import json
import os
import sqlite3
import sys
import threading
import time
from collections import OrderedDict
from pathlib import Path
from types import ModuleType
from typing import Any, Callable, Optional

from . import _shared

DEFAULT_TTL_SEC = 300.0
MAX_CACHED = 4096  # answers kept at once, so that a huge batch cannot fill the memory
NEW_DEVICE_SEC = 24 * 3600  # same limit as gooseeggs/sensor/honksec_registry.py
SEVERITIES = ("critical", "high", "medium", "low")


class TtlCache:
    """Remembers answers for a while, including "not known" (None)."""

    def __init__(self, ttl_sec: float, max_entries: int = MAX_CACHED) -> None:
        self.hits = 0
        self.misses = 0
        self._ttl_sec = ttl_sec
        self._max_entries = max_entries
        self._entries: OrderedDict[Any, tuple[float, Any]] = OrderedDict()
        self._lock = threading.RLock()  # held while loading, so threads never load the same thing twice

    def get(self, key: Any, load: Callable[[], Any]) -> Any:
        """Return the remembered answer for a key, or load and remember it."""
        with self._lock:
            found = self._entries.get(key)
            if found and time.monotonic() < found[0]:
                self.hits += 1
                return found[1]
            self.misses += 1
            value = load()
            self._entries[key] = (time.monotonic() + self._ttl_sec, value)
            self._entries.move_to_end(key)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)
            return value


def _load_prioritizer() -> Optional[ModuleType]:
    """
    Load GooseSupply Trivy's goosesupply_prioritize.py, from the import path or from its
    folder in this repository. It already knows how to match GooseEdge routes and Trivy
    reports to a container, so none of that is repeated here. None if not installed.
    """
    name = "goosesupply_prioritize"
    if name in sys.modules:
        return sys.modules[name]
    path = Path(__file__).resolve().parents[1] / "goosesupply-trivy" / f"{name}.py"
    spec = importlib.util.find_spec(name)
    if spec is None and path.is_file():
        spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        return None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # its dataclasses need to find their own module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        del sys.modules[name]
        raise
    return module


def _json_list(text: Any) -> list[Any]:
    """Read a JSON list from a database column, or [] when it is not one."""
    with contextlib.suppress(TypeError, ValueError):
        value = json.loads(text)
        return value if isinstance(value, list) else []
    return []


def _split(text: str, separator: str = ",") -> list[str]:
    """Split a setting into its non-empty parts."""
    return [part.strip() for part in text.split(separator) if part.strip()]


class EntityLookup:
    """
    Read-only lookups with a cache. Create one per run and use it for the whole batch.

    Each entity is read at most once in ttl_sec seconds. `cache.hits` and `cache.misses`
    count how often that worked, and `warnings` lists the files that could not be read.
    """

    def __init__(
        self,
        *,
        events_db: Optional[_shared.PathLike] = None,
        gooseeggs_state: Optional[_shared.PathLike] = None,
        goosesupply_state: Optional[_shared.PathLike] = None,
        gooseedge_state: Optional[_shared.PathLike] = None,
        gooseintel_dir: Optional[_shared.PathLike] = None,
        trivy_reports: Optional[list[str]] = None,
        docker_host_ips: Optional[list[str]] = None,
        exposed_containers: Optional[list[str]] = None,
        ttl_sec: float = DEFAULT_TTL_SEC,
    ) -> None:
        env = _shared.setting
        supply_dir = "~/.local/share/goosesupply"
        edge_default = os.path.join(env("GOOSEEDGE_STATE_DIR", "/var/lib/gooseedge"), "state.json")

        def path(argument: Optional[_shared.PathLike], name: str, default: str) -> Path:
            return Path(argument or env(name, default)).expanduser()

        self.events_db = path(events_db, "GOOSEWATCH_DB_PATH", _shared.DEFAULT_EVENTS_DB)
        self.gooseeggs_state = path(gooseeggs_state, "GOOSEEGGS_STATE_PATH", "/var/lib/honksec/gooseeggs/state.json")
        self.goosesupply_state = path(goosesupply_state, "GOOSESUPPLY_STATE_PATH", f"{supply_dir}/state.json")
        self.gooseedge_state = path(gooseedge_state, "GOOSEEDGE_STATE_PATH", edge_default)
        self.gooseintel_dir = path(gooseintel_dir, "GOOSEINTEL_STATE_DIR", "/var/lib/honksec/state/gooseintel")
        self.trivy_reports = (
            _split(env("GOOSESUPPLY_TRIVY_REPORT_PATHS", f"{supply_dir}/trivy"), os.pathsep)
            if trivy_reports is None
            else trivy_reports
        )
        self.docker_host_ips = set(
            _split(env("GOOSESUPPLY_HOST_IP", "127.0.0.1")) if docker_host_ips is None else docker_host_ips
        )
        self.exposed_containers = (
            _split(env("GOOSESUPPLY_EXPOSED_CONTAINERS", "")) if exposed_containers is None else exposed_containers
        )
        self.cache = TtlCache(ttl_sec)
        self.warnings: list[str] = []
        # Whole files, kept apart so that `cache` counts only the lookups.
        self._files = TtlCache(ttl_sec)

    # -- Reading ---------------------------------------------------------------
    def _warn(self, message: str) -> None:
        """Note a problem once."""
        if message not in self.warnings:
            self.warnings.append(message)

    def _rows(self, path: Path, sql: str, params: tuple[Any, ...]) -> list[dict[str, Any]]:
        """Query a plugin's database; no rows when it is missing or unreadable."""
        try:
            return _shared.query(path, sql, params) if path.is_file() else []
        except (sqlite3.Error, OSError) as exc:
            self._warn(f"could not read {path}: {exc}")
            return []

    def _json(self, path: Path) -> Optional[dict[str, Any]]:
        """Read a plugin's JSON file; None when it is missing or unreadable."""

        def load() -> Optional[dict[str, Any]]:
            try:
                if not path.is_file():
                    return None
                data = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(data, dict):
                    raise ValueError("not a JSON object")
                return data
            except (OSError, ValueError) as exc:
                self._warn(f"could not read {path}: {exc}")
                return None

        return self._files.get(path, load)

    def _section(self, path: Path, key: str) -> dict[str, dict[str, Any]]:
        """Read one table of records from a plugin's state file."""
        section = (self._json(path) or {}).get(key)
        if not isinstance(section, dict):
            return {}
        return {str(name): record for name, record in section.items() if isinstance(record, dict)}

    # -- Devices ---------------------------------------------------------------
    def get_device(self, mac: str = "", ip: str = "") -> Optional[dict[str, Any]]:
        """
        Return what is known about a LAN device, or None.

        Keys: known (always True), mac, ip, name, vendor, vlan_id, network_name, role
        (infra, workstation, iot, guest or unknown), criticality (high, medium or low),
        first_seen_ms, is_new_mac (first seen less than 24 hours ago). The names match
        honksec_registry.py. role, criticality, first_seen_ms and is_new_mac come from
        GooseEggs and are None without it.

        "known" only means that the device was seen before. Check is_new_mac as well
        before trusting it. With a MAC address the IP address is ignored: an unknown
        device that took over a known address must not inherit its name.
        """
        wanted_mac, wanted_ip = _shared.norm_mac(mac), _shared.norm_ip(ip)
        if mac:
            wanted_ip = ""
        if not wanted_mac and not wanted_ip:
            return None
        key = ("device", wanted_mac, wanted_ip)
        return copy.deepcopy(self.cache.get(key, lambda: self._read_device(wanted_mac, wanted_ip)))

    def _read_device(self, mac: str, ip: str) -> Optional[dict[str, Any]]:
        """Merge GooseWatch's client row with GooseEggs' asset. The client row is newer, so it wins."""
        assets = {_shared.norm_mac(key): asset for key, asset in self._section(self.gooseeggs_state, "assets").items()}
        # Old leases stay in both lists, so an IP address belongs to whoever used it last.
        clients = self._rows(
            self.events_db,
            f"SELECT * FROM clients WHERE {'LOWER(mac)' if mac else 'ip'} = ? "
            "ORDER BY last_seen DESC, updated_at DESC LIMIT 1",
            (mac or ip,),
        )
        client = clients[0] if clients else {}
        if not mac:
            mac = _shared.norm_mac(client.get("mac"))
        if not mac:
            holders = [m for m, asset in assets.items() if m and _shared.norm_ip(asset.get("ip")) == ip]
            mac = max(holders, key=lambda m: int(assets[m].get("last_seen") or 0), default="")
        asset = assets.get(mac, {})
        if not client and not asset:
            return None

        def first(*names: str) -> Any:
            return next((source[name] for source in (client, asset) for name in names if source.get(name)), "")

        first_seen = int(asset.get("first_seen_ms") or 0) or None
        return {
            "known": True,
            "mac": mac,
            "ip": first("ip") or ip,
            "name": first("name", "hostname"),
            "vendor": first("vendor"),
            "vlan_id": int(first("vlan_id") or 0),
            "network_name": first("network_name"),
            "role": asset.get("role"),
            "criticality": asset.get("criticality"),
            "first_seen_ms": first_seen,
            "is_new_mac": None if first_seen is None else time.time() - first_seen / 1000 <= NEW_DEVICE_SEC,
        }

    # -- Containers ------------------------------------------------------------
    def get_container(self, name: str) -> Optional[dict[str, Any]]:
        """
        Return what is known about a container, or None if GooseSupply has not seen it.

        Keys:
          name, image, image_id, running
          exposed_to_wan   True, False, or None when it cannot be told: no GooseEdge
                           state, or port forwards but no GOOSESUPPLY_HOST_IP to match
                           them with. False means that GooseEdge saw no route to it.
          exposure_reasons Why it counts as exposed.
          cves             From the newest Trivy report for its image, or None without
                           one: critical, high, medium, low, max_cvss, scanned_at (epoch
                           seconds) and image_changed (True when the container now runs
                           a different build from the one scanned).

        exposed_to_wan and cves use goosesupply_prioritize.py and are None without it.
        """
        name = str(name or "").strip().lstrip("/")
        if not name:
            return None
        return copy.deepcopy(self.cache.get(("container", name), lambda: self._read_container(name)))

    def _read_container(self, name: str) -> Optional[dict[str, Any]]:
        """Join one container of GooseSupply's inventory to GooseEdge and Trivy."""
        container = self._section(self.goosesupply_state, "containers").get(name)
        if container is None:
            return None
        image = str(container.get("image_ref") or "")
        exposed: Optional[bool] = None
        reasons: list[str] = []
        cves: Optional[dict[str, Any]] = None
        try:
            prioritizer = _load_prioritizer()
            if prioritizer:
                exposed, reasons = self._exposure(prioritizer, name, image, container)
                cves = self._cves(prioritizer, container)
        except Exception as exc:  # another plugin's code or files: degrade, never crash the caller
            self._warn(f"could not work out the exposure and CVEs of a container: {type(exc).__name__}: {exc}")
        return {
            "name": name,
            "image": image,
            "image_id": str(container.get("image_id") or ""),
            "running": bool(container.get("running")),
            "exposed_to_wan": exposed,
            "exposure_reasons": reasons,
            "cves": cves,
        }

    def _exposure(
        self, prioritizer: ModuleType, name: str, image: str, container: dict[str, Any]
    ) -> tuple[Optional[bool], list[str]]:
        """Decide whether the internet can reach a container; None when there is too little to go on."""
        edge = self._json(self.gooseedge_state)
        routes = prioritizer.public_routes(edge or {})
        exposure = prioritizer.evaluate_exposure(
            name, image, container, routes, self.exposed_containers, self.docker_host_ips
        )
        if exposure.level == prioritizer.INTERNET_FACING:
            return True, list(exposure.reasons)
        unmatched = routes and not self.docker_host_ips - {"127.0.0.1", "localhost"}
        return (None if not edge or unmatched else False), []

    def _cves(self, prioritizer: ModuleType, container: dict[str, Any]) -> Optional[dict[str, Any]]:
        """Summarize the newest Trivy report for a container's image."""

        def load() -> list[tuple[Any, dict[str, Any]]]:
            paths = [path for path in self.trivy_reports if Path(path).expanduser().exists()]
            reports, warnings = prioritizer.load_reports(paths)
            for warning in warnings:
                self._warn(warning)
            summaries = []
            for report in reports:
                severities = [str(vuln["severity"]).lower() for vuln in report.vulnerabilities]
                summary: dict[str, Any] = {level: severities.count(level) for level in SEVERITIES}
                summary["max_cvss"] = max((vuln["cvss"] or 0 for vuln in report.vulnerabilities), default=0) or None
                summary["scanned_at"] = int(report.scanned_at)
                report.vulnerabilities = []  # the counts are enough, and the lists can be large
                summaries.append((report, summary))
            return summaries

        summaries = self._files.get("trivy", load)
        match = prioritizer.match_report(container, [report for report, _ in summaries])
        if match is None:
            return None
        summary = next(summary for report, summary in summaries if report is match[0])
        return {**summary, "image_changed": match[1]}

    # -- Internet addresses ----------------------------------------------------
    def get_ip_dossier(self, ip: str) -> Optional[dict[str, Any]]:
        """
        Return GooseIntel's stored knowledge about an internet address, or None.

        Keys: ip, asn, org, country, network_cidr, ptr_host, category, severity,
        risk_score, is_tor, is_scanner, crowdsec_banned, blocklists (names),
        cached_at (epoch seconds of the outside lookup) and greynoise (None, or status,
        classification, name and cached_at). category, severity, risk_score,
        crowdsec_banned and blocklists are None until GooseIntel has scored the address.

        This never asks an outside service. Use cached_at to decide if the answer is
        recent enough; GooseIntel itself looks an address up again after 24 hours.
        """
        address = _shared.norm_ip(ip)
        if not address:
            return None
        return copy.deepcopy(self.cache.get(("ip", address), lambda: self._read_dossier(address)))

    def _read_dossier(self, ip: str) -> Optional[dict[str, Any]]:
        """Join GooseIntel's scored dossier, its lookup cache and its GreyNoise cache."""
        scored = next(iter(self._rows(self.events_db, "SELECT * FROM intel_dossiers WHERE ip = ?", (ip,))), {})
        cached = (self._json(self.gooseintel_dir / "dossier_cache.json") or {}).get(ip)
        cached = cached if isinstance(cached, dict) else {}
        greynoise = self._read_greynoise(ip)
        if not scored and not cached and not greynoise:
            return None

        def first(name: str) -> str:
            return str(scored.get(name) or cached.get(name) or "")

        def either(name: str) -> Optional[bool]:
            return bool(scored.get(name) or cached.get(name)) if scored or cached else None

        # GooseIntel rewrites last_enriched_ms on every run, so its own cache knows the lookup time better.
        cached_at = int(cached.get("enriched_at") or 0) or int(scored.get("last_enriched_ms") or 0) // 1000
        return {
            "ip": ip,
            "asn": first("asn"),
            "org": first("org"),
            "country": first("country"),
            "network_cidr": first("network_cidr"),
            "ptr_host": first("ptr_host"),
            "category": scored.get("category"),
            "severity": scored.get("severity"),
            "risk_score": scored.get("risk_score"),
            "is_tor": either("is_tor"),
            "is_scanner": either("is_scanner_tag"),
            "crowdsec_banned": bool(scored.get("crowdsec_banned")) if scored else None,
            "blocklists": _json_list(scored.get("blocklist_hits_json")) if scored else None,
            "cached_at": cached_at or None,
            "greynoise": greynoise,
        }

    def _read_greynoise(self, ip: str) -> Optional[dict[str, Any]]:
        """Read the answer that gooseintel_osint.py cached for an address."""
        rows = self._rows(
            self.gooseintel_dir / "osint_cache.sqlite3",
            "SELECT fetched_at, status, data_json FROM answers WHERE source = 'greynoise' AND item = ?",
            (ip,),
        )
        if not rows:
            return None
        data: Any = {}
        with contextlib.suppress(TypeError, ValueError):
            data = json.loads(rows[0]["data_json"])
        data = data if isinstance(data, dict) else {}
        return {
            "status": rows[0]["status"],  # "ok", or "not_seen", which does not mean "safe"
            "classification": data.get("classification", ""),
            "name": data.get("name", ""),
            "cached_at": int(rows[0]["fetched_at"]),
        }
