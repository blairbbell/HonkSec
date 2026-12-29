#!/usr/bin/env python3
"""
===============================================================================
File: goosesupply_prioritize.py
Project: HonkSec — Risk Ranking for Trivy Container CVE Findings
Purpose:
  Answers "which container CVE should I fix first?". Reads saved Trivy JSON
  reports, joins them to the container inventory GooseSupply already keeps, adds
  two public feeds, and prints one ranked list:
    - CISA KEV  : CVEs known to be exploited in real attacks.
    - FIRST EPSS: estimated chance (0 to 1) of exploitation in the next 30 days.

  Order, most urgent first:
    1. Findings in internet-facing containers.
    2. CVEs listed in CISA KEV.
    3. EPSS, compared in whole percents, so noise far below 1% does not outrank severity.
       A CVE without a score counts as 0%.
    4. Severity, then CVSS score.
    5. Containers with a port published on the Docker host, then name.

  A container is internet-facing when GOOSESUPPLY_EXPOSED_CONTAINERS names it, or
  when GooseEdge's saved state shows a WAN port forward, UPnP lease, public
  reverse-proxy route or Tailscale Funnel that leads to it.

Safety Guarantees:
  - Read-only: runs no scan, contacts no container, changes no GooseSupply or
    GooseEdge state. It writes only the two cached feed files.
  - Private: each feed is downloaded whole, so no CVE, image or container name
    ever leaves this machine.
  - An unreachable or broken feed never fails a run. The last good copy is used
    and marked "stale"; without one, the KEV or EPSS value is null (unknown), never
    "not exploited".

Configuration (environment variables; most have a CLI flag, see README.md):
  GOOSESUPPLY_TRIVY_REPORT_PATHS  Report files or folders, separated by ':'
                                  (default: ~/.local/share/goosesupply/trivy)
  GOOSESUPPLY_STATE_PATH          GooseSupply state.json
                                  (default: ~/.local/share/goosesupply/state.json)
  GOOSEEDGE_STATE_PATH            GooseEdge state.json
                                  (default: /var/lib/gooseedge/state.json)
  GOOSESUPPLY_HOST_IP             LAN address of the Docker host, needed to match
                                  port forwards to containers (default: 127.0.0.1)
  GOOSESUPPLY_EXPOSED_CONTAINERS  Comma-separated container names or image
                                  references that are internet-facing; * is allowed
  GOOSESUPPLY_FEED_CACHE_DIR      Feed cache (default: ~/.local/share/goosesupply/feeds)
  GOOSESUPPLY_FEED_MAX_AGE_HOURS  Download a feed again after this long (default: 24)
  GOOSESUPPLY_KEV_URLS            KEV addresses, separated by spaces, tried in order
  GOOSESUPPLY_EPSS_URLS           EPSS addresses, separated by spaces, tried in order
===============================================================================
"""

from __future__ import annotations

import argparse
import fnmatch
import gzip
import http.client
import io
import json
import os
import re
import sys
import time
import urllib.request
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

DATA_DIR = Path.home() / ".local" / "share" / "goosesupply"
DEFAULT_KEV_URLS = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json "
    # CISA's own mirror of the same file.
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
)
DEFAULT_EPSS_URLS = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
DEFAULT_MAX_AGE_HOURS = 24.0

FETCH_TIMEOUT_SEC = 20  # longest wait for one network read
FETCH_DEADLINE_SEC = 90  # longest one whole download may take
MAX_FEED_BYTES = 64 * 1024 * 1024
# Everything a download, a damaged cache file or an unexpected format can raise.
FEED_ERRORS = (OSError, http.client.HTTPException, ValueError, EOFError, zlib.error)

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

INTERNET_FACING = "internet-facing"
PUBLISHED = "published"
INTERNAL = "internal"


# ---------------------------------------------------------------------------
# KEV and EPSS feeds
# ---------------------------------------------------------------------------
@dataclass
class Feed:
    """One feed's entries for the CVEs we asked about, and how current they are."""

    status: str  # fresh (just downloaded), cached, stale or unavailable
    entries: dict[str, Any] = field(default_factory=dict)
    published: str = ""  # the feed's own date
    fetched_at: str = ""
    warning: str = ""

    @property
    def available(self) -> bool:
        """Return True when a CVE missing from entries really is missing from the feed."""
        return self.status != "unavailable"

    def summary(self) -> dict[str, Any]:
        """Describe the feed for the report, without its entries."""
        return {
            "status": self.status,
            "published": self.published,
            "fetched_at": self.fetched_at,
            "matches": len(self.entries),
            "warning": self.warning,
        }


FeedParser = Callable[[bytes, set[str]], tuple[dict[str, Any], str]]


def parse_kev(raw: bytes, wanted: set[str]) -> tuple[dict[str, Any], str]:
    """Return the wanted CVEs from the CISA KEV JSON catalog, and the catalog's release date."""
    payload = json.loads(raw)
    rows = payload.get("vulnerabilities") if isinstance(payload, dict) else None
    if not isinstance(rows, list) or not rows:
        raise ValueError("not a CISA KEV catalog")
    entries: dict[str, Any] = {}
    for row in rows:
        cve = str(row.get("cveID") or "").strip().upper() if isinstance(row, dict) else ""
        if cve in wanted:
            entries[cve] = {
                "date_added": str(row.get("dateAdded") or ""),
                "due_date": str(row.get("dueDate") or ""),
                "ransomware": str(row.get("knownRansomwareCampaignUse") or "").lower() == "known",
            }
    return entries, str(payload.get("dateReleased") or "")


def parse_epss(raw: bytes, wanted: set[str]) -> tuple[dict[str, Any], str]:
    """
    Return the wanted CVEs from the daily EPSS CSV (gzipped or plain), and its score date.
    Rows are read one at a time, because the file lists every published CVE.
    """
    stream: Any = io.BytesIO(raw)
    if raw[:2] == b"\x1f\x8b":
        stream = gzip.GzipFile(fileobj=stream)
    entries: dict[str, Any] = {}
    published = ""
    header_seen = False
    rows = 0
    for line in io.TextIOWrapper(stream, encoding="utf-8"):
        line = line.strip()
        if line.startswith("#"):  # "#model_version:v...,score_date:..."
            match = re.search(r"score_date:([^,\s]+)", line)
            published = match.group(1) if match else published
            continue
        columns = line.split(",")
        if not header_seen:
            if columns[:3] != ["cve", "epss", "percentile"]:
                raise ValueError("not an EPSS score file")
            header_seen = True
            continue
        if len(columns) < 3:
            continue
        rows += 1
        cve = columns[0].upper()
        if cve in wanted:
            entries[cve] = {"score": float(columns[1]), "percentile": float(columns[2])}
    if not rows:
        raise ValueError("EPSS score file has no scores")
    return entries, published


def download(url: str) -> bytes:
    """Download one feed file, with a limit on its size and on the total time."""
    if not url.lower().startswith(("https://", "http://", "file://")):
        raise ValueError(f"unsupported feed address: {url}")
    request = urllib.request.Request(url, headers={"User-Agent": "HonkSec-GooseSupply"})
    deadline = time.monotonic() + FETCH_DEADLINE_SEC
    body = bytearray()
    with urllib.request.urlopen(request, timeout=FETCH_TIMEOUT_SEC) as response:
        while chunk := response.read(256 * 1024):
            body += chunk
            if len(body) > MAX_FEED_BYTES:
                raise ValueError("feed file is too large")
            if time.monotonic() > deadline:
                raise TimeoutError("download took too long")
    return bytes(body)


def iso_utc(epoch: float) -> str:
    """Format a Unix time as an ISO 8601 UTC timestamp."""
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_feed(
    cache_path: Path,
    urls: list[str],
    parse: FeedParser,
    wanted: set[str],
    *,
    max_age_sec: float = DEFAULT_MAX_AGE_HOURS * 3600,
    offline: bool = False,
) -> Feed:
    """
    Load one feed: a recent cached copy, else a download, else the old cached copy.
    Never raises for a feed problem. A download replaces the cache only once it has
    been read in full, so an error page or a cut-off file cannot damage a good copy.
    """
    problems: list[str] = []
    cached: Optional[Feed] = None
    try:
        fetched = cache_path.stat().st_mtime
        entries, published = parse(cache_path.read_bytes(), wanted)
        cached = Feed("cached", entries, published, iso_utc(fetched))
        if 0 <= time.time() - fetched <= max_age_sec:
            return cached
    except FileNotFoundError:
        pass
    except FEED_ERRORS as exc:
        problems.append(f"cached copy unusable: {exc}")

    if offline:
        problems.append("offline mode, not downloaded")
    for url in [] if offline else urls:
        try:
            raw = download(url)
            entries, published = parse(raw, wanted)
        except FEED_ERRORS as exc:
            problems.append(f"{url}: {exc}")
            continue
        feed = Feed("fresh", entries, published, iso_utc(time.time()))
        try:
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = cache_path.with_name(cache_path.name + ".tmp")
            tmp.write_bytes(raw)
            os.replace(tmp, cache_path)
        except OSError as exc:
            feed.warning = f"could not save the feed: {exc}"
        return feed

    feed = cached or Feed("unavailable")
    if cached:
        feed.status = "stale"
    feed.warning = "; ".join(problems) or "no feed address is set"
    return feed


# ---------------------------------------------------------------------------
# Trivy reports
# ---------------------------------------------------------------------------
@dataclass
class ImageReport:
    """The vulnerabilities Trivy found in one image."""

    image: str
    names: set[str]  # normalized references this image is known by
    ids: set[str]  # image ID and repository digests, as sha256:...
    scanned_at: float
    path: str
    vulnerabilities: list[dict[str, Any]]


def normalize_image_ref(ref: str) -> str:
    """Write an image reference in full, so "nginx" and "docker.io/library/nginx:latest" compare equal."""
    base, _, digest = ref.strip().partition("@")
    first, slash, rest = base.partition("/")
    if slash and ("." in first or ":" in first or first == "localhost"):
        registry, repo = first.lower(), rest
    else:
        registry, repo = "docker.io", base
    if registry in ("index.docker.io", "registry-1.docker.io"):
        registry = "docker.io"
    if registry == "docker.io" and "/" not in repo:
        repo = f"library/{repo}"
    if ":" in repo.rsplit("/", 1)[-1]:
        repo, _, tag = repo.rpartition(":")
        return f"{registry}/{repo.lower()}:{tag}"
    return f"{registry}/{repo.lower()}" + (f"@{digest}" if digest else ":latest")


def parse_timestamp(value: Any) -> Optional[float]:
    """Parse Trivy's CreatedAt, dropping the nanoseconds older Python versions reject."""
    text = re.sub(r"\.\d+", "", str(value or "")).replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).timestamp()


def best_cvss(vuln: dict[str, Any]) -> Optional[float]:
    """Return the NVD CVSS v3/v4 score, or the highest one from another source."""
    sources = vuln.get("CVSS")
    if not isinstance(sources, dict):
        return None
    scores = {
        name: max(float(data.get(key) or 0) for key in ("V3Score", "V40Score"))
        for name, data in sources.items()
        if isinstance(data, dict)
    }
    return scores.get("nvd") or max(scores.values(), default=0) or None


def extract_vulnerabilities(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """
    List each CVE in a Trivy report once, with every affected package under it.
    All severities are kept: a MEDIUM CVE that attackers use belongs near the top.
    """
    found: dict[str, dict[str, Any]] = {}
    for result in payload.get("Results") or []:
        for vuln in result.get("Vulnerabilities") or []:
            cve = str(vuln.get("VulnerabilityID") or "").strip().upper()
            if not cve:
                continue
            severity = str(vuln.get("Severity") or "UNKNOWN").upper()
            item = found.setdefault(
                cve,
                {
                    "cve_id": cve,
                    "severity": severity,
                    "cvss": None,
                    "title": str(vuln.get("Title") or "")[:140],
                    "packages": [],
                },
            )
            if SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(item["severity"], 0):
                item["severity"] = severity
            item["cvss"] = max(item["cvss"] or 0, best_cvss(vuln) or 0) or None
            package = {
                "name": str(vuln.get("PkgName") or ""),
                "installed": str(vuln.get("InstalledVersion") or ""),
                "fixed": str(vuln.get("FixedVersion") or "").strip(),
            }
            if package not in item["packages"]:
                item["packages"].append(package)
    return list(found.values())


def read_report(path: Path) -> ImageReport:
    """Read one Trivy image report; raises ValueError for any other kind of file."""
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or not payload.get("ArtifactName"):
        raise ValueError("not a Trivy JSON report")
    if payload.get("ArtifactType", "container_image") != "container_image":
        raise ValueError(f"a Trivy {payload['ArtifactType']} report, not an image report")
    metadata = payload.get("Metadata") or {}
    # An image scanned from a tar file has the file's path as its name, so prefer the tags.
    tags = [str(tag) for tag in metadata.get("RepoTags") or []]
    artifact = str(payload["ArtifactName"])
    image = tags[0] if tags and artifact.endswith((".tar", ".tar.gz", ".tgz")) else artifact
    ids = {str(metadata.get("ImageID") or "")}
    ids.update(str(ref).rpartition("@")[2] for ref in metadata.get("RepoDigests") or [])
    try:
        vulnerabilities = extract_vulnerabilities(payload)
    except (AttributeError, TypeError) as exc:
        raise ValueError(f"unexpected Trivy report layout: {exc}") from exc
    return ImageReport(
        image=image,
        names={normalize_image_ref(ref) for ref in (image, *tags)},
        ids={i for i in ids if i.startswith("sha256:")},
        scanned_at=parse_timestamp(payload.get("CreatedAt")) or path.stat().st_mtime,
        path=str(path),
        vulnerabilities=vulnerabilities,
    )


COMPACT_SCHEMA = "honksec-trivy-compact-v1"


def read_compact_summary(path: Path, payload: dict[str, Any]) -> list[ImageReport]:
    """
    Read a compact weekly summary (schema honksec-trivy-compact-v1) made on the
    Docker host from the saved Trivy reports. Each image entry carries the same
    ArtifactName, CreatedAt and Metadata fields as the original report, and its
    vulnerabilities as flat rows, so the result matches read_report().
    """
    reports: list[ImageReport] = []
    for entry in payload.get("images") or []:
        if not isinstance(entry, dict) or not entry.get("ArtifactName"):
            continue
        metadata = entry.get("Metadata") or {}
        tags = [str(tag) for tag in metadata.get("RepoTags") or []]
        image = str(entry["ArtifactName"])
        ids = {str(metadata.get("ImageID") or "")}
        ids.update(str(ref).rpartition("@")[2] for ref in metadata.get("RepoDigests") or [])
        vulns = extract_vulnerabilities({"Results": [{"Vulnerabilities": [
            {
                "VulnerabilityID": row.get("id"),
                "PkgName": row.get("pkg"),
                "InstalledVersion": row.get("installed"),
                "FixedVersion": row.get("fixed"),
                "Severity": row.get("sev"),
                "CVSS": {"nvd": {"V3Score": row.get("cvss")}} if row.get("cvss") else {},
            }
            for row in entry.get("vulns") or [] if isinstance(row, dict)
        ]}]})
        reports.append(ImageReport(
            image=image,
            names={normalize_image_ref(ref) for ref in (image, *tags)},
            ids={i for i in ids if i.startswith("sha256:")},
            scanned_at=parse_timestamp(entry.get("CreatedAt")) or path.stat().st_mtime,
            path=str(path),
            vulnerabilities=vulns,
        ))
    return reports


def load_reports(paths: list[str]) -> tuple[list[ImageReport], list[str]]:
    """Read the report files, and every *.json under the folders. Returns reports, newest first, and warnings."""
    files: dict[Path, None] = {}
    warnings: list[str] = []
    for raw in paths:
        path = Path(raw).expanduser()
        if path.is_dir():
            files.update(dict.fromkeys(sorted(path.rglob("*.json"))))
        elif path.exists():
            files[path] = None
        else:
            warnings.append(f"report path does not exist: {path}")
    reports: list[ImageReport] = []
    for path in files:
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(payload, dict) and payload.get("schema") == COMPACT_SCHEMA:
                reports.extend(read_compact_summary(path, payload))
                continue
            reports.append(read_report(path))
        except (OSError, ValueError) as exc:
            warnings.append(f"skipped {path}: {exc}")
    reports.sort(key=lambda r: -r.scanned_at)
    return reports, warnings


# ---------------------------------------------------------------------------
# Exposure: which containers can the internet reach?
# ---------------------------------------------------------------------------
@dataclass
class Exposure:
    """How reachable a container is, and why."""

    level: str
    reasons: list[str]


@dataclass(frozen=True)
class PublicRoute:
    """One way in from the internet, as saved by GooseEdge."""

    host: str
    ports: tuple[tuple[int, int], ...]  # inclusive ranges
    proto: str  # tcp, udp, or tcp_udp for both
    reason: str


def read_json_object(path: str) -> dict[str, Any]:
    """Read a JSON object from a file; {} when it is missing. Raises OSError or ValueError if unreadable."""
    file = Path(path).expanduser()
    if not file.is_file():
        return {}
    data = json.loads(file.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("not a JSON object")
    return data


def parse_port_ranges(text: Any) -> tuple[tuple[int, int], ...]:
    """Parse "443", "80,443" or "8000-8010" into inclusive ranges."""
    ranges = re.findall(r"(\d{1,5})(?:\s*[-:]\s*(\d{1,5}))?", str(text or ""))
    return tuple((int(low), int(high or low)) for low, high in ranges)


def split_upstream(upstream: str) -> tuple[str, tuple[tuple[int, int], ...]]:
    """Split a proxy target such as "http://192.0.2.33:8080" or "app:8080" into host and port."""
    match = re.search(r"(?:https?://)?([A-Za-z0-9._-]+)(?::(\d{1,5}))?(?:[/\s]|$)", upstream)
    if not match:
        return "", ()
    default = "443" if "https://" in upstream else "80"
    return match.group(1).lower(), parse_port_ranges(match.group(2) or default)


def public_routes(edge_state: dict[str, Any]) -> list[PublicRoute]:
    """List every route from the internet in GooseEdge's state.json."""

    def rows(key: str) -> list[dict[str, Any]]:
        section = edge_state.get(key)
        return [row for row in section.values() if isinstance(row, dict)] if isinstance(section, dict) else []

    routes: list[PublicRoute] = []
    for row in rows("port_forwards"):
        routes.append(PublicRoute(
            str(row.get("fwd_ip") or ""), parse_port_ranges(row.get("fwd_port")),
            str(row.get("proto") or "tcp_udp"), f"WAN port forward {row.get('dst_port', '?')}"))
    for row in rows("upnp_leases"):
        routes.append(PublicRoute(
            str(row.get("int_ip") or ""), parse_port_ranges(row.get("int_port")),
            str(row.get("proto") or "tcp_udp"), f"UPnP lease {row.get('ext_port', '?')}"))
    for row in rows("caddy_routes"):
        if row.get("scope") == "wan":
            for upstream in row.get("upstreams") or []:
                routes.append(PublicRoute(
                    *split_upstream(str(upstream)), "tcp", f"public proxy route {row.get('site', '?')}"))
    for row in rows("tailscale_endpoints"):
        if row.get("funnel"):
            for target in row.get("targets") or []:
                # GooseEdge may keep the text before the address, e.g. "/ proxy http://127.0.0.1:8080".
                routes.append(PublicRoute(
                    *split_upstream(str(target).split()[-1] if str(target).split() else ""),
                    "tcp", f"Tailscale Funnel {row.get('url', '?')}"))
    return [route for route in routes if route.host]


def published_ports(container: dict[str, Any]) -> list[tuple[int, str]]:
    """List the (host port, protocol) pairs a container publishes, from entries like "80/tcp->8080"."""
    ports: list[tuple[int, str]] = []
    for entry in container.get("exposed_ports") or []:
        match = re.fullmatch(r"\d+/(\w+)->(\d{1,5})", str(entry))
        if match:
            ports.append((int(match.group(2)), match.group(1).lower()))
    return ports


def host_network_ports(container: dict[str, Any]) -> list[tuple[int, str]]:
    """
    Guess the host ports of a container that uses host networking.

    GooseSupply records both the image's declared ports ("32400/tcp") and the
    published mappings ("80/tcp->8080"). A container with declared ports but no
    mapping at all is usually on host networking, where it listens on the host's
    own port (for example a media server reached by a WAN port forward). Those
    declared ports are returned so a forward to them still counts as
    internet-facing. They never make a container merely "published".
    """
    entries = [str(e) for e in container.get("exposed_ports") or []]
    if not entries or any("->" in e for e in entries):
        return []
    ports: list[tuple[int, str]] = []
    for entry in entries:
        match = re.fullmatch(r"(\d{1,5})/(\w+)", entry)
        if match:
            ports.append((int(match.group(1)), match.group(2).lower()))
    return ports


def evaluate_exposure(
    name: str,
    image_ref: str,
    container: dict[str, Any],
    routes: list[PublicRoute],
    exposed_patterns: list[str],
    host_ips: set[str],
) -> Exposure:
    """
    Decide how reachable a container is. A loopback proxy target is taken to be the Docker
    host, which can rank a finding too high but never hides an exposed one.
    """
    reasons = [
        f"listed as exposed ({pattern})"
        for pattern in exposed_patterns
        if any(fnmatch.fnmatchcase(value.lower(), pattern.lower()) for value in (name, image_ref) if value)
    ]
    ports = published_ports(container)
    # Host-network containers have no mapping; their declared ports are host ports.
    route_ports = ports or host_network_ports(container)
    if container.get("running", True):
        docker_host = host_ips | {"127.0.0.1", "localhost"}
        for route in routes:
            hit = route.host in docker_host and any(
                low <= port <= high and proto in route.proto
                for port, proto in route_ports
                for low, high in route.ports
            )
            # A proxy on the same Docker network reaches the container by its name.
            if (hit or (name and route.host == name.lower())) and route.reason not in reasons:
                reasons.append(route.reason)
    if reasons:
        return Exposure(INTERNET_FACING, reasons)
    if ports:
        return Exposure(PUBLISHED, [f"published on host port {', '.join(str(p) for p, _ in sorted(set(ports)))}"])
    return Exposure(INTERNAL, [])


# ---------------------------------------------------------------------------
# Join and rank
# ---------------------------------------------------------------------------
@dataclass
class Target:
    """A container (or, without an inventory, an image) and the report that covers it."""

    name: str
    image: str
    report: ImageReport
    exposure: Exposure
    image_changed: bool  # the container runs a different build from the one scanned


def container_ids(container: dict[str, Any]) -> set[str]:
    """Return the image ID and digest GooseSupply recorded for a container."""
    ids = {str(container.get("image_id") or ""), str(container.get("repo_digest") or "").rpartition("@")[2]}
    return {i for i in ids if i.startswith("sha256:")}


def match_report(container: dict[str, Any], reports: list[ImageReport]) -> Optional[tuple[ImageReport, bool]]:
    """
    Find the newest report for a container's exact image, else the newest for the same tag.
    The flag is True when that tag now points at a different image from the one scanned.
    """
    ids = container_ids(container)
    for report in reports:
        if ids & report.ids:
            return report, False
    name = normalize_image_ref(str(container.get("image_ref") or ""))
    for report in reports:
        if name in report.names:
            return report, bool(ids and report.ids)
    return None


def rank_key(finding: dict[str, Any]) -> tuple[Any, ...]:
    """Sort key for findings, most urgent first. See the order at the top of this file."""
    return (
        finding["exposure"] != INTERNET_FACING,
        not finding["kev"],
        -round((finding["epss"] or 0) * 100),
        -SEVERITY_RANK.get(finding["severity"], 0),
        -(finding["cvss"] or 0),
        -(finding["epss"] or 0),
        finding["exposure"] != PUBLISHED,
        finding["container"],
        finding["image"],
        finding["cve_id"],
    )


def rank_findings(targets: list[Target], kev: Feed, epss: Feed) -> list[dict[str, Any]]:
    """Join every target's CVEs to KEV and EPSS and return them in fix-first order."""
    findings: list[dict[str, Any]] = []
    for target in targets:
        for vuln in target.report.vulnerabilities:
            kev_entry = kev.entries.get(vuln["cve_id"])
            epss_entry = epss.entries.get(vuln["cve_id"]) or {}
            findings.append({
                "container": target.name,
                "image": target.image,
                "exposure": target.exposure.level,
                "exposure_reasons": target.exposure.reasons,
                **vuln,
                "fix_available": any(package["fixed"] for package in vuln["packages"]),
                "kev": bool(kev_entry) if kev.available else None,
                "kev_details": kev_entry,
                "epss": epss_entry.get("score"),
                "epss_percentile": epss_entry.get("percentile"),
                "image_changed_since_scan": target.image_changed,
            })
    findings.sort(key=rank_key)
    for position, finding in enumerate(findings, 1):
        finding["rank"] = position
    return findings


def prioritize(
    report_paths: list[str],
    *,
    state_path: str,
    edge_state_path: str,
    exposed_patterns: list[str],
    host_ips: set[str],
    cache_dir: Path,
    kev_urls: list[str],
    epss_urls: list[str],
    max_age_sec: float,
    offline: bool,
) -> dict[str, Any]:
    """Run the whole ranking and return one JSON-ready result."""
    reports, warnings = load_reports(report_paths)

    def read_state(label: str, path: str) -> dict[str, Any]:
        try:
            state = read_json_object(path)
        except (OSError, ValueError) as exc:
            warnings.append(f"could not read {label} state {path}: {exc}")
            return {}
        if not state:
            warnings.append(f"no {label} state at {path}")
        return state

    inventory = read_state("GooseSupply", state_path).get("containers")
    containers = {
        str(name): c for name, c in (inventory.items() if isinstance(inventory, dict) else ()) if isinstance(c, dict)
    }
    routes = public_routes(read_state("GooseEdge", edge_state_path))
    if routes and not host_ips - {"127.0.0.1", "localhost"}:
        warnings.append("set GOOSESUPPLY_HOST_IP to the Docker host's LAN address to match port forwards to containers")

    targets: list[Target] = []
    without_report: list[str] = []
    unused = {id(r): r for r in reports}
    for name, container in sorted(containers.items()):
        match = match_report(container, reports)
        if match is None:
            without_report.append(name)
            continue
        image = str(container.get("image_ref") or match[0].image)
        exposure = evaluate_exposure(name, image, container, routes, exposed_patterns, host_ips)
        targets.append(Target(name, image, match[0], exposure, match[1]))
        for report in reports:  # older scans of the same image are covered too
            if report.names & match[0].names:
                unused.pop(id(report), None)

    if not containers:
        # No inventory: rank the images themselves, using the newest report of each.
        warnings.append("no container inventory, so images are ranked and only listed ones count as exposed")
        seen: set[str] = set()
        for report in reports:
            if not report.names & seen:
                exposure = evaluate_exposure("", report.image, {}, [], exposed_patterns, host_ips)
                targets.append(Target("", report.image, report, exposure, False))
            seen |= report.names
        unused = {}

    wanted = {vuln["cve_id"] for target in targets for vuln in target.report.vulnerabilities}
    kev = load_feed(cache_dir / "kev.json", kev_urls, parse_kev, wanted, max_age_sec=max_age_sec, offline=offline)
    epss = load_feed(cache_dir / "epss.csv", epss_urls, parse_epss, wanted, max_age_sec=max_age_sec, offline=offline)
    findings = rank_findings(targets, kev, epss)
    return {
        "generated_at": iso_utc(time.time()),
        "feeds": {"kev": kev.summary(), "epss": epss.summary()},
        "totals": {
            "reports": len(reports),
            "targets": len(targets),
            "findings": len(findings),
            "internet_facing": sum(f["exposure"] == INTERNET_FACING for f in findings),
            "kev": sum(bool(f["kev"]) for f in findings) if kev.available else None,
        },
        "containers_without_report": without_report,
        "images_not_in_use": sorted({r.image for r in unused.values()}),
        "warnings": warnings,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------
def format_text(result: dict[str, Any], limit: int) -> str:
    """Render the ranking as a plain-text table, followed by anything that limits it."""
    findings = result["findings"]
    shown = findings[:limit] if limit else findings
    header = ("#", "CONTAINER", "EXPOSURE", "KEV", "EPSS", "SEVERITY", "CVE", "FIX")
    rows = [header]
    for f in shown:
        fixes = [f"{p['name']} {p['fixed']}" for p in f["packages"] if p["fixed"]]
        more = f" (+{len(fixes) - 1} more)" if len(fixes) > 1 else ""
        rows.append((
            str(f["rank"]),
            (f["container"] or f["image"]) + ("*" if f["image_changed_since_scan"] else ""),
            f["exposure"],
            "?" if f["kev"] is None else "YES" if f["kev"] else "-",
            "?" if f["epss"] is None else f"{f['epss'] * 100:.1f}%",
            f["severity"],
            f["cve_id"],
            fixes[0] + more if fixes else "none yet",
        ))
    widths = [max(len(row[i]) for row in rows) for i in range(len(header))]
    lines = ["  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip() for row in rows]
    lines.append(f"Showing {len(shown)} of {len(findings)} findings.")
    if any(f["image_changed_since_scan"] for f in shown):
        lines.append("* The image changed since this scan. Scan it again.")
    for name, feed in result["feeds"].items():
        when = f", downloaded {feed['fetched_at']}" if feed["fetched_at"] else ""
        lines.append(f"{name.upper()} feed: {feed['status']}{when}" + (f" ({feed['warning']})" if feed["warning"] else ""))
    for label, key in (("Containers without a report", "containers_without_report"),
                       ("Scanned images no container uses", "images_not_in_use")):
        if result[key]:
            lines.append(f"{label}: {', '.join(result[key])}")
    lines += [f"Note: {warning}" for warning in result["warnings"]]
    return "\n".join(lines)


def env(name: str, default: str) -> str:
    """Read an environment variable, treating an empty value as unset."""
    return os.environ.get(name, "").strip() or default


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    """Parse CLI arguments with environment-variable defaults."""
    ap = argparse.ArgumentParser(description="Rank Trivy container CVEs by exposure, CISA KEV and EPSS")
    ap.add_argument("--report", action="append", metavar="PATH",
                    help="Trivy JSON report, or a folder of them; repeatable")
    ap.add_argument("--state-path", default=env("GOOSESUPPLY_STATE_PATH", str(DATA_DIR / "state.json")),
                    help="GooseSupply state.json with the container inventory")
    ap.add_argument("--edge-state-path", default=env("GOOSEEDGE_STATE_PATH", "/var/lib/gooseedge/state.json"),
                    help="GooseEdge state.json with port forwards and public routes")
    ap.add_argument("--host-ip", default=env("GOOSESUPPLY_HOST_IP", "127.0.0.1"),
                    help="LAN address of the Docker host; separate several with commas")
    ap.add_argument("--exposed", default=env("GOOSESUPPLY_EXPOSED_CONTAINERS", ""),
                    help="Comma-separated internet-facing containers or images; * is allowed")
    ap.add_argument("--cache-dir", default=env("GOOSESUPPLY_FEED_CACHE_DIR", str(DATA_DIR / "feeds")),
                    help="Folder for the cached KEV and EPSS feeds")
    ap.add_argument("--offline", action="store_true", help="Use only cached feeds")
    ap.add_argument("--limit", type=int, default=25, help="Findings to print as text; 0 prints all (default: 25)")
    ap.add_argument("--json", action="store_true", help="Print the full result as JSON")
    return ap.parse_args(argv)


def split_list(text: str, separator: Optional[str] = ",") -> list[str]:
    """Split a setting into its non-empty parts."""
    return [part.strip() for part in text.split(separator) if part.strip()]


def max_age_seconds() -> float:
    """Return the feed refresh interval, using the default when the setting is not a number."""
    try:
        return max(0.0, float(env("GOOSESUPPLY_FEED_MAX_AGE_HOURS", str(DEFAULT_MAX_AGE_HOURS)))) * 3600
    except ValueError:
        return DEFAULT_MAX_AGE_HOURS * 3600


def main(argv: Optional[list[str]] = None) -> int:
    """CLI entry point. Exit status 1 means that no Trivy report was found; feed problems still exit 0."""
    args = parse_args(argv)
    reports = args.report or split_list(env("GOOSESUPPLY_TRIVY_REPORT_PATHS", str(DATA_DIR / "trivy")), os.pathsep)
    result = prioritize(
        reports,
        state_path=args.state_path,
        edge_state_path=args.edge_state_path,
        exposed_patterns=split_list(args.exposed),
        host_ips=set(split_list(args.host_ip)),
        cache_dir=Path(args.cache_dir).expanduser(),
        kev_urls=split_list(env("GOOSESUPPLY_KEV_URLS", DEFAULT_KEV_URLS), None),
        epss_urls=split_list(env("GOOSESUPPLY_EPSS_URLS", DEFAULT_EPSS_URLS), None),
        max_age_sec=max_age_seconds(),
        offline=args.offline,
    )
    if not result["totals"]["reports"]:
        print("[goosesupply-prioritize] error: no Trivy reports found", file=sys.stderr)
        for warning in result["warnings"]:
            print(f"[goosesupply-prioritize] {warning}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2) if args.json else format_text(result, max(0, args.limit)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
