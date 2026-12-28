#!/usr/bin/env python3
"""
===============================================================================
File: goosesupply_trivy.py
Project: HonkSec — On-Demand Read-Only Trivy CVE Helper & GooseSupply Hook
Purpose:
  Provides a strictly read-only, on-demand container image vulnerability scan
  helper using Trivy (either local/Docker host trivy CLI or aquasec/trivy container
  with read-only Docker socket mount), plus a structured GooseSupply enrichment
  hook that maps Trivy JSON output into HonkSec risk signals.

Safety Guarantees:
  - Strictly read-only image scanning: NEVER stops, restarts, patches, or
    recreates any container.
  - Never pulls the Trivy image: containers start with --pull=never, so only an
    image you already have is run.
  - Validates image references and SSH targets, and quotes every argument, before
    invoking any subprocess.

Configuration (environment variables; see README.md):
  GOOSESUPPLY_TRIVY_BIN              Trivy program, a name on PATH or a full path
                                     (default: trivy)
  GOOSESUPPLY_TRIVY_IMAGE            Trivy image used when the program is absent
                                     (default: aquasec/trivy:latest)
  GOOSESUPPLY_TRIVY_DOCKER_HOST_SSH  SSH target of the Docker host, e.g.
                                     user@192.0.2.33 (default: empty = this host)
  GOOSESUPPLY_TRIVY_TIMEOUT_SEC      Longest one scan may take (default: 180)

See goosesupply_prioritize.py for ranking the results by exposure, CISA KEV and EPSS.
===============================================================================
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

DEFAULT_DOCKER_HOST_SSH = os.environ.get("GOOSESUPPLY_TRIVY_DOCKER_HOST_SSH", "").strip()
DEFAULT_TRIVY_BIN = os.environ.get("GOOSESUPPLY_TRIVY_BIN", "").strip() or "trivy"
DEFAULT_TRIVY_IMAGE = os.environ.get("GOOSESUPPLY_TRIVY_IMAGE", "").strip() or "aquasec/trivy:latest"
DEFAULT_TIMEOUT_SEC = 180
SCAN_ARGS = ["image", "--scanners", "vuln", "--format", "json", "--quiet"]
IMAGE_REF_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:/@-]{1,254}$")


@dataclass
class TrivySummary:
    """Normalized vulnerability summary for a single container image."""

    image: str
    critical: int
    high: int
    medium: int
    low: int
    fixable_critical: int
    fixable_high: int
    top_cves: list[dict[str, Any]]
    scanner_mode: str


def validate_image_ref(image: str) -> str:
    """Validate Docker image reference syntax to prevent command injection."""
    cleaned = image.strip()
    if not IMAGE_REF_RE.match(cleaned) or ".." in cleaned:
        raise ValueError(f"Invalid container image reference: {image!r}")
    return cleaned


def parse_trivy_json(raw_json: str, image: str, scanner_mode: str = "trivy") -> TrivySummary:
    """Parse standard Trivy --format json output into a compact TrivySummary."""
    payload = json.loads(raw_json)
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    fixable_crit = 0
    fixable_high = 0
    cves: list[dict[str, Any]] = []

    for result in payload.get("Results") or []:
        for vuln in result.get("Vulnerabilities") or []:
            sev = str(vuln.get("Severity") or "UNKNOWN").upper()
            if sev in counts:
                counts[sev] += 1
            fixed = str(vuln.get("FixedVersion") or "").strip()
            if sev == "CRITICAL" and fixed:
                fixable_crit += 1
            elif sev == "HIGH" and fixed:
                fixable_high += 1
            if sev in ("CRITICAL", "HIGH"):
                cves.append(
                    {
                        "cve_id": vuln.get("VulnerabilityID", ""),
                        "pkg": vuln.get("PkgName", ""),
                        "installed": vuln.get("InstalledVersion", ""),
                        "fixed": fixed,
                        "severity": sev,
                        "title": str(vuln.get("Title") or "")[:140],
                    }
                )

    cves.sort(key=lambda c: (0 if c["severity"] == "CRITICAL" else 1, c["cve_id"]))
    return TrivySummary(
        image=image,
        critical=counts["CRITICAL"],
        high=counts["HIGH"],
        medium=counts["MEDIUM"],
        low=counts["LOW"],
        fixable_critical=fixable_crit,
        fixable_high=fixable_high,
        top_cves=cves[:20],
        scanner_mode=scanner_mode,
    )


def enrich_goosesupply_record(
    container_record: dict[str, Any], summary: TrivySummary
) -> dict[str, Any]:
    """
    GooseSupply Phase 2 enrichment hook: attaches Trivy CVE counts, fixable
    status, and supply-chain risk delta to an existing GooseSupply container
    inventory record without mutating the original dict.
    """
    enriched = dict(container_record)
    risk_bump = 0
    flags = list(enriched.get("flags") or [])

    if summary.critical > 0:
        risk_bump += 30
        if "trivy_critical_cve" not in flags:
            flags.append("trivy_critical_cve")
    if summary.fixable_critical > 0 and "trivy_fixable_critical" not in flags:
        flags.append("trivy_fixable_critical")
    if summary.high >= 5:
        risk_bump += 15
        if "trivy_high_cve_cluster" not in flags:
            flags.append("trivy_high_cve_cluster")

    enriched["trivy"] = {
        "image": summary.image,
        "critical": summary.critical,
        "high": summary.high,
        "medium": summary.medium,
        "low": summary.low,
        "fixable_critical": summary.fixable_critical,
        "fixable_high": summary.fixable_high,
        "top_cves": summary.top_cves,
        "scanner_mode": summary.scanner_mode,
    }
    enriched["flags"] = flags
    enriched["trivy_risk_bump"] = risk_bump
    return enriched


def scan_timeout_sec() -> int:
    """Return the scan time limit, falling back to the default when the setting is not a positive number."""
    raw = os.environ.get("GOOSESUPPLY_TRIVY_TIMEOUT_SEC", "").strip()
    return int(raw) if raw.isdigit() and int(raw) > 0 else DEFAULT_TIMEOUT_SEC


def run_on_docker_host(script: str, docker_host_ssh: str, timeout: int) -> subprocess.CompletedProcess[str]:
    """
    Run a small POSIX sh script on the Docker host: over SSH when a target is set,
    otherwise on this machine. A timeout or a missing program is returned as a failed
    run (exit status 124 or 127), never raised.
    """
    if docker_host_ssh:
        if docker_host_ssh.startswith("-") or any(ch.isspace() for ch in docker_host_ssh):
            raise ValueError(f"Invalid SSH target: {docker_host_ssh!r}")
        argv = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", docker_host_ssh, script]
    else:
        argv = ["sh", "-c", script]
    try:
        return subprocess.run(
            argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(argv, 124, "", f"timed out after {timeout} seconds")
    except OSError as exc:
        return subprocess.CompletedProcess(argv, 127, "", str(exc))


def resolve_trivy_bin(trivy_bin: str, docker_host_ssh: str) -> str:
    """Expand a leading ~ for a local program; a remote path is used exactly as given."""
    return trivy_bin if docker_host_ssh else os.path.expanduser(trivy_bin)


def probe_trivy_availability(
    docker_host_ssh: str = DEFAULT_DOCKER_HOST_SSH,
    *,
    trivy_bin: str = DEFAULT_TRIVY_BIN,
    trivy_image: str = DEFAULT_TRIVY_IMAGE,
) -> dict[str, Any]:
    """Read-only probe checking whether the Trivy program or image exists on the Docker host."""
    binary = shlex.quote(resolve_trivy_bin(trivy_bin, docker_host_ssh))
    image = shlex.quote(validate_image_ref(trivy_image))
    proc = run_on_docker_host(
        f"if command -v {binary} >/dev/null 2>&1; then echo CLI; "
        f"elif docker image inspect {image} >/dev/null 2>&1; then echo DOCKER; "
        "else echo MISSING; fi",
        docker_host_ssh,
        timeout=12,
    )
    mode = (proc.stdout or "").strip() or "UNKNOWN"
    if mode in ("CLI", "DOCKER"):
        hint = "Ready for on-demand read-only scans"
    elif mode == "MISSING":
        hint = (
            f"On the Docker host, install Trivy or run: docker pull {trivy_image}. "
            "If Trivy is installed elsewhere, set GOOSESUPPLY_TRIVY_BIN to its full path."
        )
    else:
        hint = f"Could not check the Docker host: {(proc.stderr or '').strip()[:300] or f'exit {proc.returncode}'}"
    return {"available": mode in ("CLI", "DOCKER"), "mode": mode, "install_hint": hint}


def build_scan_argv(mode: str, image: str, trivy_bin: str, trivy_image: str) -> list[str]:
    """Build the read-only scan command for the Trivy program ("CLI") or the Trivy container."""
    if mode == "CLI":
        return [trivy_bin, *SCAN_ARGS, image]
    return [
        "docker", "run", "--rm", "--pull=never",
        "-v", "/var/run/docker.sock:/var/run/docker.sock:ro",
        trivy_image, *SCAN_ARGS, image,
    ]


def save_report(raw_json: str, image: str, destination: str) -> Path:
    """Save a raw Trivy report. A folder gets one file per image, so a rescan replaces the older report."""
    path = Path(destination).expanduser()
    if path.is_dir() or path.suffix != ".json":
        path = path / (re.sub(r"[^a-zA-Z0-9._-]+", "_", image) + ".json")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(raw_json, encoding="utf-8")
    os.replace(tmp, path)
    return path


def scan_image_ondemand(
    image: str,
    *,
    docker_host_ssh: str = DEFAULT_DOCKER_HOST_SSH,
    dry_run: bool = False,
    trivy_bin: str = DEFAULT_TRIVY_BIN,
    trivy_image: str = DEFAULT_TRIVY_IMAGE,
    save_to: str = "",
) -> dict[str, Any]:
    """
    Execute an on-demand read-only Trivy scan against a container image on the Docker host.
    Uses --scanners vuln --format json --quiet with read-only docker.sock mount
    when invoking the Trivy container. With save_to, the raw report is kept as well, for
    goosesupply_prioritize.py to read.
    """
    safe_image = validate_image_ref(image)
    probe = probe_trivy_availability(docker_host_ssh, trivy_bin=trivy_bin, trivy_image=trivy_image)
    command = shlex.join(
        build_scan_argv(probe["mode"], safe_image, resolve_trivy_bin(trivy_bin, docker_host_ssh), trivy_image)
    )
    if dry_run:
        return {"ok": True, "dry_run": True, "image": safe_image, "probe": probe, "command_preview": command}

    if not probe["available"]:
        return {"ok": False, "image": safe_image, "error": "Trivy not available on Docker host", "probe": probe}

    proc = run_on_docker_host(command, docker_host_ssh, timeout=scan_timeout_sec())
    if proc.returncode != 0 or not proc.stdout.strip():
        return {"ok": False, "image": safe_image, "error": proc.stderr.strip()[:400] or f"exit {proc.returncode}"}

    try:
        summary = parse_trivy_json(proc.stdout, safe_image, scanner_mode=probe["mode"].lower())
    except ValueError as exc:
        return {"ok": False, "image": safe_image, "error": f"Trivy output is not valid JSON: {exc}"}
    result: dict[str, Any] = {"ok": True, "summary": summary.__dict__}
    if save_to:
        try:
            result["report_path"] = str(save_report(proc.stdout, safe_image, save_to))
        except OSError as exc:
            return {**result, "ok": False, "error": f"Scan worked, but the report was not saved: {exc}"}
    return result


def main(argv: Optional[list[str]] = None) -> int:
    """CLI entry point for on-demand Trivy container image scanning."""
    parser = argparse.ArgumentParser(description="HonkSec on-demand read-only Trivy CVE scanner")
    parser.add_argument("--probe", action="store_true", help="Check Trivy availability on Docker host")
    parser.add_argument("--image", help="Container image reference to scan")
    parser.add_argument("--dry-run", action="store_true", help="Preview scan command without executing")
    parser.add_argument(
        "--save-report", default="", metavar="PATH",
        help="Also save the raw Trivy JSON: a .json file, or a folder that gets one file per image",
    )
    args = parser.parse_args(argv)

    if args.probe:
        print(json.dumps(probe_trivy_availability(), indent=2))
        return 0
    if args.image:
        result = scan_image_ondemand(args.image, dry_run=args.dry_run, save_to=args.save_report)
        print(json.dumps(result, indent=2))
        return 0 if result["ok"] else 1
    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
