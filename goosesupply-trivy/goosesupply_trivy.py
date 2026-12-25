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
  - Never pulls aquasec/trivy automatically during dry-run or probe mode.
  - Sanitizes image references before invoking any subprocess.
===============================================================================
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
from dataclasses import dataclass
from typing import Any, Optional

DEFAULT_DOCKER_HOST_SSH = os.environ.get("GOOSESUPPLY_TRIVY_DOCKER_HOST_SSH", "root@docker-host.example.local")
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


def probe_trivy_availability(docker_host_ssh: str = DEFAULT_DOCKER_HOST_SSH) -> dict[str, Any]:
    """Read-only probe checking whether trivy CLI or aquasec/trivy image exists on Docker host."""
    cmd = [
        "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=6",
        docker_host_ssh,
        "command -v trivy >/dev/null 2>&1 && echo CLI || "
        "(docker images -q aquasec/trivy 2>/dev/null | grep -q . && echo DOCKER || echo MISSING)",
    ]
    proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=12, check=False)
    mode = (proc.stdout or "").strip() or "UNKNOWN"
    return {
        "available": mode in ("CLI", "DOCKER"),
        "mode": mode,
        "install_hint": (
            "On Docker host, run: docker pull aquasec/trivy:latest (or install static trivy binary to /usr/local/bin/trivy)"
            if mode == "MISSING"
            else "Ready for on-demand read-only scans"
        ),
    }


def scan_image_ondemand(
    image: str,
    *,
    docker_host_ssh: str = DEFAULT_DOCKER_HOST_SSH,
    dry_run: bool = False,
) -> dict[str, Any]:
    """
    Execute an on-demand read-only Trivy scan against a container image on Docker host.
    Uses --scanners vuln --format json --quiet with read-only docker.sock mount
    when invoking aquasec/trivy.
    """
    safe_image = validate_image_ref(image)
    probe = probe_trivy_availability(docker_host_ssh)
    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "image": safe_image,
            "probe": probe,
            "command_preview": (
                f"docker run --rm -v /var/run/docker.sock:/var/run/docker.sock:ro "
                f"aquasec/trivy:latest image --scanners vuln --format json --quiet {safe_image}"
            ),
        }

    if not probe["available"]:
        return {"ok": False, "image": safe_image, "error": "Trivy not installed on Docker host", "probe": probe}

    if probe["mode"] == "CLI":
        remote_argv = ["trivy", "image", "--scanners", "vuln", "--format", "json", "--quiet", safe_image]
    else:
        remote_argv = [
            "docker", "run", "--rm",
            "-v", "/var/run/docker.sock:/var/run/docker.sock:ro",
            "aquasec/trivy:latest",
            "image", "--scanners", "vuln", "--format", "json", "--quiet", safe_image,
        ]

    proc = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", docker_host_ssh, "--", *remote_argv],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return {"ok": False, "image": safe_image, "error": proc.stderr.strip()[:400] or f"exit {proc.returncode}"}

    summary = parse_trivy_json(proc.stdout, safe_image, scanner_mode=probe["mode"].lower())
    return {"ok": True, "summary": summary.__dict__}


def main(argv: Optional[list[str]] = None) -> int:
    """CLI entry point for on-demand Trivy container image scanning."""
    parser = argparse.ArgumentParser(description="HonkSec on-demand read-only Trivy CVE scanner")
    parser.add_argument("--probe", action="store_true", help="Check Trivy availability on Docker host")
    parser.add_argument("--image", help="Container image reference to scan")
    parser.add_argument("--dry-run", action="store_true", help="Preview scan command without executing")
    args = parser.parse_args(argv)

    if args.probe:
        print(json.dumps(probe_trivy_availability(), indent=2))
        return 0
    if args.image:
        print(json.dumps(scan_image_ondemand(args.image, dry_run=args.dry_run), indent=2))
        return 0
    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
