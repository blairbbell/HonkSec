# Greenbone Snapshot Adapter (Read-Only)

Exports a compact (~40 KB) JSON snapshot of your latest weekly Greenbone (GVM / OpenVAS) LAN vulnerability scan so HonkSec plugins can use vulnerability & open-port intelligence all week while Greenbone stays powered off.

## What It Feeds
- **GooseChain:** Reads `hosts[ip].high` + `hosts[ip].critical` for CVE-aware kill-chain correlation.
- **BirdBrain:** Pauses baseline updates & drift alerts during the weekly Greenbone scan window, and surfaces per-host `GB` High/Medium CVE badges alongside behavioral fingerprints.
- **PelicanBrief & GooseWatch:** Serves `GET /api/greenbone/snapshot` (mtime-cached, read-only) and renders the **Greenbone LAN Exposure** card with active vs. overridden counts and week-over-week diffs without inflating the daily threat score.

## Usage
```bash
export GREENBONE_GMP_CMD="gvm-cli --gmp-username readonly-user socket --socketpath /run/gvmd/gvmd.sock --xml"
export GREENBONE_SNAPSHOT_PATH="/var/lib/honksec/greenbone/latest-vulns.json"
python3 greenbone-export-snapshot.py
```


## Exposure-Aware CVE Prioritization & Human-Approved Targeted Scans

- **`greenbone_exposure.py`**: Strictly read-only module that cross-references `latest-vulns.json` with GooseEdge (WAN port forwards, UPnP leases, reverse-proxy upstreams, tunnel endpoints), GooseSupply container services, and Asset Registry roles/VLANs to compute deterministic priority tiers (`EXPOSED-CRITICAL`, `EXPOSED-HIGH`, `INTERNAL-HIGH`, `INTERNAL-LOW`, `NONE`) while preserving GooseChain's `#![total]` Rattle single-tool non-escalation guarantee.
- **`greenbone_targeted.py`**: Human-in-the-loop single-host targeted scan module wired into GooseWatch (`GET /api/greenbone/status`, `POST /api/greenbone/targeted-scan`) and GooseCage's SQLite audit log. Enforces RFC 1918 single-IPv4 validation, explicit `confirm=true` (with `dry_run=true` preview), admin-IP allowlisting, and never auto-starts Greenbone.
