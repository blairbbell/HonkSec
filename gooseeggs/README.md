# GooseEggs — Passive LAN Asset & New-Device Watcher

**GooseEggs** passively monitors your LAN client inventory (GooseWatch `clients` table and optional UniFi Network API) to detect first-seen MAC addresses, unexpected VLAN jumps, MAC-vendor or hostname mismatches, and rogue static/DHCP devices.

## Formally Verified Core (`gooseeggs-audit`)
- Compiled under Rattle `#![total]` (guaranteed panic-free, overflow-free, and terminating).
- Verified at compile time against AnTT zero-axiom specifications (`core/specs/Lib.antt`):
  - **Known-asset suppression** (`specs.known_clean`)
  - **VLAN-jump escalation** (`specs.vlan_jump_critical`)
  - **Bounded scoring** (`0..=100`) and **monotonic severity** (`0..=4`)

## Configuration (Environment Variables)
- `GOOSEEGGS_DB_PATH`: Path to GooseWatch SQLite DB (read-only `?mode=ro`).
- `GOOSEEGGS_INGEST_URL`: GooseWatch `/api/ingest` URL (default `http://127.0.0.1:8095/api/ingest`).
- `GOOSEEGGS_UNIFI_URL`, `GOOSEEGGS_UNIFI_KEY`, `UNIFI_CERT_SHA256`: Optional controller API & TLS cert pinning.
- `GOOSEEGGS_RATTLE_BIN`: Path to `gooseeggs-audit` binary.
