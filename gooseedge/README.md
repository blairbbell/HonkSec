# GooseEdge (HonkSec Plugin #6)

**GooseEdge** is a formally verified perimeter and attack-surface auditor for [HonkSec](../README.md).

## Architecture

1. **Formally Verified Rattle Core (`gooseedge/rattle/`):**
   - Compiled under `#![total]` with AnTT specifications (`core/specs/Lib.antt`) and proofs (`core/proofs/Lib.antt`) discharged automatically with **zero axioms**.
   - **8-bit perimeter signal bitmask (`compute_edge_flags`, proved `<= 255`):**
     - `1` (`bit 0`): `wan_port_forward` — new/unexpected WAN port forward on gateway
     - `2` (`bit 1`): `sensitive_port` — sensitive port (SSH/RDP/SMB/Docker/DB/admin)
     - `4` (`bit 2`): `upnp_lease` — unexpected UPnP port-mapping lease
     - `8` (`bit 3`): `caddy_route_drift` — new/changed reverse-proxy route or upstream
     - `16` (`bit 4`): `tls_cert_expiring` — TLS certificate expired or approaching expiry
     - `32` (`bit 5`): `host_listener_new` — new `0.0.0.0` or `::` wildcard host listener
     - `64` (`bit 6`): `tailscale_serve_drift` — new/changed Tailscale Serve endpoint
     - `128` (`bit 7`): `tailscale_funnel_new` — public Tailscale Funnel newly enabled
   - **Verified risk classification (`evaluate_edge_risk`, proved `<= 4`):**
     - **TLS certificate expiry** is always evaluated: `<= 7d` (or expired) -> `CRITICAL (4)`, `<= 14d` -> `HIGH (3)`, `<= 30d` -> `MEDIUM (2)`.
     - **Baseline / steady-state mode** (`unchanged` / `baseline_new`) returns `INFO (0)` for non-expiring records so initial capture and steady state produce **zero false alarms**.
     - **Runtime drift (`drift`)**:
       - Newly enabled public Tailscale Funnel or WAN port forward / UPnP lease on a sensitive port -> `CRITICAL (4)`.
       - Any new unbaselined WAN port forward, Tailscale Serve drift, external reverse-proxy route drift, WAN UPnP lease, or sensitive wildcard host listener -> `HIGH (3)`.
       - Internal reverse-proxy route drift, non-WAN UPnP lease, or non-sensitive wildcard host listener -> `MEDIUM (2)`.
     - `is_actionable(risk)` is proved equivalent to `risk >= 3`.

2. **Passive Sensor (`gooseedge/sensor/gooseedge.py`):**
   - Zero third-party Python dependencies (pure stdlib) and single-instance `fcntl.flock` lockfile.
   - Strictly read-only across all four exposure planes:
     - UniFi local API WAN port forwards & UPnP leases
     - Caddy reverse-proxy routes & TLS certificate expiry (smart handling of short-lived internal PKI certs vs ACME/CA certs)
     - Host wildcard listening sockets (`ss -tulpn`) on local & remote hosts
     - Tailscale Serve & Funnel status on local & remote hosts
   - Classifies every candidate through `gooseedge-audit --classify` and posts heartbeats + verdicts to GooseWatch Commander (`POST /api/ingest`).

## Building `gooseedge-audit`

```bash
cd gooseedge/rattle
bazel build //:gooseedge_audit
```

## CLI Usage

```bash
# Input: 12-column TSV (event_id, 8 boolean flags, baseline_mode, cert_days_left, exposure_scope)
# Output: 7-column TSV (event_id, risk_code, risk_label, flags_mask, flags_csv, signals, actionable)
printf 'evt1\t1\t1\t0\t0\t0\t0\t0\t0\tdrift\t65535\twan\n' | ./bazel-bin/gooseedge_audit --classify --summary
```

## Running the Sensor

Copy `config.example.env` to your environment or export the `GOOSEEDGE_*` variables, then run:

```bash
python3 gooseedge/sensor/gooseedge.py
```

## Phase 1: Single Owner for Serve/Funnel Exposure

GooseEdge is the single owner of Tailscale Serve/Funnel exposure alerts; GooseVerify now reports only Tailscale peer/node identity drift. The default UniFi TLS certificate pin path moved from the former assistant-specific config directory `...` to `~/.config/honksec/...`; `UNIFI_CERT_SHA256_FILE` still overrides it.
