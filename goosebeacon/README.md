# GooseBeacon

**GooseBeacon** is HonkSec's passive outbound C2 beaconing, DNS tunneling/DGA, and data-exfiltration detector (Plugin #3 for **GooseWatch Commander**). It analyzes rolling windows of Pi-hole FTL DNS queries (`?mode=ro`) and optional gateway traffic flows, scores every candidate finding with a formally verified Rattle core (`goosebeacon-audit`), and pushes heartbeats and alerts straight into GooseWatch via `POST /api/ingest`.

## What it monitors (100% passive, read-only)

- **Periodic C2 beaconing (`periodic_beacon`):** Tracks per-(client, destination) DNS query and outbound flow inter-arrival intervals, flagging low-jitter periodic check-ins (`>= 6` hits, coefficient of variation `<= 0.18`).
- **DNS tunneling (`dns_tunnel_label`, `high_txt_null_dns`):** Flags abnormally long or high-entropy encoded subdomain labels and unusual `TXT` / `NULL` / `OTHER` DNS query bursts.
- **DGA domain bursts (`dga_suspect`):** Flags clients issuing bursts of high-entropy, algorithmic-looking NXDOMAIN queries.
- **Data exfiltration (`exfil_upload_spike`):** Flags outbound upload volume spikes or high upload-to-download asymmetry from gateway traffic flows.
- **IoT raw-IP / unusual-port egress (`iot_raw_ip_egress`):** Flags IoT VLAN/subnet devices contacting raw external IP addresses (bypassing DNS) or unusual non-HTTP/HTTPS/DNS/NTP ports.
- **Destination baseline (`rare_external_dest`, `known_telemetry`):** Tracks seen `(client, external_dest)` pairs in a local JSON state file while tagging known cloud/CDN/NTP/OS telemetry so routine traffic does not drown out real threats.

## Formally verified Rattle core (`goosebeacon/rattle/`)

Built under `#![total]` with AnTT contracts and **zero axioms**:

- `compute_beacon_flags` — exact 8-bit beacon/exfil bitmask (`<= 255`).
- `count_beacon_signals` — counts the 7 active security signal bits (`<= 7`, excluding `known_telemetry`).
- `evaluate_beacon_risk` — deterministic risk level in `0..=4` (`INFO` to `CRITICAL`), with proved non-bypassable invariants:
  - `(dns_tunnel_label && high_txt_null_dns)`, `(periodic_beacon && exfil_upload_spike)`, or `(exfil_upload_spike && rare_external_dest && iot_raw_ip_egress)` **always** return `CRITICAL (4)`, even when `known_telemetry` is set.
  - `exfil_upload_spike`, `dns_tunnel_label`, or `(periodic_beacon && rare_external_dest)` when `known_telemetry` is not set **always** return `>= HIGH (3)`.
- `is_actionable` — proved equivalent to `risk >= 3` (`HIGH` or `CRITICAL`).

## Quickstart

```bash
# Build the verified Rattle classifier (requires sibling rattle/ checkout)
cd goosebeacon/rattle
bazel build //:goosebeacon_audit

# Run a dry-run local Pi-hole scan
python3 goosebeacon/sensor/goosebeacon.py \
  --classifier-cmd "./goosebeacon/rattle/bazel-bin/goosebeacon_audit --classify --summary" \
  --dry-run

# Push live heartbeat + findings to GooseWatch Commander
python3 goosebeacon/sensor/goosebeacon.py \
  --ingest-url http://127.0.0.1:8095/api/ingest \
  --state-path ./goosebeacon-state.json \
  --classifier-cmd "goosebeacon-audit --classify --summary"
```

## CLI / Environment Configuration

| Flag | Env var | Default | Description |
| --- | --- | --- | --- |
| `--ingest-url` | `GOOSEWATCH_INGEST_URL` | `http://127.0.0.1:8095/api/ingest` | GooseWatch Commander ingest endpoint |
| `--classifier-cmd` | `GOOSEBEACON_CLASSIFIER_CMD` | `goosebeacon-audit --classify --summary` | Command to invoke the verified Rattle CLI |
| `--local-pihole-db` | `GOOSEBEACON_LOCAL_PIHOLE_DB` | `/etc/pihole/pihole-FTL.db` | Local Pi-hole FTL SQLite path (read-only) |
| `--remote-host` | `GOOSEBEACON_SERVER_HOST` | *(empty)* | Optional SSH host for a secondary Pi-hole FTL DB |
| `--remote-pihole-db` | `GOOSEBEACON_SERVER_PIHOLE_DB` | *(empty)* | Path to Pi-hole FTL DB on `--remote-host` |
| `--unifi-base` | `GOOSEBEACON_UNIFI_BASE` | *(empty)* | Optional UniFi gateway base URL for `traffic-flows` |
| `--unifi-key-path` | `GOOSEBEACON_UNIFI_KEY_PATH` | *(empty)* | Path to read-only UniFi API key file |
| `--iot-vlan` / `--iot-prefix` | `GOOSEBEACON_IOT_VLAN` / `GOOSEBEACON_IOT_PREFIX` | `0` / *(empty)* | Optional IoT VLAN ID and subnet prefix |
| `--state-path` | `GOOSEBEACON_STATE_PATH` | `./goosebeacon-state.json` | Persistent destination baseline JSON |
| `--window-minutes` | `GOOSEBEACON_WINDOW_MIN` | `30` | Rolling analysis window in minutes |

## Phase 1: 6-Hour Repeat Grouping

Before pushing to GooseWatch, findings pass through the shared [`honksec-dedup`](../honksec-dedup/README.md) adapter (`honksec_dedup.group_events`). LOW and MEDIUM repeats from the same device and behavior within 6 hours are grouped into the first alert and stored in the append-only evidence ledger instead of being pushed again. HIGH and CRITICAL findings are never grouped. The run metadata records `dedup_kept` and `dedup_grouped`. If the adapter is unavailable, the push continues ungrouped (fail-open, logged as `honksec_dedup skipped`). In this repository layout the adapter is loaded from `honksec-dedup/sensor/`.

The default UniFi API key and TLS certificate pin paths moved from the former assistant-specific config directory `...` to `~/.config/honksec/...`; the existing environment variables still override them.
