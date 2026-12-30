# GooseEye

**GooseEye** is HonkSec's passive LAN reconnaissance sensor (Plugin #1 for **GooseWatch Commander**). It watches for devices on your local network collecting information on other devices in an unusual or malicious manner, scores every device window with a formally verified Rattle core (`gooseeye-audit`), and pushes heartbeats and findings straight into GooseWatch via `POST /api/ingest`.

## What it detects (100% passive, zero active scanning)

- **Reverse-DNS sweeps (`rdns_sweep`):** bursts of `*.in-addr.arpa` / `*.ip6.arpa` queries in Pi-hole FTL logs (read-only `?mode=ro`).
- **NXDOMAIN / hostname enumeration (`nxdomain_burst`):** rapid `NXDOMAIN` (`reply_type=3`) or internal domain lookup bursts.
- **ARP / neighbor churn (`arp_sweep`):** abnormal recent `FAILED` / `INCOMPLETE` entries in `ip -s neigh show`.
- **Discovery floods (`discovery_flood`):** aggressive mDNS (5353), SSDP (1900), NetBIOS (137–139), or SNMP (161) chatter.
- **Peer fan-out (`peer_fanout`):** a single LAN device suddenly contacting an unusual number of distinct private LAN peers.
- **Cross-VLAN recon (`cross_vlan_recon`):** internal devices probing across VLAN boundaries.

## Formally verified Rattle core (`gooseeye/rattle/`)

Built under `#![total]` with AnTT contracts and **zero axioms**:

- `compute_recon_flags` — exact 8-bit recon bitmask (`<= 255`).
- `count_recon_vectors` — counts the 6 active recon vectors (`<= 6`).
- `evaluate_recon_risk` — deterministic risk level in `0..=4` (`INFO` to `CRITICAL`), with the proved non-bypassable invariant that an unknown/new device performing multi-vector recon (or cross-VLAN + peer fan-out) is **always `CRITICAL`** even if `known_noise` is set.
- `is_actionable` — proved equivalent to `risk >= 3` (`HIGH` or `CRITICAL`).

## Quickstart

```bash
# Build the verified Rattle classifier (requires sibling rattle/ checkout)
cd gooseeye/rattle
bazel build //:gooseeye_audit

# Run a dry-run passive recon scan
python3 gooseeye/sensor/gooseeye.py \
  --db ./goosewatch.db \
  --classifier-cmd "./gooseeye/rattle/bazel-bin/gooseeye_audit --classify --summary" \
  --dry-run

# Push live heartbeat + findings to GooseWatch Commander
python3 gooseeye/sensor/gooseeye.py \
  --ingest-url http://127.0.0.1:8095/api/ingest \
  --db ./goosewatch.db \
  --classifier-cmd "gooseeye-audit --classify --summary"
```

## Phase 1: 6-Hour Repeat Grouping

Before pushing to GooseWatch, findings pass through the shared [`honksec-dedup`](../honksec-dedup/README.md) adapter (`honksec_dedup.group_events`). LOW and MEDIUM repeats from the same device and behavior within 6 hours are grouped into the first alert and stored in the append-only evidence ledger instead of being pushed again. HIGH and CRITICAL findings are never grouped. The run metadata records `dedup_kept` and `dedup_grouped`. If the adapter is unavailable, the push continues ungrouped (fail-open, logged as `honksec_dedup skipped`). In this repository layout the adapter is loaded from `honksec-dedup/sensor/`.

The default UniFi API key and TLS certificate pin paths moved from the former assistant-specific config directory `...` to `~/.config/honksec/...`; the existing environment variables still override them.

## Non-Admin Segments

Addresses in the IoT subnet prefix (set with `GOOSEEYE_IOT_PREFIX`, empty by default) and clients whose network name contains `iot`, `guest`, or `work` are treated as non-admin segments. An optional extra subnet prefix can be added with `GOOSEEYE_EXTRA_NONADMIN_PREFIX` (empty by default, for example `203.0.113.`).

## Health reports

Each run tells GooseWatch how it went (worked, partly worked, or failed), how long it took, and which non-sensitive settings are in use. It also records this in the local health database (`HONKSEC_HEALTH_DB`). This needs the `honksec_common` folder; without it the sensor works as before and sends only its heartbeat. Update GooseWatch before this sensor. See [Plugin health and settings](../goosewatch/README.md#plugin-health-and-settings).
