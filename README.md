<p align="center">
  <img src="assets/icons/honksec-master.png" width="320" alt="HonkSec official master logo: cyberpunk tactical goose standing in front of Godzilla">
</p>

# HonkSec

**HonkSec** is a homelab security toolkit built around **formally verified** cores written in [Rattle](https://github.com/anthropics/rattle). **GooseWatch** serves as the **Commander** hub with a standardized plugin bus (`POST /api/ingest`, `GET /api/feeds`) so modular sensors like **GooseEye**, **GooseSentinel**, **GooseBeacon**, **GooseSupply**, **GooseTrap**, **GooseEdge**, **GooseChain**, **FlockWatch**, **GooseIntel**, **PelicanBrief**, and **BirdBrain** plug directly into one unified, searchable dashboard.

## Quickstart

- [Docker and Unraid quickstart](quickstart/README.md): the GooseWatch collector and dashboard in unprivileged containers, with a sample Compose file, settings, and troubleshooting.
- [HonkSec Status](honksec-status/README.md): a read-only `status.json` for Homepage and similar dashboards.

## Tools

| Icon | Folder | Tool | Role | What it does |
| :---: | --- | --- | --- | --- |
| <img src="assets/icons/goosewatch.png" width="32" height="32" alt="GooseWatch"> <img src="assets/icons/honeypot-audit.png" width="32" height="32" alt="Honeypot Audit"> | [`goosewatch/`](goosewatch/) | **GooseWatch** | **Commander** | UniFi honeypot & security archive (SQLite + FTS5), verified `honeypot-audit` Rattle core, plugin bus (`POST /api/ingest`, `GET /api/feeds`), and cyberpunk retrowave UI with live **Commander Module Feeds**. |
| <img src="assets/icons/gooseeye.png" width="32" height="32" alt="GooseEye"> | [`gooseeye/`](gooseeye/) | **GooseEye** | **Plugin #1** | 100% passive LAN reconnaissance sensor (Pi-hole rDNS/NXDOMAIN sweeps, ARP churn, peer fan-out, cross-VLAN probing, discovery floods) scored by the verified `gooseeye-audit` Rattle core and pushed into GooseWatch. |
| <img src="assets/icons/goosesentinel.png" width="32" height="32" alt="GooseSentinel"> | [`goosesentinel/`](goosesentinel/) | **GooseSentinel** | **Plugin #2** | 100% passive, state-baselined privilege, access, and persistence watchdog (host auth/persistence SHA256 hashes, live Docker privilege drift, gateway `AUDIT` logs) scored by the verified `goosesentinel-audit` Rattle core and pushed into GooseWatch. |
| <img src="assets/icons/goosebeacon.png" width="32" height="32" alt="GooseBeacon"> | [`goosebeacon/`](goosebeacon/) | **GooseBeacon** | **Plugin #3** | 100% passive outbound C2 beaconing, DNS tunneling/DGA, and data-exfiltration detector (Pi-hole FTL + gateway traffic-flows) scored by the verified `goosebeacon-audit` Rattle core and pushed into GooseWatch. |
| <img src="assets/icons/goosesupply.png" width="32" height="32" alt="GooseSupply"> | [`goosesupply/`](goosesupply/) | **GooseSupply** | **Plugin #4** | 100% passive, state-baselined container supply-chain and image integrity auditor (SHA256 digests, `ENTRYPOINT`/`CMD`, exposed ports, env key names only, registry origin, root-user drift) scored by the verified `goosesupply-audit` Rattle core and pushed into GooseWatch. |
| <img src="assets/icons/goosetrap.png" width="32" height="32" alt="GooseTrap"> | [`goosetrap/`](goosetrap/) | **GooseTrap** | **Plugin #5** | 100% passive canary honey-file tripwire (stat-only polling; zero `atime` impact) and credential-stuffing / password-spray detector scored by the verified `goosetrap-audit` Rattle core and pushed into GooseWatch. |
| <img src="assets/icons/gooseedge.png" width="32" height="32" alt="GooseEdge"> | [`gooseedge/`](gooseedge/) | **GooseEdge** | **Plugin #6** | 100% passive, state-baselined perimeter & attack-surface auditor (UniFi WAN port forwards/UPnP, Caddy routes & TLS certificate expiry, host wildcard listening sockets, Tailscale Serve/Funnel drift) scored by the verified `gooseedge-audit` Rattle core and pushed into GooseWatch. |
| <img src="assets/icons/goosechain.png" width="32" height="32" alt="GooseChain"> | [`goosechain/`](goosechain/) | **GooseChain** | **Plugin #7** | 100% formally verified MITRE ATT&CK kill-chain correlator fusing UniFi, all Goose* sensors, passive CrowdSec LAPI decisions, and read-only Greenbone vulnerability snapshots through the verified `goosechain-audit` Rattle core (`#![total]` + AnTT, zero axioms) into deduplicated multi-stage GooseWatch incidents. |
| <img src="assets/icons/flockwatch.png" width="32" height="32" alt="FlockWatch"> | [`flockwatch/`](flockwatch/) | **FlockWatch** | **Plugin #8** | Ultra-lightweight, formally verified performance, hang, and toxic-retry-loop monitor with bounded self-healing (circuit-breaker protected) and 24-hour performance rollups (`GET /api/flockwatch`) backed by the verified `flockwatch-audit` Rattle core (`#![total]` + AnTT, zero axioms). |
| <img src="assets/icons/gooseintel.png" width="32" height="32" alt="GooseIntel"> | [`gooseintel/`](gooseintel/) | **GooseIntel** | **Plugin #9** | 100% formally verified, strictly passive threat-intelligence & local attack-profile enricher (Team Cymru passive DNS ASN/Country, RDAP/RIPEstat, PTR, Shodan InternetDB ports/vulns/hostnames/CPEs, cached Tor/Spamhaus DROP/FireHOL L1/Feodo C2/ET Compromised feeds, local CrowdSec cache, plain-English verdicts, clickable GooseWatch Dossier Drawer) and FlockWatch 24h performance-summary compiler (`GET /api/intel/summary`, `GET /api/intel/dossier?ip=...`) backed by the verified `gooseintel-audit` Rattle core (`#![total]` + AnTT, zero axioms). |
| <img src="assets/icons/pelicanbrief.png" width="32" height="32" alt="PelicanBrief"> | [`pelicanbrief/`](pelicanbrief/) | **PelicanBrief** | **Plugin #10** | Daily 24-hour homelab security posture & FlockWatch performance reporter fusing all HonkSec sensors + GooseIntel dossiers/performance rollups through the verified `pelicanbrief-audit` Rattle core (`#![total]` + AnTT, zero axioms), archived by date in GooseWatch (`GET /api/briefs`, PelicanBrief Archive UI tab), plus an optional 30-day low-severity SQLite retention pruner (`honksec-db-prune.py`). |
| <img src="assets/icons/birdbrain.png" width="32" height="32" alt="BirdBrain"> | [`birdbrain/`](birdbrain/) | **BirdBrain** | **Plugin #11** | 100% passive, formally verified per-host behavioral fingerprinter & drift detector (LAN peers, destination ports, external ASNs, DNS base domains, 24h local schedule bitmasks, volume ratios) with 7-day learning mode, frozen-baseline anti-poisoning guardrails, and one-click GooseWatch **Approve as Nominal** / **Dismiss** controls backed by the verified `birdbrain-audit` Rattle core (`#![total]` + AnTT, zero axioms). |
| <img src="assets/icons/gooseeggs.png" width="32" height="32" alt="GooseEggs"> | [`gooseeggs/`](gooseeggs/) | **GooseEggs** | **Plugin #12** | 100% passive LAN asset & new-device watcher (first-seen MACs, VLAN jumps, vendor/hostname mismatches, rogue static/DHCP) scored by the verified `gooseeggs-audit` Rattle core (`#![total]` + AnTT, zero axioms). |
| <img src="assets/icons/henhouse.png" width="32" height="32" alt="HenHouse"> | [`henhouse/`](henhouse/) | **HenHouse** | **Plugin #13** | 100% passive backup freshness & ransomware-integrity watcher (backup recency, share churn, suspicious extension anomalies) scored by the verified `henhouse-audit` Rattle core (`#![total]` + AnTT, zero axioms). |
| <img src="assets/icons/gooseverify.png" width="32" height="32" alt="GooseVerify"> | [`gooseverify/`](gooseverify/) | **GooseVerify** | **Plugin #14** | 100% passive identity & remote-access watcher (gateway admins, VPN peers/funnels, self-hosted auth accounts) scored by the verified `gooseverify-audit` Rattle core (`#![total]` + AnTT, zero axioms). |
| <img src="assets/icons/cobrachicken.png" width="32" height="32" alt="CobraChicken"> | [`cobrachicken/`](cobrachicken/) | **CobraChicken** | **Plugin #15 (EDR)** | Real-time, strictly **alert-only** eBPF/Tetragon & tracefs process-tree EDR (10 behavioral indicators, benign allowlist, deduplication) scored by the verified `cobrachicken-audit` Rattle core (`#![total]` + AnTT, zero axioms). Never kills processes or containers. |
|  | [`goosefence/`](goosefence/) | **GooseFence** | **VLAN rule check** | 100% passive, alert-only checker for rules between VLANs: compares the NetFlow/IPFIX records a gateway exports with a declared policy and reports explicit deny violations, flows blocked by default, and (optionally) flows missing from a frozen baseline. Every verdict and severity comes from the verified `goosefence-audit` Rattle core. |
| <img src="assets/icons/goosecage.png" width="32" height="32" alt="GooseCage"> | [`goosecage/`](goosecage/) | **GooseCage** | **Containment** | Guarded one-click Quarantine / Release module (gateway MAC block, container pause, CrowdSec IP ban) with hardcoded non-overridable infrastructure & core-container safety blocklists, explicit confirmation, dry-run mode, and SQLite audit trail. |
| <img src="assets/icons/pelicancase.png" width="32" height="32" alt="PelicanCase"> | [`pelicancase/`](pelicancase/) | **PelicanCase** | **Forensic Triage** | Read-only point-in-time forensic triage bundler (processes, sockets, DNS, GooseWatch events, CrowdSec, Greenbone CVEs) with automatic secret redaction and SHA-256 tamper-evident manifests. |
| <img src="assets/icons/goosesupply.png" width="32" height="32" alt="GooseSupply Trivy"> | [`goosesupply-trivy/`](goosesupply-trivy/) | **GooseSupply Trivy** | **CVE Add-on** | Optional on-demand Trivy container-image CVE scanner helper that enriches GooseSupply records without restarting containers. Ranks the CVEs it finds by exposure, CISA KEV and EPSS. |
| <img src="assets/icons/goosewatch.png" width="32" height="32" alt="HonkSec Archive"> | [`honksec-archive/`](honksec-archive/) | **HonkSec Archive** | **Storage** | Copies older GooseWatch events into checksummed, compressed daily files that stay searchable, and confirms every row is archived before the live database is pruned. Never deletes events itself. |
| <img src="assets/icons/goosewatch.png" width="32" height="32" alt="GooseDown"> | [`goosedown/`](goosedown/) | **GooseDown** | **Plugin** | Passive, alert-only VPN-leak watcher: checks that containers which must use a VPN still share its network, that the VPN container and its tunnel are healthy, that protected containers start no direct public connections outside the tunnel, that the VPN kill switch is default-deny, and that proxy clients still use their VPN group proxy. Scored by the verified `goosedown-audit` Rattle core and reported to GooseWatch. |
| <img src="assets/icons/flightschool.png" width="32" height="32" alt="FlightSchool"> | [`flightschool/`](flightschool/) | **FlightSchool** | **Test sandbox** | Disposable Docker test sandbox (`docker run --rm --network none`) that boots GooseWatch against synthetic fixtures and runs static, API, BirdBrain drift approve/dismiss, and Greenbone snapshot checks; uses zero RAM when idle and leaves no containers behind. |

## GooseWatch Commander Plugin Contract (`POST /api/ingest`)

Any future HonkSec module can plug into GooseWatch by posting JSON to `POST /api/ingest` (restricted to `INGEST_ALLOWED_IPS`, defaulting to loopback `127.0.0.1,::1`):

```json
{
  "tool_id": "gooseeye",
  "display_name": "GooseEye Recon",
  "version": "1.0.0",
  "description": "Passive LAN recon sensor",
  "metadata": { "window_minutes": 15 },
  "events": [
    {
      "id": "gooseeye:1000001:192.0.2.42",
      "ts_ms": 1767225600000,
      "kind": "recon",
      "event_key": "GOOSEEYE_RECON_CROSS_VLAN",
      "title": "Recon Detected: Cross-VLAN Recon",
      "message": "192.0.2.42 probed across VLAN boundaries",
      "src_ip": "192.0.2.42",
      "risk_code": 3,
      "risk_label": "HIGH",
      "flags_mask": 32,
      "flags_csv": "cross_vlan_recon",
      "actionable": 1,
      "known_noise": 0
    }
  ]
}
```

GooseWatch automatically enriches missing device/VLAN fields from its `clients` table, applies user suppression rules, indexes every event in FTS5, and displays the module's live `ONLINE`/`STALE` status card in the **Commander Module Feeds** strip (`GET /api/feeds`).

### Report how a run went (optional)

Two optional keys in `metadata` let the card say more than "a heartbeat came". Payloads without them work as before.

```json
"metadata": {
  "run_summary": { "status": "degraded", "engine": "rattle", "rows_processed": 12, "duration_ms": 850,
                   "error": "one log could not be read" },
  "plugin_settings": [
    { "name": "DEMO_WINDOW_MIN", "label": "Minutes checked per run", "kind": "int",
      "value": 15, "default": 15, "source": "default", "minimum": 1, "maximum": 1440 },
    { "name": "DEMO_API_KEY", "label": "Key of the demo service", "sensitive": true, "configured": true }
  ]
}
```

- `run_summary.status` is `ok`, `degraded` (a part did not work) or `error` (the run failed). Passwords, tokens and keys are removed from `error` before it is stored.
- A report with status `error` is **not a heartbeat**: the card turns to `ERROR`, and the plugin still goes stale if no run completes. **Update GooseWatch before the plugins**, because an older GooseWatch counts such a report as a heartbeat.
- `plugin_settings` is an allowlist that the plugin writes itself. Only numbers, on/off values and fixed choices can show a value. For anything else, and for names that look private, GooseWatch keeps only whether it is configured.
- `honksec_common/run_report.py` builds both keys. The states are explained in the [GooseWatch README](goosewatch/README.md#plugin-health-and-settings).

Plugin authors can use the shared helpers in [`honksec_common/`](honksec_common/README.md) to run a Rattle scorer, record a plugin's health, look up what other plugins know, and check suppression rules.

### Explaining a plugin's events (optional)

A plugin can describe its own flags and events by adding `plugin_contract` to `metadata`. The dashboard then shows those texts, marked as the plugin's own, under "Why this was flagged" and "What to check". It is plain data and needs no import:

```json
"metadata": {
  "plugin_contract": {
    "contract_version": 1,
    "tool_id": "gooseeye",
    "category": "recon",
    "heartbeat_interval_sec": 300,
    "entity_types": ["ip", "mac"],
    "event_keys": { "GOOSEEYE_RECON_*": "One device looked around the network more than usual." },
    "flags": {
      "cross_vlan_recon": {
        "label": "Crossed VLANs",
        "meaning": "It tried to reach devices on other VLANs.",
        "check": ["Should this device reach the other VLAN at all?"]
      }
    }
  }
}
```

The reply to `POST /api/ingest` has a `validation` field that lists problems with the path of each bad field, never its value. Payloads without `plugin_contract` are stored, or refused, exactly as before. With it, one bad item no longer costs the whole batch. The fields, limits, exact behavior, an offline test harness and a command that checks a payload file are in [`honksec_common/README.md`](honksec_common/README.md#describe-a-plugin).

## Noise tuning and bad-actor differentiators (v1.1.0 sensors)

Sensor adapters (the verified Rattle cores are unchanged) now separate blocked
perimeter background noise from actionable internal signals, and add
high-signal detectors:

- **GooseTrap:** decoy honey-files ignore `ctime`-only metadata touches (for
  example from a nightly storage mover) and trip only on content hash, size,
  `mtime`, `atime`, deletion, or recreation. Expected git smart-HTTP `401`
  challenges from the local backup host are not counted as credential stuffing.
- **GooseChain:** blocked inbound perimeter probes and routine LAN DNS/rDNS
  heuristics stay at LOW/INFO; HIGH/CRITICAL kill-chain stages require real
  progression such as post-auth, persistence, canary, honeypot, or allowed
  lateral movement signals.
- **GooseEye:** local DNS servers doing routine reverse-DNS/NXDOMAIN lookups
  are known noise; known LAN devices with routine NXDOMAIN bursts or blocked
  cross-VLAN attempts are recorded as LOW.
- **GooseSentinel / GooseEdge:** container baselines keep every container ever
  observed, newly watched persistence paths are adopted on upgrade, and an
  empty remote collection never shrinks the listener/Tailscale baseline.
- **PelicanBrief:** excludes its own summary events and reports "Blocked
  Perimeter Noise" separately from "Actionable / Internal High-Signal
  Findings", so the posture grade reflects real risk.
- **High-signal events:** `AUTH_BRUTE_FORCE_SUCCEEDED` (GooseTrap: repeated
  failures followed by a successful login), `GOOSESENTINEL_PERSISTENCE_TAMPER`
  and `GOOSESENTINEL_NEW_PRIVILEGED_CONTAINER`, unknown-device honeypot or
  admin-port probes and east-west admin access from IoT/guest segments
  (GooseEye), new WAN forwards, UPnP leases and Funnel/Serve routes
  (GooseEdge), and `GOOSEBEACON_NEW_SUSTAINED_EGRESS` /
  `GOOSEBEACON_NEW_EGRESS_VOLUME`. Opening a website or streaming from a new
  named domain is `GOOSEBEACON_NEW_WEB_DEST` (MEDIUM) and becomes HIGH if it
  turns into sustained egress or still streams after 6 hours.

Site-specific addresses are configured, never hard-coded:
`HONKSEC_INFRA_IPS`, `HONKSEC_HONEYPOT_IPS`, `HONKSEC_NON_ADMIN_PREFIXES`,
`GOOSEEYE_INFRA_DNS_IPS`, `GOOSEEYE_STATE_PATH`, and
`GOOSETRAP_GIT_HANDSHAKE_IPS`.

## Phase 2: BirdBrain verdict correlation and GooseLane reply folding

- **BirdBrain** publishes a read-only `verdicts.json` snapshot of per-device verdicts (`birdbrain/sensor/birdbrain_verdict.py`).
- **honksec-dedup 2.0.0** can quiet a LOW/MEDIUM event from a non-protected source when that device has a FROZEN, fresh NOMINAL verdict. Quieted events are kept as evidence and sent once per 6 hours as known noise, so GooseChain can still corroborate them.
- **GooseChain / goosechain-audit 4.1.0** applies the same nominal quieting, but never quiets an incident that two or more tools agree on. Drift raises confidence. Missing, stale, or corrupt verdicts behave as in Phase 1.
- **GooseLane 1.1.0** folds reply traffic into the original connection direction and service port, with bounded labelled rows for ambiguous or unknown directions.

All Phase 2 decisions are alert-only. See the README in each tool folder.

## Building the Rattle cores

Each tool's Rattle module expects a local Rattle checkout as a sibling of this repository:

```
parent/
├── rattle/
│   └── rattle/
└── HonkSec/
    ├── goosewatch/rattle/   # MODULE.bazel points at ../../../rattle/rattle
    ├── gooseeye/rattle/      # MODULE.bazel points at ../../../rattle/rattle
    ├── goosesentinel/rattle/ # MODULE.bazel points at ../../../rattle/rattle
    ├── goosebeacon/rattle/   # MODULE.bazel points at ../../../rattle/rattle
    ├── goosesupply/rattle/   # MODULE.bazel points at ../../../rattle/rattle
    ├── goosetrap/rattle/     # MODULE.bazel points at ../../../rattle/rattle
    ├── gooseedge/rattle/     # MODULE.bazel points at ../../../rattle/rattle
    ├── goosechain/rattle/    # MODULE.bazel points at ../../../rattle/rattle
    ├── flockwatch/rattle/    # MODULE.bazel points at ../../../rattle/rattle
    ├── gooseintel/rattle/    # MODULE.bazel points at ../../../rattle/rattle
    └── pelicanbrief/rattle/  # MODULE.bazel points at ../../../rattle/rattle
```

Bazel is pinned via `.bazelversion`.

## License

MIT. See [LICENSE](LICENSE).


### Read-Only Greenbone Snapshot Adapter (`greenbone-snapshot/`)
- Exports a compact weekly Greenbone (GVM/OpenVAS) LAN vulnerability snapshot (`latest-vulns.json`) so **GooseChain**, **BirdBrain**, **PelicanBrief**, and **GooseWatch** can leverage CVE and open-port intelligence all week while Greenbone stays powered off.

### FlightSchool Ephemeral Test Sandbox (`flightschool/`)
- Builds a small `python:3.12-slim` image and runs the HonkSec test suite inside an ephemeral `--rm --network none` container with the checkout mounted read-only. Fixtures are synthetic and use only RFC 5737 documentation addresses. See [flightschool/README.md](flightschool/README.md).
