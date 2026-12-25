# GooseIntel (HonkSec Plugin #9)

**GooseIntel** is a 100% formally verified, **strictly passive** threat-intelligence & attacker-dossier enricher and **FlockWatch 24h performance-summary compiler** for [HonkSec](../README.md).

## Strictly Passive Design (Zero Active Probing)

GooseIntel **never** sends a single packet (no ping, no port scan, no TCP connect, no HTTP fetch, no banner grab, no traceroute) to any attacker IP. Every lookup queries only neutral public third-party passive databases or local caches:

- **Public RDAP/WHOIS** (`rdap.arin.net` / `rdap.org`) for ASN, organization, country, and network CIDR.
- **Reverse DNS PTR** via your local DNS resolver (queries DNS infrastructure only).
- **Shodan InternetDB** (`internetdb.shodan.io`) passive cache for open ports, CVEs, and tags (no API key required).
- **Tor Project bulk exit list** (`check.torproject.org/torbulkexitlist`), cached locally and refreshed at most once every 6 hours.
- **Local CrowdSec cache** & existing GooseWatch SQLite telemetry (read-only `?mode=ro`).

Private/internal ranges (RFC1918, loopback, link-local, multicast, CGNAT/Tailscale `100.64.0.0/10`, IPv6 ULA/link-local) are strictly skipped. A 24-hour local dossier cache and a 10-new-IPs/run rate limit keep lookups fast and polite.

## Formally Verified Rattle Core (`gooseintel-audit`)

`gooseintel/rattle/` compiles under `#![total]` with AnTT formal specifications (`core/specs/Lib.antt`) and automatic proofs (`core/proofs/Lib.antt`) discharged with **zero axioms**:

- **Categories (0..=5):** `crowdsec_known_bad`, `tor_or_vpn_exit`, `known_mass_scanner`, `targeted_cloud_vps`, `shodan_vulnerable_host`, `external_unknown`.
- **Proved bounds:** category in `0..=5`, severity in `0..=4`, overflow-free risk score in `0..=100`, exact `actionable` (`sev >= 3`), `high_risk` (`score >= 70`), `crowdsec_escalated`, and `cloud_targeted` predicates.

### Building `gooseintel-audit`

```bash
cd gooseintel/rattle
bazel build //:gooseintel-audit
```

## FlockWatch 24h Performance Summary & GooseWatch APIs

GooseIntel also reads `GET /api/flockwatch` and compiles a structured 24-hour Performance & Health Summary (health score/grade, host load/RAM/temp peaks, SQLite DB/WAL size, flagged resources, hangs/retry-loops/self-heals, and plain-English takeaways) exposed at:

- `POST /api/intel/dossier` — Upsert passive attacker dossiers
- `GET /api/intel/dossiers` — List dossiers ordered by risk score
- `POST /api/intel/perf-summary` — Store compiled FlockWatch 24h performance summary
- `GET /api/intel/summary` — Unified brief-ready endpoint combining top attacker dossiers and the latest FlockWatch 24h performance summary

## Running the Sensor

```bash
cp gooseintel/config.example.env /etc/honksec/gooseintel.env
# Recommended 5-minute cron with flock:
*/5 * * * * /usr/bin/flock -n /tmp/gooseintel.cron.lock /usr/bin/nice -n 10 /usr/bin/timeout 120 /usr/bin/python3 /opt/honksec/gooseintel/sensor/gooseintel.py
```

## Proxy and VPN organization keywords

- `GOOSEINTEL_PROXY_ORG_KEYWORDS`: comma-separated extra organization-name keywords used to classify a host as a proxy or VPN. Matching is case-insensitive. Default: empty. Placeholder example: `example-proxy,example-vpn`.

The built-in keywords are generic (`vpn`, `proxy`, `anonymizer`, `tor-exit`, `exit-node`, `bulletproof`) plus a few hosting-provider names. An organization whose name is only a VPN brand, and does not contain those generic words, is not classified as a proxy unless that brand is listed in `GOOSEINTEL_PROXY_ORG_KEYWORDS`.
