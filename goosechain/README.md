# GooseChain (HonkSec Plugin #7)

**GooseChain** is a 100% formally verified **MITRE ATT&CK kill-chain correlator** built in [Rattle](https://github.com/anthropics/rattle) (`#![total]` + AnTT, **zero axioms**). It fuses 24-hour security signals across UniFi and all HonkSec sensors (`gooseeye`, `goosesentinel`, `goosebeacon`, `goosesupply`, `goosetrap`, `gooseedge`), enriches entities with passive CrowdSec LAPI decisions and strictly read-only Greenbone vulnerability snapshots, and emits deduplicated multi-stage incidents into **GooseWatch Commander** (`POST /api/ingest`).

## Architecture

- **`rattle/` (`goosechain-audit` v1.0.0)**: Formally verified `#![total]` Rattle binary with AnTT specifications (`core/specs/Lib.antt`) and zero-axiom proofs (`core/proofs/Lib.antt`).
  - **8-Phase MITRE ATT&CK Bitmask (`0..=255`)**:
    - Bit 0 (`1`): `RECON` (`TA0043`) — honeypot hits, port scans, GooseEye recon/ARP anomalies
    - Bit 1 (`2`): `INITIAL_ACCESS` (`TA0001`) — GooseEdge perimeter drift, CrowdSec bans, WAN brute force
    - Bit 2 (`4`): `EXECUTION_SUPPLY` (`TA0002`) — GooseSupply image/digest/config drift
    - Bit 3 (`8`): `PERSISTENCE_PRIV_ESC` (`TA0003/TA0004`) — GooseSentinel SSH/cron/sudo/privileged drift
    - Bit 4 (`16`): `CREDENTIAL_ACCESS` (`TA0006`) — GooseTrap canary honey-file touch or credential burst
    - Bit 5 (`32`): `DISCOVERY_LATERAL` (`TA0007/TA0008`) — lateral port or cross-VLAN movement
    - Bit 6 (`64`): `C2_BEACON` (`TA0011`) — GooseBeacon periodic C2 beacon or DNS tunneling/DGA
    - Bit 7 (`128`): `EXFILTRATION` (`TA0010`) — GooseBeacon high-entropy DNS exfil or anomalous raw-IP egress
  - **Deterministic Escalation**:
    - `CRITICAL` (`kill_chain_active`): `>= 3` phases, OR `CREDENTIAL_ACCESS` + any other phase, OR `PERSISTENCE_PRIV_ESC` + `C2_BEACON`/`EXFILTRATION`, OR (`RECON`/`INITIAL_ACCESS` + Greenbone high CVEs + `EXECUTION_SUPPLY`/`PERSISTENCE_PRIV_ESC`).
    - `HIGH` (`multi_stage_suspect` / `high_risk_vuln_target`): `>= 2` phases across `>= 2` tools, OR CrowdSec-banned + any internal phase, OR exposed + Greenbone high CVEs + active recon.
    - `MEDIUM` (`correlated_warning`): single phase reinforced by `>= 2` tools or high-severity events.
    - `LOW` / `SUPPRESSED` (`isolated_noise`): isolated single-tool low/info noise suppressed from creating duplicate alerts.
  - **Bounded Confidence Score**: Proved `0..=100` combining phase breadth, tool corroboration, event severity, CrowdSec ban status, and Greenbone CVE exposure.
- **`sensor/goosechain.py`**: Zero-dependency Python 3 correlator. Reads GooseWatch SQLite in strictly read-only mode (`?mode=ro`, excluding `source_tool='goosechain'` to prevent feedback loops), pipes 13-column per-entity TSV through `goosechain-audit --correlate`, deduplicates against `state.json` by `(entity, phase_mask, severity, classification)`, and posts new/escalated incidents + live heartbeat to GooseWatch.

## CLI Usage (`goosechain-audit`)

```bash
# Build with Bazel (requires sibling ../rattle/rattle checkout)
cd goosechain/rattle
bazel build //:goosechain_audit

# Correlate 13-column TSV records on stdin -> 8-column TSV verdicts on stdout
printf '192.0.2.33\t1\t1\t1\t0\t0\t0\t0\t0\t0\t0\t3\t3\n' | ./bazel-bin/goosechain_audit --correlate --summary
```

## Cron Example

```cron
*/5 * * * * /usr/bin/flock -n /tmp/goosechain.cron.lock /usr/bin/nice -n 10 /usr/bin/timeout 120 /usr/bin/python3 /usr/local/bin/goosechain.py >> /var/log/goosechain.log 2>&1
```

## Phase 1: Evidence-Backed Planned Maintenance

GooseSentinel and GooseSupply events are checked against maintenance receipts with `sensor/honksec_maint.py`, which must be installed next to `goosechain.py`. A matched event is labeled in `maintenance_labeled`, does not set the EXECUTION_SUPPLY or PERSISTENCE_PRIV_ESC phase bits, and does not count toward the number of tools or the highest severity. Unmatched events are scored as before. The underlying events and their own alerts stay unchanged, and an incident says how many planned changes were left out.

A receipt matches only when all of these agree, so activity cannot hide just by happening during a maintenance hour:

- **Host:** the event's IP address, or GooseSentinel's label for the host. A receipt without a host is ignored.
- **Time:** the event is within `window_minutes` of the receipt, before or after (default 15, at most 60). The event's time is when the sensor noticed the change, so allow for how often the sensor runs.
- **Every change:** each changed file or container in the event is in that one receipt, by the exact name the event shows (`/etc/cron.d/example-backup`, `systemd:system-enabled`, `example-web`). One unlisted change makes the whole event count.
- **Once:** a receipt explains one change per file or container and per sensor. A second change in the same window counts.

Some changes always count, even with a receipt: auth files, UID 0 accounts, privileged groups, container privileges, content that GooseSentinel's review found unexpected, a changed image origin, and a switch to root. If the host is banned by CrowdSec or has a bad outbound reputation, a matched event still counts toward the number of tools and the highest severity.

A receipt cannot tell who made a change. If an attacker changes a listed file before the planned job does, in the same window, that change is matched and the planned one counts instead. If both happen between two sensor runs, the sensor sees one change and both are matched. GooseSentinel's or GooseSupply's own event is still recorded and alerts as usual. Anyone who can write to the receipts file can create a match, so keep it writable only by the account that runs the maintenance.

Receipts are read from `HONKSEC_MAINT_RECEIPTS`, one JSON object per line. To record one when a job runs:

```bash
cd goosechain/sensor && python3 -c 'import honksec_maint as m; m.record_receipt("backup-update", "192.0.2.34", files=["/etc/cron.d/example-backup"])'
```

A missing file means no receipts. An unusable line is ignored and logged. Tests: `tests/test_maintenance_receipts.py`.

## Phase 2: BirdBrain Verdict Correlation (goosechain-audit 4.1.0)

GooseChain reads the BirdBrain verdict snapshot (`GOOSECHAIN_VERDICTS_PATH`, default `/var/lib/honksec/birdbrain/verdicts.json`) and sends each entity to the verified core with extra columns: BirdBrain verdict, frozen flag, confidence, honeypot hit, persistence signal, and stale flag.

- **Quieted as nominal** only when the entity has a FROZEN, fresh BirdBrain NOMINAL verdict, no honeypot or persistence signal, and **exactly one** contributing tool. The disposition is `quieted_nominal`.
- **Never quieted when corroborated.** If two or more distinct tools contributed signals to the entity, the incident stays visible. A count of 0 means unknown, so it is not quieted either (fail safe). Noise events and BirdBrain's nominal verdict itself are not counted as contributing tools. A LOW/MEDIUM event that another plugin sent as `birdbrain-nominal` noise is counted, so two plugins can still corroborate each other on a nominal device.
- **Drift** raises confidence and can raise severity (`boosted_drift`).
- Missing, corrupt, stale, or unfrozen verdicts leave the Phase 1 result unchanged.
- Alert-only: nothing is blocked or deleted.

`GOOSECHAIN_LOCAL_RATTLE_BIN` runs a local `goosechain-audit` binary instead of the remote one, for offline tests. Tests: `tests/test_honksec_phase2.py`.

## Routine Activity and Linked CRITICAL Verdicts

- **Routine activity does not count as an attack step.** A container's own health check is routine when the process database shows it ran inside its own container, its parent is the container runtime, and its command exactly matches that container's configured health check. Routine rows are left out of the phase bits, but they stay in the event database.
- **Recreated or removed containers.** A health check whose container is no longer in the snapshot stays routine only when all of these hold: the event carries the in-container flag, the parent is the container runtime, the command exactly matches a health check of some current container, and the event has no sensitive-path-read or docker-socket flag. The same command with a sensitive-path-read or docker-socket flag always counts.
- **Backup health is not exfiltration.** A backup monitor finding whose only reasons are a dropped snapshot count or a stale backup marks the backup as degraded but does not set EXFILTRATION. Other backup findings, such as a ransomware indicator, are scored as before.
- **CRITICAL needs linked evidence.** Events are linked when they are within `GOOSECHAIN_LINK_WINDOW_MIN` minutes of each other, or when they share a container or a process (same process, or parent/child). If the verified core rates an entity CRITICAL but no linked group of its events is itself CRITICAL, the verdict is lowered to HIGH. If linkage data is missing, the CRITICAL verdict is kept.
- **Alerts explain themselves.** The alert lists the events behind each tactic, how many routine rows were left out, and, when lowered, that the verdict was lowered from CRITICAL because the evidence was not linked.
- **Repeat alerts after a downgrade.** A verdict that gets lower, or that keeps its severity but loses a tactic because old events left the 24-hour window, is quiet when it adds no new tactic and no new tactic-setting event. Otherwise it alerts. If the stored event ids are missing, it alerts.

Optional inputs (both read-only): `GOOSECHAIN_COBRACHICKEN_DB` (process database) and `GOOSECHAIN_CONTAINER_SNAPSHOT` (current containers and health checks). Missing data never hides an alert: without the snapshot no row is treated as a health check, and without the process database the health-check rules are off and CRITICAL is kept. Tests: `tests/test_goosechain_routine_linking.py` and `tests/test_noise_tuning.py`.

## Failover maintenance classification

`sensor/failover_windows.py` classifies a narrow set of host-move events as known
noise during recorded failover and failback windows. Authentication events,
accessed or modified decoys, and unknown events always remain visible.
The helper is read-only and takes explicit host identifiers from its caller.

Run `python3 goosechain/tests/test_failover_windows.py` for the offline tests.
The helper also accepts a JSON document on standard input containing
`primary_host`, `standby_hosts`, `windows` (epoch-millisecond `start` and `end`),
`now`, and `events`, and prints one classification per event.
