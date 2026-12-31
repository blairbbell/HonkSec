# GooseSentinel

**GooseSentinel** is HonkSec's passive privilege, access, and persistence watchdog (Plugin #2 for **GooseWatch Commander**). It continuously hashes critical auth and persistence surfaces, tracks live Docker container privilege drift, and monitors gateway admin audit logs—scoring every candidate finding with a formally verified Rattle core (`goosesentinel-audit`) and pushing heartbeats and alerts straight into GooseWatch via `POST /api/ingest`.

## What it monitors (100% passive, state-baselined)

- **Host auth & privilege drift (`auth_file_drift`, `priv_escalation`):** SHA256 hashes of `/etc/passwd`, `/etc/group`, `/etc/sudoers`, `/etc/sudoers.d/*`, and `authorized_keys` (never reading or logging secret contents), plus UID-0 account and `sudo`/`wheel`/`docker` group membership tracking.
- **Host persistence drift (`persistence_drift`):** Crontabs, enabled systemd unit files, and boot/rc startup scripts.
- **SSH authentication anomalies (`ssh_auth_anomaly`):** Unexpected SSH logins from untrusted IPs or brute-force-then-success sequences.
- **Live Docker privilege drift (`container_priv_drift`, `unexpected_container`):** Read-only `docker inspect` of running containers tracking `--privileged`, dangerous capabilities (`SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`, `DAC_READ_SEARCH`, `ALL`), sensitive RW host mounts (`/var/run/docker.sock`, `/etc`, `/root`, `/boot`, `/`), and brand-new containers not in baseline.
- **Gateway admin & policy audit (`unifi_admin_audit`):** Optional UniFi v2 `system-log/all` `AUDIT` events (admin logins, firewall/NAT/VPN/role modifications).

## Formally verified Rattle core (`goosesentinel/rattle/`)

Built under `#![total]` with AnTT contracts and **zero axioms**:

- `compute_sentinel_flags` — exact 8-bit privilege & persistence bitmask (`<= 255`).
- `count_sentinel_signals` — counts the 7 active security signal bits (`<= 7`, excluding `known_maintenance`).
- `evaluate_sentinel_risk` — deterministic risk level in `0..=4` (`INFO` to `CRITICAL`), with proved non-bypassable invariants:
  - `auth_file_drift + persistence_drift`, `priv_escalation + ssh_auth_anomaly`, or `container_priv_drift + unexpected_container` **always** return `CRITICAL (4)`, even when `known_maintenance` is set.
  - `auth_file_drift` or `priv_escalation` when `known_maintenance` is not set **always** return `>= HIGH (3)`.
- `is_actionable` — proved equivalent to `risk >= 3` (`HIGH` or `CRITICAL`).

## Quickstart

```bash
# Build the verified Rattle classifier (requires sibling rattle/ checkout)
cd goosesentinel/rattle
bazel build //:goosesentinel_audit

# Run a dry-run local + remote baseline check
python3 goosesentinel/sensor/goosesentinel.py \
  --classifier-cmd "./goosesentinel/rattle/bazel-bin/goosesentinel_audit --classify" \
  --dry-run

# Push live heartbeat + findings to GooseWatch Commander
python3 goosesentinel/sensor/goosesentinel.py \
  --ingest-url http://127.0.0.1:8095/api/ingest \
  --state-path ./goosesentinel-state.json \
  --classifier-cmd "goosesentinel-audit --classify"
```

## Phase 1: 6-Hour Repeat Grouping

Before pushing to GooseWatch, findings pass through the shared [`honksec-dedup`](../honksec-dedup/README.md) adapter (`honksec_dedup.group_events`). LOW and MEDIUM repeats from the same device and behavior within 6 hours are grouped into the first alert and stored in the append-only evidence ledger instead of being pushed again. HIGH and CRITICAL findings are never grouped. The run metadata records `dedup_kept` and `dedup_grouped`. If the adapter is unavailable, the push continues ungrouped (fail-open, logged as `honksec_dedup skipped`). In this repository layout the adapter is loaded from `honksec-dedup/sensor/`.

The default UniFi API key and TLS certificate pin paths moved from the former assistant-specific config directory `...` to `~/.config/honksec/...`; the existing environment variables still override them.

## Phase 1: Single Owner for New Containers

GooseSupply owns reporting of plain new containers (with its image, digest, and registry checks). GooseSentinel does not emit `GOOSESENTINEL_UNEXPECTED_CONTAINER` for a new container without privilege flags. A new container with host-level privileges is still reported as `GOOSESENTINEL_NEW_PRIVILEGED_CONTAINER` (CRITICAL). A new container with other privilege flags (privileged mode, dangerous capabilities, sensitive RW mounts) is reported as `GOOSESENTINEL_CONTAINER_PRIV_DRIFT` ("New Container with Privilege Flags").

## FlightSchool test containers

With `HONKSEC_FLIGHTSCHOOL_RECORDS_DIR` set, containers of registered [FlightSchool](../flightschool/README.md#other-tools-on-the-same-host) runs do not alert and do not enter the baseline. They are recognized by container ID only. One with host-level access still alerts.

## Extra server persistence settings

- `GOOSESENTINEL_SERVER_PERSISTENCE_FILES`: comma-separated extra files on the server to hash for persistence changes. Default: empty.
- `GOOSESENTINEL_SERVER_CRON_DIR`: directory of scheduled `*.cron` files on the server to hash together. Default: empty.

The root crontab is always hashed. Paths are shell-quoted before they are sent to the server. If both settings are empty, the extra persistence check is not configured: the probe reports `NOT_CONFIGURED`, and the run metadata sets `server_extra_persistence_check` to `not_checked` rather than treating the check as fully covered.
- `GOOSESENTINEL_OPTIONAL_CONTAINERS`: comma-separated container names whose first appearance is not treated as unexpected. Default: empty, so a new container is not exempted by name.
