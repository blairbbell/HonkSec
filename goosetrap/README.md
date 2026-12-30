# GooseTrap (HonkSec Plugin #5)

**GooseTrap** is a formally verified canary honey-file tripwire and credential-stuffing detector for [HonkSec](../README.md).

## Architecture

1. **Formally Verified Rattle Core (`goosetrap/rattle/`):**
   - Compiled under `#![total]` with AnTT specifications (`core/specs/Lib.antt`) and proofs (`core/proofs/Lib.antt`) discharged automatically with **zero axioms**.
   - **8-bit trap bitmask (`compute_trap_flags`, proved `<= 255`):**
     - `1` (`bit 0`): `canary_accessed` — decoy honey-file `atime` / access triggered
     - `2` (`bit 1`): `canary_modified` — decoy honey-file `mtime`/`ctime`/size/SHA256 changed
     - `4` (`bit 2`): `canary_deleted` — decoy honey-file removed/missing
     - `8` (`bit 3`): `cred_stuffing_burst` — rapid auth failure burst (`>= 10` failures in window)
     - `16` (`bit 4`): `multi_account_spray` — password spray across `>= 3` distinct usernames
     - `32` (`bit 5`): `ssh_invalid_user_burst` — repeated SSH `Invalid user` / `Failed password` probes
     - `64` (`bit 6`): `post_fail_success` — auth success shortly after a failed-login burst
     - `128` (`bit 7`): `known_scanner_noise` — expected local loopback/healthcheck noise
   - **Non-bypassable invariants (`evaluate_trap_risk`, proved `<= 4`):**
     - `canary_accessed`, `canary_modified`, `canary_deleted`, or `post_fail_success` **ALWAYS** returns `RISK_CRITICAL (4)`, even when `known_scanner_noise` is set.
     - `cred_stuffing_burst` or `multi_account_spray` (when not `known_scanner_noise`) **ALWAYS** returns `>= RISK_HIGH (3)`.
     - `is_actionable(risk)` is proved equivalent to `risk >= 3`.

2. **Passive Sensor (`goosetrap/sensor/goosetrap.py`):**
   - Zero third-party Python dependencies (pure stdlib).
   - Places clearly synthetic decoy honey-files (`.env.prod.bak`, `id_ed25519_backup.key`, `cloud_credentials.ini`) in dedicated non-repo directories.
   - Polls decoys with `stat()` **only** (never reading file contents on routine checks), guaranteeing polling itself never bumps `atime`. A decoy whose metadata changed is hashed once, and the access time left by that read becomes the new baseline, so it never counts as an access.
   - Passively inspects rolling 15-minute SSH and optional Docker container auth failure logs without capturing passwords or tokens.
   - Classifies every candidate through `goosetrap-audit --classify` and posts heartbeats + verdicts to GooseWatch Commander (`POST /api/ingest`).
   - Keeps a tripped decoy's old baseline until GooseWatch accepts the alert, so an alert that could not be classified or sent is raised again on the next run.

## Building `goosetrap-audit`

```bash
cd goosetrap/rattle
bazel build //:goosetrap_audit
```

## CLI Usage

```bash
# Input: 11-column TSV (event_id, 8 boolean flags, failed_attempts, distinct_users)
# Output: 7-column TSV (event_id, risk_code, risk_label, flags_mask, flags_csv, signals, actionable)
printf 'evt1\t1\t0\t0\t0\t0\t0\t0\t1\t0\t0\n' | ./bazel-bin/goosetrap_audit --classify --summary
```

## Running the Sensor

```bash
python3 goosetrap/sensor/goosetrap.py \
  --ingest-url http://127.0.0.1:8095/api/ingest \
  --state-dir /var/lib/goosetrap \
  --local-decoy-dir /var/lib/goosetrap/decoys \
  --rattle-bin /usr/local/bin/goosetrap-audit
```

## Container log settings

- `GOOSETRAP_WATCHED_CONTAINERS`: comma-separated container names whose logs are checked for authentication failures. Default: `caddy`. Names are shell-quoted before they are sent to the server. If the setting is empty, no container logs are collected and run metadata sets `server_container_auth_check` to `not_checked`.
- `GOOSETRAP_GIT_CONTAINERS`: comma-separated git-service container names whose git handshake 401 responses are exempted. Default: empty, so no handshake is exempted.
- `GOOSETRAP_LOGIN_SUCCESS_CONTAINERS`: comma-separated container names whose HTTP 200 responses count as a successful login even outside known auth endpoints. Default: empty. Successes on known auth endpoints still count.

## Health reports

Each run tells GooseWatch how it went (worked, partly worked, or failed), how long it took, and which non-sensitive settings are in use. It also records this in the local health database (`HONKSEC_HEALTH_DB`). This needs the `honksec_common` folder; without it the sensor works as before and sends only its heartbeat. Update GooseWatch before this sensor. See [Plugin health and settings](../goosewatch/README.md#plugin-health-and-settings).
