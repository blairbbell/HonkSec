# HenHouse — Passive Backup & Ransomware-Integrity Watcher

**HenHouse** passively monitors backup freshness, failure logs, snapshot-count drops, and read-only share file-churn / ransomware-extension bursts without ever modifying user files.

## Formally Verified Core (`henhouse-audit`)
- Compiled under Rattle `#![total]` with zero-axiom AnTT proofs (`core/specs/Lib.antt`):
  - **Fail-closed missing/failed backup detection** (`specs.fail_closed_missing`)
  - **Backup staleness threshold** (`specs.backup_stale`)
  - **Ransomware mass-churn / canary escalation** (`specs.ransomware_burst`)
  - **Bounded scoring** (`0..=100`) and **monotonic severity** (`0..=4`)

## Configuration (Environment Variables)
- `HENHOUSE_INGEST_URL`: GooseWatch `/api/ingest` URL.
- `HENHOUSE_SCRIPTS_BACKUP_LOG`, `HENHOUSE_APPDATA_LOG`: Paths to the scripts-backup and application-data backup logs.
- `HENHOUSE_WATCH_SHARES`: Comma-separated directories for read-only file-count and ransomware-extension checks. Default: empty, which means the share check is not configured. An empty setting is reported as `server-shares-not-configured` (missing), never as healthy. Paths are shell-quoted before they are sent to the server.
- `HENHOUSE_RATTLE_BIN`: Path to `henhouse-audit` binary.
- `HENHOUSE_APPDATA_MAX_AGE_HOURS`: Stale limit in hours for the application-data (appdata) backup log (default `48`, suitable for a daily backup). A backup that runs less often, for example weekly, would otherwise be flagged `BACKUP_STALE` from day 2 onward although it is healthy; set the limit a little above the backup interval (for example `192` = 8 days for a weekly backup). A missing log, a failed backup, or a backup older than the limit still alerts.

## Tests

```bash
python3 henhouse/tests/test_henhouse_false_alarms.py
```

