# FlockWatch (HonkSec Plugin #8)

**FlockWatch** is an ultra-lightweight, formally verified performance, hang, and toxic-retry-loop monitor with bounded self-healing for all **HonkSec** resources.

## Architecture

1. **Formally Verified Rattle Core (`flockwatch/rattle/`, `flockwatch-audit` v1.0.0)**
   - Compiled under `#![total]` with AnTT specifications (`core/specs/Lib.antt`) and proofs (`core/proofs/Lib.antt`) discharged with **zero axioms**.
   - Deterministically classifies 14-column TSV telemetry rows for HonkSec sensors, the GooseWatch Commander service, SQLite DB/WAL health, and host vitals:
     - `toxic_retry_loop` (`CRITICAL`): `failures_1h >= 6` OR `restarts_1h >= 3` -> `circuit_break_alert`
     - `process_hung` (`CRITICAL`/`HIGH`): `hung_sec >= 300` -> `kill_hung_sensor` (sensors) or `restart_with_breaker` (GooseWatch)
     - `feed_stale` (`HIGH`/`MEDIUM`): active deployed sensor heartbeat exceeds 3× expected cadence
     - `wal_bloat` (`MEDIUM`): `wal_mb >= 32` -> `wal_checkpoint`
     - `resource_pressure` (`HIGH`/`MEDIUM`): host `mem_avail_mb < 120`, `temp >= 80°C`, `load >= 3.0`, or process RSS > 150 MB
     - `slow_run` (`LOW`/`MEDIUM`): sensor `runtime_ms > 30000`
     - `healthy` (`INFO`): all metrics within bounds -> `no_action`
   - Computes a deterministic **Flock Health Score (0..100)** and **Health Grade (`A+`, `A`, `B`, `C`, `D`, `F`)**.
   - Formally proves the restart circuit breaker (`can_restart_service(restarts_1h) == (restarts_1h < 2)`) so FlockWatch itself can never enter a restart loop.

2. **Lightweight Sensor (`flockwatch/sensor/flockwatch.py`)**
   - Pure Python 3 standard library (zero external dependencies), single-shot 5-minute cron with `fcntl.flock`.
   - Reads `/proc`, `systemctl --user show`, SQLite metadata (`?mode=ro`), and sensor log tails with near-zero CPU/RAM overhead.
   - Executes **only** strictly bounded self-healing actions:
     1. Terminates genuinely hung single-shot HonkSec sensor scripts (> 300s).
     2. Cleans genuinely orphaned stale `/tmp/goose*.cron.lock` files (> 1h old and unlocked).
     3. Runs `PRAGMA wal_checkpoint(TRUNCATE)` only when `events.db-wal >= 32 MB`.
     4. Restarts the GooseWatch service only after consecutive HTTP liveness failures and under a strict 2-restarts/hour circuit breaker.
   - Posts telemetry samples to `POST /api/flockwatch/sample` (stored in auto-pruned 7-day SQLite history, exposed via `GET /api/flockwatch` for the GooseWatch UI and downstream digests) and heartbeats/alerts to `POST /api/ingest`.

## Building `flockwatch-audit`

```bash
cd flockwatch/rattle
bazel build //:flockwatch-audit
```

## CLI Usage

```bash
flockwatch-audit --audit --summary < telemetry.tsv
```

## Health reports

Each run tells GooseWatch how it went (worked, partly worked, or failed), how long it took, and which non-sensitive settings are in use. It also records this in the local health database (`HONKSEC_HEALTH_DB`). This needs the `honksec_common` folder; without it the sensor works as before and sends only its heartbeat. Update GooseWatch before this sensor. See [Plugin health and settings](../goosewatch/README.md#plugin-health-and-settings).
