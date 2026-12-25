# HonkSec Repeat Grouping (`honksec-dedup`)

Formally verified `#![total]` Rattle decision core and thin zero-dependency Python adapter for collapsing repeated LOW/MEDIUM alerts from the same device and behavior within a 6-hour window.

## Verified Invariants (`core/specs/Lib.antt`)
- The first occurrence of a behavior is **always kept**.
- `HIGH` (3) and `CRITICAL` (4) alerts are **never grouped**.
- Any severity increase starts a new alert.
- Any new destination, port, or behavior signature starts a new alert. For GooseBeacon the destination is the domain (or raw IP) it scored, not the sample IP address, which changes with every CDN answer.
- Nothing is deleted from history: every grouped repeat is persisted with full `raw_json` in an append-only SQLite evidence ledger.

## Configuration
All paths and remote binary locations are configured via environment variables:
- `HONKSEC_REPEATS_DB` (default: `./data/honksec-dedup/repeats.db`)
- `HONKSEC_EVENTS_DB` (default: `./data/events.db`)
- `HONKSEC_DEDUP_BIN` (default: `/usr/local/bin/honksec-dedup`)
- `HONKSEC_DEDUP_LOCAL_ONLY` (set `1` for local/offline mode)

## Phase 2: Quieting Nominal Repeats (honksec-dedup 2.0.0)

The adapter (`sensor/honksec_dedup.py`) adds four columns to each input row: BirdBrain verdict, frozen flag, stale flag, and protected flag. The verified 2.0.0 core returns `QUIET_NOMINAL` only for a LOW/MEDIUM event from a non-protected source whose device has a FROZEN, fresh BirdBrain NOMINAL verdict. A quieted event is stored in `repeat_evidence` with `kept_event_id = quieted_nominal`, and never changes the alerting repeat group. The first one per 6-hour window is still sent to GooseWatch, marked `known_noise` with the reason `birdbrain-nominal`, so it does not alert but GooseChain can still corroborate it with other plugins. An event that names a LAN peer, port or site outside the device's frozen baseline, or that names none of them, is treated as protected, because the verdict can be older than the event. Protected sources include honeypot, canary, persistence, credential, threat-intel, and integrity signals.

Fail-safe: if Phase 2 is disabled (`HONKSEC_DEDUP_PHASE2=0`), the verdict file or `birdbrain_verdict.py` is unavailable, or anything raises, the row carries stale=1 and protected=1, so the event is alerted as in Phase 1. The Python fallback mirrors the same rule.

Severity ranking now takes the maximum of `risk_code` and the named severity, and `VERY_HIGH` ranks as 3, so HIGH or VERY_HIGH events with a low risk code are never grouped as repeats. Unknown severity stays CRITICAL.

- `HONKSEC_DEDUP_VERDICTS_PATH` (default: `/var/lib/honksec/birdbrain/verdicts.json`)
- `HONKSEC_DEDUP_PHASE2` (default `1`; set `0` to disable quieting)
