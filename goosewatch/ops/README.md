<!-- File: goosewatch/ops/README.md — documents the optional operational dashboard library. -->
# GooseWatch Operations Library

An optional, self-contained Python library for extending a GooseWatch-style
SQLite dashboard. It has no third-party dependencies and makes no network calls.

- **Incidents:** `collect_rich_incidents()` groups events by host or source,
  including correlated alerts that identify the same host, and builds a
  plain-English summary. `get_incident_timeline()` returns the raw events.
- **Maintenance:** `start_maintenance_window()` and `stop_maintenance_window()`
  control audited maintenance windows. `sync_failover_maintenance_window()`
  opens and closes a window when the configured failover state directory appears
  or disappears. Exclude events with `maintenance_tag = 1` from daily scores.
- **Trends and triage:** `build_brief_trend()` returns up to 30 days of grades
  and their drivers. `mark_noise()` records who changed an event or incident,
  when, and why; `undo_triage()` restores the previous values.
- **Devices:** `build_merged_devices()` merges client records, behavior profiles,
  and a read-only device-discovery cache containing a `rows` list.

## Integration

Back up your database with SQLite's online backup API, then call:

```python
import sqlite3
import goosewatch_ops

conn = sqlite3.connect("events.db")
conn.row_factory = sqlite3.Row
goosewatch_ops.ensure_ops_schema(conn)  # additive and safe to repeat
```

Every function that changes data is a trusted backend call. Your web server must
restrict write requests to authorized administrators, reject cross-origin
requests, and prompt the user for confirmation.

## Configuration

| Environment variable | Default | Meaning |
| --- | --- | --- |
| `GOOSEWATCH_TZ` | `UTC` | Time zone used to display timestamps |
| `GOOSEWATCH_DISCOVERY_CACHE` | `./data/discovery-devices.json` | JSON file with a `rows` list of discovered devices |
| `GOOSEWATCH_FAILOVER_STATE_DIR` | `./data/failover-active` | Directory that exists while failover is active |
