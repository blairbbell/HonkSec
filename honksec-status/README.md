# HonkSec Status

A small, read-only exporter that writes one `status.json` for homelab dashboards such as [Homepage](https://gethomepage.dev/). It reads the GooseWatch archive and writes overall health, active alerts by severity, each sensor's last run, and recent block counts.

It needs Python 3.9+ and nothing else. It makes no network calls. It runs once and exits, so schedule it with cron, or use the ready-made container in the [quickstart](../quickstart/README.md).

```bash
python3 honksec-status/honksec_status.py \
  --db /var/lib/honksec/honeypot-audit/events.db \
  --output /var/lib/honksec/status/status.json

# crontab example, every minute
* * * * * python3 /opt/HonkSec/honksec-status/honksec_status.py
```

## Settings

| Environment | CLI flag | Default | Meaning |
| --- | --- | --- | --- |
| `GOOSEWATCH_DB_PATH` | `--db` | `/var/lib/honksec/honeypot-audit/events.db` | GooseWatch archive |
| `HONKSEC_STATUS_OUTPUT` | `--output` | `/var/lib/honksec/status/status.json` | File to write, or `-` for the terminal |
| `HONKSEC_STATUS_WINDOW_HOURS` | `--window-hours` | `24` | Hours of alerts and blocks to count (1 to 2160) |
| `HONKSEC_STATUS_IGNORE_TOOLS` | `--ignore-tools` | none | Comma-separated tool ids of sensors you no longer run |

## Output

```json
{
  "schema_version": 1,
  "generated_at": "2026-01-01T00:00:00Z",
  "window_hours": 24,
  "health": "warning",
  "health_reasons": ["high_alerts"],
  "alerts": {"critical": 0, "high": 1, "medium": 2, "low": 14},
  "sensors": {
    "total": 2,
    "online": 2,
    "stale": 0,
    "tools": {
      "gooseeye": {"status": "online", "last_run": "2025-12-31T23:50:00Z"},
      "unifi": {"status": "online", "last_run": "2025-12-31T23:55:00Z"}
    }
  },
  "blocks": {
    "total": 341,
    "firewall": 330,
    "ips": 8,
    "honeypot": 3,
    "from_crowdsec_banned": 120,
    "crowdsec_active_decisions": 57
  }
}
```

| Field | Meaning |
| --- | --- |
| `health` | `critical`: there is an active CRITICAL alert. `warning`: there is an active HIGH alert or a stale sensor. `ok`: neither. `unknown`: the archive could not be read, or no sensor has reported yet |
| `health_reasons` | Any of `critical_alerts`, `high_alerts`, `stale_sensors`, `no_sensors`, `archive_unavailable` |
| `alerts` | Events in the window that are not known noise or suppressed. HIGH and CRITICAL count only when actionable, as in the dashboard's Needs Attention panel (which looks back 7 days by default) |
| `sensors.tools` | Every sensor that has reported to GooseWatch, by tool id. `online` and `stale` use the same time limits as the dashboard. `last_run` is `null` if it never ran |
| `blocks` | Events the gateway blocked in the window, including known noise. `total` is `firewall` + `ips` + `honeypot`. One block can be counted twice when UniFi lists it in both its system log and its traffic flows |
| `blocks.from_crowdsec_banned` | Gateway events whose source CrowdSec already bans |
| `blocks.crowdsec_active_decisions` | CrowdSec bans at the last collector run. It is `0` when `CROWDSEC_CMD` is not set |

The full document also has a `brief` object: the latest PelicanBrief `grade` and `posture`, its `brief_date`, and `last_critical`, the time of the newest CRITICAL event that is not marked known noise. Brief text is never read. Each value is `null` when it is not available.

### Flat tile view

`--homepage` writes a flat file instead, which suits a small dashboard tile:

```json
{
  "health": "warning",
  "grade": "C (2026-01-01)",
  "critical_24h": 0,
  "high_24h": 1,
  "stale_sensors": "0 of 2",
  "last_critical": "Thu 21:09",
  "updated": "Fri 10:02"
}
```

`grade` is the latest PelicanBrief grade with its date. `last_critical` and `updated` are shown in the local time of the machine that runs the exporter. When the archive cannot be read, the counts and health are `unknown`.

If the archive cannot be read, the file is still replaced: `health` is `unknown`, the counts are `null`, and the exit status is `1`. An old "ok" never lingers after a failed read. If the exporter itself stops, `generated_at` stops moving, so show that field on your dashboard too.

## Homepage example

This uses Homepage's [Custom API widget](https://gethomepage.dev/widgets/services/customapi/). The address is the `status-web` container from the quickstart, on a Docker network that Homepage has joined.

```yaml
- Security:
    - HonkSec:
        widget:
          type: customapi
          url: http://status-web:8096/status.json
          refreshInterval: 60000
          mappings:
            - field: health
              label: Health
              remap:
                - value: ok
                  to: OK
                - value: warning
                  to: Warning
                - value: critical
                  to: CRITICAL
                - any: true
                  to: Unknown
            - field: alerts.critical
              label: Critical
              format: number
            - field: blocks.total
              label: Blocked (24h)
              format: number
            - field: generated_at
              label: Updated
              format: relativeDate
```

## What is never in the file

The exporter selects only counts, timestamps, and tool ids from the archive. It never reads the columns that hold addresses, device names, messages, raw events, or sensor metadata, and it does not print the archive's path in the file. A tool id that does not follow the plugin bus naming rule is left out. The file still tells a reader which sensors you run and whether they are working, so keep it on your own network.

## Read-only access

The archive is opened read-only, and the folder can be mounted read-only. SQLite cannot open a write-ahead-log archive from a read-only mount while no other program has it open. The exporter then reads the main file directly, which is complete at that moment, and starts again if the file changes while it is being read.

## Tests

```bash
python3 honksec-status/tests/test_honksec_status.py
python3 honksec-status/tests/test_honksec_tile.py
```

FlightSchool runs them too.

## License

MIT. See [LICENSE](../LICENSE).
