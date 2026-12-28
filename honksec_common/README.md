# HonkSec Common: shared helpers for plugins

Four small Python modules, so that plugins can share what they know instead of each having its own copy of the same code. Standard library only, Python 3.9 or newer. Nothing runs in the background and nothing uses the network.

| Module | What it does |
| --- | --- |
| `rattle_runner` | Runs a compiled Rattle scorer once for a whole batch, with checked columns and an explicit Python fallback |
| `sensor_health` | Records how each plugin's last run went, and reads all of them in one query |
| `entity_lookup` | Tells what other plugins already know about a device, a container or an internet address |
| `suppressions` | Checks an event against GooseWatch's suppression rules and maintenance windows |

## Using it

A plugin in this repository can add the repository folder to its import path:

```python
import sys
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[2]))  # for <plugin>/sensor/<plugin>.py
```

If you copy a plugin somewhere else, copy the `honksec_common` folder next to it.

### Score a batch

```python
from honksec_common import rattle_runner as rr
result = rr.run_batch(["/usr/local/bin/demo-audit", "--classify"], [(1, 443), (0, 22)],
                      write=rr.columns(rr.flag, rr.whole_number(0, 65535)),
                      read=rr.columns(int, str), fallback=score_in_python)
print(result.rows, result.engine, result.rejected, result.error)
```

- Do not send an id column. The runner numbers the rows and gives the answers back in your order.
- `score_in_python` gets one checked row and returns what `read` returns. Leave it out to get `ScorerUnavailable` instead.
- `None` in `result.rows` means that the row was **not judged**. Never treat it as harmless.
- The command can also be an `ssh` command, for a scorer on another machine.

### Record a run

```python
from honksec_common import sensor_health
sensor_health.record_heartbeat("gooseedge", "ok", engine=result.engine,
                               rows_processed=result.rows_out, duration_ms=result.duration_ms)
for plugin in sensor_health.get_all_health(stale_after_sec={"pelicanbrief": 93600}):
    print(plugin["plugin_name"], plugin["status"], plugin["stale"], plugin["last_error"])
```

- Use status `degraded` or `error` with `error=exc` when something went wrong. Passwords, tokens and keys are removed from the text before it is stored.
- Every plugin that writes needs write access to the folder. The file is never readable by every user; for plugins under different accounts, use a shared group and umask `002`.

### Look something up

```python
from honksec_common.entity_lookup import EntityLookup
known = EntityLookup()                             # one per run; it remembers its answers
device = known.get_device(ip="192.0.2.101")        # name, VLAN, role, is_new_mac
container = known.get_container("web")             # image, exposed_to_wan, CVE counts
dossier = known.get_ip_dossier("203.0.113.9")      # ASN, owner, blocklists, GreyNoise, cached_at
```

- `None` means "not known", for a whole answer or a part of it. It never means "no".
- `known.warnings` lists files that exist but could not be read.
- For VLAN-based roles and Greenbone details, keep using `gooseeggs/sensor/honksec_registry.py`.

### Check for expected noise

```python
from honksec_common.suppressions import SuppressionChecker
checker = SuppressionChecker()                     # one per run
result = checker.check(event, allow_suppress=not firewall_bypass)
if result.suppressed:
    event.update(known_noise=1, noise_reason=result.reason)   # still send it
```

- Send suppressed events to GooseWatch anyway, as above. They stay searchable, and GooseChain can still link them.
- With `allow_suppress=False` nothing is suppressed, but the result names the rule that matched.

## Suppression rules and maintenance windows

Rules made in the GooseWatch dashboard work without any setup. They match exactly as they do when GooseWatch receives an event.

For address ranges, containers, expiry times and maintenance windows, create a JSON file:

```json
{
  "rules": [
    {"id": "printer-discovery", "reason": "printer looks for its server",
     "src_ip": "192.0.2.64/28", "dst_port": [161, 9100], "expires_at": "2026-06-30T00:00:00Z"}
  ],
  "windows": [
    {"id": "nightly-backup", "reason": "backup job", "container": "backup", "schedule": "02:00-03:30"},
    {"id": "firmware", "reason": "switch update", "src_mac": "02:00:00:00:00:01",
     "start": "2026-02-01T20:00:00Z", "end": "2026-02-01T22:00:00Z"}
  ]
}
```

- **Fields to match:** `src_ip` (address or range), `src_mac`, `container`, `dst_port`, `kind`, `event_key`. Each takes one value or a list. All fields in an entry have to match, and every entry needs at least one.
- **`schedule`:** `Sun 01:00-Sun 05:00` repeats weekly, `02:00-03:30` daily. A list is allowed. Times are in `HONKSEC_TZ`.
- **Mistakes:** an entry with an unknown field or an unreadable value is ignored as a whole and listed in `checker.warnings`. Log those warnings.
- **Safety:** whoever can write this file can hide alerts. Let only the administrator write it.

The weekly `HONKSEC_SCAN_WINDOW` also counts as a window, but only for the scanner named in `SCANNER_IPS` or `SCANNER_MACS`.

GooseWatch itself does not read the JSON file. Only plugins that use this module apply it.

## Settings

| Variable | Default |
| --- | --- |
| `HONKSEC_HEALTH_DB` | `/var/lib/honksec/health/sensor_health.db` |
| `HONKSEC_SUPPRESSIONS_FILE` | `/var/lib/honksec/suppressions.json` |

Everything else uses settings that the other plugins already have, such as `GOOSEWATCH_DB_PATH`. The top of each module lists them.

## Tests

```bash
for t in honksec_common/tests/test_*.py; do python3 "$t" || break; done
```

Offline, with invented data. FlightSchool runs them too.
