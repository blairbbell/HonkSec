# HonkSec Common: shared helpers for plugins

Small Python modules, so that plugins can share what they know instead of each having its own copy of the same code. Standard library only, Python 3.9 or newer. Nothing runs in the background and nothing uses the network.

| Module | What it does |
| --- | --- |
| `rattle_runner` | Runs a compiled Rattle scorer once for a whole batch, with checked columns and an explicit Python fallback |
| `sensor_health` | Records how each plugin's last run went, and reads all of them in one query |
| `run_report` | Says how a run went, to GooseWatch and to `sensor_health`, without ever stopping the plugin |
| `plugin_settings` | Turns a plugin's allowlist of settings into something safe to show |
| `entity_lookup` | Tells what other plugins already know about a device, a container or an internet address |
| `suppressions` | Checks an event against GooseWatch's suppression rules and maintenance windows |
| `plugin_contract` | Checks what a plugin sends to GooseWatch, and the descriptor in which it explains its own flags. GooseWatch uses it too |
| `plugin_testing` | Tests a plugin without a running GooseWatch and without a network |

## Using it

A plugin in this repository can add the repository folder to its import path:

```python
import sys
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[2]))  # for <plugin>/sensor/<plugin>.py
```

If you copy a plugin somewhere else, copy the `honksec_common` folder next to it. If you copy `goosewatch-web.py` somewhere else, copy the folder next to it, or one or two folders up:

```bash
cp -r honksec_common /opt/honksec/bin/   # next to /opt/honksec/bin/honeypot-web.py
```

Without it GooseWatch still works, but does not check payloads or show plugin explanations. The descriptor itself is plain data, so a plugin that only sends one does not need this folder.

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

### Report a run to GooseWatch

```python
from honksec_common.run_report import RunReport
run = RunReport("demo", engine="rattle", settings=(
    {"name": "DEMO_WINDOW_MIN", "label": "Minutes checked per run", "value": 15, "default": 15,
     "minimum": 1, "maximum": 1440},
    {"name": "DEMO_API_KEY", "label": "Key of the demo service", "value": key, "sensitive": True},
))
run.problem("one log could not be read")           # makes the run degraded
push(events, {**metadata, **run.metadata()})
run.record()                                       # after delivery, in the local health database
```

- When an exception ends the run, call `run.failed(exc, lambda metadata: push([], metadata))` and raise it again.
- No method raises. A plugin should also keep working if this package is missing; see `_load_run_report()` in GooseEye.
- The value of a sensitive setting stays in the plugin. Only whether it is configured is sent.
- GooseWatch does not count a failed run as a heartbeat. Update GooseWatch before the plugins.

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

### Describe a plugin

The descriptor goes in the heartbeat as `metadata["plugin_contract"]`. GooseEye, GooseTrap and FlockWatch are examples. Send it with every heartbeat, because each heartbeat replaces the previous metadata.

| Field | Content |
| --- | --- |
| `contract_version` | Required. `1` |
| `tool_id` | Required. The same as the payload's `tool_id` |
| `category` | Short text, such as `recon` |
| `heartbeat_interval_sec` | How often the plugin reports: a whole number from 30 to 604800 |
| `entity_types` | What its events are about: `ip`, `mac`, `device`, `container`, `host`, `service`, `account`, `file`, `network` |
| `event_keys` | Event key to one sentence, at most 128. A final `*` matches any ending; the longest match wins |
| `flags` | Flag name, as in `flags_csv`, to `label` (40 characters), `meaning` (300) and optionally `check`, a list of at most 6 steps (300 each). At most 64 flags |

The whole descriptor can be 32 KiB. An unusable part is left out and the rest is still shown. Names use letters, digits and `_ . : + -`. The dashboard always says that the texts come from the plugin, and a plugin can't redefine GooseWatch's own flags.

### What GooseWatch does with bad data

| Problem | No descriptor, or one that is ignored | Descriptor with `contract_version` 1 |
| --- | --- | --- |
| Item is not an object, or has no id | Skipped | Skipped, and counted in `rejected` |
| Number, `actionable` or `known_noise` can't be read | Whole payload refused (HTTP 400) | Field treated as not given; an unreadable `actionable` counts as 1 and `known_noise` as 0, so the event stays visible |
| `risk_code` missing or empty | Stored with code 0, and as INFO unless a risk label was sent. Listed as a warning | The same |
| `risk_code` can't be read | Whole payload refused | The number of `risk_label` or `severity`. If that is unusable too, HIGH, or the risk already stored for that event if it is higher |
| `ts_ms`, port or VLAN out of range | Stored as sent | Treated as not given; for `ts_ms` that is the current time |
| `risk_code` or `flags_mask` out of range | Nearest value | Nearest value |
| Text that is not valid Unicode | Whole payload refused | The bad characters are replaced |
| `risk_code` and `risk_label` disagree, long text, undescribed flag | Stored as sent | Stored as sent |

Every problem is listed in the reply's `validation` field, with `error_count`, `warning_count`, `rejected`, and up to 50 `errors` and `warnings`. For payloads with a descriptor, errors are also written to GooseWatch's log. `contract_version` is `null` when there is no descriptor, or when it is ignored: GooseWatch doesn't know its version, its `tool_id` differs from the payload's, or it is larger than 32 KiB. The payload is then handled as if it had no descriptor.

### Check a payload file

```bash
python3 -m honksec_common.plugin_contract payload.json   # from the folder that contains honksec_common
```

It prints a report and sends nothing. The exit status is 0 without errors, 1 with errors, and 2 if the file can't be read. `--json` prints the report as JSON, and `-` reads standard input.

### Test a plugin offline

```python
from honksec_common.plugin_contract import validate_payload
from honksec_common.plugin_testing import Capture, GooseWatch, build_event, build_heartbeat

with GooseWatch() as gw, Capture(reply=gw.ingest) as sent:   # real ingest code, temporary database
    my_plugin.main()                                         # its urlopen() calls are captured
    assert sent.blocked == []
    assert validate_payload(sent.payloads[0])["error_count"] == 0
    assert gw.events()["my-plugin:1"]["risk_label"] == "HIGH"

payload = build_heartbeat(build_event(risk_code=9))          # valid data, with overrides
```

- Inside `Capture`, the test process can't open a network connection or start a program. Replace the plugin's collectors and scorer with your own functions first.
- `Capture()` alone answers `{"ok": true}` and works without the repository. `GooseWatch` needs the repository.
- `load_fixture(name)` reads the synthetic payloads in `tests/fixtures/`: `heartbeat_no_events`, `event_batch`, `legacy`, `container_only`, `invalid_contract`, `invalid_legacy`, and `existing_plugins` (a list with one payload per plugin).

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
