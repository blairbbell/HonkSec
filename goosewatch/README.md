# GooseWatch 🪿🦖

**GooseWatch** is the first tool in the [HonkSec](../README.md) homelab security toolkit: a Rattle-powered UniFi honeypot & security analyzer with a cyberpunk retrowave search UI.

UniFi's built-in security log is hard to search, and its retention is short (system-log security events last weeks; port-level traffic flows last only days). GooseWatch polls the controller read-only, archives everything into a local SQLite database with FTS5 full-text search, and scores each event with a formally verified Rattle classifier so you can quickly tell harmless LAN chatter from a device that is actually probing your network.

## Architecture

```
                 read-only HTTPS (API key)
  UniFi Network  ─────────────────────────►  collector/goosewatch-collector.py
  controller                                  │  • honeypot hits, IPS, firewall blocks, blocked flows
                                              │  • client + network/VLAN enrichment (MAC-indexed)
                                              │  • port-sweep detection
                                              │  • scanner-window & CrowdSec awareness (optional)
                                              │
                                              │  TSV batch on stdin
                                              ▼
                                     rattle/  honeypot-audit --classify
                                     (formally verified #![total] core)
                                              │  verdict TSV on stdout
                                              ▼
                                     SQLite + FTS5 archive (DB_PATH)
                                              │
                                              ▼
                                     web/goosewatch-web.py  ──►  browser (cyberpunk retrowave UI)
```

| Component | Language | Role |
| --- | --- | --- |
| `rattle/` | Rattle + AnTT | Formally verified `honeypot-audit` classifier CLI. Reads 10-column event TSV, writes 6-column verdict TSV. Also explains stored verdicts, scores groups of events and rates the health of plugins. |
| `collector/goosewatch-collector.py` | Python 3.9+ (stdlib only) | Polls UniFi, enriches, detects sweeps, applies noise logic, classifies via Rattle, archives to SQLite + FTS5. |
| `web/goosewatch_plain_english.py` | Python 3.9+ (stdlib only) | Wording for the explanations the web UI shows. |
| `web/goosewatch_context.py` | Python 3.9+ (stdlib only) | Finds related events of all tools, repeats, cached facts, and GooseChain links for one event. Optional. |
| `web/goosewatch-web.py` | Python 3.9+ (stdlib only) | Serves the SPA and JSON API; manages suppression rules and re-scores affected events via Rattle. |
| `web/goosewatch_explain.py` | Python 3.9+ (stdlib only) | Runs the scorer's explain, rollup, trend and health modes one batch at a time, with a Python fallback when the scorer is missing. |
| `web/goosewatch_plugin_health.py` | Python 3.9+ (stdlib only) | Works out the health of each plugin from its own reports and the local health database, and the wording for it. Optional. |

### Event kinds

| Kind | Source |
| --- | --- |
| `honeypot` | `HONEYPOT_HIT_DETECTED` system-log events, and blocked flows whose destination is a honeypot IP |
| `ips` | `THREAT_DETECTED` / `THREAT_BLOCKED` system-log events, and flows blocked by IPS/IDS policies |
| `firewall` | System-log events in the `SECURITY_FIREWALL` subcategory |
| `flow` | Other blocked traffic flows |

## Formally verified Rattle core

`rattle/core` (`honeypot_audit_core`) is plain Rattle marked `#![total]` (guaranteed panic-free and terminating). Its public functions carry AnTT `ensures` postconditions checked by the Rattle compiler at build time with **zero axioms**:

| Function | What is proved |
| --- | --- |
| `classify_port_sensitivity(port)` | Result is equivalent to the `specs.is_lateral_port` specification. |
| `is_cross_vlan(src_vlan, dst_vlan)` | Result is equivalent to the `specs.cross_vlan` specification. |
| `compute_flags(...)` | Result equals the exact 8-bit `specs.flags_mask`, and `result <= 255`. |
| `evaluate_risk(...)` | Result equals `specs.risk_level`, and `result <= 4` (always a valid risk level). |
| `is_actionable(risk)` | Result equals `specs.actionable`, and is true **iff** `risk >= 3` (HIGH or CRITICAL). |
| `service_category(port)` | Result equals `specs.service_code`, and `result <= 8`. |
| `verdict_consistent(...)` | True only if the stored risk is the one that the stored flags give, and the flags match the event's kind, VLANs and port. |
| `primary_reason(...)` | `result <= 13`. A HIGH or CRITICAL event always gets a honeypot, severe IPS, sweep or cross-VLAN lateral reason, or `unexplained_verdict`. "Routine" and "known noise" are only given for INFO and LOW. |
| `contributing_mask(...)` | Fits in 12 bits, lists only reasons that apply, and never repeats the primary one. |
| `suggested_action(...)` | `result <= 7`. `urgent_containment` is given **iff** risk is CRITICAL, and MEDIUM or higher never gets "no action" or "ignore". |
| `activity_trend(...)` | Result equals `specs.trend`, `result <= 4`, and "new" is only given when nothing older is stored. |
| `incident_pattern(...)` | Result equals `specs.pattern`, and `result <= 5`. |
| `incident_priority(...)` | `result <= 4`, never below the group's highest risk, at most one step above it, and never raised for INFO or LOW groups. |

`compute_flags` is also proved to lose nothing: decoding its mask gives back the same risk level, so explain mode can work from a stored mask.

Flag bits: `1` honeypot hit, `2` cross-VLAN, `4` lateral-movement port, `8` WAN inbound, `16` unknown device, `32` port sweep, `64` high-severity IPS, `128` known noise.

Risk levels: `0` INFO, `1` LOW, `2` MEDIUM, `3` HIGH, `4` CRITICAL.

Specifications live in `rattle/core/specs/Lib.antt`; proofs in `rattle/core/proofs/Lib.antt` and `rattle/proofs/Lib.antt`. The CLI (`rattle/src/main.rt`, Rust dialect) parses input, skips malformed rows with a warning, and calls the verified core.

### Classifier interface

Input (tab-separated, one event per line):

```
event_id  kind  src_vlan  dst_vlan  dst_port  wan_inbound  unknown_device  port_sweep  ips_high_sev  known_noise
```

Output (tab-separated):

```
event_id  risk_code  risk_label  flags_mask  flags_csv  actionable
```

```bash
printf 'e1\thoneypot\t10\t1\t22\t0\t1\t0\t0\t0\n' | honeypot-audit --classify --summary
```

### Explain and rollup modes

`honeypot-audit --explain` says why a stored verdict was given and what to check. It is for GooseWatch's own events (`source_tool = 'unifi'`), because plugins keep bits with other meanings in `flags_mask`.

```
input:   event_id  kind  src_vlan  dst_vlan  dst_port  flags_mask  risk_code  repeat_count_24h  distinct_ports_24h
output:  event_id  service_code  service_category  primary_reason_code  primary_reason  contributing_mask  contributing_reasons  action_code  suggested_action  verdict_consistent
```

| Code | Service | Reason | Action |
| --- | --- | --- | --- |
| 0 | `other` | `routine_activity` | `no_action` |
| 1 | `remote_admin` | `known_noise` | `ignore_known_noise` |
| 2 | `file_sharing` | `honeypot_touch` | `verify_device_owner` |
| 3 | `database` | `ips_high_severity` | `check_vlan_firewall` |
| 4 | `web` | `ips_alert` | `investigate_lateral_probe` |
| 5 | `dns` | `port_sweep` | `urgent_containment` |
| 6 | `iot_messaging` | `cross_vlan_lateral` | `check_wan_exposure` |
| 7 | `container_api` | `cross_vlan` | `review_ips_alert` |
| 8 | `no_port` | `sensitive_port` | |
| 9 | | `wan_inbound` | |
| 10 | | `unknown_device` | |
| 11 | | `repeated_activity` (10 or more in 24 hours) | |
| 12 | | `many_ports` (5 or more in 24 hours) | |
| 13 | | `unexplained_verdict` (stored risk and flags disagree) | |

Bit `n - 1` of `contributing_mask` stands for reason `n`, from 1 to 12.

`honeypot-audit --rollup` gives a group of related events one priority (on the risk scale above) and one pattern. `needs_attention` is 1 for priority 3 and 4.

```
input:   group_id  hit_count  distinct_ports  distinct_targets  max_risk_code  any_cross_vlan  any_lateral_port  any_unknown_device  span_minutes  any_wan_inbound
output:  group_id  incident_priority  priority_label  pattern_code  pattern  needs_attention
```

Patterns: `0` single_hit, `1` repeated_probe, `2` port_sweep (5 or more ports), `3` cross_vlan_lateral, `4` wan_scanner_burst (from the internet with 5 or more ports or targets, or 20 or more hits within 60 minutes), `5` host_sweep (5 or more targets).

```bash
printf 'e1\thoneypot\t2\t3\t22\t23\t4\t12\t1\n' | honeypot-audit --explain
printf 'g1\t9\t6\t1\t2\t0\t0\t0\t5\t0\n' | honeypot-audit --rollup
```

`honeypot-audit --trend` compares one kind of activity in the last 24 hours (`recent`) with the 24 hours before (`previous`) and everything earlier (`older`).

```
input:   id  recent  previous  older
output:  id  trend_code  trend
```

Trends, first match wins: `0` quiet (none in 48 hours), `1` new (nothing before the last 24 hours), `2` rising (4 or more, and at least twice as many as before), `3` falling (there were 4 or more, and at most half are left), `4` steady (anything else, so small counts are never called a trend).

`honeypot-audit --health` rates plugins. It decides whether a report is on time, and which state follows from that and the result of the latest run.

```
input:   plugin_id  heartbeat_seen  heartbeat_age  heartbeat_ahead  run_result  run_age  run_ahead  allowed_age
output:  plugin_id  heartbeat_code  heartbeat_freshness  run_code  run_freshness  health_code  health
```

Times are milliseconds. `run_result` is `0` not reported, `1` ok, `2` degraded, `3` error, `4` the result could not be read. Codes and rules are in `rattle/core/src/lib.rt`.

`web/goosewatch_explain.py` runs these modes from Python with one scorer process per batch. If the scorer is missing, too old or fails, it answers in Python instead and says so.

## Noise logic and integrations

Evaluated in this order for each event:

1. **User suppression rules** created from the web UI (match on source MAC/IP, kind, destination port, policy name). Hidden events are tagged `rule:<id> (<note>)`. A new rule leaves events that are already known noise alone. Deleting a rule un-hides only the events it hid, unless another rule still matches them.
2. **Scanner awareness:** IPS events sourced from `SCANNER_IPS` / `SCANNER_MACS` are tagged `greenbone-scan` (known noise) **only** inside `SCANNER_WINDOW` or while `SCANNER_RUNNING_CMD` reports a scan running. The same scanner host probing outside its window stays un-suppressed.
3. **IoT isolation blocks:** firewall/flow blocks sourced from a VLAN in `IOT_VLANS` that match an isolation policy name and target a non-lateral port are tagged `iot-isolation-block`.
4. **Blocked Internet sweeps:** an inbound port sweep from a public address that the gateway blocked is tagged `blocked-wan-sweep`. Honeypot hits, IPS events, and sweeps from LAN devices are never tagged by this rule.

WAN-inbound sources are additionally checked against `CROWDSEC_CMD` output (CrowdSec decisions JSON) so the UI shows whether CrowdSec already blocked them.

Port sweeps: a source (MAC, else IP) touching at least 5 distinct destination ports within the same 10-minute bucket is flagged as a sweep.

## Configuration

Every setting can be given as an environment variable or a CLI flag (flag wins). Nothing site-specific is baked into the code.

### Collector

| Environment | CLI flag | Default | Meaning |
| --- | --- | --- | --- |
| `UNIFI_URL` | `--unifi-url` | *(required)* | UniFi Network API base URL, e.g. `https://unifi.example.lan/proxy/network` (UniFi OS) or `https://controller.example.lan:8443` |
| `UNIFI_API_KEY_FILE` | `--unifi-api-key-file` | *(required)* | File containing a read-only UniFi API key |
| `UNIFI_SITE` | `--unifi-site` | `default` | UniFi site name |
| `UNIFI_VERIFY_TLS` | `--unifi-verify-tls` | off | Verify the controller's TLS certificate |
| `HONEYPOT_IPS` | `--honeypot-ips` | none | Fallback honeypot IPs if the controller does not report them |
| `SCANNER_IPS` | `--scanner-ips` | none | Known vulnerability-scanner IPs |
| `SCANNER_MACS` | `--scanner-macs` | none | Known vulnerability-scanner MACs |
| `HONKSEC_SCAN_WINDOW` (or `SCANNER_WINDOW`) | `--scanner-window` | none | Weekly scan window, e.g. `"Sun 01:00-Sun 05:00"` |
| `SCANNER_RUNNING_CMD` | `--scanner-running-cmd` | none | Command whose successful non-empty output means a scan is running |
| `CROWDSEC_CMD` | `--crowdsec-cmd` | none | Command printing CrowdSec decisions JSON |
| `CLASSIFIER_CMD` | `--classifier-cmd` | `honeypot-audit --classify --summary` | Verified Rattle classifier command |
| `DB_PATH` | `--db-path` | `./goosewatch.db` | SQLite archive path |
| `LOCK_PATH` | `--lock-path` | `<DB_PATH>.lock` | Lock file preventing overlapping runs |
| `GOOSEWATCH_TZ` | `--timezone` | system local | IANA time zone for windows and logs |
| `IOT_VLANS` | `--iot-vlans` | none | VLANs whose routine isolation blocks are expected noise |
| `IOT_ISOLATION_POLICIES` | `--iot-isolation-policies` | common isolation policy names | Policy name fragments identifying isolation blocks |
| | `--backfill` | off | Force a full backfill (35 days of system log, 5 days of flows) |

### Web UI

| Environment | CLI flag | Default | Meaning |
| --- | --- | --- | --- |
| `HONEYPOT_WEB_HOST` | `--bind` | `192.0.2.33` (a placeholder) | Listen address. Always set it: `127.0.0.1` for this machine only, or a LAN address. The UI has no authentication, so only bind to a LAN address on a trusted network. |
| `HONEYPOT_WEB_PORT` | `--port` | `8095` | Listen port |
| `GOOSEWATCH_DB_PATH` | `--db` | `/var/lib/honksec/honeypot-audit/events.db` | SQLite archive written by the collector |
| `GOOSEWATCH_RATTLE_BIN` | – | `/usr/local/bin/honeypot-audit` | Local scorer used by `web/goosewatch_explain.py`. Set it to nothing to always use the Python fallback. |
| `HONKSEC_HEALTH_DB` | – | `/var/lib/honksec/health/sensor_health.db` | Health database of the plugins on this machine. GooseWatch only reads it, and never creates it. |
| `TZ` | – | system local | IANA time zone for displayed timestamps |
| `INGEST_ALLOWED_IPS` | – | `127.0.0.1,::1,192.0.2.33` | Comma-separated IPs allowed to post sensor events (exact addresses, no CIDRs) |
| `GOOSEWATCH_ADMIN_ALLOWED_IPS` | – | `127.0.0.1,::1` | Comma-separated IPs/CIDRs allowed to change suppression rules and BirdBrain triage state (IPv4, IPv6, IPv4-mapped IPv6) |
| `GOOSEWATCH_ADMIN_TOKEN` | – | unset | Optional shared secret; when set, admin writes must send it in the `X-Admin-Token` header |

## Admin write-route protection

The dashboard has no login, so the routes that change security state are protected separately:

- `POST /api/suppressions` and `DELETE /api/suppressions/:id`
- `POST /api/birdbrain/drift/:id/approve` and `POST /api/birdbrain/drift/:id/dismiss`
- `POST /api/birdbrain/profiles/:ip/freeze` and `POST /api/birdbrain/profiles/:ip/unfreeze`

A write is accepted only when all of these hold:

1. **Source IP allowlist.** The TCP peer address must be in `GOOSEWATCH_ADMIN_ALLOWED_IPS` (default `127.0.0.1,::1`, loopback only). If you administer GooseWatch from other devices, add their IPs or CIDRs, for example your admin workstation. Only the real socket peer is checked; `X-Forwarded-For` is ignored. Invalid entries are ignored, which fails closed.
2. **Optional admin token.** When `GOOSEWATCH_ADMIN_TOKEN` is set, the request must carry the same value in `X-Admin-Token` (compared in constant time). The browser UI does not send this header, so set the token only for scripted administration.
3. **Same-origin check.** When a browser sends an `Origin` header, its host and port must match the request `Host` header. Cross-site requests are rejected. This blocks CSRF from other web pages.

Rejected writes receive `HTTP 403` with a JSON error, and the client IP and reason are logged (never the token). Plugin ingest endpoints (`POST /api/ingest` and the other sensor POST routes) keep their separate `INGEST_ALLOWED_IPS` check.

## Quickstart

For containers or Unraid, use the [Docker and Unraid quickstart](../quickstart/README.md) instead.

1. **Build the classifier** (see the root README for the Rattle checkout layout):

   ```bash
   cd goosewatch/rattle
   bazel build //:honeypot_audit
   install -m 0755 bazel-bin/honeypot_audit /usr/local/bin/honeypot-audit
   ```

2. **Create a read-only UniFi API key** in your UniFi Network / UniFi OS console and store it in a file readable only by the GooseWatch user:

   ```bash
   mkdir -p ~/.config/goosewatch
   install -m 0600 /dev/null ~/.config/goosewatch/unifi-key
   # paste the key into ~/.config/goosewatch/unifi-key
   ```

3. **Run the initial backfill**, then schedule the collector every 5 minutes:

   ```bash
   export UNIFI_URL=https://unifi.example.lan/proxy/network
   export UNIFI_API_KEY_FILE=~/.config/goosewatch/unifi-key
   export DB_PATH="$PWD/goosewatch.db"
   python3 collector/goosewatch-collector.py --backfill

   # crontab example
   */5 * * * * python3 /opt/goosewatch/collector/goosewatch-collector.py >> /var/log/goosewatch.log 2>&1
   ```

   Optional scanner / CrowdSec awareness:

   ```bash
   export SCANNER_IPS=192.0.2.33
   export HONKSEC_SCAN_WINDOW="Sun 01:00-Sun 05:00"
   export CROWDSEC_CMD="cscli decisions list -o json"
   ```

4. **Start the web UI:**

   ```bash
   python3 web/goosewatch-web.py --bind 127.0.0.1 --db "$PWD/goosewatch.db"
   # open http://127.0.0.1:8095  (use --bind with a LAN address to reach it from other devices)
   ```

## Web UI

A single self-contained page (inline CSS, SVG, and JavaScript; no CDNs, fonts, or external requests) with a neon synthwave palette, retro horizon grid, and custom goose, pelican, and Godzilla artwork. A **Needs Attention** panel at the top groups open HIGH and CRITICAL alerts by device. Each card says which tools agree, how the device compares with its BirdBrain baseline (or that the baseline is still being learned), and whether the alert is new or recurring for that device. It only reads existing scores and does not change scoring or suppression. The page also offers KPI tiles, status pills for the last sync, scanner, and CrowdSec state, instant FTS5 search, filters for event kind, risk, VLAN, port, and time range, Top Scanners and Top Ports panels, expandable raw event JSON, and one-click suppression rules.

### Plain-English explanations

Each of GooseWatch's own events has a sentence that says what happened. Click a row, or press `Enter`, to open a drawer with:

- why it was flagged, one line per reason, and what to check next;
- what the target port is for;
- the source's first and last sighting, events in 24 hours and 7 days, top ports, and suppression rules;
- buttons to show events from the same source, to the same target and port, or between the same two VLANs, and to create a suppression rule that is already filled in. Inbound internet events are keyed by the remote IP, because the MAC on that traffic belongs to the gateway;
- the raw fields and log entry, under **Raw details**.

The reasons, service category, and suggested action come from `honeypot-audit --explain`, so they cannot disagree with the risk level. `web/goosewatch_plain_english.py` only holds the wording. Plugin events keep their plugin's own description, flag names and score. If the plugin describes its flags ([how](../honksec_common/README.md#describe-a-plugin)), the badges and the drawer show those texts and say which plugin they come from. A badge above the events says whether the verified scorer or the Python fallback is answering.

Install `goosewatch_explain.py` and `goosewatch_plain_english.py` in the same folder as `goosewatch-web.py`. Without them the dashboard still works, and shows the raw fields. Plugin explanations and payload checks also need the [`honksec_common`](../honksec_common/README.md#using-it) folder.

### Context from other tools

Below the event's own details, the drawer shows how it relates to what every tool has stored:

- **How often this happens:** the same type of event from the same tool and source: first and last time, the last 24 hours against the 24 hours before, and whether it is new, rising, steady or falling. Tools that update one entry in place, such as GooseChain and the group status of GooseDown, have no such history.
- **What is already known:** identity, exposure, known flaws and reputation of the source and the target, with the time each was recorded. These are cached answers of GooseEggs, GooseSupply, GooseEdge, Greenbone and GooseIntel; opening an event looks nothing up. "Unknown" means that nothing is stored, not that it is safe.
- **Part of:** the GooseChain incidents that list this event, or the events that a GooseChain incident lists, and a button for its burst in the event stream. GooseChain stores at most 10 event IDs per incident, so the drawer says when a list may be incomplete and offers an approximate filter.
- **Around the same time:** up to 20 events of all tools within 24 hours before and after that share the source, the target, the container, or the VPN group that GooseDown watches, each with the reason. Click one to open it. Inbound internet sources are matched by IP, never by the gateway's MAC. An event without any address or container is not related to anything.

Counts cover the events in the live database, so they leave out what was archived and pruned.

**Copy link** gives an address that opens one event. While the drawer is open the address bar holds the same link (`event=`), together with the filters and the current view. Alerts in Needs Attention, the timeline of the entity view, and GooseChain incidents in an archived PelicanBrief open the same drawer. Briefs do not store event IDs, so their incidents are matched by title and entity. When the original is gone, the row says so and offers a filter labelled as approximate.

Under **Columns**, both tables have an optional **Trend, 7 Days** column. It shows the last 7 days as a line, the count, and the direction. For an event it counts the same type of event from the same tool and source; for an incident, every event of the source, whatever the filters.

To use this, install `goosewatch_context.py` in the same folder as `goosewatch-web.py`. The facts also need the [`honksec_common`](../honksec_common/README.md) folder, either in the repository's root or copied next to `goosewatch-web.py`. Without them the dashboard still works; the drawer says what is missing. A scorer without `--trend` is fine too: trends then come from the Python fallback.

### Plugin health and settings

Each feed card shows one of five states, and **Details** opens a panel with the last heartbeat, the last successful run, the run's duration, rows and scoring engine, the latest error with secrets removed, 7 days of activity, and what to do next. Clicking the rest of the card works as before.

| State | Meaning |
| --- | --- |
| `ONLINE` | The last report is on time, and the latest run worked if the plugin says how it went. |
| `DEGRADED` | The latest run finished but a part of it did not work, or runs work but their reports do not reach GooseWatch. |
| `ERROR` | The latest run failed, even if the heartbeat is recent. |
| `STALE` | No report came within the allowed time. |
| `UNKNOWN` | The source never reported in, its clock is ahead, or the health database cannot be read and the plugin does not say how its runs go. |

- **When is a plugin late?** GooseWatch has a limit per plugin (26 hours for the daily PelicanBrief). A plugin can declare its own interval in `metadata.plugin_contract.heartbeat_interval_sec` (30 to 604800). It is then late after that interval plus half of it, where the extra is at least 10 minutes and at most 2 hours.
- **Where the result comes from:** what the plugin sends to `/api/ingest`, and for plugins on the same machine also `HONKSEC_HEALTH_DB`. The newest report wins, and the panel says which it was. A missing health database is normal.
- **Settings** are the ones the plugin chose to report: value in use, default, and whether it comes from the default, the environment or a command-line flag. Private settings show only "configured" or "not configured".
- **Preview changes** checks values that you type and gives environment lines to copy. It stays in the page: nothing is saved, sent, started or stopped.

Today GooseEye, GooseTrap and FlockWatch report their runs and settings. Other plugins are rated by their heartbeat alone.

To install, put `goosewatch_plugin_health.py` in the same folder as `goosewatch-web.py`, with the `honksec_common` folder next to it or in the repository root. The dashboard also works without them:

| Missing | What the cards show |
| --- | --- |
| `goosewatch_plugin_health.py` | The old `ONLINE` and `STALE`, and none of the health details. |
| `honksec_common` only | `ONLINE`, `STALE` or `UNKNOWN` with the reason and next step, based on heartbeats alone. Run results and settings are dropped, so the report of a failed run counts as a heartbeat. |

For a verified rating, rebuild `honeypot-audit` to 1.2.0 or newer; until then the Python fallback answers. **Update GooseWatch before the plugins**, because an older GooseWatch counts the report of a failed run as a heartbeat.

### Triage controls

The event stream has a strip above it with actionable and total events for 24 hours and 7 days, a 7-day trend, the busiest sources and ports (click one to filter), and the age of the last collector poll. Below that:

- **Incidents:** switches from one row per event to one row per burst, highest priority first. A burst is one source's events with no gap over 30 minutes. Click a row to list its events. All filters apply, and so does "Fold alerts covered by GooseChain incidents". Priority and pattern (such as port sweep, or internet scan) come from `honeypot-audit --rollup`. It groups the newest 50,000 matching events and says so when there are more.
- **One-click filters:** Actionable, Honeypot, Cross-VLAN, Lateral Ports, Unknown Device, WAN Inbound, Port Sweep, and Suppressed. An event must match every filter that is on.
- **Active filters:** every filter that is on is listed under the one-click filters. Click one to remove it, or **Clear all filters**. Sort and columns stay as they are.
- **Compact:** one line per event, and smaller rows in the BirdBrain, FlockWatch, and PelicanBrief tables. The browser remembers the choice.
- **Keyboard:** `/` search, `j` and `k` move, `[` and `]` change the page, `Enter` opens or closes the event, `Esc` closes it, then clears the selection. While the drawer is open, `j` and `k` move through the events in it. See [Keyboard and accessibility](#keyboard-and-accessibility) for the other views.
- **Bookmarks:** the search, filters, view, sort, columns, and row density are kept in the address, so a reload or a saved link opens the same view.

### Sorting, columns, and saved views

- **Sorting:** click a column header to sort, and again to turn the order around. It sorts all matching rows, not only the page on screen. Events sort by time, risk, source tool (the Kind header), source, target, or port. Incidents sort by priority, last seen, events, ports, targets, or duration. Events with no value go last in both directions, and IP addresses sort by number. Incidents are sorted after grouping the newest 50,000 matching events.
- **Columns:** show, hide, and move columns, separately for events and incidents. The description is always shown. Extra event columns: suppression reason, CrowdSec, target VLAN, protocol, and time ingested. Extra incident columns: first seen, source VLAN, and source tools. The choice also applies to the events inside an open incident. **Reset columns** brings back the original ones. To keep a set of columns for every visit, save it in a view and set that as default.
- **Saved views:** **Save or manage views** stores what is on screen under a name: filters, exact source and target, module, events or incidents, sort, columns, and density. Views can be renamed, duplicated, replaced, deleted, and set as the default. Saving or replacing a view checks its filters and explains any problem without changing existing views. The search box accepts up to 200 characters. The default opens only when the address has no view settings of its own. Four built-in views are included.
- **Where views are kept:** in the browser's local storage, not on the server. At most 50, with names up to 60 characters. If storage is blocked or full, views work until the page is closed, and a notice says so.
- **Import and export of views:** a JSON file of up to 100 KB. It holds filters and display settings, never events, but a filter can contain an address or a search text, so check a file before sharing it. Unknown fields are ignored and listed. A view with an invalid value is skipped. Imported views never replace existing ones or the default.
- **Export events:** downloads the first 1,000 matching events as CSV or JSON, in the event list's order, and says how many matched. In CSV, text that a spreadsheet would run as a formula gets a leading apostrophe.

### Loading, errors, and auto-refresh

Every panel says which state it is in: loading, no data yet, nothing matches the filters, error, or out of date. A failed request never looks like an empty list or an all-clear:

- If a panel has never loaded, it says "Not loaded", with the reason and a **Retry** button above it. Retry repeats only that panel's request.
- If a refresh fails, the panel keeps its last data, marked "Out of date" with the time it was loaded. If the filters changed in between, it says that too.
- A request is given up after 30 seconds.
- In the event drawer, related events load after the event itself and have their own Retry. A part that could not be read says so. Plugin details say when the module feeds behind them are out of date.
- `GET /api/goosecage/status` and `GET /api/pelicancase/list` only answer admin IPs. From other addresses those two panels say that reading them is not allowed.

**Auto-refresh** is at the top of the page: off (the default), every 30 seconds, every minute, or every 5 minutes, with a Pause button. The browser remembers the interval. It stops while the tab is hidden and refreshes only the view on screen. Filters, page, selection, keyboard focus, and an open drawer stay as they are. While you are using the event stream (a row is selected or open, a later page is shown, or its top is scrolled out of view), new rows are not inserted. A "New data available" notice appears instead.

### Keyboard and accessibility

| Key | Action |
| --- | --- |
| `1` `2` `3` `4` | Security Ops, PelicanBrief, BirdBrain, FlockWatch |
| `/` | Search in Security Ops or BirdBrain |
| `j` `k` | Next or previous event or incident |
| `[` `]` | Previous or next page of the event stream |
| `Enter` | Open or close the selected row |
| `Esc` | Close the open drawer, the plugin details, or the views or columns panel, then clear the selection |
| `?` | Show the list of shortcuts |

Shortcuts are ignored while you type in a field. The help dialog has a setting that turns the single-key ones off in this browser; `Enter`, `Esc`, and `Tab` keep working.

Drawers keep `Tab` inside while open, and closing one returns focus to where it was opened. Tooltips also appear on keyboard focus and on tap. A tap still does its normal job, so tapping a badge in a list opens the row; tap the badge in the drawer to read its explanation. Refresh results and errors are announced to screen readers, and an auto-refresh is only announced when something fails, recovers, or changes in the event stream. Animations are off when the system asks for reduced motion.

For developers: load a panel with `loadPanel(key, fetchData, render)` and an entry in `GW_PANELS`, and show its states with `showState()` or `showEmpty()`.

### API

| Method & path | Purpose |
| --- | --- |
| `GET /api/summary` | KPI counts, sync status, scanner/CrowdSec state, VLAN list |
| `GET /api/feeds` | Plugins with `status` (`ONLINE` or `STALE`, as before) and, new, `health_state`, `health_reason`, `health_next_step`, `health_source`, `last_run`, `declared_interval_sec`, `allowed_age_sec`, `plugin_settings` and `activity_7d` (28 counts of 6 hours). `health_db` says whether the local health database could be read |
| `GET /api/telemetry` | Numbers for the strip above the event stream (`source_tool`) |
| `GET /api/events` | Search and filter (`q`, `kind`, `risk`, `vlan`, `port`, `range`, `hide_noise`, `crowdsec_only`, `only`, `rollup`, `limit`, `offset`). `only` is a comma-separated list of `actionable`, `honeypot`, `cross_vlan`, `lateral_port`, `unknown_device`, `wan_inbound`, `port_sweep`, and `suppressed`; an event must match all of them. `src` (MAC or IP), `dst` (IP), and `dst_vlan` match exactly. `explain=1` adds an `explain` object with the plain-English text to each event (`null` for plugin events). `rollup=1` folds alerts into the GooseChain incident that lists them, if that incident matches the same filters and is at least as severe; `folded_count` says how many. `sort` is `time`, `risk`, `tool`, `source`, `target`, or `port`, and `dir` is `asc` or `desc` (the default); any other value gives HTTP 400. Without them the newest events come first. Each event also has `ingested_local`. `trend=1` adds a `trend` object to each event: `days` (7 daily counts, oldest first), `hits_7d`, `direction`, and `in_place`; it is `null` for events without a source |
| `GET /api/events/export` | The first 1,000 matching events as a download. Takes the filters, `rollup`, `sort`, and `dir` of `/api/events`, and `format` (`csv`, the default, or `json`). The headers `X-Total-Matching`, `X-Exported`, and `X-Export-Limit` say how much was left out, and the JSON has the same numbers. `raw_json` is not included |
| `GET /api/incidents` | Matching events grouped into bursts per source. Takes the filters of `/api/events`, `rollup`, `limit`, and `offset`. `sort` is `priority`, `last_seen`, `hits`, `ports`, `targets`, or `duration`, with `dir` as above. To list one incident's events, pass its `group`, `first_ms`, and `last_ms` to `/api/events` as `group`, `since`, and `until`. `trend=1` adds a `trend` object to each incident |
| `GET /api/event?id=` | One event with its explanation, and its source's history and suppression rules |
| `POST /api/ingest` | Heartbeat and events from a plugin ([format](../README.md#goosewatch-commander-plugin-contract-post-apiingest)). The reply's `validation` field lists problems in the payload |
| `GET /api/feeds` | Registered plugins with their status, counts and `metadata`. `contract` is the plugin's checked descriptor, or `null` |
| `GET /api/event/context?id=` | The same event in context: `related` (with `why`, `more_before`, `more_after`), `repeats`, `known`, `chain`, and `burst`. A part that could not be read is `null`. Status 501 without `goosewatch_context.py` |
| `GET /api/briefs/<date>` | One archived PelicanBrief. Each GooseChain incident in it has a `link` with `event_id` and `state`: `exact`, `updated` (GooseChain changed it since), or `gone` |
| `GET /api/attention` | Open HIGH/CRITICAL alerts grouped by device, with which tools agree and how the device compares with its normal (`range`, `source_tool`) |
| `GET /api/scanners` | Top scanning devices and top probed ports |
| `GET /api/suppressions` | List suppression rules |
| `POST /api/suppressions` | Create a suppression rule and re-score GooseWatch's own events via Rattle; plugin events keep their plugin's score. If re-scoring fails, the rule is still saved and the response has a `warning` (admin write protection applies) |
| `DELETE /api/suppressions/:id` | Delete a suppression rule, with the same re-scoring and `warning` (admin write protection applies) |

## Security notes

- Use a **read-only** UniFi API key. GooseWatch only reads from UniFi, scanner, and CrowdSec sources.
- The API key is read from a file and never printed, logged, or stored in the database.
- The archive contains your network's device names, IPs, and MACs; keep the database private and out of version control (`.gitignore` excludes `*.db`).
- The web UI has no login. Keep it on loopback or a trusted LAN, and never expose it to the internet.

## License

MIT. See [LICENSE](../LICENSE).

## GooseCage Status and Blocking Trial (Phase 1)

`GET /api/goosecage/status` (admin IPs only) returns the GooseCage audit history and protection counts, plus:

- `protected_mac_count`: number of MACs in `PROTECTED_INFRA_MACS`.
- `trial_ledger`: up to 25 most recent rows from the record-only `goosecage_trial_ledger` table (empty if the trial has not run).
- `trial_mode`: always `RECORD_ONLY_NO_BLOCK`; the trial never blocks anything.

The default UniFi TLS certificate pin path used by the collector moved from the former assistant-specific config directory `...` to `~/.config/honksec/...`; `UNIFI_CERT_SHA256_FILE` still overrides it.

## Optional operations library

See [ops/README.md](ops/README.md) for incident grouping, maintenance windows, reversible noise triage, grade trends, and merged device inventories.
