# GooseDown (VPN-leak alerts)

**GooseDown** is a passive, alert-only HonkSec tool that checks whether containers that must use a VPN still do, and that the VPN kill switch holds. It answers these questions:

1. **Attachment.** Does each protected container still share its VPN container's network? It resolves `container:<name|id>` and Compose `service:<name>` references to the current VPN container, and, when both run, compares the network namespaces they actually use. That catches a dependent left behind in an old namespace after its VPN container was recreated.
2. **VPN health.** While a dependent runs, is its VPN container running, not restarting, not unhealthy, and does it still have its tunnel interface?

3. **Direct public egress.** Did a protected container, or its VPN group, start a connection straight to a public address outside the tunnel?
4. **Kill switch.** Is the VPN container's outgoing firewall default-deny, following jumps into user-defined chains?
5. **Proxy clients.** Do apps that use a VPN group as an HTTP proxy still point at it, and do they avoid direct public connections?

It reports to GooseWatch through the plugin contract, and can send notifications through an optional notifier that is off by default. It never changes containers, networks or firewall rules.

## Policy

The owner lists the VPN groups in a JSON file (see `config.example.json`):

| Field | Meaning |
| --- | --- |
| `groups[].name` | A label for the group |
| `groups[].vpn` | The VPN container's name |
| `groups[].dependents` | Containers that must share that VPN container's network |
| `groups[].tunnel_interfaces` | Interface names that show the tunnel is up (default `tun0`) |
| `groups[].require_tunnel` | Whether a missing tunnel interface counts as a problem (default true) |
| `health_confirmations` | Consecutive runs an unhealthy or restarting VPN must be seen before it alerts (default 2) |
| `max_snapshot_age_sec` | Snapshots older than this are stale (default 900) |

The policy is never updated automatically, so a drifted state cannot become the new normal.

## Collector

`collector/goosedown-collect.sh` runs on the Docker host. It is a fixed script that takes no arguments, and it prints only filtered facts: container name, id, network mode, state, health, pid, start time, the two Compose labels, the network namespace of each running container, its tunnel interfaces, and whether conntrack is readable. Environment variables and other settings never leave the host. It is meant to be reached through an SSH key restricted to this one command.

## Running

```bash
python3 goosedown/sensor/goosedown.py --config goosedown/config.example.json --snapshot collector-output.txt --text
python3 goosedown/sensor/goosedown.py --config policy.json --ssh user@docker-host --state goosedown-state.json
```

## Results

Every check is one of:

| State | Meaning |
| --- | --- |
| `ok` | Checked and as expected |
| `not_applicable` | Nothing to check, for example VPN health while no dependent runs |
| `warning` | Worth seeing but not urgent, for example a stopped dependent with the wrong network mode, or the first unhealthy sample |
| `alert` | A running dependent left its VPN network, or its VPN is down or has no tunnel |
| `couldnt_check` | Data was missing, stale, truncated, or unreadable, or a container in the policy does not exist |

Missing data is never reported as healthy. Exit status: 0 ok, 1 alert, 2 couldn't check, 3 invalid configuration.

## Limits

- A scheduled check can miss a short problem. The VPN container's own kill switch remains the real protection.
- Containers on macvlan or ipvlan networks do not pass through the host connection table, so their direct egress is `couldnt_check` unless a leak was already found. The collector reports each container's network drivers for this.
- An unanswered entry in the connection table means the traffic was sent and got no reply. Traffic dropped by a firewall leaves no entry, so an unanswered attempt got past the kill switch.
- Kill-switch rules with targets GooseDown does not understand are `couldnt_check`, not healthy.
- Dry-run and mock delivery never save notification state, so trying them cannot mark an alert as delivered. Only `--delivery live` saves state.
- A `--notify-config` path that is missing, unreadable, not a JSON object, or names an unknown time zone stops the run with exit status 3.

## Tests

```bash
python3 goosedown/tests/test_goosedown_round1.py
```

## Direct egress, kill switch, allowlists and proxy clients

The collector output format is now `v3` (it adds network drivers and lists every interface name). With `v1` output, the direct-egress, kill-switch and proxy checks report `couldnt_check`. `v2` output is still read, but without driver information.

**Direct public egress.** GooseDown reads the host connection-tracking table for IPv4 and IPv6 and looks only at the original direction, so replies to incoming connections are ignored. A connection counts when it starts from the VPN container's addresses or from a dependent's own current address and goes to a public address that is not allowed. Answered connections alert; attempts that were never answered are a warning. Containers that share one network namespace cannot be told apart, so their traffic is attributed to the VPN group. A dependent that uses host networking shares the host's addresses, so its egress is `couldnt_check` (round 1 still reports the attachment drift).

**Kill switch.** For each running VPN container, GooseDown reads the IPv4 and IPv6 filter rules inside its network namespace from both iptables backends (legacy and nf_tables). A backend counts only if it has rules or a DROP policy, because the unused backend shows an empty ACCEPT policy. The kill switch is present when the OUTPUT policy is DROP, or the last OUTPUT rule is an unconditional DROP or REJECT. ACCEPT rules that send traffic out of a non-tunnel interface to public destinations are flagged, except established replies, loopback, private destinations and a narrow single-host endpoint rule.

**Allowlists** (`allowlists` in the policy):

| Field | Meaning |
| --- | --- |
| `private_subnets` | Private LAN/Docker ranges that are not leaks. Public ranges are refused. Loopback is always allowed. When this list is present, a connection to a private LAN range that is not listed counts like a public destination. When it is absent, every private range is fine. |
| `vpn_endpoints` | Per group, pinned VPN endpoints as exact address, protocol and port. If none are pinned, one is taken from a narrow single-host firewall rule with protocol and port. |
| `exceptions` | Per container: destination (a single host, or at most /24 for IPv4 and /64 for IPv6), protocol and port. |

Nothing is learned from traffic. `maintenance_windows` (ISO 8601 with a time zone, at most 24 hours) expire on their own and only mark notifications to be delayed; they never change a result.

**Proxy clients** (`proxy_clients`): apps that use a VPN group as an HTTP proxy instead of sharing its network. While such an app runs, GooseDown checks that its proxy setting still points at the expected proxy host and port, that the VPN group is up, and that the app starts no direct public connections that bypass the proxy. The collector reports only the proxy target host and port; credentials and all other environment values stay on the host.

**Scoring.** `rattle/` contains `goosedown-audit`, a formally verified scorer. Each public function is proved equal to its exact specification. Risk codes: 0 INFO, 1 LOW, 2 MEDIUM, 3 HIGH, 4 CRITICAL. Pass it with `--classifier-cmd` or `GOOSEDOWN_CLASSIFIER_CMD`. If it is missing or fails, an identical Python rule is used and the report says `python-fallback`.

Reports never include destination addresses, only counts, address family and protocol.

```bash
python3 goosedown/tests/test_goosedown_round2.py
GOOSEDOWN_CLASSIFIER_CMD=/path/to/goosedown-audit python3 goosedown/tests/test_goosedown_round2.py
```

## GooseWatch reporting and notifications

`sensor/goosedown_report.py` reads a sensor report (JSON) and builds what GooseDown reports.

```bash
python3 goosedown/sensor/goosedown.py --config goosedown/config.example.json --snapshot snapshot.txt \
  | python3 goosedown/sensor/goosedown_report.py --report - --state goosedown-notify-state.json
```

**Delivery.** `--delivery` is `dry-run` by default: nothing is sent and the planned deliveries are printed. `mock` also sends nothing and appends the planned deliveries to `--mock-log`. `live` really posts and must be requested explicitly.

**GooseWatch.** The payload is for `POST /api/ingest` with `tool_id` `goosedown`. Each VPN group becomes one event with entity type `container` (the VPN container) and an explicit `risk_code` and `risk_label`. Proxy clients are folded into their VPN group. Every heartbeat carries the PR #33 descriptor (`metadata.plugin_contract`), which explains each flag ("why flagged") and lists "what to check" steps, plus the state of every check per group in `metadata.checks`. Validate a payload offline:

```bash
python3 -m honksec_common.plugin_contract payload.json
```

**Notifications** (`--notify-config`, all optional):

| Field | Meaning |
| --- | --- |
| `timezone`, `quiet_start_hour`, `quiet_end_hour` | Quiet hours. Default UTC, 22 to 8. |
| `ntfy.enabled`, `ntfy.url`, `ntfy.topic`, `ntfy.token_file` | Optional generic ntfy notifier. Disabled by default. The token is read from a file and never logged. |
| `notify_cmd` | Optional command that receives title, message and priority as arguments, for an existing notifier. |
| `goosewatch_url` | GooseWatch ingest URL, used only with `--delivery live`. |

Rules:
- Only HIGH and CRITICAL actionable incidents are pushed. A message names the VPN group and its containers, says whether the kill switch still appears to be blocking, and gives the next step.
- One alert per VPN-group incident, a reminder after 24 hours while it stays open, and one recovery notice, sent only if the original alert was pushed.
- Quiet hours hold notifications until the end of quiet hours, except confirmed CRITICAL leaks.
- "Couldn't check" is pushed once, only after 3 runs in a row, and never clears an open incident.
- GooseWatch and the notifier retry independently with backoff (5 minutes up to 1 hour).
- Maintenance windows delay notifications only; the dashboard still receives every finding.
- Addresses are removed from every outgoing text.
- The state file is small and written only when it changes, and only with `--delivery live`.
- A warning (for example unanswered attempts, or an unhealthy sample still waiting for confirmation) neither opens nor closes an incident, so it never sends back-to-normal.
- While an incident is open and the group cannot be checked, the 24-hour reminder still applies, and one could-not-check notice is sent after 3 failed runs in a row.

```bash
python3 goosedown/tests/test_goosedown_round3.py
```

```bash
python3 goosedown/tests/test_goosedown_review.py
```
