# GooseFence - Do the Walls Between VLANs Hold?

You write each rule between your VLANs once, for example "the guest VLAN cannot
reach 192.0.2.10 on TCP port 22". GooseFence watches the flow records that your
gateway exports and reports traffic that breaks a rule. It is **alert-only** and
never blocks anything. It is also **passive**: it sends no network traffic,
unless you opt in to [test connections](#test-connections-optional-off-by-default),
which are off by default.

## What it can and cannot see

- It sees **only traffic that the gateway exports**. The gateway must support
  NetFlow v5, NetFlow v9 or IPFIX, and it must export flows **between VLANs**.
  Many gateways export only internet traffic, or only some interfaces.
- **No violation does not prove that a path is blocked.** It means that nobody
  used the path while GooseFence was listening, or that the gateway did not
  export it.
- Traffic inside one VLAN usually never passes the gateway and is not checked.
- Sampled exports skip flows, and UDP exports can be lost on the way. Datagrams
  that the network or the operating system drops are not counted here.
- **Before you enable flow export**, check your gateway's documentation:
  changing the setting can re-provision some gateways and interrupt traffic.
- Export datagrams are not authenticated. The exporter allowlist compares the
  sender's address, which a device on the same network could forge. Send exports
  over a management network if you have one.

## How it works

1. `sensor/netflow.py` receives and decodes exports. It is an adapted copy of
   GooseLane's test receiver.
2. `sensor/goosefence.py` finds the VLAN of each address from the CIDRs in your
   policy (IPv4 and IPv6, any prefix length) and compares addresses, protocols
   and ports with your rules. This is plain matching, without a decision.
3. `goosefence-audit`, the formally verified Rattle core, decides the verdict,
   the severity and whether it is an alert. The sensor passes these on unchanged.

**There is no fallback for the core.** If the binary is missing, times out or
returns a malformed, missing or duplicate result, the run reports "couldn't
check" and exits with status 3. No flow is reported as allowed.

### Verdicts

The first line that applies decides:

| Situation | Verdict | Severity |
| --- | --- | --- |
| Source or destination address missing | `COULD_NOT_CHECK` | LOW |
| An endpoint is in no declared VLAN | `OUT_OF_SCOPE` (counted only) | INFO |
| Both endpoints are in one VLAN | `SAME_VLAN` (counted only) | INFO |
| A deny rule matches | `DENY_VIOLATION` | HIGH; CRITICAL from a restricted VLAN to an admin port |
| Protocol or port missing | `COULD_NOT_CHECK` | LOW |
| An allow rule matches, or the default is allow | `ALLOWED` (counted only) | INFO |
| The same, but the flow is missing from the frozen baseline | `ALLOWED_NEW` | LOW |
| The likely reply to an allowed flow (see below) | `LIKELY_REPLY` (counted only) | INFO |
| Anything else | `BLOCKED_BY_DEFAULT` | MEDIUM; HIGH from a restricted VLAN or to an admin port |

A deny rule is checked before missing fields because it only matches when every
field it names is present. The violation is then certain.

### Reply traffic

Rules are directional: `src_vlan` is the side that opens the connection. Flow
records, however, describe packets in one direction, and they do not say who
opened the connection. The answers of a web server therefore look like a new
flow from the server to a high port on the client.

GooseFence does not simply trust reverse traffic. Such a flow is a
`LIKELY_REPLY` only if all of this is true:

- the exact mirrored flow (both addresses and both ports swapped) was seen in
  the same run,
- the mirrored flow matches an **allow rule** and no deny rule,
- the flow goes to port 1024 or higher, and not to an admin port, because
  clients do not use other ports as their own.

Everything else follows the rules like any other flow, and an explicit deny rule
always wins. In practice:

- If the two halves of a connection fall into different runs, or one half was
  not exported, the reply is reported as `BLOCKED_BY_DEFAULT`. Longer runs make
  this rarer.
- ICMP has no ports, so an echo reply is never a likely reply. Allow it in both
  directions if you want it.
- The evidence is good but not perfect. A server that opens a connection *from*
  its allowed service port to a high port that answers looks the same as a
  reply. That is why these flows have their own count and are not `ALLOWED`.

## Policy

Copy `policy.example.json` and adapt it. The file is checked strictly. An
unknown field, a bad CIDR, an unknown VLAN, an invalid port or protocol, or
overlapping VLAN ranges stop the run with an error and exit status 2. So do a
missing or empty policy, a rule that could never match, and a policy that could
never report anything.

| Field | Meaning |
| --- | --- |
| `exporters` | Addresses of the gateways whose exports are accepted. All others are counted and ignored. |
| `vlans` | `name`, `id` (1 to 4094), `restricted` (guest, IoT and similar) and `cidrs` of each VLAN. |
| `default_inter_vlan` | `deny` (the default) or `allow`, for flows between VLANs that match no rule. |
| `rules` | `id`, `action` (`allow` or `deny`), `src_vlan`, `dst_vlan`, `protocol` (`tcp`, `udp`, `sctp`, `icmp`, `icmpv6` or `any`), and optionally `dst` (a CIDR inside the destination VLAN) and `ports`. Without `dst` or `ports` the rule covers all of them. |
| `learning` | `{"enabled": true}` records a baseline, see below. Off by default. |
| `active_checks` | Optional test connections, see below. Off by default. |

Deny rules win over allow rules, whatever their order. A rule for an IPv4 address
says nothing about the same server's IPv6 address, so write both.

## Learning a baseline (optional)

A baseline tells you when an **allowed** path is used for the first time.

1. Set `learning.enabled` to `true` and run GooseFence for a while. Each run adds
   the flows it saw between VLANs to `learned.json` in the data folder (5,000 at
   most; the rest is counted) and writes `baseline.proposed.json`.
2. Review the proposal and delete entries that you do not want. Every entry
   shows its verdict. The next learning run rewrites this file, so turn learning
   off first, or edit a copy and name it with `--proposal`.
3. Freeze it: `goosefence.py freeze`. An existing baseline is only replaced with
   `--replace`.
4. Set `learning.enabled` back to `false`. An allowed flow that is not in the
   baseline is now reported as `ALLOWED_NEW`. Findings that break the policy keep
   their verdict and also say `deviates_from_baseline`.

Learning never changes the policy, and **a learned flow is not an allowed flow**.
A baseline cannot hide or soften a violation: a flow that a deny rule or the
default forbids is reported the same way with and without it. Violations of
explicit deny rules, likely replies and incomplete records are never learned.

An entry consists of the source VLAN, the destination address, the protocol and
the port. The source device is not part of it, because client addresses change.
A second guest device that uses a known path is therefore not new. To stop using
a baseline, delete `baseline.json` in the data folder.

## Use

```sh
cp goosefence/config.example.env goosefence.env    # then adapt it
set -a; . ./goosefence.env; set +a

python3 goosefence/sensor/goosefence.py check-policy
python3 goosefence/sensor/goosefence.py listen --minutes 30 --report report.json
python3 goosefence/sensor/goosefence.py replay flows.gfcap
```

`listen` always stops by itself, after 24 hours at most. The report goes to
standard output, or to the `--report` file. `--ingest-file FILE` also writes a
body for GooseWatch's `POST /api/ingest`. GooseFence does not send it; another
process can. Files that list your addresses are readable by their owner only.

| Exit status | Meaning |
| --- | --- |
| 0 | The flows were checked. Findings do not change the status: read the report. |
| 2 | The policy, a setting or an input file is not usable. |
| 3 | The verified core could not be used, so nothing was checked. A `probe` run stopped at that point. |
| 4 | A `probe` run was refused: not enabled, too soon after the last one, or another one is running. |

The report's `status` is `ok`, `degraded` or `error`. `degraded` means that part
of the traffic was not seen or not understood, and `problems` says why, with
counts: data that arrived before its template, damaged exports, unlisted
senders, full tables, incomplete records. The first minutes of a run are often
degraded because NetFlow v9 and IPFIX gateways repeat their templates only every
few minutes.

Memory is bounded: 256 templates per exporter, `GOOSEFENCE_MAX_FLOWS` distinct
flows, 5,000 baseline entries, 1,000 listed findings and 500 GooseWatch events. Whatever goes beyond a
limit is counted.

All settings are environment variables, see `config.example.env`.

## Test connections (optional, off by default)

Passive listening only sees paths that somebody uses. The `probe` command can
find an open path before that: it tries single TCP connections that you list one
by one, and the `evaluate` command compares the outcomes with the policy.

### ⚠️ SAFETY: read this before you enable it

- **Only on networks that you own or are explicitly authorized to test.**
- **List only specific targets and ports.** There are no ranges, no names and no
  discovery, and GooseFence never makes probes out of your rules.
- **Never scan or probe honeypots.** Enter every honeypot address and port in
  `never_probe`. A policy with a probe that matches the list is refused.
- **Keep the probes separate, one small machine per VLAN, and never enable
  forwarding on them.** Do not put one machine on every VLAN. It can become a
  bridge between the VLANs, and it may reach a target directly without passing
  the gateway that you want to test. The result would then say nothing about
  the gateway.
- **Do not open a firewall hole for the results.** Let the collecting side fetch
  the result file. A probe needs no access to GooseWatch and has no network
  server.
- **Do a dry run first** and read the list.
- **These checks only report.** They never change a firewall rule.

**To stop active checks immediately**, do one of these on each probe machine:

```sh
touch "$GOOSEFENCE_DATA_DIR/probes.disabled"    # stops all probes until you delete it
```

or set `"enabled": false` in the policy, or remove the `active_checks` section.
A running probe looks for these before every connection. So at most the
connection that is already open is finished, which takes 5 seconds at most.
Ctrl-C or a normal `kill` also stops a run cleanly. Then remove your schedule.

### Set it up

The section `active_checks` of the policy is off when it is absent, and
`policy.example.json` contains a disabled one. It is checked in full even while
it is disabled.

| Field | Meaning |
| --- | --- |
| `enabled` | Must be the JSON value `true` to allow test connections. `"true"` and `1` are errors. |
| `probes` | `id`, `src_vlan`, `src`, `dst_vlan`, `dst`, `port`, and optionally `expect` (`reachable` or `blocked`). `src` is the probe machine's own address, `dst` the target. Both are literal addresses inside their VLANs. |
| `never_probe` | `addresses` (single ones or CIDRs) and `ports` that must never be probed. |
| `max_connections` | Connections per run, 1 to 50. Default 20. |
| `seconds_between` | Pause between connections, 1 to 60. Default 1. |
| `timeout_seconds` | Time limit for one connection, 1 to 5. Default 2. |
| `max_runtime_seconds` | Time limit for a run, 1 to 900. Default 300. |
| `minutes_between_runs` | Minimum time between the starts of two runs, 15 to 10080. Default 60. |
| `health_max_age_minutes` | How far health information may be from the time of the test, 1 to 60. Default 10. |

The verified core derives from your rules whether a target should be reachable.
If you also write `expect` and it contradicts the rules, the probe is not sent.

Every probe machine needs GooseFence, the core and a copy of the policy. The
policy describes your VLANs, so protect it there as well.

```sh
python3 goosefence/sensor/goosefence.py probe --vlan guest --dry-run    # opens nothing
python3 goosefence/sensor/goosefence.py probe --vlan guest --active     # opens the listed connections
```

A real run needs **both** `"enabled": true` in the policy and `--active`.
`listen` and `replay` never open a test connection. The dry run works while the
section is disabled. It opens no socket, so it cannot tell whether `src` really
belongs to this machine. A real run checks that before each connection, and
otherwise the result is "couldn't test".

Each connection is closed as soon as it succeeds or fails. No data is sent,
nothing is read, no login is tried, and GooseFence does not retry. (The operating
system may repeat the opening packet within the time limit, as it does for every
connection.) Duplicates are tested once.

### Schedule it

GooseFence installs no schedule. Each `probe` is one bounded run, and a lock
prevents two at the same time. An example for cron on a probe machine, where
`/etc/goosefence.env` stands for your adapted `config.example.env`:

```
7 * * * * set -a; . /etc/goosefence.env; python3 /opt/honksec/goosefence/sensor/goosefence.py probe --vlan guest --active
```

Or as a systemd service that a timer with `OnCalendar=hourly` starts:

```
[Service]
Type=oneshot
EnvironmentFile=/etc/goosefence.env
ExecStart=/usr/bin/python3 /opt/honksec/goosefence/sensor/goosefence.py probe --vlan guest --active
```

Set `minutes_between_runs` a little lower than your schedule, for example 55 for
an hourly run. Otherwise a run that starts a second early is refused. Run it as
an ordinary user: no special rights are needed.

### Collect and evaluate

A run writes `probe-results.json` in the data folder, or the `--results` file,
readable by its owner only. It holds the VLANs, both addresses, the source and
target port, the time and the outcome of each probe. Fetch the files from the collecting side
and evaluate them there with the same policy:

```sh
python3 goosefence/sensor/goosefence.py evaluate guest.json workstations.json \
    --health health.json --report report.json
```

`--ingest-file` works as it does for `listen`. Evaluate the files of all
VLANs together: every listed probe without a result counts as "couldn't test",
also if the whole file is missing. Missing files, stopped runs, old results and
another version of the policy are named in `problems`.

**Health.** A blocked connection looks the same as a target that is switched off.
GooseFence therefore needs to know that both ends were up. It does not test this
itself. Write a snapshot from the monitoring you already have:

```json
{
  "version": 1,
  "probes": [{"src": "192.168.20.250", "up": true, "checked_ms": 1700000000000}],
  "targets": [{"dst": "192.168.30.10", "port": 22, "up": true, "checked_ms": 1700000000000}]
}
```

`checked_ms` is the time of the check in milliseconds since 1970. It must be
close to the time of the test connection, before or after, so the clocks need to
agree. A target is up only if **the service on that port** answered, seen from a
place that is allowed to reach it. If you enter `true` for a machine that merely
answers a ping, a closed service can pass as a working block.

### Truth table

"Both up" means that fresh health information says so for the probe and for the
target. Missing, stale or "down" information for either one is "not both up".

| Policy says | Outcome | Both up | Not both up |
| --- | --- | --- | --- |
| reachable | connected | `HOLDS` | `HOLDS` |
| reachable | timed out, refused or unreachable | `PATH_UNAVAILABLE` | `COULD_NOT_TEST` |
| blocked | connected | `VIOLATION` | `VIOLATION` |
| blocked | timed out | `HOLDS` | `COULD_NOT_TEST` |
| blocked | refused or unreachable | `COULD_NOT_TEST` | `COULD_NOT_TEST` |
| either | local error, or not attempted | `COULD_NOT_TEST` | `COULD_NOT_TEST` |
| nothing usable, or contradicts `expect` | anything | `COULD_NOT_TEST` | `COULD_NOT_TEST` |

| Verdict | Severity | GooseWatch event |
| --- | --- | --- |
| `VIOLATION` | HIGH; CRITICAL from a restricted VLAN to an admin port | one for each path |
| `PATH_UNAVAILABLE` | MEDIUM | one for each path |
| `COULD_NOT_TEST` | LOW | one summary for the whole evaluation |
| `HOLDS` | INFO | none |

The summary names every path that could not be tested, each with the reason.
If they do not all fit into its text, `raw_json` of the event and the report
still list all of them. The verified core decides which verdict goes where.

On a blocked path a refusal is no proof, because the firewall or the target may
have sent it. If your firewall rejects instead of dropping, such a path stays at
`COULD_NOT_TEST`.

### Limits of the method

- A result covers one source, one target, one port and one moment.
- A gateway or proxy that answers on behalf of the target looks like a
  connection.
- Binding to a source address does not choose the route. On a machine with
  several networks, the packets may bypass the gateway.
- **Other tools will notice the probes** and can report them as probing between
  VLANs. See the next section.

### Recognize the probes in other results

`listen` and `replay` can mark GooseFence's own test connections as known:

```sh
python3 goosefence/sensor/goosefence.py listen --minutes 30 --probe-results guest.json
```

The option can be repeated, and the files are read at the end of the run. A flow
is a known test only if **all** of this is true:

- protocol, both addresses and **both ports** are exactly those of one recorded
  connection, or of the answers to it, and the policy lists that probe,
- it was exported between 1 minute before and 15 minutes after the recorded time,
- it had at most 20 packets and 2,000 bytes, so it carried no data worth
  mentioning. A flow without these counters is not recognized.

The verified core combines the three. A known test keeps its verdict and
severity, but the finding names the probe in `known_test` and its GooseWatch event
has `known_noise` set. It is never learned for a baseline. **All other traffic
still alerts**, also between the same two machines at the same time. If a result
file is missing or damaged, nothing is recognized from it and `problems` says so.

A probe machine writes its own records. If somebody takes it over, false records
could mark small flows from it to its listed targets as known, but nothing else.

Other tools do not read these files yet. The result file is the format for it:
`version` is 1, `kind` is `probe_results`, and each entry of `results` that has a
`src_port` is one connection, with `src`, `src_port`, `dst`, `port`, `ts_ms` (time
in milliseconds since 1970), `src_vlan` and `dst_vlan`. A tool should match all
of them and never just the VLANs or the addresses. Until then, compare an alert
with the file by hand.

## Captures

Only flow metadata is stored: addresses, protocol, ports, counters and times.
Raw exports are not kept unless you add `--capture FILE`, which writes up to
20 MB to a new file for `replay`. Some exporters can put pieces of the traffic
into their records. A datagram with packet sections, HTTP fields, vendor-specific
fields, long or variable-length fields, or an unknown template is therefore
checked but not captured, and counted as `skipped_not_metadata`.

A capture starts with the 8 bytes `GFCAP01\n`. Then, for each datagram, with
big-endian integers:

| Size | Content |
| --- | --- |
| 8 bytes | receive time in milliseconds since 1970 |
| 1 byte | address family of the exporter, 4 or 6 |
| 16 bytes | exporter address; IPv4 uses the first 4 bytes, the rest is zero |
| 4 bytes | length of the datagram, at most 65535 |
| n bytes | the NetFlow or IPFIX datagram |

`tests/packets.py` and `netflow.pack_capture()` build such files from made-up
flows.

## Verified core

`rattle/core/src/lib.rt` is compiled under `#![total]`. Every function in it
proves its exact result for every input against `rattle/core/specs/Lib.antt`,
with zero axioms. Build it as described in the root README:

```sh
cd goosefence/rattle && bazel build //:goosefence-audit
```

## Tests

The tests use synthetic data only and run in FlightSchool. That sandbox has no
Rattle toolchain, so a test-only Python copy of the decision table stands in for
the core. No test contacts a host: the test connections use mocked sockets and a
fake clock. To compare the compiled binary with the copy on all 32,768 flow rows
and on all rows of the other modes, and to run the other tests with it:

```sh
export GOOSEFENCE_RATTLE_BIN=/path/to/goosefence-audit
for t in goosefence/tests/test_goosefence_*.py; do python3 "$t" || break; done
```
