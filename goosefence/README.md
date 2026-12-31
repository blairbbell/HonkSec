# GooseFence - Do the Walls Between VLANs Hold?

You write each rule between your VLANs once, for example "the guest VLAN cannot
reach 192.0.2.10 on TCP port 22". GooseFence watches the flow records that your
gateway exports and reports traffic that breaks a rule. It is **passive** and
**alert-only**: it sends no network traffic and never blocks anything.

This is phase 1 of the proposal in issue #30. Scheduled test connections are a
possible later phase and are not part of this tool today.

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
| 3 | The verified core could not be used, so nothing was checked. |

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
the core. To compare all 32,768 flag combinations with the compiled binary, and
to run the sensor tests with it:

```sh
export GOOSEFENCE_RATTLE_BIN=/path/to/goosefence-audit
for t in goosefence/tests/test_goosefence_*.py; do python3 "$t" || break; done
```
