# GooseLane - Allowed LAN Device-to-Device Traffic Visibility

GooseLane gives HonkSec visibility into **allowed** device-to-device LAN traffic.
Controller traffic-flow feeds often record only *blocked* flows, so allowed
east-west traffic is otherwise invisible.

## How it works

1. **Collection (read-only).** On a schedule, the sensor host runs one SSH
   command on the monitored server that prints `/proc/net/nf_conntrack` and the
   IPv4 neighbour table. Only connection **metadata** is kept: original-direction
   source IP, destination IP, protocol, destination port, TCP state and whether
   the connection was answered. No payloads are read, and connection accounting
   (`nf_conntrack_acct`) is not required or changed, so byte counts are not used.
2. **Storage (bounded).** Directed pairs are stored in the sensor's own SQLite
   database, keyed by device MAC when known and by IP otherwise. Rows older than
   the retention window (default 30 days) are pruned and the pair table is capped
   (default 20,000 rows).
3. **BirdBrain feed.** BirdBrain reads the GooseLane database read-only and
   merges the peers into its existing per-device peer baselines (MAC-keyed with
   IP fallback). Only peers are merged; event volume, schedules and learned days
   are not affected, and GooseLane never writes BirdBrain tables.
4. **Alerts (alert-only).** Each pair is classified by the formally verified
   `#![total]` Rattle core `lanpair-audit` (`rattle/`):
   - While a device is still learning, ordinary new pairs are recorded only.
   - Restricted devices (IoT / guest / work segments, camera-like devices,
     unknown devices) that reach an admin port, for example a camera trying SSH
     on the server, raise a HIGH alert even during learning.
   - Established admin sessions already reported by GooseEye are recorded but
     not alerted again.
   - Alerts pass through the shared repeat grouping (`honksec-dedup`).
   Nothing is ever blocked.

## Visibility limits

The monitored server's connection table only contains connections that the
server itself sends or receives (plus anything it routes or NATs). Traffic
between two other devices that never touches the server, such as same-VLAN
traffic switched at layer 2 or inter-VLAN traffic routed by the gateway, is not
visible from this source.

## Optional NetFlow test collector

`sensor/gooselane-netflow.py` is a small, bounded NetFlow v5/v9/IPFIX receiver
(metadata only, automatic stop after a time limit, capped pair table). It is not
scheduled. Before enabling flow export on a gateway, check the vendor
documentation for whether the change re-provisions the gateway and could
interrupt traffic.

## Configuration

All settings are environment variables, see `config.example.env`.

## Tests

The private test suite exercises parsing, the classifier truth table (including
all 64 flag combinations against the compiled Rattle binary), restricted-device
detection, the BirdBrain feed and storage bounds inside the FlightSchool
sandbox.

## Reply folding (1.1.0)

GooseLane folds replies into the original connection's direction and service port before storage and classification:

- Service ports are learned from conntrack evidence (TCP original tuples, answered UDP), the monitored server's own listening sockets (read-only `netstat -tuln` in the same SSH session), and high ports contacted by at least two distinct clients. `GOOSELANE_SERVER_LAN_IP` maps wildcard listener binds to the server's LAN address.
- A reply folded into an ambiguous high service becomes the labelled port `PORT_REPLY_MULTI` (-1). A record whose direction cannot be established becomes one `PORT_UNKNOWN_DIRECTION` (-2) row per unordered device pair and protocol.
- Direction-unknown rows are judged in both directions and the less severe verdict wins, so folding never hides an unusual pair and never alerts on replies of a known relationship.
- Real high service ports are never folded away.

One-off cleanup of rows stored before the upgrade: `gooselane.py --cleanup-replies [--apply] [--db PATH]`. It is a dry run unless `--apply` is given, merges folded rows (earliest first_seen, latest last_seen, summed counters), refuses to apply if any device pair would be lost, and holds the GooseLane lock. Tests: `tests/test_gooselane_reply_fold.py`.
