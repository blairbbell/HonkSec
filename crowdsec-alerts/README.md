# CrowdSec alerts as context

`honksec_crowdsec_alerts.py` reads CrowdSec alerts that a shared collector publishes and stores them as context. It asks HonkSec to raise a MEDIUM event only when an alert lines up with something inside the network.

## What counts as internal evidence

- The CrowdSec source address is itself a LAN, VLAN, Tailscale (`100.64.0.0/10`) or other private address.
- The source address is a known LAN client.
- A LAN device exchanged packets with that address. Unanswered inbound scans do not count.
- A HonkSec event names that address together with an internal address, and the event is not a blocked internet probe at the network edge.

The first run records the existing alerts as a baseline and raises nothing. The module never blocks anything and never changes CrowdSec.

## Decision

The raise or quiet decision is made by the Rattle binary `crowdsec-alert-audit`, whose source is in `rattle/`. If Rattle is unavailable or returns a bad verdict, nothing is raised and the alert stays pending for the next cycle.

Set `HONKSEC_CROWDSEC_RATTLE_LOCAL=1` to run the binary locally. Otherwise the module runs it over SSH on `HONKSEC_CROWDSEC_HOST` (default `root@crowdsec-host`).

## Inputs

The collector section is a JSON list of reduced alerts: id, created time, scenario, source address, scope, event count, simulated flag, kind and decision. Raw log lines, request paths and user agents are not required.

Environment overrides:

- `HONKSEC_EVENTS_DB` (default `/var/lib/honksec/events.db`)
- `GOOSELANE_DATA_DIR` (default `/var/lib/honksec/gooselane`)
- `GOOSEWATCH_INGEST_URL` (default `http://127.0.0.1:8095/api/ingest`)
- `HONKSEC_CROWDSEC_RATTLE_BIN` (default `/usr/local/bin/crowdsec-alert-audit`)

State and context files are written under the collector snapshot directory, mode 0600.
