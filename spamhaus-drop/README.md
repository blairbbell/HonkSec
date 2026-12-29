# Spamhaus DROP sync for CrowdSec

`spamhaus-drop-sync.sh` keeps the Spamhaus DROP IPv4 ranges imported into CrowdSec as expiring range bans. A CrowdSec bouncer that reads those decisions can then refuse requests from those netblocks.

The script is disabled by default. `--apply` does nothing unless the enable file exists.

## Behaviour

- Each range becomes a CrowdSec decision with scope `range`, type `ban`, scenario `honksec/spamhaus-drop` and origin `cscli-import`. The default duration is 72 hours. A successful run renews that duration, so if the job stops the bans expire on their own.
- Only decisions with that scenario are ever deleted.
- A download is accepted only when it has the Spamhaus DROP header, ends with `; EOF`, contains only IPv4 CIDRs, has at least the minimum number of ranges, and did not shrink too far compared with the last good list.
- If the download fails or is invalid, the script uses a fallback file when one is configured and valid, otherwise the saved last good list. A failed refresh renews the last good decisions and deletes nothing.
- A range is skipped when it overlaps a protected network: loopback, private ranges, CGNAT/Tailscale `100.64.0.0/10`, link-local, multicast, reserved, the optional home public address in `DROP_HOME_WAN`, every address in the CrowdSec allowlist named by `DROP_ALLOWLIST` (default `trusted_clients`), and any extra addresses in `DROP_EXTRA_WHITELIST`.
- If that allowlist cannot be read, the run stops without changing decisions.

## Modes

- `--dry-run` (default): plan and print changes. Does not change decisions.
- `--check`: show the DROP decisions CrowdSec holds now.
- `--apply`: make the planned changes, only if the enable file exists (default `/etc/honksec/spamhaus-drop.enabled`).
- `--remove --yes`: delete every `honksec/spamhaus-drop` decision.

Pause by creating the pause file (default `/etc/honksec/spamhaus-drop.pause`).

The script talks to CrowdSec with `docker exec crowdsec cscli`. Override that command with `DROP_CSCLI` for tests. It needs bash, awk and jq.

Any bouncer that streams all CrowdSec decisions will also receive these range bans. Limit a bouncer to selected origins or scenarios in that bouncer's own settings if the bans should apply in only one place.
