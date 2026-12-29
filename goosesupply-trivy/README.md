# GooseSupply Trivy Helper — Read-Only Image CVE Scanner and Risk Ranking

Two small tools, standard-library Python only:

- **`goosesupply_trivy.py`** scans a container image on demand with the Trivy program, or with a
  Trivy container and a read-only Docker socket mount. It also has a hook that adds CVE counts to
  GooseSupply records. It never stops, restarts or changes a container, and never pulls the Trivy image.
- **`goosesupply_prioritize.py`** reads saved Trivy reports and ranks every CVE by how urgently it needs
  fixing, using container exposure, [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
  (CVEs known to be exploited) and [EPSS](https://www.first.org/epss/) (the estimated chance that a CVE is
  exploited in the next 30 days).

## Quick start

```bash
# 1. Check that Trivy can be found (see Settings if it can't)
python3 goosesupply_trivy.py --probe

# 2. Scan each image and keep the report
python3 goosesupply_trivy.py --image nginx:1.27 --save-report ~/.local/share/goosesupply/trivy

# 3. Rank everything found so far
python3 goosesupply_prioritize.py --host-ip 192.0.2.33
```

Reports made any other way with `trivy image --format json` work too. Pin a Trivy version you have checked:
releases 0.69.4 to 0.69.6 included
[malicious builds](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23).

```text
#  CONTAINER  EXPOSURE         KEV  EPSS   SEVERITY  CVE            FIX
1  web        internet-facing  YES  61.0%  HIGH      CVE-2026-0002  libhonk 1.4.2
2  web        internet-facing  -    0.1%   MEDIUM    CVE-2026-0007  none yet
3  db         internal         YES  12.5%  MEDIUM    CVE-2026-0003  libgander 3.1
```

`--json` prints the full result, `--limit 0` prints every finding, and `--offline` uses only cached feeds.

## How findings are ranked

1. Internet-facing containers first.
2. CVEs in CISA KEV, whatever their severity.
3. Highest EPSS, compared in whole percents. A CVE without a score counts as 0%.
4. Highest severity, then CVSS.
5. Containers with a port published on the Docker host.

A container is **internet-facing** when `GOOSESUPPLY_EXPOSED_CONTAINERS` names it, or when GooseEdge's saved
state has a WAN port forward, UPnP lease, public Caddy route or Tailscale Funnel that leads to it.
**published** means that it has a port open on the Docker host, and **internal** means neither.

List a container in `GOOSESUPPLY_EXPOSED_CONTAINERS` if GooseEdge can't see its route: host or macvlan
networking, a Cloudflare Tunnel, or a proxy other than Caddy. The container inventory comes from
GooseSupply's own `state.json`. Without it, images are ranked instead of containers.

The output also names containers that have no report, scanned images that no container uses, and
containers whose image changed since the scan (marked `*`).

## Feeds, caching and offline use

Both feeds are downloaded whole, so no CVE, image or container name leaves your machine. They are cached
and downloaded again after 24 hours. A feed problem never fails a run:

| Feed status | Meaning |
| --- | --- |
| `fresh` / `cached` | Just downloaded / saved copy within the age limit |
| `stale` | Download failed or `--offline`, so an older saved copy was used |
| `unavailable` | No usable copy. Values show as `?` (`null` in JSON), meaning unknown, not safe |

A download replaces the saved copy only after it has been read in full. The exit status is 1 only when no
Trivy report is found.

## Settings

| Variable | Default | Purpose |
| --- | --- | --- |
| `GOOSESUPPLY_TRIVY_BIN` | `trivy` | Trivy program: a name on `PATH` or a full path |
| `GOOSESUPPLY_TRIVY_IMAGE` | `aquasec/trivy:latest` | Trivy image used when the program is absent. Must already be on the Docker host |
| `GOOSESUPPLY_TRIVY_DOCKER_HOST_SSH` | empty (this machine) | Remote Docker host, e.g. `user@192.0.2.33` |
| `GOOSESUPPLY_TRIVY_TIMEOUT_SEC` | `180` | Longest one scan may take |
| `GOOSESUPPLY_TRIVY_REPORT_PATHS` | `~/.local/share/goosesupply/trivy` | Report files or folders, separated by `:` |
| `GOOSESUPPLY_STATE_PATH` | `~/.local/share/goosesupply/state.json` | GooseSupply container inventory |
| `GOOSEEDGE_STATE_PATH` | `/var/lib/gooseedge/state.json` | GooseEdge port forwards and public routes |
| `GOOSESUPPLY_HOST_IP` | `127.0.0.1` | LAN address of the Docker host, to match port forwards |
| `GOOSESUPPLY_EXPOSED_CONTAINERS` | empty | Internet-facing containers or images, comma-separated, `*` allowed |
| `GOOSESUPPLY_FEED_CACHE_DIR` | `~/.local/share/goosesupply/feeds` | Saved feeds |
| `GOOSESUPPLY_FEED_MAX_AGE_HOURS` | `24` | Download a feed again after this long |
| `GOOSESUPPLY_KEV_URLS` | CISA, then CISA's GitHub mirror | KEV addresses, separated by spaces, tried in order |
| `GOOSESUPPLY_EPSS_URLS` | `epss.empiricalsecurity.com` | EPSS addresses, separated by spaces, tried in order |

## Weekly report summary for GooseWatch

If a scheduled Trivy scan already saves one JSON report per image in a folder
named by date (`<YYYY-MM-DD>`), `goosesupply_weekly_summary.py` turns the newest
folder into a quiet GooseWatch feed:

- `trivy-compact-summary.sh` reduces the newest report folder with `jq` to the
  fields the ranking needs and caches the result. It rebuilds the cache only
  when a newer report folder appears, and never runs Trivy itself.
- The findings are ranked as described above.
- GooseWatch receives one LOW summary event per new weekly report.
- An alert is raised only for a new fixable CRITICAL in a running,
  internet-facing container, or a fixable CRITICAL or HIGH listed in CISA KEV
  in a running container. The first run records a baseline and raises nothing.
  Stopped containers never raise an alert.
- `--dry-run` prints what would be posted and changes no state.

```bash
python3 goosesupply-trivy/goosesupply_weekly_summary.py --dry-run
```

Set `GOOSESUPPLY_TRIVY_REPORT_ROOT` to the folder that holds the dated report
folders, or `GOOSESUPPLY_TRIVY_SSH` and `GOOSESUPPLY_TRIVY_SUMMARY_CMD` to read the
summary from another host. `GOOSESUPPLY_TRIVY_LOW_PRIORITY` lists name fragments
to leave out of the summary's "fix first" list. The other settings are the same
as for the ranking.

A container that lists declared ports but no published mapping is treated as
using host networking, so a WAN port forward to one of those ports still marks
it internet-facing.

## Tests

```bash
python3 goosesupply-trivy/tests/test_goosesupply_prioritize.py
python3 goosesupply-trivy/tests/test_goosesupply_trivy.py
python3 goosesupply-trivy/tests/test_goosesupply_weekly_summary.py
```
