# Docker and Unraid quickstart

This sets up the core of HonkSec in separate, unprivileged containers:

| Container | Job | Can reach |
| --- | --- | --- |
| `collector` | Reads UniFi every 5 minutes, scores the events, and writes the archive | Your UniFi controller |
| `dashboard` | GooseWatch dashboard and plugin bus on port 8095 | The archive |
| `status` | Writes [`status.json`](../honksec-status/README.md) every minute for homelab dashboards | Nothing: it has no network and reads the archive read-only |
| `status-web` (optional) | Serves `status.json` on port 8096 | The status folder only |

The other sensors are separate tools that post to the dashboard. Add them one at a time once this works. See [Adding sensors](#adding-sensors).

## Prerequisites

- **Docker with Compose v2** (`docker compose version`). On Unraid, install a Compose plugin from Community Applications.
- **A UniFi Network controller** and an API key from a view-only admin.
- **The `honeypot-audit` scorer, built from this repository.** The collector cannot score or save events without it, and the dashboard uses it to explain events. Building it needs Bazel and a [Rattle](https://github.com/anthropics/rattle) checkout next to this one. Unraid has no build tools, so build it on another Linux machine with the same CPU type:

  ```bash
  mkdir honksec-build && cd honksec-build
  git clone https://github.com/anthropics/rattle
  git clone https://github.com/blairbbell/HonkSec
  cd HonkSec/goosewatch/rattle
  bazel build //:honeypot_audit      # the result is bazel-bin/honeypot_audit
  ```

- **A folder on a local disk** for the archive, not a network share. SQLite's file locking is not reliable over a network. On Unraid, keep the `appdata` share on a pool.

## Setup

Run these as root (the Unraid terminal already is). They use `/opt/honksec` for your data and `/opt/HonkSec` for the code.

On Unraid, `/opt` is lost at reboot, so use `/mnt/user/appdata/honksec` and `/mnt/user/appdata/HonkSec-src` instead, with `OWNER=99 GROUP=100`.

1. **Get the code.** The containers mount it read-only, so there is no image to build.

   ```bash
   SRC=/opt/HonkSec DATA=/opt/honksec
   OWNER=1000 GROUP=1000     # an unprivileged user; on Unraid 99 and 100
   git clone https://github.com/blairbbell/HonkSec "$SRC"
   ```

   No `git` on your Unraid server? Download the repository as a ZIP from GitHub and unpack it there.

2. **Create the folders**, readable only by that user, and copy the two sample files:

   ```bash
   install -d -o "$OWNER" -g "$GROUP" -m 0750 "$DATA" "$DATA/data" "$DATA/secrets" "$DATA/bin"
   install -d -o "$OWNER" -g "$GROUP" -m 0755 "$DATA/status"
   cp "$SRC/quickstart/docker-compose.example.yml" "$DATA/docker-compose.yml"
   cp "$SRC/quickstart/config.example.env" "$DATA/.env"
   ```

3. **Add the scorer and the UniFi key.** Pasting the key into an editor keeps it out of your shell history.

   ```bash
   install -o "$OWNER" -g "$GROUP" -m 0555 /path/to/honeypot_audit "$DATA/bin/honeypot-audit"
   install -o "$OWNER" -g "$GROUP" -m 0400 /dev/null "$DATA/secrets/unifi-key"
   nano "$DATA/secrets/unifi-key"
   ```

4. **Edit `.env`.** Set `HONKSEC_SRC`, `HONKSEC_UID`, `HONKSEC_GID`, and `UNIFI_URL`. Set `UNIFI_CERT_SHA256` too, because most controllers use a self-signed certificate, and without the fingerprint another device on your network could pose as the controller and collect the key:

   ```bash
   openssl s_client -connect 192.0.2.1:443 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
   ```

5. **Start it and check it:**

   ```bash
   cd "$DATA"
   docker compose up -d
   docker compose logs collector      # look for "Sync complete"
   docker compose ps                  # collector and dashboard should be "healthy"
   cat status/status.json             # "health" should not be "unknown"
   ```

   The first run fetches up to 35 days of history, so it can take a while. Then open `http://127.0.0.1:8095` on that machine.

## Opening the dashboard from other devices

Ports listen on `127.0.0.1` at first, because the dashboard has no login. For a server without a screen, such as Unraid, set `HONKSEC_BIND_IP` in `.env` to the server's LAN address and run `docker compose up -d`. Everyone on that network can then read the dashboard, so do this only on a network you trust. Never forward the port or put it on the internet.

Reading is open to anyone who can reach the port, but these need an allowed address:

- `INGEST_ALLOWED_IPS`: who may post sensor events (exact addresses only)
- `GOOSEWATCH_ADMIN_ALLOWED_IPS`: who may change suppression rules (addresses or CIDRs)

Connections from the Docker host itself do not arrive as `127.0.0.1`. They arrive from the Docker network's gateway address, and on some Docker setups LAN clients do too. To find it:

```bash
docker network inspect honksec_default -f '{{(index .IPAM.Config 0).Gateway}}'
```

If you allow that address, you allow every program on the host, and every LAN client on a setup that hides client addresses. It can change when the network is recreated.

## Showing the status on Homepage

```bash
docker compose --profile status-web up -d
```

Connect your Homepage container to the `honksec_default` network and use `http://status-web:8096/status.json`. The [status README](../honksec-status/README.md#homepage-example) has a widget to copy. Port 8096 follows `HONKSEC_BIND_IP` too.

## Least privilege

The sample Compose file already does the following. Keep it that way when you change it:

- Containers run as an ordinary user, with read-only root file systems, no Linux capabilities, and `no-new-privileges`.
- No container gets the Docker socket. Mounting it, even read-only, gives a container control of the host. For the same reason, do not set `CROWDSEC_CMD` or `SCANNER_RUNNING_CMD` to a `docker` command here. The CrowdSec counts stay at `0` without it.
- Only the collector sees the UniFi key, and the key is never in `.env`. Use a view-only admin's key.
- The archive holds your device names and addresses. On Unraid, do not export the `appdata` share, or set it to Private.

## Adding sensors

Each sensor's folder has a README, and some have a `config.example.env`. Most also need their own Rattle scorer, and some connect to another machine over SSH, so read that README first. In every case:

1. Point the sensor's ingest URL at `http://<dashboard address>:8095/api/ingest`.
2. Add the address it connects from to `INGEST_ALLOWED_IPS` and run `docker compose up -d`.
3. Check that it appears under Commander Module Feeds, and under `sensors.tools` in `status.json`.

## Updating and backing up

```bash
cd /opt/HonkSec && git pull                                 # your HONKSEC_SRC folder
cd /opt/honksec && docker compose restart                   # your data folder
```

Before updating, stop the containers (`docker compose stop`) and copy the `data` folder. Copying the archive while it is in use can give you a damaged copy. If the scorer changed, build it again. Your copies of the Compose file and `.env` are not updated, so compare them with the samples now and then.

## Troubleshooting

Start with `docker compose ps -a` and `docker compose logs --tail 50 collector dashboard status`.

| What you see | Cause and fix |
| --- | --- |
| `set UNIFI_URL in .env` (or another name) | That setting is missing or empty in `.env`, or `.env` is not next to `docker-compose.yml` |
| `bind source path does not exist` | A folder or file from steps 2 and 3 is missing, or `HONKSEC_SRC` is wrong |
| `unable to open database file` or `Permission denied` | The folders belong to a different user than `HONKSEC_UID` and `HONKSEC_GID`. Fix it with `chown -R` on `data`, `status`, `secrets`, and `bin` |
| `HTTP Error 401` or `403` in the collector log | The UniFi key is wrong, or its admin cannot read that site |
| `fingerprint does not match UNIFI_CERT_SHA256` | The controller has a new certificate, or something is posing as it. Check the fingerprint on the controller before changing the setting |
| `No such file or directory` or `GLIBC_... not found` for `honeypot-audit` | The scorer was built for another CPU type or on a newer Linux than the container (Debian 13). Build it on a matching or older one |
| The dashboard never starts | It waits for the collector to create the archive. Fix the collector first |
| The dashboard works on the server but not from other devices | `HONKSEC_BIND_IP` is still `127.0.0.1` |
| "Python fallback in use" above the events | The dashboard cannot use the scorer. If your `docker-compose.yml` is older than the sample, add the `honeypot-audit` volume to `dashboard` as in the sample. If the scorer is older than the code, build it again. Then run `docker compose up -d --force-recreate dashboard` |
| `ingest forbidden from <address>` | Add that exact address to `INGEST_ALLOWED_IPS` |
| `admin write not allowed` | The dashboard log shows the address and the reason. Add the address to `GOOSEWATCH_ADMIN_ALLOWED_IPS` |
| "The rule change was saved, but re-scoring failed" | Expected in this setup. Re-scoring uses SSH to a separate scorer host. The rule still hides matching events |
| `database is locked` | The archive is on a network share, or another program holds it open. Move it to a local disk or pool |
| `health` is `unknown` | `archive_unavailable`: check the `status` log. `no_sensors`: the collector has not finished a run yet |
| `health` is `warning` with `stale_sensors` | A sensor stopped reporting. If you removed it on purpose, add its tool id to `HONKSEC_STATUS_IGNORE_TOOLS` |

To start over, run `docker compose down` and delete the `data` folder. That erases all collected history.
