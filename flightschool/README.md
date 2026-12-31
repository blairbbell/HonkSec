<div align="center">
  <img src="icon/flightschool.png" alt="FlightSchool pilot-goose icon" width="160">
</div>

# FlightSchool 🪿✈️

**FlightSchool** is a disposable Docker test sandbox for [HonkSec](../README.md). It builds a small
`python:3.12-slim` image, runs each test inside an ephemeral container (`docker run --rm
--network none`), and disappears the moment the test finishes, so it uses **zero RAM when idle**
and never leaves a container behind.

## Quickstart

Requires Docker. From the repository root:

```bash
flightschool/flightschool.sh build     # build flightschool:latest (first run only)
flightschool/flightschool.sh test      # run the HonkSec suite in an ephemeral container
flightschool/flightschool.sh status    # slots, queue, image size, leftover containers (expect 0)
flightschool/flightschool.sh clean     # remove leftover containers of finished runs
```

To test a different checkout, set `HONKSEC_DIR=/path/to/HonkSec`.

## Several tests at once

Up to three tests run at the same time, each in its own slot. Just start them. A test that cannot start
yet waits in line and says why; it never fails because others are running.

- **Slot 1** needs nothing but a free slot, as if there were no others.
- **Slots 2 and 3** also need room on the host: a 1-minute load below half the CPU threads, 6 GB of
  memory left after the new run's own limit, 30 GB of free disk space, and a disk that is less than 85%
  full. A reading that cannot be taken holds the slot back.
- **The line is first come, first served.** Nobody is overtaken, not even by a test that would fit. The
  first in line looks again every 5 seconds and takes whichever slot works first.
- After a run starts, the next extra one waits 20 seconds, because the load average and the free memory
  do not show a new run right away.

```text
$ flightschool/flightschool.sh status
slots: 1 of 3 in use
  slot 1: 20260102-101500-3f9a1c2-77b0e4, running for 41 s
queue: 1 waiting
  1. 20260102-101512-a942a15-955505, queued for 29 s, waiting: free disk 27 GB < 30 GB
```

`status --json` prints the slots and the queue for a dashboard.

To change a limit, copy [`config.example.env`](config.example.env) to `config.env`. It explains every
setting. `FLIGHTSCHOOL_MAX_SLOTS=1` runs one test at a time. The disk limits watch the folder that
holds the temporary copy of the checkout. If `/tmp` lives in memory and is small, set
`FLIGHTSCHOOL_SCRATCH_DIR` to a folder on disk, or extra slots will never open.

[Hooks](hooks/README.md) can hold slots 2 and 3 back while a media server transcodes, a backup runs or
the host is on battery power. All of them are off until you name them.

Slots need Linux with `flock` (util-linux). Without it, tests run without slots or a line.

### Scripts that use a single lock

If you have scripts that make sure only one test runs with `flock FILE ...`, set
`FLIGHTSCHOOL_LOCK_FILE` to that file. The lock means **exclusive, wait for all slots**:

- Whoever holds it is alone. Every test holds it shared, so such a script waits for all of them, and
  no new test starts while it waits or works.
- `flock FILE flightschool/flightschool.sh test` works too. That test runs at once and alone.
- A script that only tries (`flock -n`) in a loop is not in line, so it can miss its turn while tests
  keep coming. Use `flock` without `-n`, or with `-w SECONDS`.
- If `flightschool.sh` itself runs inside a container, it cannot see who waits for the lock. Older
  scripts are then still alone once they have it, but tests that keep coming can make them wait longer.

### Other tools on the same host

Each run has a record and a container ID marker in the records folder (`<run>.json` and `<run>.cid`,
the latter written by Docker's `--cidfile`). Set `HONKSEC_FLIGHTSCHOOL_RECORDS_DIR` to the same folder for
the sensors below. The folder must be writable only by the user who runs the tests.

| Tool | With concurrent tests |
| --- | --- |
| CobraChicken, PelicanBrief | Label events of a registered container as test noise. Only the container ID counts. A container with the same name, labels or paths still alerts |
| GooseSentinel | Leaves registered containers out of the alerts and the baseline, unless one has host-level access (privileged, host PID or network, Docker socket). FlightSchool never asks for that |
| GooseSupply | Leaves registered containers out of the audit and the baseline |
| GooseChain | Skips events marked as known noise, so test events form no kill chain |
| BirdBrain | Nothing to set. It profiles network behavior, not load or processes, and tests have no network |
| FlockWatch | Reports a load of 3.0 or more on the host **it runs on**, whatever the cause. That limit is part of its verified core. If tests share that host, set `FLIGHTSCHOOL_MAX_LOAD` or `FLIGHTSCHOOL_MAX_SLOTS` lower |
| Uptime checks, container counters | Ignore containers with the label `honksec.flightschool.run`. Use that for display only: anybody can set a label |

## Unraid icon

Every test container gets the `net.unraid.docker.icon` label pointing to the FlightSchool logo
in this repository, so Unraid's Docker tab shows it. This also works with an image built before
the icon was added to the Dockerfile. The Unraid host downloads the image; the test container
still has no network.

```bash
# Use a different icon:
FLIGHTSCHOOL_ICON=https://example.com/flightschool.png flightschool/flightschool.sh test
# Inherit the image's own icon label:
FLIGHTSCHOOL_ICON= flightschool/flightschool.sh test
```

On Unraid, the runner removes cached icons left behind by finished FlightSchool test containers.
It keeps the icons of existing containers and of a display container named `flightschool`.

## Isolation guarantees

- **Ephemeral:** every test container is started with `--rm`, so it is deleted when the test ends.
- **No network:** `--network none` means the container cannot reach the internet or your LAN.
- **Read-only inputs:** the HonkSec checkout and this folder are mounted read-only; all scratch
  files (database, logs, copied sources) live in the container's writable layer and vanish with it.
- **Bounded resources:** `--memory=1024m --cpus=2 --cpu-shares=256 --pids-limit=256
  --security-opt no-new-privileges --user 10001:10001`.
- **Separate runs:** container name, labels, temporary folder, record and log all carry the run ID and slot.
- **Scoped cleanup:** a run only removes containers with its own run label. `clean` only removes
  containers of finished runs that are on record here, never one of a run that is still going.

## What the suite tests

`run_honksec_tests.py` seeds a fresh SQLite database from the bundled GooseWatch schema
(`schema.sql`, structure only) with **synthetic** data that uses only RFC 5737 documentation
addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), writes a synthetic Greenbone
snapshot, and then checks:

| Area | Checks |
| --- | --- |
| Static | `py_compile` on every `*.py` in the checkout; `node --check` on the inline dashboard JavaScript of `goosewatch/web/goosewatch-web.py` |
| Boot | GooseWatch starts and serves the dashboard on loopback (`GET /` returns HTML) |
| APIs | `/api/feeds`, `/api/summary`, `/api/events` (including FTS5 search), `/api/briefs`, `/api/intel/dossiers` |
| BirdBrain | profiles + summary endpoints, and the drift **Approve as Nominal** / **Dismiss** round-trip, verifying that approval promotes the value into the frozen baseline while dismissal leaves it unchanged (anti-poisoning) |
| Greenbone | `/api/greenbone/snapshot` serves the synthetic weekly snapshot |
| Plugin tests | Every `<plugin>/tests/test_*.py` file, one check per file. New files are picked up automatically |

Three plugin test files need a compiled Rattle scorer, which the image does not include. They are
reported as `[SKIP]`. To run them, use the suite outside the container with the scorer paths set:

```bash
BB_RATTLE_BIN=/path/to/birdbrain-audit GOOSECHAIN_LOCAL_RATTLE_BIN=/path/to/goosechain-audit \
  python3 flightschool/run_honksec_tests.py
```

The suite prints one `[PASS]`/`[FAIL]` line per check and a final `N/N checks passed` summary;
the exit status is `0` only when every check passes.

## Files

| File | Purpose |
| --- | --- |
| `Dockerfile` | Builds `flightschool:latest` (Python 3.12, sqlite3, curl, jq, nodejs) |
| `flightschool.sh` | Runner: `build`, `test`, `status`, `clean` |
| `slots.sh` | Slots, line, admission check and run records (used by `flightschool.sh`) |
| `config.example.env` | Every setting for slots and admission, with its default |
| `hooks/` | Example hooks that hold extra slots back |
| `rattle/` | The admission rule, formally verified. A test keeps the shell version identical |
| `run_honksec_tests.py` | Synthetic fixture seeder + HonkSec test suite (runs inside the container) |
| `schema.sql` | GooseWatch SQLite schema (structure only, no data) used to seed fixtures |
| `icon/flightschool.png` | FlightSchool pilot-goose icon |

## License

MIT. See [LICENSE](../LICENSE).
