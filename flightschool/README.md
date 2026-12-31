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
flightschool/flightschool.sh status    # image size + leftover test containers (expect 0)
flightschool/flightschool.sh clean     # remove leftover flightschool-test-* containers
```

To test a different checkout, set `HONKSEC_DIR=/path/to/HonkSec`.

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
- **Bounded resources:** `--memory=1g --cpus=2 --pids-limit=256 --security-opt no-new-privileges`.
- **Scoped cleanup:** `clean` only removes containers named `flightschool-test-*`.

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
| `run_honksec_tests.py` | Synthetic fixture seeder + HonkSec test suite (runs inside the container) |
| `schema.sql` | GooseWatch SQLite schema (structure only, no data) used to seed fixtures |
| `icon/flightschool.png` | FlightSchool pilot-goose icon |

## License

MIT. See [LICENSE](../LICENSE).
