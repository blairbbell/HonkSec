# GooseSupply (HonkSec Plugin #4)

**GooseSupply** is a 100% passive, read-only, state-baselined container supply-chain and image integrity auditor backed by a formally verified `#![total]` **Rattle** core (`goosesupply-audit`). It detects silent upstream image tampering—such as trojanized container updates changing `ENTRYPOINT`/`CMD`, adding exposed ports, introducing new environment keys, swapping registries, or escalating to `root`—and pushes structured verdicts directly into **GooseWatch Commander** (`POST /api/ingest`).

## Architecture

- **`rattle/` (`goosesupply-audit` v1.0.0):** Formally verified `#![total]` Rattle core (`//core:goosesupply_audit_core`) + AnTT mathematical specs (`core/specs/Lib.antt`) and zero-axiom proofs (`core/proofs/Lib.antt`), wrapped in a panic-free `-O3` CLI (`//:goosesupply_audit`).
- **`sensor/goosesupply.py`:** Zero-dependency Python sensor that inspects Docker containers (running + stopped) locally or over SSH using plain POSIX bash + `docker inspect` (no Python needed on the container host), never reads or logs environment variable **values** (ONLY sorted key names and their SHA256 digest), classifies drift via `goosesupply-audit --classify`, and posts events + heartbeats to GooseWatch Commander. The baseline moves on only after GooseWatch accepts the events, so drift found while GooseWatch is down is reported on a later run. `--dry-run` never changes the baseline.

## Verified Invariants (`core/src/lib.rt`)

All public functions are proved total (`#![total]`, zero axioms):

| Bit | Mask | Flag | Meaning |
| --- | --- | --- | --- |
| 0 | 1 | `digest-changed` | Pinned SHA256 image digest / Image ID changed since baseline |
| 1 | 2 | `entrypoint-cmd-drift` | `ENTRYPOINT` or `CMD` changed between baseline and current image |
| 2 | 4 | `exposed-ports-drift` | New or altered `ExposedPorts` or published `PortBindings` |
| 3 | 8 | `env-keys-drift` | New or altered environment variable **key** names (values never inspected) |
| 4 | 16 | `registry-origin-drift` | Registry/repository origin changed or uses an untrusted registry |
| 5 | 32 | `unpinned-latest-tag` | Container references mutable `:latest` or untagged image without `@sha256:` |
| 6 | 64 | `root-user-drift` | Container switched to `root` / UID 0 from a non-root baseline |
| 7 | 128 | `known-update-window` | Scheduled maintenance/updater window noise flag |

Non-bypassable invariants:
- `(digest_changed && entrypoint_cmd_drift)` OR `(registry_origin_drift && entrypoint_cmd_drift)` OR `(digest_changed && root_user_drift)` **always** returns `RISK_CRITICAL (4)` even when `known_update_window` is set.
- `(entrypoint_cmd_drift || registry_origin_drift || root_user_drift)` outside `known_update_window` **always** returns `>= RISK_HIGH (3)`.
- `is_actionable(risk)` is proved equivalent to `risk >= 3`.

## Quick Start

```bash
# 1. Build the formally verified Rattle binary (requires sibling ../rattle/rattle)
cd goosesupply/rattle
bazel build //:goosesupply_audit

# 2. Smoke test the classifier
printf 'sample\t1\t1\t0\t0\t0\t0\t0\t1\t2\t1\n' | ./bazel-bin/goosesupply_audit --classify --summary

# 3. Run the passive sensor (local Docker host or remote via --docker-ssh user@192.0.2.33)
python3 ../sensor/goosesupply.py \
  --ingest-url http://127.0.0.1:8095/api/ingest \
  --rattle-bin ./bazel-bin/goosesupply_audit
```

## FlightSchool test containers

With `HONKSEC_FLIGHTSCHOOL_RECORDS_DIR` set, containers of registered [FlightSchool](../flightschool/README.md#other-tools-on-the-same-host) runs are left out of the audit and the baseline. They are recognized by container ID only.

## Phase 1: Single Owner for New Containers

GooseSupply is the single owner of plain new-container reporting (image, digest, and registry checks). GooseSentinel reports a new container only when it carries privilege flags.
