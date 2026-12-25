#!/bin/bash
# ==================================================================================================
# flightschool.sh - FlightSchool ephemeral HonkSec test sandbox runner
# --------------------------------------------------------------------------------------------------
# What / why:
#   FlightSchool is a disposable Docker test sandbox for HonkSec. It is an image only: it never runs
#   as a service, uses zero RAM when idle, and every test runs in a "docker run --rm" container
#   with --network none that deletes itself the moment the test ends. The HonkSec checkout is
#   mounted read-only and tests use synthetic fixtures only.
#
# Subcommands:
#   build    (Re)build flightschool:latest from the Dockerfile in this folder.
#   test     Run the HonkSec suite (run_honksec_tests.py) in an ephemeral container.
#   status   Show image presence/size and leftover ephemeral FlightSchool containers (expect 0).
#   clean    Remove leftover ephemeral flightschool-test containers (never needed with --rm).
#
# Configuration (environment variables):
#   HONKSEC_DIR          HonkSec checkout to test (default: the parent of this flightschool/ folder).
#   FLIGHTSCHOOL_IMAGE   Image tag to build/run (default: flightschool:latest).
#
# Exit status: 0 on success / all tests passed, non-zero otherwise.
# Safety:
#   Never starts, stops, or removes any container it did not create. Test containers are named
#   flightschool-test-<pid>; cleanup only ever matches that "flightschool-test-" prefix.
# ==================================================================================================
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HONKSEC_DIR="${HONKSEC_DIR:-$(dirname "$HERE")}"
IMAGE="${FLIGHTSCHOOL_IMAGE:-flightschool:latest}"
# Resource limits keep a test from starving the host; no-new-privileges blocks privilege escalation.
RUN_LIMITS=(--rm --network none --memory=1g --cpus=2 --pids-limit=256 --security-opt no-new-privileges)

log() { printf '%s flightschool: %s\n' "$(date '+%Y-%m-%d %H:%M:%S %Z')" "$*"; }

# Ephemeral test containers only (prefix "flightschool-test-"), never any other container.
list_test_containers() { docker ps -a --format '{{.Names}}' | grep '^flightschool-test-' || true; }
leftover_count() { list_test_containers | wc -l | tr -d ' '; }

# Belt and braces: --rm removes the container on exit, but make sure no test container remains.
cleanup_containers() {
  local c
  for c in $(list_test_containers); do
    docker rm -f "$c" >/dev/null 2>&1 || true
  done
}

cmd_build() {
  log "building ${IMAGE} from ${HERE}/Dockerfile"
  if docker build -t "$IMAGE" "$HERE"; then
    docker image inspect "$IMAGE" --format 'built {{.RepoTags}} size={{.Size}} bytes'
    return 0
  fi
  log "build FAILED"
  return 1
}

cmd_status() {
  local rc=0
  if docker image inspect "$IMAGE" >/dev/null 2>&1; then
    local bytes
    bytes=$(docker image inspect "$IMAGE" --format '{{.Size}}')
    printf 'image: %s present, %.1f MB (%s bytes)\n' "$IMAGE" "$(awk -v b="$bytes" 'BEGIN {print b/1000000}')" "$bytes"
  else
    echo "image: ${IMAGE} missing (run: flightschool/flightschool.sh build)"
    rc=1
  fi
  local left
  left=$(leftover_count)
  echo "leftover ephemeral flightschool-test containers: ${left}"
  [ "$left" -eq 0 ] || { list_test_containers; rc=1; }
  echo "HonkSec checkout: ${HONKSEC_DIR}"
  return $rc
}

cmd_test() {
  if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    log "${IMAGE} missing; building it first"
    cmd_build || return 1
  fi
  if [ ! -f "${HONKSEC_DIR}/goosewatch/web/goosewatch-web.py" ]; then
    log "${HONKSEC_DIR} does not look like a HonkSec checkout (set HONKSEC_DIR)"
    return 2
  fi
  TEST_CONTAINER="flightschool-test-$$"  # global so the EXIT trap can still see it when the script ends
  # Non-root tests: the image runs as flightschool (UID/GID 10001).
  # Copy the read-only inputs into a private temp dir so the test can read them even when the
  # checkout is private to another user; the copies are deleted on exit.
  RO_DIR="$(mktemp -d "${TMPDIR:-/tmp}/flightschool-inputs.XXXXXX")"
  trap 'docker rm -f "$TEST_CONTAINER" >/dev/null 2>&1 || true; rm -rf "$RO_DIR"' EXIT
  mkdir -p "${RO_DIR}/honksec" "${RO_DIR}/flightschool"
  cp -a "${HONKSEC_DIR}/." "${RO_DIR}/honksec/"
  cp -a "${HERE}/." "${RO_DIR}/flightschool/"
  if [ "$(id -u)" -eq 0 ]; then
    chown -R 10001:10001 "$RO_DIR"
  fi
  chmod -R a+rX "$RO_DIR"
  log "starting ephemeral ${TEST_CONTAINER} (network none, --rm, non-root user) against ${HONKSEC_DIR}"
  # The checkout and this flightschool/ folder are mounted read-only; scratch lives in the
  # container's writable layer and disappears with it.
  docker run "${RUN_LIMITS[@]}" --name "$TEST_CONTAINER" \
    -v "${RO_DIR}/honksec:/honksec:ro" \
    -v "${RO_DIR}/flightschool:/flightschool:ro" \
    -e HONKSEC_DIR=/honksec \
    "$IMAGE" python3 /flightschool/run_honksec_tests.py --repo /honksec
  local rc=$?
  docker rm -f "$TEST_CONTAINER" >/dev/null 2>&1 || true
  log "test exit=${rc}; leftover ephemeral flightschool-test containers: $(leftover_count)"
  return $rc
}

case "${1:-status}" in
  build)  cmd_build ;;
  test)   cmd_test ;;
  status) cmd_status ;;
  clean)  cleanup_containers; echo "leftover ephemeral flightschool-test containers: $(leftover_count)" ;;
  -h|--help|help) sed -n '2,26p' "$0" ;;
  *) echo "usage: $0 {build|test|status|clean}" >&2; exit 64 ;;
esac
