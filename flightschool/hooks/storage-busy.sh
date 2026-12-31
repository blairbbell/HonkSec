#!/bin/bash
# storage-busy.sh - example FlightSchool hook: busy during a storage mover, parity check or RAID resync.
#   MOVER_NAMES   Extended regular expression of exact mover process names (default: mover).
#   MDSTAT_FILE   Status file of the Linux RAID driver (default: /proc/mdstat).
# Understands the usual Linux format ("check = 12.3%") and Unraid's ("mdResyncPos=123").
# Exit status: 0 not busy, 1 busy, 2 cannot tell.
command -v pgrep >/dev/null || exit 2
if pgrep -x "${MOVER_NAMES:-mover}" >/dev/null; then
  echo "the storage mover is running"
  exit 1
fi
mdstat="${MDSTAT_FILE:-/proc/mdstat}"
if [ -r "$mdstat" ] && grep -Eq '(check|resync|recovery|reshape) *= *[0-9]|^mdResyncPos=[1-9]' "$mdstat"; then
  echo "a parity check or resync is running"
  exit 1
fi
exit 0
