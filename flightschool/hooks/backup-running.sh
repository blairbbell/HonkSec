#!/bin/bash
# backup-running.sh - example FlightSchool hook: busy while a backup program is running.
#   BACKUP_NAMES   Extended regular expression of exact process names.
# Exit status: 0 not busy, 1 busy, 2 cannot tell.
command -v pgrep >/dev/null || exit 2
name="$(pgrep -l -x "${BACKUP_NAMES:-restic|borg|rsync|rclone|duplicity|duplicati|kopia}" | awk 'NR == 1 { print $2 }')"
[ -n "$name" ] || exit 0
echo "backup running (${name})"
exit 1
