#!/bin/bash
# ups-nut.sh - example FlightSchool UPS hook for Network UPS Tools (NUT).
#   UPS_NAME   What to ask upsc about, such as ups or ups@localhost (default: ups).
# Exit status: 0 on mains power, 1 on battery (status contains OB), 2 cannot tell.
status="$(upsc "${UPS_NAME:-ups}" ups.status 2>/dev/null)" || exit 2
[ -n "$status" ] || exit 2
case " $status " in
  *" OB "*) echo "on battery (${status})"; exit 1 ;;
esac
exit 0
