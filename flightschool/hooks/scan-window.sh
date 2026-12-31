#!/bin/bash
# scan-window.sh - example FlightSchool hook: busy inside a daily time window, for example the one of a
# scheduled vulnerability scan. The window may pass midnight.
#   WINDOW_START, WINDOW_END   Local time as HH:MM (default: 01:00 to 05:00). The end is not included.
#   WINDOW_DAYS                Days on which the window starts, 1 = Monday to 7 = Sunday (default: 1234567).
#   WINDOW_NOW                 "DAY HH:MM" to use instead of the clock, for tests.
# Exit status: 0 not busy, 1 busy, 2 the settings are unusable.
start="${WINDOW_START:-01:00}" end="${WINDOW_END:-05:00}" days="${WINDOW_DAYS:-1234567}"
read -r day now <<< "${WINDOW_NOW:-$(date '+%u %H:%M')}"
for value in "$start" "$end" "$now"; do
  [[ "$value" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]] || exit 2
done
[[ "$day" =~ ^[1-7]$ && "$days" =~ ^[1-7]+$ ]] || exit 2
yesterday=$(( day == 1 ? 7 : day - 1 ))
inside=0
if [[ "$start" < "$end" ]]; then
  if [[ "$days" == *"$day"* && ! "$now" < "$start" && "$now" < "$end" ]]; then inside=1; fi
else
  if [[ "$days" == *"$day"* && ! "$now" < "$start" ]]; then inside=1; fi
  if [[ "$days" == *"$yesterday"* && "$now" < "$end" ]]; then inside=1; fi
fi
[ "$inside" -eq 1 ] || exit 0
echo "inside the scan window ${start}-${end}"
exit 1
