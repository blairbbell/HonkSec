#!/bin/bash
# media-transcode.sh - example FlightSchool hook: busy while a media server is transcoding.
# Looks for transcoder processes, so it needs no password or token.
#   TRANSCODER_NAMES   Extended regular expression of exact process names.
# Exit status: 0 not busy, 1 busy, 2 cannot tell.
command -v pgrep >/dev/null || exit 2
count="$(pgrep -c -x "${TRANSCODER_NAMES:-Plex Transcoder|ffmpeg|jellyfin-ffmpeg}")"
[ "${count:-0}" -eq 0 ] && exit 0
echo "media server is transcoding (${count})"
exit 1
