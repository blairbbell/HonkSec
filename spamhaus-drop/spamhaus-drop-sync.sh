#!/bin/bash
# ==================================================================================================
# spamhaus-drop-sync.sh - keep the Spamhaus DROP ranges imported into CrowdSec as expiring range
#   bans, so the Caddy CrowdSec bouncer refuses requests from hijacked or criminal netblocks.
#   Disabled by default: --apply only works when the enable file exists.
# --------------------------------------------------------------------------------------------------
# What / why:
#  - Spamhaus DROP lists netblocks that should not appear in internet routing. CrowdSec already
#    pulls the community blocklist (CAPI, about 15,000 single IPs). DROP adds about 1,770 IPv4
#    ranges (about 15 million addresses); only about 460 CAPI IPs fall inside them.
#  - Each range becomes a CrowdSec decision: scope "range", type "ban", scenario/reason
#    "honksec/spamhaus-drop", origin "cscli-import", duration DROP_DURATION (default 72h).
#    Every successful run renews the duration, so if this job stops the DROP bans expire by
#    themselves within DROP_DURATION. Only decisions with that scenario are ever deleted.
# When / how it runs (only after approval):
#  - Intended to run from cron once a day under flock, on the host that runs CrowdSec.
#    Only bash, awk and jq are needed.
#  - It talks to CrowdSec only through "docker exec crowdsec cscli", so it adds no
#    remote login and no new container.
# Modes:
#  --dry-run (default) Download or read the feed, validate it, plan the changes and print them.
#                      Never changes CrowdSec decisions and never replaces the saved last-good list.
#  --check             Read-only: show the DROP decisions CrowdSec holds now and the last-good age.
#  --apply             Make the planned changes. Also requires the enable file
#                      (DROP_ENABLE_FILE, default /etc/honksec/spamhaus-drop.enabled),
#                      so a stray or test run cannot turn blocking on.
#  --remove            Back-out: delete every honksec/spamhaus-drop decision. Needs --yes.
# Feed and last-good handling:
#  - DROP_SOURCE=auto (default): download DROP_URL (default the official drop.txt). If the download
#    fails or the content is invalid, use DROP_FALLBACK_FILE when it is set and valid (for example
#    a copy kept by a local threat-intel cache), otherwise reuse the saved last-good list.
#  - DROP_SOURCE=file reads DROP_FILE only (tests, or an offline copy).
#  - A list is valid only when it has the Spamhaus DROP header, ends with "; EOF" (text form),
#    every entry is an IPv4 CIDR, it holds at least DROP_MIN_ENTRIES ranges, and it did not
#    shrink by more than DROP_MAX_SHRINK_PCT percent compared with the last-good list.
#  - Whenever the feed cannot be refreshed, the last-good list is re-applied so its decisions are
#    renewed instead of expiring. Nothing is deleted because a download failed.
# Safety:
#  - A range is skipped when it overlaps a protected network: loopback, RFC1918 (LAN and VLANs,
#    Docker), CGNAT/Tailscale 100.64.0.0/10, link-local, multicast, reserved, the home public
#    address, every IP in a configured CrowdSec allowlist (DROP_ALLOWLIST), and any extra
#    addresses in DROP_EXTRA_WHITELIST.
#    If that allowlist cannot be read, the run stops without changing decisions.
#  - Ranges broader than /8 are rejected as an invalid feed.
#  - Pause: create DROP_PAUSE_FILE (default /etc/honksec/spamhaus-drop.pause).
# Overrides for tests: the DROP_* variables below.
# ==================================================================================================
set -u
umask 077

MODE=dry-run
YES=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) MODE=dry-run ;;
    --check) MODE=check ;;
    --apply) MODE=apply ;;
    --remove) MODE=remove ;;
    --yes) YES=1 ;;
    -h|--help) sed -n '2,48p' "$0"; exit 0 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

SCENARIO="honksec/spamhaus-drop"
DROP_URL="${DROP_URL:-https://www.spamhaus.org/drop/drop.txt}"
DROP_SOURCE="${DROP_SOURCE:-auto}"
DROP_FILE="${DROP_FILE:-}"
DROP_FALLBACK_FILE="${DROP_FALLBACK_FILE:-}"
DROP_STATE_DIR="${DROP_STATE_DIR:-/var/lib/honksec/spamhaus-drop}"
DROP_ENABLE_FILE="${DROP_ENABLE_FILE:-/etc/honksec/spamhaus-drop.enabled}"
DROP_PAUSE_FILE="${DROP_PAUSE_FILE:-/etc/honksec/spamhaus-drop.pause}"
DROP_LOG="${DROP_LOG:-/var/log/spamhaus-drop-sync.log}"
DROP_DURATION="${DROP_DURATION:-72h}"
DROP_MIN_ENTRIES="${DROP_MIN_ENTRIES:-800}"
DROP_MAX_SHRINK_PCT="${DROP_MAX_SHRINK_PCT:-30}"
DROP_HOME_WAN="${DROP_HOME_WAN:-}"
DROP_CSCLI="${DROP_CSCLI:-docker exec -i crowdsec cscli}"
DROP_CURL="${DROP_CURL:-curl}"
DROP_ALLOWLIST="${DROP_ALLOWLIST:-trusted_clients}"
DROP_LOCK="${DROP_LOCK:-/var/run/spamhaus-drop-sync.lock}"

LAST_GOOD="$DROP_STATE_DIR/last-good.txt"
TMP=$(mktemp -d) || exit 1
trap 'rm -rf "$TMP"' EXIT

log() { echo "$(date '+%F %T') $*" >> "$DROP_LOG" 2>/dev/null || true; }
say() { echo "$*"; }
# shellcheck disable=SC2086
cscli() { $DROP_CSCLI "$@"; }

if [ -e "$DROP_PAUSE_FILE" ]; then
  say "paused: $DROP_PAUSE_FILE exists; nothing done"
  exit 0
fi

exec 8>"$DROP_LOCK" 2>/dev/null || true
if command -v flock >/dev/null 2>&1; then flock -n 8 || { say "another run holds $DROP_LOCK"; exit 0; }; fi

# ---------------------------------------------------------------------------------------------------
# validate_feed FILE OUT
#   Checks the Spamhaus text format and writes normalized "a.b.c.d/len" lines to OUT.
#   Returns 0 when valid, 1 otherwise (reason printed to stderr).
# ---------------------------------------------------------------------------------------------------
validate_feed() {
  local in="$1" out="$2" count prev min_ok
  grep -q 'Spamhaus DROP List' "$in" || { echo "missing Spamhaus DROP header" >&2; return 1; }
  [ "$(tail -n 1 "$in" | tr -d '\r')" = "; EOF" ] || { echo "missing '; EOF' trailer (truncated download?)" >&2; return 1; }
  awk '
    function bad(msg) { print "invalid feed: " msg > "/dev/stderr"; exit 1 }
    /^[[:space:]]*;/ || /^[[:space:]]*$/ { next }
    {
      line = $0; sub(/\r$/, "", line)
      cidr = line; sub(/[[:space:]]*;.*$/, "", cidr); gsub(/[[:space:]]/, "", cidr)
      if (cidr !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/) bad("not an IPv4 CIDR: " cidr)
      split(cidr, p, "/"); split(p[1], o, ".")
      for (i = 1; i <= 4; i++) if (o[i] + 0 > 255) bad("octet out of range: " cidr)
      if (p[2] + 0 > 32 || p[2] + 0 < 8) bad("prefix out of range: " cidr)
      print cidr
      n++
    }
    END { if (n == 0) bad("no entries") }
  ' "$in" > "$TMP/parsed" 2> "$TMP/awkwhy" || { cat "$TMP/awkwhy" >&2; return 1; }
  sort -u "$TMP/parsed" > "$out"
  count=$(grep -c . "$out")
  if [ "$count" -lt "$DROP_MIN_ENTRIES" ]; then
    echo "only $count ranges, minimum is $DROP_MIN_ENTRIES" >&2
    return 1
  fi
  if [ -s "$LAST_GOOD" ]; then
    prev=$(grep -c . "$LAST_GOOD")
    min_ok=$(( prev * (100 - DROP_MAX_SHRINK_PCT) / 100 ))
    if [ "$count" -lt "$min_ok" ]; then
      echo "list shrank from $prev to $count ranges (limit ${DROP_MAX_SHRINK_PCT}%)" >&2
      return 1
    fi
  fi
  return 0
}

# ---------------------------------------------------------------------------------------------------
# protected_list OUT
#   Writes protected IPv4 networks (one CIDR per line). Returns 1 if the allowlist cannot be read.
# ---------------------------------------------------------------------------------------------------
protected_list() {
  local out="$1"
  {
    echo "0.0.0.0/8"; echo "10.0.0.0/8"; echo "100.64.0.0/10"; echo "127.0.0.0/8"
    echo "169.254.0.0/16"; echo "172.16.0.0/12"; echo "192.168.0.0/16"
    echo "192.0.2.0/24"; echo "198.51.100.0/24"; echo "203.0.113.0/24"
    echo "224.0.0.0/3"
    [ -n "$DROP_HOME_WAN" ] && echo "$DROP_HOME_WAN/32"
  } > "$out"
  if ! cscli allowlists inspect "$DROP_ALLOWLIST" -o json > "$TMP/allowlist.json" 2>/dev/null; then
    echo "cannot read CrowdSec allowlist $DROP_ALLOWLIST" >&2
    return 1
  fi
  jq -r '.items[]?.value // empty' "$TMP/allowlist.json" 2>/dev/null \
    | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | sed 's|$|/32|' >> "$out" || true
  {
    if [ -n "${DROP_EXTRA_WHITELIST:-}" ]; then
      echo "$DROP_EXTRA_WHITELIST" | tr ',' '\n'
    fi
  } | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(/[0-9]+)?$' | awk '{ print ($0 ~ /\//) ? $0 : $0 "/32" }' >> "$out" || true
  sort -u "$out" -o "$out"
  return 0
}

# ---------------------------------------------------------------------------------------------------
# filter_protected RANGES PROTECTED OUT SKIPPED
#   Copies ranges that overlap no protected network to OUT, the others to SKIPPED.
# ---------------------------------------------------------------------------------------------------
filter_protected() {
  : > "$4"
  awk -v prot="$2" -v skipped="$4" '
    function ip2n(ip,  o) { split(ip, o, "."); return ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4] }
    function load(cidr,  a, p, size) {
      split(cidr, a, "/"); p = (a[2] == "" ? 32 : a[2]) + 0
      size = 2 ^ (32 - p)
      start = int(ip2n(a[1]) / size) * size
      end = start + size - 1
    }
    BEGIN {
      while ((getline line < prot) > 0) if (line != "") { load(line); ps[++np] = start; pe[np] = end }
    }
    {
      load($0); hit = 0
      for (i = 1; i <= np; i++) if (start <= pe[i] && ps[i] <= end) { hit = 1; break }
      if (hit) print $0 > skipped; else print $0
    }
  ' "$1" > "$3"
}

# ---------------------------------------------------------------------------------------------------
# current_decisions OUT
#   Writes the range values of active honksec/spamhaus-drop decisions.
# ---------------------------------------------------------------------------------------------------
current_decisions() {
  cscli decisions list --all -o json 2>/dev/null \
    | jq -r --arg s "$SCENARIO" '.[]? | .decisions[]? | select(.scenario == $s) | .value' 2>/dev/null \
    | sort -u > "$1"
}

# ---------------------------------------------------------------------------------------------------
# obtain_list
#   Produces $TMP/feed.norm (validated ranges) and sets FEED_STATUS to fresh, fallback or last-good.
# ---------------------------------------------------------------------------------------------------
FEED_STATUS=""
obtain_list() {
  if [ "$DROP_SOURCE" = "file" ]; then
    if [ -n "$DROP_FILE" ] && [ -r "$DROP_FILE" ] && validate_feed "$DROP_FILE" "$TMP/feed.norm" 2> "$TMP/why"; then
      FEED_STATUS=fresh; return 0
    fi
    echo "file source unusable: $(cat "$TMP/why" 2>/dev/null)" >&2
  else
    if "$DROP_CURL" -fsSL -m 60 -A "homelab-spamhaus-drop-sync/1.0" -o "$TMP/download" "$DROP_URL" 2>/dev/null \
       && validate_feed "$TMP/download" "$TMP/feed.norm" 2> "$TMP/why"; then
      FEED_STATUS=fresh; return 0
    fi
    echo "download unusable: $(cat "$TMP/why" 2>/dev/null)" >&2
    if [ -n "$DROP_FALLBACK_FILE" ] && [ -r "$DROP_FALLBACK_FILE" ] \
       && cp "$DROP_FALLBACK_FILE" "$TMP/fallback" && validate_feed "$TMP/fallback" "$TMP/feed.norm" 2>/dev/null; then
      FEED_STATUS=fallback; return 0
    fi
  fi
  if [ -s "$LAST_GOOD" ]; then
    cp "$LAST_GOOD" "$TMP/feed.norm"; FEED_STATUS=last-good; return 0
  fi
  return 1
}

if [ "$MODE" = "check" ]; then
  current_decisions "$TMP/current"
  say "DROP decisions in CrowdSec: $(grep -c . "$TMP/current")"
  if [ -s "$LAST_GOOD" ]; then
    say "last-good list: $(grep -c . "$LAST_GOOD") ranges, saved $(date -r "$LAST_GOOD" '+%F %T %Z')"
  else
    say "last-good list: none saved"
  fi
  [ -e "$DROP_ENABLE_FILE" ] && say "enable file: present" || say "enable file: absent (apply disabled)"
  exit 0
fi

if [ "$MODE" = "remove" ]; then
  [ "$YES" = 1 ] || { say "--remove needs --yes"; exit 2; }
  current_decisions "$TMP/current"
  cscli decisions delete --scenario "$SCENARIO" >/dev/null 2>&1 || { say "delete failed"; exit 1; }
  log "removed $(grep -c . "$TMP/current") $SCENARIO decisions"
  say "removed $(grep -c . "$TMP/current") $SCENARIO decisions"
  exit 0
fi

if [ "$MODE" = "apply" ] && [ ! -e "$DROP_ENABLE_FILE" ]; then
  say "apply refused: enable file $DROP_ENABLE_FILE is absent"
  exit 3
fi

if ! obtain_list; then
  say "no valid DROP list and no last-good list; nothing changed"
  log "no valid DROP list and no last-good list; nothing changed"
  exit 1
fi

if ! protected_list "$TMP/protected"; then
  say "protected list unavailable; nothing changed"
  log "protected list unavailable; nothing changed"
  exit 1
fi

filter_protected "$TMP/feed.norm" "$TMP/protected" "$TMP/desired" "$TMP/skipped"
sort -u "$TMP/desired" -o "$TMP/desired"
current_decisions "$TMP/current"

comm -23 "$TMP/current" "$TMP/desired" > "$TMP/delete"
ADD=$(comm -23 "$TMP/desired" "$TMP/current" | grep -c .)
DEL=$(grep -c . "$TMP/delete")
KEEP=$(comm -12 "$TMP/desired" "$TMP/current" | grep -c .)

say "mode=$MODE feed=$FEED_STATUS ranges=$(grep -c . "$TMP/feed.norm") desired=$(grep -c . "$TMP/desired") skipped_protected=$(grep -c . "$TMP/skipped") current=$(grep -c . "$TMP/current")"
say "plan: add=$ADD renew=$KEEP delete=$DEL duration=$DROP_DURATION scenario=$SCENARIO"
if [ -s "$TMP/skipped" ]; then say "skipped (protected overlap): $(tr '\n' ' ' < "$TMP/skipped")"; fi

if [ "$MODE" = "dry-run" ]; then
  exit 0
fi

# --apply from here.
# Import desired ranges as CSV. The file is copied into the CrowdSec container first.
{
  echo "duration,scope,type,value,reason"
  awk -v d="$DROP_DURATION" -v s="$SCENARIO" '{ print d ",range,ban," $0 "," s }' "$TMP/desired"
} > "$TMP/import.csv"

import_ok=0
if [ -n "${DROP_IMPORT_LOCAL:-}" ]; then
  cscli decisions import -i "$TMP/import.csv" --batch 500 > "$TMP/import.out" 2>&1 && import_ok=1
elif docker cp "$TMP/import.csv" crowdsec:/tmp/spamhaus-drop-import.csv >/dev/null 2>&1 \
     && cscli decisions import -i /tmp/spamhaus-drop-import.csv --batch 500 > "$TMP/import.out" 2>&1; then
  import_ok=1
fi
docker exec crowdsec rm -f /tmp/spamhaus-drop-import.csv >/dev/null 2>&1 || true
if [ "$import_ok" != 1 ]; then
  say "import failed; existing decisions left as they are: $(tail -n 2 "$TMP/import.out" 2>/dev/null | tr '\n' ' ')"
  log "import failed; existing decisions left as they are"
  exit 1
fi

# Only delete stale ranges when the list came from a fresh or fallback feed, never from last-good.
if [ "$FEED_STATUS" != "last-good" ] && [ -s "$TMP/delete" ]; then
  while read -r r; do
    [ -n "$r" ] && cscli decisions delete --scenario "$SCENARIO" -r "$r" >/dev/null 2>&1
  done < "$TMP/delete"
fi

if [ "$FEED_STATUS" != "last-good" ]; then
  mkdir -p "$DROP_STATE_DIR"
  cp "$TMP/feed.norm" "$LAST_GOOD.tmp" && mv "$LAST_GOOD.tmp" "$LAST_GOOD"
fi
log "apply feed=$FEED_STATUS add=$ADD renew=$KEEP delete=$DEL"
say "applied"
