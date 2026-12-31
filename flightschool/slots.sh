# shellcheck shell=bash
# ==================================================================================================
# slots.sh - FlightSchool runner slots, waiting queue and admission checks (sourced, not executed)
# --------------------------------------------------------------------------------------------------
# What / why:
#   Lets up to FLIGHTSCHOOL_MAX_SLOTS tests run at once. Sourced by flightschool.sh.
#   A run never fails because others are running: it waits in a first-come, first-served queue.
#
# How it works (everything below lives in FLIGHTSCHOOL_STATE_DIR):
#   slot-N.lock           Held (flock) by the run that occupies slot N, for as long as it runs. The
#                         kernel drops the lock when the run ends, however it ends.
#   slot-N.info           Which run that is, for the status command. Only trusted while N is held.
#   queue/<number>.ticket Held by one waiting run. Lower numbers are ahead. Only the first live ticket
#                         may start, so nobody is overtaken and nobody starves. A ticket whose lock
#                         is free belongs to a run that died, and is removed.
#   queue/<number>.info   Why that run is waiting.
#   queue.lock            Short lock around every change to, or probe of, the slots and tickets.
#   records/<run>.json    Registration that the HonkSec sensors read (honksec_common/flightschool_runs.py).
#   records/<run>.cid     Container ID, written by Docker itself (--cidfile).
#   logs/<run>-sN.log     Output of one run.
#   prune.lock            Serializes the removal of old records and logs.
#
# Slot 1 needs nothing but a free slot. Slots 2 and up also need room on the host (admission check),
# which is read again on every poll while a run waits.
#
# The single lock of callers that know nothing about slots (FLIGHTSCHOOL_LOCK_FILE):
#   It means "exclusive". Every run holds it SHARED. An older caller that takes it the usual way
#   (flock FILE ...) therefore still gets what it always got: no test is running while it holds the
#   lock. While such a caller is blocked waiting for it, no new run starts, so it is not starved.
#   If that caller starts flightschool.sh itself, the runner sees the inherited lock and runs at once.
#
# Safety:
#   Reads /proc, df and the configured hooks. Never touches a container; flightschool.sh does that.
# ==================================================================================================

# Settings that may appear in the config file. Anything else in it is an error, not shell code.
FS_SETTINGS=(FLIGHTSCHOOL_MAX_SLOTS FLIGHTSCHOOL_MAX_LOAD FLIGHTSCHOOL_MEM_RESERVE_MB
  FLIGHTSCHOOL_RUN_MEMORY_MB FLIGHTSCHOOL_DISK_FLOOR_GB FLIGHTSCHOOL_SPACE_GUARD_PCT
  FLIGHTSCHOOL_SCRATCH_DIR FLIGHTSCHOOL_SETTLE_SEC FLIGHTSCHOOL_POLL_SEC FLIGHTSCHOOL_BUSY_HOOKS
  FLIGHTSCHOOL_UPS_HOOK FLIGHTSCHOOL_HOOK_TIMEOUT_SEC FLIGHTSCHOOL_KEEP_RUNS FLIGHTSCHOOL_STATE_DIR
  FLIGHTSCHOOL_LOCK_FILE HONKSEC_FLIGHTSCHOOL_RECORDS_DIR)

# Admission codes. The same table is specified and proved in flightschool/rattle.
FS_ADMIT=0 FS_UNREADABLE=1 FS_ON_BATTERY=2 FS_LOAD=3 FS_MEMORY=4 FS_DISK_FREE=5 FS_DISK_GUARD=6
FS_SETTLING=7

FS_SLOT="" FS_SLOT_FD="" FS_LEGACY_FD="" FS_TICKET="" FS_TICKET_FD="" FS_REASON="" FS_REASON_KEY=""
FS_AHEAD=0 FS_HOOK_TEXT=""

# --------------------------------------------------------------------------------------------------
# Settings
# --------------------------------------------------------------------------------------------------

# Read KEY=VALUE lines. Values already set in the environment win over the file.
fs_read_config() {
  local file="$1" line key value known known_key
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    case "$line" in ''|'#'*) continue ;; esac
    key="${line%%=*}"
    value="${line#*=}"
    known=0
    for known_key in "${FS_SETTINGS[@]}"; do
      if [ "$key" = "$known_key" ]; then known=1; break; fi
    done
    if [ "$known" -eq 0 ] || [ "$key" = "$line" ]; then
      log "${file}: not a FlightSchool setting: ${line}"
      return 1
    fi
    case "$value" in \"*\"|\'*\') [ "${#value}" -ge 2 ] && value="${value:1:${#value}-2}" ;; esac
    [ -n "${!key+x}" ] || printf -v "$key" '%s' "$value"
  done < "$file"
}

# Fail unless the named setting is a whole number between the two bounds.
fs_check_number() {
  local name="$1" low="$2" high="$3"
  if [[ "${!name}" =~ ^(0|[1-9][0-9]{0,8})$ ]] && [ "${!name}" -ge "$low" ] && [ "${!name}" -le "$high" ]; then
    return 0
  fi
  log "${name} must be a whole number from ${low} to ${high}, not '${!name}'"
  return 1
}

# Load the config file, fill in the defaults and check every value. Creates nothing.
fs_load_settings() {
  local config="${FLIGHTSCHOOL_CONFIG:-$HERE/config.env}"
  if [ -f "$config" ]; then
    fs_read_config "$config" || return 1
  elif [ -n "${FLIGHTSCHOOL_CONFIG:-}" ]; then
    log "config file not found: ${config}"
    return 1
  fi
  : "${FLIGHTSCHOOL_MAX_SLOTS:=3}"
  : "${FLIGHTSCHOOL_MAX_LOAD:=}"
  : "${FLIGHTSCHOOL_MEM_RESERVE_MB:=6144}"
  : "${FLIGHTSCHOOL_RUN_MEMORY_MB:=1024}"
  : "${FLIGHTSCHOOL_DISK_FLOOR_GB:=30}"
  : "${FLIGHTSCHOOL_SPACE_GUARD_PCT:=85}"
  : "${FLIGHTSCHOOL_SCRATCH_DIR:=${TMPDIR:-/tmp}}"
  : "${FLIGHTSCHOOL_SETTLE_SEC:=20}"
  : "${FLIGHTSCHOOL_POLL_SEC:=5}"
  : "${FLIGHTSCHOOL_BUSY_HOOKS:=}"
  : "${FLIGHTSCHOOL_UPS_HOOK:=}"
  : "${FLIGHTSCHOOL_HOOK_TIMEOUT_SEC:=10}"
  : "${FLIGHTSCHOOL_KEEP_RUNS:=50}"
  : "${FLIGHTSCHOOL_STATE_DIR:=${XDG_STATE_HOME:-${HOME:-/root}/.local/state}/flightschool}"
  : "${FLIGHTSCHOOL_LOCK_FILE:=${FLIGHTSCHOOL_STATE_DIR}/flightschool.lock}"
  : "${HONKSEC_FLIGHTSCHOOL_RECORDS_DIR:=${FLIGHTSCHOOL_STATE_DIR}/records}"
  FS_STATE="$FLIGHTSCHOOL_STATE_DIR"
  FS_RECORDS="$HONKSEC_FLIGHTSCHOOL_RECORDS_DIR"
  fs_check_number FLIGHTSCHOOL_MAX_SLOTS 1 9 || return 1
  fs_check_number FLIGHTSCHOOL_MEM_RESERVE_MB 0 99999999 || return 1
  fs_check_number FLIGHTSCHOOL_RUN_MEMORY_MB 64 99999999 || return 1
  fs_check_number FLIGHTSCHOOL_DISK_FLOOR_GB 0 999999 || return 1
  fs_check_number FLIGHTSCHOOL_SPACE_GUARD_PCT 0 101 || return 1
  fs_check_number FLIGHTSCHOOL_SETTLE_SEC 0 3600 || return 1
  fs_check_number FLIGHTSCHOOL_POLL_SEC 1 300 || return 1
  fs_check_number FLIGHTSCHOOL_HOOK_TIMEOUT_SEC 1 300 || return 1
  fs_check_number FLIGHTSCHOOL_KEEP_RUNS 1 100000 || return 1
  if [ -n "$FLIGHTSCHOOL_MAX_LOAD" ] && ! [[ "$FLIGHTSCHOOL_MAX_LOAD" =~ ^[0-9]{1,5}(\.[0-9]{1,2})?$ ]]; then
    log "FLIGHTSCHOOL_MAX_LOAD must be a number such as 8 or 7.5, not '${FLIGHTSCHOOL_MAX_LOAD}'"
    return 1
  fi
}

# Create the state folders. Others may read them (sensors need the records), only the owner may write.
fs_init_state() {
  (umask 022 && mkdir -p "$FS_STATE/queue" "$FS_RECORDS") && (umask 077 && mkdir -p "$FS_STATE/logs") \
    && { [ -e "$FLIGHTSCHOOL_LOCK_FILE" ] || (umask 022 && : >> "$FLIGHTSCHOOL_LOCK_FILE"); } && return 0
  log "cannot create the state folder ${FS_STATE} (set FLIGHTSCHOOL_STATE_DIR)"
  return 1
}

# --------------------------------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------------------------------

fs_now() { date +%s; }

# Make text safe for one line of a log, an info file or a JSON string.
fs_plain() { printf '%s' "$1" | LC_ALL=C tr -d '\000-\037\177-\377"\\' | cut -c1-160; }

# Print one value of a key=value info file.
fs_info() { sed -n "s/^$2=//p" "$1" 2>/dev/null | head -n 1; }

# Write key=value lines from the arguments to a file in one step.
fs_write_info() {
  local file="$1"
  shift
  printf '%s\n' "$@" > "$file.tmp.$$" && mv -f "$file.tmp.$$" "$file"
}

fs_have_flock() { command -v flock >/dev/null 2>&1; }

# Run a function while holding queue.lock. Keep these functions short. Without flock there are no
# slots and no queue, so there is nothing to do.
fs_with_queue_lock() {
  local lock_fd rc
  fs_have_flock || return 0
  exec {lock_fd}<>"$FS_STATE/queue.lock" || return 1
  flock "$lock_fd"
  "$@"
  rc=$?
  exec {lock_fd}>&-
  return $rc
}

# True if a run holds this lock file. Only call it under queue.lock: the probe takes the lock briefly.
fs_is_held() {
  local probe_fd rc=0
  [ -e "$1" ] || return 1
  exec {probe_fd}<>"$1" || return 1
  flock -n "$probe_fd" && rc=1
  exec {probe_fd}>&-
  return $rc
}

# --------------------------------------------------------------------------------------------------
# Admission check for slots 2 and up
# --------------------------------------------------------------------------------------------------

# The decision itself: prints one admission code. Pure; flightschool/rattle proves the same table and
# flightschool/tests/test_flightschool_core.py compares the two.
# Arguments: slot readable load_x100 max_load_x100 mem_mb need_mb free_mb floor_mb used_pct guard_pct
#            settled on_battery busy        (readable, settled, on_battery and busy are 0 or 1)
fs_admission_code() {
  if [ "$1" -eq 1 ]; then echo 0
  elif [ "${12}" -eq 1 ]; then echo 2
  elif [ "$2" -eq 0 ]; then echo 1
  elif [ "$3" -ge "$4" ]; then echo 3
  elif [ "$5" -lt "$6" ]; then echo 4
  elif [ "$7" -lt "$8" ]; then echo 5
  elif [ "$9" -ge "${10}" ]; then echo 6
  elif [ "${11}" -eq 0 ]; then echo 7
  elif [ "${13}" -eq 1 ]; then echo 8
  else echo 0
  fi
}

# Load average or limit such as 7.5 as a whole number of hundredths; nothing if it is not a number.
fs_hundredths() { awk -v v="$1" 'BEGIN { if (v ~ /^[0-9]+(\.[0-9]+)?$/) printf "%d", v * 100 + 0.5 }'; }

# Run one hook. Exit status 0 means "not busy", 1 means "busy". Anything else, a timeout or a hook
# that anybody could have rewritten also holds the slot back. FS_HOOK_TEXT gets the reason.
fs_run_hook() {
  local hook="$1" name output rc
  case "$hook" in /*) ;; *) hook="$HERE/$hook" ;; esac
  name="$(fs_plain "${hook##*/}")"
  if [ ! -f "$hook" ] || [ ! -x "$hook" ] || [ -n "$(find -L "$hook" -maxdepth 0 -perm -0002 2>/dev/null)" ]; then
    FS_HOOK_TEXT="hook ${name} is missing, not executable or writable by everyone"
    return 1
  fi
  # The hook must not inherit the locks: something it leaves behind would keep the slot occupied.
  output="$(
    [ -z "$FS_SLOT_FD" ] || exec {FS_SLOT_FD}>&-
    [ -z "$FS_TICKET_FD" ] || exec {FS_TICKET_FD}>&-
    timeout -k 2 "$FLIGHTSCHOOL_HOOK_TIMEOUT_SEC" "$hook" 2>/dev/null </dev/null | sed -n 1p
    exit "${PIPESTATUS[0]}"
  )"
  rc=$?
  FS_HOOK_TEXT="$(fs_plain "$output")"
  case $rc in
    0) return 0 ;;
    1) [ -n "$FS_HOOK_TEXT" ] || FS_HOOK_TEXT="$name" ;;
    *) FS_HOOK_TEXT="hook ${name} failed (exit ${rc})" ;;
  esac
  return 1
}

# Decide whether slot $1 may start now. Sets FS_REASON and FS_REASON_KEY when it may not.
fs_admission() {
  local slot="$1" load limit mem need free="" used="" floor readable=1 settled=1 battery=0 busy=0
  local missing="" code last age=0 hook
  local -a hooks readings
  [ "$slot" -ne 1 ] || return 0

  load="$(fs_hundredths "$(cut -d' ' -f1 "${FLIGHTSCHOOL_LOADAVG_FILE:-/proc/loadavg}" 2>/dev/null)")"
  if [ -n "$FLIGHTSCHOOL_MAX_LOAD" ]; then limit="$(fs_hundredths "$FLIGHTSCHOOL_MAX_LOAD")"
  else limit=$(( $(nproc) * 50 )); fi
  mem="$(awk '$1 == "MemAvailable:" { printf "%d", $2 / 1024 }' "${FLIGHTSCHOOL_MEMINFO_FILE:-/proc/meminfo}" 2>/dev/null)"
  need=$(( FLIGHTSCHOOL_MEM_RESERVE_MB + FLIGHTSCHOOL_RUN_MEMORY_MB ))
  read -r free used < <(df -Pk "$FLIGHTSCHOOL_SCRATCH_DIR" 2>/dev/null \
    | awk 'NR == 2 { sub(/%$/, "", $5); printf "%d %s\n", $4 / 1024, $5 }') || true
  floor=$(( FLIGHTSCHOOL_DISK_FLOOR_GB * 1024 ))
  [[ "$load" =~ ^[0-9]+$ ]] || { missing="load average"; load=0; }
  [[ "$mem" =~ ^[0-9]+$ ]] || { missing="available memory"; mem=0; }
  [[ "$free" =~ ^[0-9]+$ && "$used" =~ ^[0-9]+$ ]] || { missing="free disk space"; free=0; used=0; }
  [ -z "$missing" ] || readable=0

  # The load average and the free memory do not show a run that has only just started.
  last="$(cat "$FS_STATE/last-start" 2>/dev/null)"
  if [[ "$last" =~ ^[1-9][0-9]{0,11}$ ]]; then
    age=$(( $(fs_now) - last ))
    if [ "$age" -ge 0 ] && [ "$age" -lt "$FLIGHTSCHOOL_SETTLE_SEC" ]; then settled=0; fi
  fi

  readings=("$slot" "$readable" "$load" "$limit" "$mem" "$need" "$free" "$floor" "$used"
    "$FLIGHTSCHOOL_SPACE_GUARD_PCT" "$settled")
  code="$(fs_admission_code "${readings[@]}" 0 0)"
  # Ask the hooks only when everything that is cheaper to check already allows the run.
  if [ "$code" -eq $FS_ADMIT ] && [ -n "$FLIGHTSCHOOL_UPS_HOOK" ]; then
    fs_run_hook "$FLIGHTSCHOOL_UPS_HOOK" || battery=1
  fi
  if [ "$code" -eq $FS_ADMIT ] && [ "$battery" -eq 0 ]; then
    IFS=: read -ra hooks <<< "$FLIGHTSCHOOL_BUSY_HOOKS"
    for hook in ${hooks[@]+"${hooks[@]}"}; do
      [ -n "$hook" ] || continue
      if ! fs_run_hook "$hook"; then busy=1; break; fi
    done
  fi
  code="$(fs_admission_code "${readings[@]}" "$battery" "$busy")"

  FS_REASON_KEY="admission-$code"
  case $code in
    "$FS_ADMIT") FS_REASON=""; return 0 ;;
    "$FS_UNREADABLE") FS_REASON="cannot read the ${missing}" ;;
    "$FS_ON_BATTERY") FS_REASON="UPS: ${FS_HOOK_TEXT}" ;;
    "$FS_LOAD") FS_REASON="$(awk -v a="$load" -v b="$limit" 'BEGIN { printf "load %.2f >= %.2f", a / 100, b / 100 }')" ;;
    "$FS_MEMORY") FS_REASON="available memory ${mem} MB < ${need} MB (reserve ${FLIGHTSCHOOL_MEM_RESERVE_MB} MB + this run ${FLIGHTSCHOOL_RUN_MEMORY_MB} MB)" ;;
    "$FS_DISK_FREE") FS_REASON="free disk $(( free / 1024 )) GB < ${FLIGHTSCHOOL_DISK_FLOOR_GB} GB" ;;
    "$FS_DISK_GUARD") FS_REASON="disk ${used}% used >= ${FLIGHTSCHOOL_SPACE_GUARD_PCT}% space guard" ;;
    "$FS_SETTLING") FS_REASON="last run started ${age} s ago, readings settle for ${FLIGHTSCHOOL_SETTLE_SEC} s" ;;
    *) FS_REASON="busy: ${FS_HOOK_TEXT}" ;;
  esac
  return 1
}

# --------------------------------------------------------------------------------------------------
# The single lock of older callers
# --------------------------------------------------------------------------------------------------

# True while an older caller is blocked waiting for the single lock. Blocked waiters are the "->"
# lines of /proc/locks. FlightSchool itself never blocks on this lock, so it never matches itself.
# If the runner itself runs inside a container, the kernel hides these lines there. An older caller is
# then still safe from tests, but only gets its turn once no test happens to be running.
fs_legacy_waiting() {
  local inode
  inode="$(stat -Lc %i "$FLIGHTSCHOOL_LOCK_FILE" 2>/dev/null)" || return 1
  awk -v ino="$inode" '$2 == "->" && $3 == "FLOCK" && $5 == "WRITE" { n = split($7, id, ":"); if (id[n] == ino) found = 1 }
    END { exit !found }' "${FLIGHTSCHOOL_LOCKS_FILE:-/proc/locks}" 2>/dev/null
}

# True if whoever started this script holds the single lock and passed it on ("flock FILE flightschool.sh test").
fs_legacy_inherited() {
  local want path fd
  want="$(stat -Lc '%d:%i' "$FLIGHTSCHOOL_LOCK_FILE" 2>/dev/null)" || return 1
  for path in "/proc/$$/fd"/*; do
    fd="${path##*/}"
    [ "$(stat -Lc '%d:%i' "$path" 2>/dev/null)" = "$want" ] || continue
    # Succeeds at once if this descriptor already holds the lock.
    flock -n -x "$fd" 2>/dev/null && return 0
  done
  return 1
}

# --------------------------------------------------------------------------------------------------
# Queue and slots
# --------------------------------------------------------------------------------------------------

# Take the next ticket. Called under queue.lock.
fs_queue_join() {
  local last file number
  last="$(cat "$FS_STATE/queue/last" 2>/dev/null)"
  [[ "$last" =~ ^[0-9]{1,12}$ ]] || last=0
  last=$((10#$last))
  # Never reuse or undercut a number that is still queued, even if the counter was lost.
  for file in "$FS_STATE"/queue/*.ticket; do
    number="${file##*/}"
    number="${number%.ticket}"
    if [[ "$number" =~ ^[0-9]{12}$ ]] && [ $((10#$number)) -gt "$last" ]; then last=$((10#$number)); fi
  done
  printf -v number '%012d' $((last + 1))
  printf '%s\n' "$number" > "$FS_STATE/queue/last" || return 1
  FS_TICKET="$FS_STATE/queue/$number.ticket"
  exec {FS_TICKET_FD}<>"$FS_TICKET" || return 1
  flock -n "$FS_TICKET_FD"
}

# Count the live tickets ahead of ours and drop those of dead runs. Called under queue.lock.
fs_queue_scan() {
  local file
  FS_AHEAD=0
  for file in "$FS_STATE"/queue/*.ticket; do
    [ "$file" != "$FS_TICKET" ] || break
    [ -e "$file" ] || continue
    if fs_is_held "$file"; then FS_AHEAD=$((FS_AHEAD + 1)); else rm -f -- "${file:?}" "${file%.ticket}.info"; fi
  done
}

# Give the ticket back. Called under queue.lock.
fs_queue_leave() {
  [ -n "$FS_TICKET" ] || return 0
  rm -f -- "${FS_TICKET:?}" "${FS_TICKET%.ticket}.info"
  exec {FS_TICKET_FD}>&-
  FS_TICKET="" FS_TICKET_FD=""
}

# Lock the lowest free slot. Called under queue.lock.
fs_slot_take() {
  local n
  for (( n = 1; n <= FLIGHTSCHOOL_MAX_SLOTS; n++ )); do
    exec {FS_SLOT_FD}<>"$FS_STATE/slot-$n.lock" || return 1
    if flock -n "$FS_SLOT_FD"; then
      FS_SLOT=$n
      rm -f -- "${FS_STATE:?}/slot-$n.info"
      return 0
    fi
    exec {FS_SLOT_FD}>&-
  done
  FS_SLOT="" FS_SLOT_FD=""
  return 1
}

# Unlock our slot again.
fs_slot_release() {
  [ -n "$FS_SLOT_FD" ] || return 0
  rm -f -- "${FS_STATE:?}/slot-${FS_SLOT:?}.info"
  exec {FS_SLOT_FD}>&-
  FS_SLOT="" FS_SLOT_FD=""
}

# One attempt to start. On failure FS_REASON says why the run keeps waiting.
fs_try_start() {
  fs_with_queue_lock fs_queue_scan
  if [ "$FS_AHEAD" -gt 0 ]; then
    FS_REASON_KEY="queue-$FS_AHEAD" FS_REASON="${FS_AHEAD} earlier run(s) ahead in the queue"
    return 1
  fi
  if fs_legacy_waiting; then
    FS_REASON_KEY=legacy FS_REASON="an older caller is waiting for the single lock"
    return 1
  fi
  if ! fs_with_queue_lock fs_slot_take; then
    FS_REASON_KEY=slots FS_REASON="all ${FLIGHTSCHOOL_MAX_SLOTS} slot(s) in use"
    return 1
  fi
  if ! fs_admission "$FS_SLOT"; then
    fs_slot_release
    return 1
  fi
  exec {FS_LEGACY_FD}<"$FLIGHTSCHOOL_LOCK_FILE"
  if ! flock -s -n "$FS_LEGACY_FD"; then
    exec {FS_LEGACY_FD}<&-
    FS_LEGACY_FD=""
    fs_slot_release
    FS_REASON_KEY=legacy FS_REASON="an older caller holds the single lock"
    return 1
  fi
}

# Wait until run $1 may start, then return with FS_SLOT set and the slot locked.
fs_acquire() {
  local run_id="$1" since key=""
  since="$(fs_now)"
  if ! fs_have_flock; then
    log "flock (util-linux) is not installed: running without slots or a queue, as before there were any"
    FS_SLOT=1
    return 0
  fi
  if fs_legacy_inherited; then
    # The caller has the whole of FlightSchool to itself. Queueing behind runs that wait for the
    # caller's lock would never end.
    fs_with_queue_lock fs_slot_take || { log "the single lock is held, but no slot is free"; return 1; }
  else
    fs_with_queue_lock fs_queue_join || { log "cannot join the queue in ${FS_STATE}"; return 1; }
    until fs_try_start; do
      fs_write_info "${FS_TICKET%.ticket}.info" "run=$run_id" "since=$since" "reason=waiting: $FS_REASON"
      if [ "$key" != "$FS_REASON_KEY" ]; then
        log "${run_id} waiting: ${FS_REASON}"
        key="$FS_REASON_KEY"
      fi
      sleep "$FLIGHTSCHOOL_POLL_SEC"
    done
  fi
  fs_now > "$FS_STATE/last-start"
  fs_write_info "$FS_STATE/slot-$FS_SLOT.info" "run=$run_id" "since=$(fs_now)"
  fs_with_queue_lock fs_queue_leave
}

# Print "slot run since" for every occupied slot. Called under queue.lock.
fs_list_running() {
  local lock n info
  for lock in "$FS_STATE"/slot-*.lock; do
    fs_is_held "$lock" || continue
    n="${lock##*/slot-}"
    n="${n%.lock}"
    info="$FS_STATE/slot-$n.info"
    # A held slot without a name is being checked for the next queued run.
    [ -n "$(fs_info "$info" run)" ] || continue
    printf '%s %s %s\n' "$n" "$(fs_info "$info" run)" "$(fs_info "$info" since)"
  done
}

# Print "since run reason..." for every live ticket, first in line first. Called under queue.lock.
fs_list_queue() {
  local ticket info
  for ticket in "$FS_STATE"/queue/*.ticket; do
    fs_is_held "$ticket" || continue
    info="${ticket%.ticket}.info"
    [ -n "$(fs_info "$info" run)" ] || continue
    printf '%s %s %s\n' "$(fs_info "$info" since)" "$(fs_info "$info" run)" "$(fs_info "$info" reason)"
  done
}

# --------------------------------------------------------------------------------------------------
# Run records
# --------------------------------------------------------------------------------------------------

# New run ID: UTC time plus random digits, unique per run.
fs_new_run_id() {
  local random
  random="$(od -An -N7 -tx1 /dev/urandom | tr -d ' \n')"
  printf '%s-%s-%s\n' "$(date -u +%Y%m%d-%H%M%S)" "${random:0:7}" "${random:7:6}"
}

# Write the registration record of a run. Sensors match it by container ID, which they take from the
# --cidfile marker next to it. Arguments: run slot container started_s status [finished_s exit_code]
fs_write_record() {
  local run_id="$1" slot="$2" name="$3" started="$4" status="$5" finished="${6:-}" code="${7:-}"
  local file="$FS_RECORDS/$run_id.json" expires=$(( $4 + 7200 )) extra=""
  if [ -n "$finished" ]; then
    # A short tail, because sensors may still see the container while it is being removed.
    expires=$(( finished + 30 ))
    extra=", \"finished_ms\": ${finished}000, \"exit_code\": ${code}"
  fi
  (umask 022 && printf '{"run_id": "%s", "slot": %d, "status": "%s", "container_name": "%s", "started_ms": %s000, "expires_ms": %s000%s}\n' \
    "$run_id" "$slot" "$status" "$name" "$started" "$expires" "$extra" > "$file.tmp") && mv -f "$file.tmp" "$file"
}

# Remove records and logs that are older than a day and not among the newest FLIGHTSCHOOL_KEEP_RUNS.
# Records of running tests always stay. One run at a time does this (prune.lock).
fs_prune() {
  local prune_fd running file run_id
  fs_have_flock || return 0
  exec {prune_fd}<>"$FS_STATE/prune.lock" || return 0
  if flock -w 30 "$prune_fd"; then
    running="$(fs_with_queue_lock fs_list_running | cut -d' ' -f2)"
    # Run IDs start with the UTC time, so sorting by name sorts by age.
    find "$FS_RECORDS" -maxdepth 1 -name '[0-9]*-[0-9]*-*-*.json' | sort -r | tail -n "+$((FLIGHTSCHOOL_KEEP_RUNS + 1))" \
      | while IFS= read -r file; do
          [ -n "$(find "$file" -mmin +1440)" ] || continue
          run_id="${file##*/}"
          run_id="${run_id%.json}"
          printf '%s\n' "$running" | grep -qxF -- "$run_id" && continue
          rm -f -- "${FS_RECORDS:?}/${run_id:?}.json" "${FS_RECORDS:?}/${run_id:?}.cid" \
            "${FS_STATE:?}/logs/${run_id:?}"-s[0-9].log
        done
  fi
  exec {prune_fd}>&-
}
