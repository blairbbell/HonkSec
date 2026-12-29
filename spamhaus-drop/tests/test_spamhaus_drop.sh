#!/bin/bash
# ==================================================================================================
# test_spamhaus_drop.sh - offline tests for spamhaus-drop-sync.sh.
#   Uses a fake cscli (mock-cscli.sh) and local feed files; never contacts CrowdSec
#   or the network. Exit 0 only when every check passes.
# ==================================================================================================
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
SCRIPT="${DROP_SCRIPT:-$HERE/../spamhaus-drop-sync.sh}"
MOCK="$HERE/mock-cscli.sh"
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
pass=0; fail=0
ok()  { pass=$((pass+1)); echo "PASS $1"; }
bad() { fail=$((fail+1)); echo "FAIL $1"; }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

chmod +x "$MOCK"
export MOCK_DIR="$WORK/mock"; mkdir -p "$MOCK_DIR"
: > "$MOCK_DIR/decisions.tsv"
# An unrelated decision that must never be touched.
printf 'crowdsecurity/http-probing\tIp\t203.0.113.9\n' >> "$MOCK_DIR/decisions.tsv"
echo '{"items":[{"value":"203.0.113.20"},{"value":"203.0.113.21"}]}' > "$MOCK_DIR/allowlist.json"

# Feed builder: feed FILE PREFIX COUNT  -> COUNT ranges 203.0? no, use 45.x public space
feed() {
  local f="$1" n="$2" i
  { echo "; Spamhaus DROP List 2026/12/28 - (c) 2026 The Spamhaus Project SLU"; echo "; https://www.spamhaus.org/drop/drop.txt"; } > "$f"
  for ((i = 0; i < n; i++)); do echo "45.$((i / 256)).$((i % 256)).0/24 ; SBL$((1000 + i))"; done >> "$f"
  echo "; EOF" >> "$f"
}
feed "$WORK/feed.txt" 1000
# Add ranges that overlap protected networks: LAN, Tailscale, home WAN, an allowlist IP, extra whitelist IP.
sed -i '/^; EOF$/d' "$WORK/feed.txt"
printf '192.168.4.0/24 ; SBL1\n100.100.0.0/16 ; SBL2\n198.51.100.10/32 ; SBL3\n203.0.113.0/24 ; SBL4\n23.9.9.0/24 ; SBL5\n; EOF\n' >> "$WORK/feed.txt"

export DROP_CSCLI="$MOCK" DROP_IMPORT_LOCAL=1 DROP_SKIP_DOCKER_INSPECT=1
export DROP_STATE_DIR="$WORK/state" DROP_ENABLE_FILE="$WORK/enabled" DROP_PAUSE_FILE="$WORK/pause"
export DROP_LOG="$WORK/log" DROP_LOCK="$WORK/lock" DROP_MIN_ENTRIES=800
export DROP_HOME_WAN=198.51.100.10
export DROP_SOURCE=file DROP_FILE="$WORK/feed.txt" DROP_EXTRA_WHITELIST="23.9.9.9"

run() { bash "$SCRIPT" "$@" > "$WORK/out" 2> "$WORK/err"; echo $?; }

# 1) dry-run is the default and changes nothing
rc=$(run)
check "dry-run exits 0" "[ $rc = 0 ]"
check "dry-run reports fresh feed" "grep -q 'feed=fresh' $WORK/out"
check "dry-run plans 1000 additions" "grep -q 'plan: add=1000 ' $WORK/out"
check "dry-run skips 5 protected overlaps" "grep -q 'skipped_protected=5' $WORK/out"
check "dry-run writes no decisions" "[ \$(grep -c . $MOCK_DIR/decisions.tsv) = 1 ]"
check "dry-run saves no last-good" "[ ! -e $DROP_STATE_DIR/last-good.txt ]"

# 2) apply refused without enable file
rc=$(run --apply)
check "apply refused without enable file" "[ $rc = 3 ] && [ \$(grep -c . $MOCK_DIR/decisions.tsv) = 1 ]"

# 3) apply with enable file imports ranges only
touch "$DROP_ENABLE_FILE"
rc=$(run --apply)
check "apply exits 0" "[ $rc = 0 ]"
check "apply imported 1000 range decisions" "[ $(grep -c '^honksec/spamhaus-drop' $MOCK_DIR/decisions.tsv) = 1000 ]"
check "import used scope range and 72h" "grep -q '^72h,range,ban,45.0.0.0/24,honksec/spamhaus-drop$' $MOCK_DIR/last-import.csv"
check "protected ranges not imported" "! grep -qE '192\.168\.4\.0|100\.100\.0\.0|50\.4\.107\.58|69\.244\.156\.0|23\.9\.9\.0' $MOCK_DIR/last-import.csv"
check "last-good saved" "[ \$(grep -c . $DROP_STATE_DIR/last-good.txt) = 1005 ]"

# 4) refresh removes ranges no longer listed, keeps unrelated decisions
feed "$WORK/feed2.txt" 990
cp "$WORK/feed2.txt" "$DROP_FILE"
rc=$(run --apply)
check "refresh exits 0" "[ $rc = 0 ]"
check "refresh deleted 10 stale ranges" "[ $(grep -c '^honksec/spamhaus-drop' $MOCK_DIR/decisions.tsv) = 990 ]"
check "unrelated decision untouched" "grep -q 'crowdsecurity/http-probing' $MOCK_DIR/decisions.tsv"

# 5) failed download falls back to last-good and deletes nothing
export DROP_SOURCE=auto DROP_CURL=/bin/false
printf 'honksec/spamhaus-drop\trange\t192.0.2.0/24\n' >> "$MOCK_DIR/decisions.tsv"
rc=$(run --apply)
check "failed download exits 0 via last-good" "[ $rc = 0 ]"
check "failed download reports last-good" "grep -q 'feed=last-good' $WORK/out"
check "failed download deletes nothing" "grep -q '192.0.2.0/24' $MOCK_DIR/decisions.tsv && [ $(grep -c '^honksec/spamhaus-drop' $MOCK_DIR/decisions.tsv) = 991 ]"

# 6) truncated download is rejected, last-good kept
printf '#!/bin/bash\nwhile [ $# -gt 0 ]; do [ "$1" = -o ] && { head -n 100 "$WORKX/feed2.txt" > "$2"; exit 0; }; shift; done\n' > "$WORK/curl-trunc"
sed -i "s|\$WORKX|$WORK|" "$WORK/curl-trunc"; chmod +x "$WORK/curl-trunc"
export DROP_CURL="$WORK/curl-trunc"
rc=$(run --apply)
check "truncated download falls back to last-good" "[ $rc = 0 ] && grep -q 'feed=last-good' $WORK/out"
check "truncated download does not replace last-good" "[ \$(grep -c . $DROP_STATE_DIR/last-good.txt) = 990 ]"

# 7) fallback file (local threat-intel cache) is used when download fails
export DROP_CURL=/bin/false DROP_FALLBACK_FILE="$WORK/feed.txt"
rc=$(run --dry-run)
check "fallback cache used when download fails" "grep -q 'feed=fallback' $WORK/out"
unset DROP_FALLBACK_FILE

# 8) shrink protection
export DROP_HOME_WAN=198.51.100.10
export DROP_SOURCE=file
feed "$WORK/small.txt" 500
DROP_MIN_ENTRIES=100 DROP_FILE="$WORK/small.txt" bash "$SCRIPT" --dry-run > "$WORK/out" 2>&1
check "large shrink rejected, last-good used" "grep -q 'feed=last-good' $WORK/out"

# 9) allowlist unreadable: stop without changes
export DROP_FILE="$WORK/feed2.txt"
touch "$MOCK_DIR/allowlist-fail"
before=$(grep -c . "$MOCK_DIR/decisions.tsv")
rc=$(run --apply)
check "unreadable allowlist stops the run" "[ $rc = 1 ] && [ \$(grep -c . $MOCK_DIR/decisions.tsv) = $before ]"
rm -f "$MOCK_DIR/allowlist-fail"

# 10) import failure leaves decisions alone
touch "$MOCK_DIR/import-fail"
before=$(grep -c . "$MOCK_DIR/decisions.tsv")
rc=$(run --apply)
check "import failure exits 1 and changes nothing" "[ $rc = 1 ] && [ \$(grep -c . $MOCK_DIR/decisions.tsv) = $before ]"
rm -f "$MOCK_DIR/import-fail"

# 11) pause file
touch "$DROP_PAUSE_FILE"
rc=$(run --apply)
check "pause file skips the run" "[ $rc = 0 ] && grep -q paused $WORK/out"
rm -f "$DROP_PAUSE_FILE"

# 12) remove only DROP decisions
rc=$(run --remove)
check "remove without --yes refused" "[ $rc = 2 ]"
rc=$(run --remove --yes)
check "remove deletes only DROP decisions" "[ $rc = 0 ] && [ \$(grep -c . $MOCK_DIR/decisions.tsv) = 1 ] && grep -q 'crowdsecurity/http-probing' $MOCK_DIR/decisions.tsv"

# 13) real feed parses when provided
if [ -n "${DROP_REAL_FEED:-}" ] && [ -r "${DROP_REAL_FEED}" ]; then
  DROP_FILE="$DROP_REAL_FEED" bash "$SCRIPT" --dry-run > "$WORK/out" 2>&1
  check "real Spamhaus feed accepted" "grep -q 'feed=fresh' $WORK/out"
fi

echo "RESULT pass=$pass fail=$fail"
[ "$fail" = 0 ]
