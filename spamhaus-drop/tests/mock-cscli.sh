#!/bin/bash
# Fake "docker exec -i crowdsec cscli" for spamhaus-drop-sync tests.
# State lives in $MOCK_DIR: decisions.tsv (scenario scope value), calls.log, allowlist.json.
echo "$*" >> "$MOCK_DIR/calls.log"
case "$1 $2" in
  "allowlists inspect")
    [ -e "$MOCK_DIR/allowlist-fail" ] && exit 1
    cat "$MOCK_DIR/allowlist.json" ;;
  "decisions list")
    printf '[\n {"decisions": [\n'
    awk -F'\t' 'BEGIN{first=1} { if (!first) printf ",\n"; first=0; printf "  {\"scenario\":\"%s\",\"scope\":\"%s\",\"value\":\"%s\",\"origin\":\"cscli-import\",\"type\":\"ban\"}", $1, $2, $3 } END{printf "\n"}' "$MOCK_DIR/decisions.tsv"
    printf ' ]}\n]\n' ;;
  "decisions import")
    f=""; prev=""
    for a in "$@"; do [ "$prev" = "-i" ] && f="$a"; prev="$a"; done
    [ -e "$MOCK_DIR/import-fail" ] && { echo "mock import failure" >&2; exit 1; }
    cp "$f" "$MOCK_DIR/last-import.csv"
    tail -n +2 "$f" | while IFS=, read -r dur scope type value reason; do
      grep -vF "${reason}	${scope}	${value}" "$MOCK_DIR/decisions.tsv" > "$MOCK_DIR/d.tmp" || true
      printf '%s\t%s\t%s\n' "$reason" "$scope" "$value" >> "$MOCK_DIR/d.tmp"
      mv "$MOCK_DIR/d.tmp" "$MOCK_DIR/decisions.tsv"
    done
    echo imported ;;
  "decisions delete")
    scen=""; scope=""; value=""
    shift 2
    while [ $# -gt 0 ]; do
      case "$1" in
        --scenario) scen="$2"; shift 2 ;;
        --scope) scope="$2"; shift 2 ;;
        -r) scope="range"; value="$2"; shift 2 ;;
        --value) value="$2"; shift 2 ;;
        *) shift ;;
      esac
    done
    awk -F'\t' -v s="$scen" -v sc="$scope" -v v="$value" '!($1 == s && (sc == "" || tolower($2) == tolower(sc)) && (v == "" || $3 == v))' "$MOCK_DIR/decisions.tsv" > "$MOCK_DIR/d.tmp"
    mv "$MOCK_DIR/d.tmp" "$MOCK_DIR/decisions.tsv" ;;
  *) echo "mock: unsupported $*" >&2; exit 1 ;;
esac
