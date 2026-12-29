#!/bin/bash
# ==================================================================================================
# trivy-compact-summary.sh - compact, read-only summary of the newest weekly Trivy report (optional).
# --------------------------------------------------------------------------------------------------
# What / why:
#  GooseSupply ranks container CVEs from a scheduled Trivy scan. The weekly
#  saved reports are often large (about 48 MB) because they keep full descriptions,
#  references and package lists. This script reduces the newest report folder on the host with jq to
#  the fields the ranking needs: image name, image id, repository digests, scan time, and one row
#  per vulnerability (id, package, installed version, fixed version, severity, CVSS). The result is
#  a few hundred KB and is cached, so repeated reads do not re-parse the raw reports.
#
# When / how it runs:
#  Called by goosesupply_weekly_summary.py (for example once a day).
#  It rebuilds the summary only when the newest report folder is newer than the cached summary.
#
# Inputs, config, state, logs:
#  Reports:  ./trivy-reports/<YYYY-MM-DD>/*.json   (written by trivy-weekly.sh)
#  Summary:  ./trivy-summary-cache/summary.json (created if missing)
#  Lock:     ./trivy-summary-cache/.lock
#  Overrides for tests: TRIVY_REPORT_ROOT, TRIVY_SUMMARY_DIR, TRIVY_SUMMARY_LOCK.
#
# Side effects / touches:
#  Reads reports; writes only its own summary file. Never runs Trivy, never pulls, updates,
#  restarts or patches anything.
#
# Output:
#  The summary JSON on stdout. Errors go to stderr with a non-zero exit.
#  Usage: bash trivy-compact-summary.sh [--force]
# ==================================================================================================
set -u
R=${TRIVY_REPORT_ROOT:-./trivy-reports}
C=${TRIVY_SUMMARY_DIR:-./trivy-summary-cache}
LOCK=${TRIVY_SUMMARY_LOCK:-./trivy-summary-cache/.lock}
OUT=$C/summary.json
force=0; [ "${1:-}" = "--force" ] && force=1

command -v jq >/dev/null 2>&1 || { echo "jq missing" >&2; exit 1; }
d=$(ls -1d "$R"/20??-??-?? 2>/dev/null | sort | tail -1)
[ -n "$d" ] || { echo "no weekly Trivy report" >&2; exit 1; }
day=${d##*/}

mkdir -p "$C" && chmod 700 "$C" || exit 1
exec 9>"$LOCK"
flock -w 60 9 || { echo "summary busy" >&2; exit 1; }

# Reuse the cached summary when it already describes the newest report folder and is newer than it.
if [ "$force" -eq 0 ] && [ -s "$OUT" ] && [ ! "$d" -nt "$OUT" ] \
   && jq -e --arg day "$day" '.schema == "honksec-trivy-compact-v1" and .report_date == $day' "$OUT" >/dev/null 2>&1; then
  cat "$OUT"
  exit 0
fi

tmp=$(mktemp "$C/.summary.XXXXXX") || exit 1
images="$tmp.images"
trap 'rm -f "$tmp" "$images"' EXIT
: > "$images"
bad=0
for f in "$d"/*.json; do
  [ -f "$f" ] || continue
  # One compact object per image. CVSS is the highest V3/V4 base score Trivy recorded, if any.
  if ! nice -n 19 ionice -c3 jq -c '{
        ArtifactName: .ArtifactName,
        CreatedAt: (.CreatedAt // ""),
        Metadata: {ImageID: (.Metadata.ImageID // ""), RepoDigests: (.Metadata.RepoDigests // []),
                   RepoTags: (.Metadata.RepoTags // [])},
        vulns: ([.Results[]?.Vulnerabilities[]? | {
                  id: .VulnerabilityID, pkg: (.PkgName // ""), installed: (.InstalledVersion // ""),
                  fixed: (.FixedVersion // ""), sev: (.Severity // "UNKNOWN"),
                  cvss: (((.CVSS // {}) | [to_entries[]?.value | (.V3Score // .V40Score // empty)]) | max // null)
                }] | unique_by([.id, .pkg, .installed]))
      }' "$f" >> "$images" 2>/dev/null; then
    bad=$((bad+1))
  fi
done

# Wrap the per-image objects. Reports that failed to parse are counted, not fatal,
# unless nothing could be read at all.
if ! jq -s --arg day "$day" --argjson bad "$bad" --arg built "$(date -Iseconds)" '{
      schema: "honksec-trivy-compact-v1", report_date: $day, built_at: $built,
      unreadable_reports: $bad, images: .}' "$images" > "$tmp"; then
  echo "could not build summary" >&2; exit 1
fi
n=$(jq '.images | length' "$tmp")
if [ "$n" -eq 0 ]; then echo "newest report folder $day has no readable image reports" >&2; exit 1; fi
chmod 600 "$tmp"
mv -f "$tmp" "$OUT"
cat "$OUT"
