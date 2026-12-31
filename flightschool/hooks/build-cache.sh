#!/bin/bash
# build-cache.sh - example FlightSchool hook: busy while a Bazel build uses its cache.
# Looks for the command a person or script started. The Bazel server stays in memory after a build and
# does not count.
# Exit status: 0 not busy, 1 busy, 2 cannot tell.
command -v pgrep >/dev/null || exit 2
pgrep -f '(^|/)(bazel|bazelisk)(-[^ /]+)?( [^ ]+)* (build|test|run|coverage|fetch)( |$)' >/dev/null || exit 0
echo "a Bazel build is running"
exit 1
