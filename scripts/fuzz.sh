#!/bin/sh
# Run every fuzz target for FUZZTIME (default 30s, a smoke run; the M2 campaign used 8m-15m each). Logs to stdout.
# A crash leaves its input in <pkg>/testdata/fuzz/<Target>/ (commit it as a regression seed) and fails the script.
#   FUZZTIME=8m scripts/fuzz.sh [pkg-pattern]
set -u
cd "$(dirname "$0")/.."
T=${FUZZTIME:-30s}
fail=0
count=0
for pkg in $(go list ./... | grep "${1:-.}"); do
  for target in $(go test -list '^Fuzz' "$pkg" 2>/dev/null | grep '^Fuzz'); do
    count=$((count + 1))
    start=$(date -u +%FT%TZ)
    out=$(go test "$pkg" -run '^$' -fuzz "^${target}\$" -fuzztime "$T" 2>&1); rc=$?
    last=$(printf '%s\n' "$out" | grep -E '^fuzz: elapsed' | tail -1)
    echo "$start $pkg $target rc=$rc $last"
    if [ $rc -ne 0 ]; then printf '%s\n' "$out" | tail -30; fail=1; fi
  done
done
# a floor, so a refactor that loses targets (or a pattern that matches none) cannot pass silently
if [ -z "${1:-}" ] && [ "$count" -lt "${MIN_FUZZ_TARGETS:-26}" ]; then
  echo "only $count fuzz targets found, expected at least ${MIN_FUZZ_TARGETS:-26}"; fail=1
fi
echo "$count fuzz targets"
exit $fail
