#!/usr/bin/env bash
# Usage: scripts/fuzz.sh [fuzz-time]   (or FUZZTIME=10s scripts/fuzz.sh)
#
# Actively fuzzes every Fuzz* target in the module, one target at a time, for
# fuzz-time each (default 60s). Seed inputs already run in ordinary `go test` and
# required CI; this is the separate, time-bounded mutation run used by the
# scheduled workflow (.github/workflows/fuzz.yml).
#
# A target must start and execute inputs. A target that reports no positive exec
# count fails the run, because `go test -fuzz` exits 0 when nothing matches.
# A failing target does not stop the others; the script exits non-zero at the end.
set -euo pipefail

fuzztime="${1:-${FUZZTIME:-60s}}"
if ! [[ "$fuzztime" =~ ^[0-9]+(ms|s|m|h)$ ]]; then
  echo "fuzz: fuzz time must be a duration such as 10s, got: $fuzztime" >&2
  exit 2
fi

if ! packages="$(go list ./...)"; then
  echo "fuzz: go list ./... failed" >&2
  exit 1
fi
mapfile -t pkgs <<<"$packages"

log="$(mktemp)"
trap 'rm -f "$log"' EXIT

targets=0
failures=0
for pkg in "${pkgs[@]}"; do
  [[ -z "$pkg" ]] && continue
  if ! listing="$(go test -list '^Fuzz' "$pkg")"; then
    echo "fuzz: go test -list failed for $pkg" >&2
    exit 1
  fi
  mapfile -t names < <(grep -E '^Fuzz[[:alnum:]_]*$' <<<"$listing" || true)

  for name in "${names[@]}"; do
    [[ -z "$name" ]] && continue
    targets=$((targets + 1))
    echo "==> $pkg $name (fuzztime $fuzztime)"

    # Cap minimization at 1s: Go's 60s default can starve the target's whole budget.
    status=0
    go test -run '^$' -fuzz "^${name}\$" -fuzztime "$fuzztime" -fuzzminimizetime 1s "$pkg" >"$log" 2>&1 || status=$?
    execs="$(awk -F'execs: ' '/execs: /{split($2, a, /[^0-9]/); if (a[1] + 0 > max) max = a[1] + 0} END {print max + 0}' "$log")"

    if [[ "$status" -ne 0 ]]; then
      failures=$((failures + 1))
      echo "fuzz: $name FAILED (exit $status, execs $execs)" >&2
      tail -n 40 "$log" >&2
    elif [[ "$execs" -le 0 ]]; then
      failures=$((failures + 1))
      echo "fuzz: $name executed no inputs" >&2
      tail -n 40 "$log" >&2
    else
      echo "fuzz: $name ok (execs $execs)"
    fi
  done
done

if [[ "$targets" -eq 0 ]]; then
  echo "fuzz: no Fuzz targets found" >&2
  exit 1
fi

echo "fuzz: $targets targets, $failures failed"
[[ "$failures" -eq 0 ]]
