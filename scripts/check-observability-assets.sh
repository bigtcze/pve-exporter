#!/usr/bin/env bash
# Usage: scripts/check-observability-assets.sh
#
# Validates the Prometheus assets with the pinned promtool:
#   1. examples/prometheus.yml must pass promtool's configuration check.
#   2. The golden exposition (collector/testdata/complete_scrape.prom) must parse, and
#      every promtool lint finding must be a documented legacy exception. The golden
#      file leaves out localFamilies (hardware and ZFS families, which depend on the
#      runtime hostname). TestCompleteScrapeLintFindings lints the full family set,
#      local families included, against the same exceptions.
#
# Exceptions are not duplicated here. A finding is accepted only when the exact
# {"<metric>", `<text>`} entry exists in legacyLintExceptions in
# collector/scrape_contract_test.go, which stays the single source of truth.
#
# Dashboard PromQL and metric names are checked by the Go test
# TestGrafanaDashboardContract (collector/dashboard_contract_test.go).
set -euo pipefail

config="examples/prometheus.yml"
exposition="collector/testdata/complete_scrape.prom"
exceptions="collector/scrape_contract_test.go"

if ! command -v promtool >/dev/null; then
  echo "check-observability-assets: promtool not found on PATH (run via mise)" >&2
  exit 1
fi
for f in "$config" "$exposition" "$exceptions"; do
  if [[ ! -f "$f" ]]; then
    echo "check-observability-assets: missing file: $f" >&2
    exit 2
  fi
done

promtool --version 2>&1 | head -n 1

promtool check config "$config"

# promtool exits 0 when clean, 3 when it reports lint findings, and 1 on a parse
# error. Lint findings are written to stderr, so both streams are captured. Anything
# other than 0 or 3 fails the check.
findings="$(mktemp)"
trap 'rm -f "$findings"' EXIT

status=0
promtool check metrics < "$exposition" > "$findings" 2>&1 || status=$?
if [[ "$status" -ne 0 && "$status" -ne 3 ]]; then
  cat "$findings" >&2
  echo "check-observability-assets: promtool check metrics failed (exit $status) on $exposition" >&2
  exit 1
fi

if [[ "$status" -eq 3 && ! -s "$findings" ]]; then
  echo "check-observability-assets: promtool reported findings (exit 3) but printed none to check" >&2
  exit 1
fi

unexpected=0
while IFS= read -r line; do
  [[ -z "$line" ]] && continue
  metric="${line%% *}"
  text="${line#* }"
  if ! grep -F -q -- "{\"${metric}\", \`${text}\`}" "$exceptions"; then
    echo "check-observability-assets: unexpected promtool finding: $line" >&2
    unexpected=1
  fi
done < "$findings"
if [[ "$unexpected" -ne 0 ]]; then
  exit 1
fi

echo "check-observability-assets: passed (lint findings, if any, are documented legacy exceptions)"
