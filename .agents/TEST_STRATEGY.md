# Test strategy

## Required baseline
- `mise run test`: Go unit/regression suite with `-race`; PR CI also records coverage.
- `mise run lint`: pinned golangci-lint.
- `mise run lint-shell`: pinned actionlint (workflows, including ShellCheck on `run:` blocks) and ShellCheck on tracked `*.sh` files.
- `mise run build`: compile the exporter.
- `mise run check-deb` (required CI `debian-package` job, needs Docker): builds two package versions and tests install, upgrade, rollback, removal and purge under systemd in a disposable Debian container.
- An applicable test failure is a release blocker; don't skip it or replace behavior tests with superficial mocks of the functions under test.

## Deterministic Proxmox API tests
Use Go `httptest`/TLS servers and realistic JSON fixtures, not a live hypervisor. Cover token and password auth, expired and concurrently refreshed tickets, unauthorized and insufficient-ACL responses, bad/empty/malformed data, escaped paths, timeouts, server errors, oversized responses and bounded retries. Preserve the existing `collector/*_test.go` regression coverage.

## Metric contracts
Assert actual Prometheus metric-family names, types, label keys, exact values, stable units and deliberate series omission on partial failures. Test stopped guests, inaccessible nodes/storage, unavailable local data, empty cluster responses and concurrent scrapes as appropriate. Avoid false-positive tests that only assert a function returned without panic.

The complete fixture-backed scrape is the golden contract (`collector/scrape_contract_test.go`, expected output in `collector/testdata/complete_scrape.prom`). It gathers through a pedantic registry and compares exact HELP, TYPE, label sets and values with `testutil.GatherAndCompare`, and asserts the exact family set. Local-host families (SMART, diskstats, sensors, ZFS ARC) are enabled from fixtures and gathered and linted in the same run, but are left out of the golden file because they carry the runtime hostname; `collector/local_sources_test.go` compares their exact exposition. Wall-clock families (certificate expiry, scrape duration) and `build_info` are checked for presence and sanity, not compared. To update the golden after an intentional metric change, run `PVE_UPDATE_GOLDEN=1 go test -run TestCompleteScrapeGoldenContract ./collector/` and review the diff. Lint findings on the complete scrape are allowed only from the explicit `legacyLintExceptions` list (published names kept for compatibility); any new finding fails.

## Observability assets
`mise run check-assets` (required CI) validates `examples/prometheus.yml` and the complete exposition with the pinned `promtool`. Lint findings are accepted only when they match an entry of `legacyLintExceptions`, which stays the single source of truth. promtool lints the golden exposition, which excludes `localFamilies`; `TestCompleteScrapeLintFindings` lints the full family set, local families included, against the same exceptions. `TestGrafanaDashboardContract` (`collector/dashboard_contract_test.go`) parses every dashboard target, including nested rows, with the official PromQL parser after substituting Grafana variables and macros with fixed values. It checks each metric name and label against the complete scrape's families and rejects unknown references. This proves syntax and metric/label agreement, not runtime correctness. Negative cases in the same file cover unknown names, invalid PromQL and unresolved variables.

## Hardware and update logic
Use fixture-backed or temporary simulated local files, SMART JSON and sensor command output. Verify malformed/stale/permission cases. For self-update test asset selection, checksums, failure cleanup and architecture limitations without actually replacing a real executable or restarting systemd.

## Evidence
Explain what tests really exercised, not what they were assumed to prove. Diagnose and fix flakes and races; don't weaken assertions. Any untested hardware/live PVE case should be called out rather than silently marked verified.
