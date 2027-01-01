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

## Risk-scaled depth
Test depth follows the risk, complexity and impact of the change. Credentials, TLS, path escaping, self-update, release and metric names carry the deepest coverage. Test public behaviour, contracts, regressions and security invariants at the smallest scope that proves them. Inspect and reuse or extend existing tests first. Do not add tests that duplicate other tests, assert fixture contents, assert incidental detail, or exist only to meet a count. Do not add abstractions or custom test frameworks to support a test. Do not test documentation wording, test-double internals or test scaffolding; do not add speculative low-value cases, complex fixtures or duplicate coverage across layers. Do not write tests of tests or fixtures unless a concrete failure would invalidate important evidence or isolation. Do not set test-count targets or layer ratios.

## Bug fixes and evidence
A bug fix needs behavioural regression coverage of the reported failure and its boundary, judged against the acceptance criteria and expected behaviour. An existing test may serve if it covers that behaviour. No one may ask for or require proof that a test fails on old or broken code: no mutants or mutation matrix, no reverting working code, no deliberately broken implementations, no pre-fix runs. Its absence is not a review finding; a concrete behavioural coverage gap is. Negative and security cases are required for auth, path, size, timeout, checksum and permission behaviour. The full suite must pass before merge. The `required.yml` jobs run its steps directly, not the `check` or `verify` aggregates: `test` runs fmt-check, race tests with coverage, the 80% coverage gate, golangci-lint, `lint-shell`, `check-assets` and build; `security` runs gosec, govulncheck, gitleaks and zizmor; `reproducible-build` runs `repro`; `debian-package` runs `check-deb`; and the aggregate `required` check requires all four. The `reproducible-build` job runs `scripts/check-reproducible.sh` directly, the same script that `mise run repro` runs. `mise run verify` covers every required step: `fmt-check`, `coverage` (race tests, coverage and the 80% gate), `lint`, `lint-shell`, `check-assets`, `security` (full-mode govulncheck), `build`, `repro` and `check-deb`. The one CI-only step it omits is the pull-request `govulncheck --new-since` run. `mise run check` is a fast subset (fmt-check, lint, lint-shell, test). It has no coverage gate and does not run check-assets, security, repro, build or check-deb.

Tests use only local fixtures, `httptest` servers and temporary files. They need no paid external service and no production credentials. Explain what tests actually exercised, not what they were assumed to prove. Diagnose and fix flakes and races; do not weaken assertions. Call out any untested hardware or live PVE case rather than marking it verified.

Removing, replacing or consolidating a redundant, obsolete, brittle or low-value test within an authorized task does not need owner approval, if meaningful coverage and required gates are preserved. The pull request must explain the removal or replacement and its reason.

## Skips and inherited gaps
A skipped test is not a passing test. The Go tests call `t.Skip` in three places:
- `collector/local_sources_test.go`: the unreadable-file case is skipped when the process runs as root, because root bypasses file permissions. A root run does not exercise that case.
- `selfupdate_test.go`: symlink cases are skipped when symlinks cannot be created.
- `collector/scrape_contract_test.go`: the golden comparison is skipped when `PVE_UPDATE_GOLDEN=1` rewrites the file, so that run compares nothing.

Any new skip needs a stated reason and must not hide a case that should run in CI. A missing tool (such as `jq`) is a test failure, not a skip: the test must fail with a message that names the tool.

Known gaps that tests do not cover:
- No live Proxmox VE host or version is tested. Compatibility with a particular PVE release is unverified unless a release note says so.
- No physical hardware is tested for ZFS, SMART, sensors or disk I/O beyond fixtures and temporary files.
- Self-update is not tested by replacing a real executable or restarting systemd.
- The ARMv7 self-update asset-name mismatch is a documented limitation (`docs/ROADMAP.md`), not a test result.

## Baseline commands
Run these from the repository root after `mise install`:
- `mise run fmt-check`: formatting without changing files (gofmt, shfmt).
- `mise run check`: fmt-check, lint, lint-shell and test. No Docker.
- `mise run security`: gosec, govulncheck (through `scripts/govulncheck.sh`), gitleaks and zizmor (offline, high severity).
- `mise run verify`: the full gate, including coverage (80% statement floor enforced by `scripts/check-coverage.sh`), `check-assets`, build, `repro` and `check-deb` (Docker).

The 80% statement floor is the only coverage gate. This document sets no other coverage quota.
