# Testing

`mise run verify` runs these tasks in order: `coverage` (race tests with the 80% statement gate), `lint`, `lint-shell` (actionlint for the GitHub workflows, including ShellCheck on their `run:` blocks, and ShellCheck on tracked `*.sh` files), `check-assets` (promtool checks of the Prometheus config and exposition, and the Grafana dashboard PromQL contract), `security` (gosec, govulncheck and gitleaks), `build`, and `repro` (a two-build reproducibility check). You can run each one separately, for example `mise run test`, `mise run lint`, `mise run lint-shell`, or `mise run build`.

Individual tasks:

| Task | Purpose |
|------|---------|
| `mise run test` | `go test -race ./...` |
| `mise run coverage` | race tests with coverage profile and the 80% gate |
| `mise run lint` | pinned `golangci-lint run` |
| `mise run lint-shell` | `actionlint` (workflows, with ShellCheck on `run:` blocks) and `shellcheck` on tracked `*.sh` files |
| `mise run security` | `gosec ./...`, `govulncheck ./...`, `gitleaks git --redact .` |
| `mise run build` | `go build -v .` |
| `mise run check-assets` | `promtool` check of `examples/prometheus.yml` and the complete exposition, plus the Grafana dashboard PromQL and metric-name contract test |
| `mise run repro` | builds the release assets twice and compares checksums |
| `mise run fuzz` | actively fuzzes every `Fuzz*` target, 60s each by default; not part of `verify` |

Testing rules, including the 80% coverage gate and the regression-test requirement, are in [CONTRIBUTING.md](../../CONTRIBUTING.md#testing-policy).

## Fuzz Tests

Six `Fuzz*` targets parse untrusted or hardware-supplied input:

| Target | Parses |
|--------|--------|
| `FuzzLoadFromFile` (`config/`) | YAML configuration, checked against the documented validation rules |
| `FuzzSmartData` (`collector/`) | SMART JSON written by `pve-smart-collector.sh` |
| `FuzzSensors` (`collector/`) | `sensors -j` output |
| `FuzzDiskstats` (`collector/`) | `/proc/diskstats` in a temporary proc mount point |
| `FuzzCheckLatestVersion` (root) | GitHub release JSON, through asset selection and version checks |
| `FuzzDownloadChecksums` (root) | `checksums.txt` lines |

Targets run their seed inputs in every `go test` and in required CI, so known edge cases stay covered. Active mutation does not run there. The fuzz targets make no network connections and read no real hardware: the two self-update targets serve responses from memory and never download or replace a binary.

Run all targets locally with `mise run fuzz`, or pass a time per target (`mise run fuzz -- 10s` or `FUZZTIME=10s mise run fuzz`). To fuzz one target, run `go test -run '^$' -fuzz '^FuzzSensors$' -fuzztime 30s -fuzzminimizetime 1s ./collector/`. `mise run fuzz` sets the same `-fuzzminimizetime 1s` flag. On a shared machine, limit CPU with `GOMAXPROCS=1`, for example `GOMAXPROCS=1 mise run fuzz -- 10s`. The script fails if a target does not start or runs no inputs.

When fuzzing finds a failure, Go writes the input to `testdata/fuzz/<Target>/<hash>` in the package directory. To reproduce it, copy the file from the CI artifact `fuzz-testdata` into the same place and run `go test -run 'FuzzSensors/<hash>' ./collector/`. To fix a failure, change the code, then keep the minimized input as a regression seed by committing it under `testdata/fuzz/<Target>/`. Committed seeds run in required CI from then on. Before committing an input, check that it holds no real credentials, token secrets or private hostnames; replace them with synthetic values if it does.

The scheduled workflow `.github/workflows/fuzz.yml` runs on a weekly schedule and can also be started manually from the Actions tab (`workflow_dispatch`). It runs `mise run fuzz` for 60s per target inside a 20-minute job timeout. If a run fails, it uploads `testdata/fuzz/` as the `fuzz-testdata` artifact for 7 days. The fuzz job is not a required check and does not block merges, so review its results.

## Asset Checks

The repository checks the shipped assets in CI (`mise run check-assets`): [`examples/prometheus.yml`](../../examples/prometheus.yml) and the fixture-backed exposition are validated with the pinned `promtool`, and every dashboard PromQL query must parse and reference only metric names and labels that the exporter emits. Grafana variables and macros (`$node`, `$__range`) are replaced with fixed values before parsing. These checks confirm syntax and names, not that a panel shows correct data at runtime. The Prometheus lint reports only the published legacy names listed in the test suite; these names are kept for compatibility.
