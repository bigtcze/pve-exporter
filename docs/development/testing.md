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

Testing rules, including the 80% coverage gate and the regression-test requirement, are in [CONTRIBUTING.md](../../CONTRIBUTING.md#testing-policy).

## Asset Checks

The repository checks the shipped assets in CI (`mise run check-assets`): [`examples/prometheus.yml`](../../examples/prometheus.yml) and the fixture-backed exposition are validated with the pinned `promtool`, and every dashboard PromQL query must parse and reference only metric names and labels that the exporter emits. Grafana variables and macros (`$node`, `$__range`) are replaced with fixed values before parsing. These checks confirm syntax and names, not that a panel shows correct data at runtime. The Prometheus lint reports only the published legacy names listed in the test suite; these names are kept for compatibility.
