# Testing

`mise run verify` runs these tasks in order: `fmt-check`, `coverage`, `lint`, `lint-shell`, `check-assets`, `security`, `build`, `repro` and `check-deb`. Each can also run alone. The commands below use the pinned tools from [`mise.toml`](../../mise.toml); install them with `mise install` first ([development.md](development.md)).

| Task | Purpose |
|------|---------|
| `mise run fmt` | formats Go (`gofmt -w`) and covered shell scripts (`shfmt -w`); changes files |
| `mise run fmt-check` | the same formatting check without changing files; the `required` workflow runs it |
| `mise run check` | fast local gate that needs no Docker: `fmt-check`, `lint`, `lint-shell` and `test`. A first run downloads Go modules and pinned tools, so it needs network access until the caches are warm |
| `mise run test` | `go test -race ./...` |
| `mise run coverage` | race tests with a coverage profile, then the 80% statement gate |
| `mise run lint` | pinned `golangci-lint run` |
| `mise run lint-shell` | `actionlint` (workflows, with ShellCheck on `run:` blocks) and `shellcheck` on tracked `*.sh` files |
| `mise run check-assets` | `promtool` check of `examples/prometheus.yml` and the exposition, plus the Grafana dashboard PromQL and metric-name test |
| `mise run security` | `gosec ./...`, `govulncheck` (full scan, via `scripts/govulncheck.sh`), `gitleaks git --redact .`, and `zizmor --offline --min-severity high .github` |
| `mise run build` | `go build -v .` |
| `mise run repro` | builds the release assets twice and compares them; see [release.md](release.md) |
| `mise run check-deb` | builds two package versions and tests install, upgrade, rollback, removal and purge in a disposable Debian container; needs Docker, see [Package check](#package-check) |
| `mise run fuzz` | fuzzes every `Fuzz*` target; not part of `verify`, see below |

`fmt-check` skips three shell scripts whose layout is deliberate: `packaging/debian/integration/guest.sh`, `scripts/check-deb.sh` and `scripts/pve-smart-collector.sh`. Every other tracked `*.sh` file is checked by shfmt and ShellCheck. On pull requests the `security` job runs govulncheck with `--new-since` against the base commit, so it fails only on called vulnerabilities that the change introduces; pushes to `main`, the schedule and `mise run security` run the full scan.

Testing rules, including the regression-test requirement, are in [CONTRIBUTING.md](../../CONTRIBUTING.md#testing-policy).

## Package check

`mise run check-deb` ([`scripts/check-deb.sh`](../../scripts/check-deb.sh)) builds two release versions, `v0.0.1` and `v0.0.2`, with `scripts/build-release.sh` into a `mktemp` directory. It needs Docker. Building the image pulls the pinned base image and installs packages, so it needs network access; the test container itself runs with none. The `required` workflow runs it as the `debian-package` job.

`check-deb` checks the packages on the host first: the checksums, the control fields, the file list, the ownership and modes, and that the packaged binary matches the standalone binary. The amd64 lifecycle then runs in a disposable container, and the guest script [`packaging/debian/integration/guest.sh`](../../packaging/debian/integration/guest.sh) covers the install, migration, upgrade, rollback, removal, purge and refusal cases described in [install.md](../admin/install.md) and [update.md](../admin/update.md).

The container is built from [`packaging/debian/integration`](../../packaging/debian/integration/Dockerfile) on a pinned Debian trixie image with systemd as PID 1. It runs with `--network none`, and the only host mount is the read-only package directory. The script removes the container and image on exit.

Not covered: arm64 and armhf packages are checked on the host only, not installed. The lifecycle runs on one Debian release, against no real Proxmox API.

## Coverage gate

`mise run coverage` runs `go test -race -covermode=atomic -coverprofile=coverage.out ./...` and then [`scripts/check-coverage.sh`](../../scripts/check-coverage.sh) with a threshold of 80. The script:

1. writes a per-function summary to `coverage-func.txt` and prints it;
2. prints the total statement coverage;
3. fails if the total is below 80%.

Both files are written to the repository root and are ignored by git. To read them:

- `coverage-func.txt` is the per-function table. Open it with any text viewer, or `less coverage-func.txt`. The last line is `total:`.
- `coverage.out` is the raw Go profile. To list it again, run `mise exec -- go tool cover -func=coverage.out`. For a browsable HTML report, run `mise exec -- go tool cover -html=coverage.out`, which opens a browser. To write the file instead, use a path outside the checkout, for example `-o "$(mktemp --suffix=.html)"`, so that git does not see an untracked file.

CI runs the same gate in the `test` job of [`required.yml`](../../.github/workflows/required.yml) and uploads `coverage.out` and `coverage-func.txt` as the `coverage` artifact.

## Fuzz tests

Six `Fuzz*` targets parse untrusted or hardware-supplied input:

| Target | Parses |
|--------|--------|
| `FuzzLoadFromFile` (`config/`) | YAML configuration, checked against the documented validation rules |
| `FuzzSmartData` (`collector/`) | SMART JSON written by `pve-smart-collector.sh` |
| `FuzzSensors` (`collector/`) | `sensors -j` output |
| `FuzzDiskstats` (`collector/`) | `/proc/diskstats` input |
| `FuzzCheckLatestVersion` (root) | GitHub release JSON, through asset selection and version checks |
| `FuzzDownloadChecksums` (root) | `checksums.txt` lines |

The seed inputs run in every `go test` and in required CI, so known edge cases stay covered. Active mutation does not run there. The fuzz targets make no network connections and read no real hardware: the two self-update targets serve responses from memory and never download or replace a binary.

Run all targets locally with `mise run fuzz` (60 seconds per target by default), or pass a time per target: `mise run fuzz -- 10s` or `FUZZTIME=10s mise run fuzz`. On a shared machine, limit CPU with `GOMAXPROCS=1`, for example `GOMAXPROCS=1 mise run fuzz -- 10s`. The script ([`scripts/fuzz.sh`](../../scripts/fuzz.sh)) fails if a target does not start or runs no inputs. Use 10 seconds or more per target: on 2026-12-26, a 1-second budget left four of six targets with `executed no inputs`, and the run failed.

To fuzz one target:

```bash
mise exec -- go test -run '^$' -fuzz '^FuzzSensors$' -fuzztime 30s -fuzzminimizetime 1s ./collector/
```

Use `mise exec --` so the pinned Go toolchain is used. `scripts/fuzz.sh` passes the same `-fuzzminimizetime 1s` flag.

When fuzzing finds a failure, Go writes the input to `testdata/fuzz/<Target>/<hash>` in the package directory. To reproduce it, keep the file there and run `mise exec -- go test -v -run 'FuzzSensors/<hash>' ./collector/`. Check that the output names `FuzzSensors/<hash>`: if the file is missing or in the wrong directory, the command still reports `ok`. To fix a failure, change the code, then keep the minimized input as a regression seed by committing it under `testdata/fuzz/<Target>/`. Committed seeds run in required CI from then on. Before committing an input, check that it holds no real credentials, token secrets or private hostnames; replace them with synthetic values if it does.

### Scheduled fuzzing

[`.github/workflows/fuzz.yml`](../../.github/workflows/fuzz.yml) runs `mise run fuzz` weekly (Wednesday 03:17 UTC) and can be started from the Actions tab (`workflow_dispatch`). It has a 20-minute job timeout. If a run fails, it uploads `testdata/fuzz/` as the `fuzz-testdata` artifact for 7 days. The job is not a required check and does not block merges.

To reproduce a CI failure, run `gh run download <run-id> -n fuzz-testdata` from the root of your checkout. The artifact keeps the package paths, for example `collector/testdata/fuzz/FuzzSensors/<hash>`, so the files land where Go reads them. If you download it elsewhere, copy its contents to the checkout root. Then run the failing input with `-v` as shown above.

## Asset checks

The repository checks the shipped assets in CI (`mise run check-assets`): [`examples/prometheus.yml`](../../examples/prometheus.yml) and the fixture-backed exposition are validated with the pinned `promtool`, and every dashboard PromQL query must parse and reference only metric names and labels that the exporter emits. The Go test `TestGrafanaDashboardContract` replaces Grafana variables and macros (`$node`, `$__range`) with fixed values before parsing. These checks confirm syntax and names, not that a panel shows correct data at runtime. The Prometheus lint reports only the published legacy names listed in the test suite; these names are kept for compatibility.
