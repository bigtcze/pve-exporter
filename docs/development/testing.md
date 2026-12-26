# Testing

`mise run verify` runs these tasks in order: `coverage`, `lint`, `lint-shell`, `check-assets`, `security`, `build`, `repro` and `check-deb`. Each can also run alone. The commands below use the pinned tools from [`mise.toml`](../../mise.toml); install them with `mise install` first ([development.md](development.md)).

| Task | Purpose |
|------|---------|
| `mise run test` | `go test -race ./...` |
| `mise run coverage` | race tests with a coverage profile, then the 80% statement gate |
| `mise run lint` | pinned `golangci-lint run` |
| `mise run lint-shell` | `actionlint` (workflows, with ShellCheck on `run:` blocks) and `shellcheck` on tracked `*.sh` files |
| `mise run check-assets` | `promtool` check of `examples/prometheus.yml` and the exposition, plus the Grafana dashboard PromQL and metric-name test |
| `mise run security` | `gosec ./...`, `govulncheck ./...`, `gitleaks git --redact .` |
| `mise run build` | `go build -v .` |
| `mise run repro` | builds the release assets twice and compares them; see [release.md](release.md) |
| `mise run check-deb` | builds two package versions and tests install, upgrade, rollback, removal and purge in a disposable Debian container; needs Docker, see [Package check](#package-check) |
| `mise run fuzz` | fuzzes every `Fuzz*` target; not part of `verify`, see below |

Testing rules, including the regression-test requirement, are in [CONTRIBUTING.md](../../CONTRIBUTING.md#testing-policy).

## Package check

`mise run check-deb` ([`scripts/check-deb.sh`](../../scripts/check-deb.sh)) builds two release versions, `v0.0.1` and `v0.0.2`, with `scripts/build-release.sh` into a `mktemp` directory. It needs Docker. Building the image pulls the pinned base image and installs packages, so it needs network access; the test container itself runs with none. The `required` workflow runs it as the `debian-package` job.

On the host, it checks each release's `checksums.txt`, then each `.deb` for amd64, arm64 and armhf:

- `Architecture` and `Version` in the control data;
- the file list: the binary, the unit, `config.example.yml` and the copyright file, and nothing else;
- every entry owned by `root:root`, with modes `0755` for the binary and `0644` for the others;
- the packaged binary is byte-identical to the standalone binary of the same release.

It then runs the lifecycle for amd64 only, in a disposable container. The container is built from [`packaging/debian/integration`](../../packaging/debian/integration/Dockerfile), a pinned Debian trixie image with systemd as PID 1. It is started with `--network none`, a private cgroup namespace and `SYS_ADMIN`, with AppArmor unconfined for systemd. The only host mount is the read-only package directory. The container and image are removed on exit, and the container name includes the script's PID.

The guest script, [`packaging/debian/integration/guest.sh`](../../packaging/debian/integration/guest.sh), checks these, in order:

- Migration: a refused install over a manual unit and binary changes neither file; after the manual files are moved aside, the install keeps the configuration and the account UID, and does not enable or start the service.
- Purge after migration removes `config.yml` and the empty directory.
- An account that has no group is kept, its group is created, and the service is not enabled.
- A fresh install creates the account and a configuration equal to `config.example.yml`, with no enablement.
- After an edit, `enable --now` runs the old version and its metrics report it.
- `-selfupdate` refuses the package-managed binary, names the package, and leaves the binary and the process unchanged.
- Upgrade and rollback keep the configuration byte-identical and enabled, and the metrics report the expected version.
- An upgrade while stopped and disabled stays stopped and disabled.
- A failed restart on upgrade leaves the package `install ok installed` with a warning, and `dpkg --audit` is clean.
- Remove deletes the unit, binary and enablement link, stops the service and keeps the configuration.
- Reinstall keeps the configuration and does not enable the service.
- Purge with an operator-added file removes `config.yml`, keeps that file and the account.

Not covered: arm64 and armhf packages are built and checked on the host only, not installed. Docker-run checks cover one Debian release, and no real Proxmox API. `check-deb` also does not check the SMART script, which the package does not ship.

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
