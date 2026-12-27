# Development

Contribution rules are in [CONTRIBUTING.md](../../CONTRIBUTING.md). The engineering contracts are in [AGENTS.md](../../AGENTS.md) and `.agents/`.

## Toolchain with mise

[mise](https://mise.jdx.dev/) provides every tool the repository uses:

- **Go** is not pinned in `mise.toml`. It comes from the `go` line in `go.mod`, because `mise.toml` sets `idiomatic_version_file_enable_tools = ["go"]`. Go is deliberately left out of `mise.lock` (`lockfile_idiomatic_version_files = false`). mise downloads the Go archive and checks it against the `.sha256` file served from the same download host (`dl.google.com`). This is a same-origin check, not a digest committed to this repository, so it guards against corruption and a mismatched mirror but not against a compromised host. A `go.mod`-only bump installs with `mise install --locked` and needs no lock update. Every other tool stays in `mise.lock` and is checked against it. A mise older than the CI pin (`.github/actions/setup-mise/action.yml`) does not know `lockfile_idiomatic_version_files` and can fail on a Go bump or rewrite `mise.lock`; run `mise self-update` to at least the version CI pins.
- **Pinned tools** are listed in the `[tools]` section of [`mise.toml`](../../mise.toml): golangci-lint, actionlint, ShellCheck, shfmt, gosec, gitleaks, zizmor, promtool (Prometheus), govulncheck, jq (reads govulncheck's JSON in `scripts/govulncheck.sh`), and nFPM, which builds the Debian packages (see [release.md](release.md)). Their versions are in that file; do not copy them into other documents.

From the repository root:

```bash
mise install          # installs Go and the pinned tools
mise run verify       # the full local gate; needs Docker for check-deb; see testing.md
```

`mise install` is safe to run repeatedly. To check that the tools are present without running the gate, run `mise exec -- go version` and `mise exec -- golangci-lint version`.

The `[tasks]` section of `mise.toml` defines each check, such as `mise run test`, `mise run coverage` or `mise run lint`. The tasks and what each one runs are listed in [testing.md](testing.md). The Makefile targets `make build`, `make test` and `make lint` run `go build`, `go test -race` and `golangci-lint` from `PATH`. They do not use the pinned tool versions or the coverage gate.

## Where each pin lives

| Pin | File |
|-----|------|
| Go version | `go.mod` (read by mise) |
| Lint, format, security and asset tool versions | `mise.toml` `[tools]` |
| Tool archive checksums | `mise.lock` (committed; `mise install --locked` checks it). Go is excluded: its archive is checked against the same-origin `.sha256` at install time (see above) |
| mise itself: version and SHA-256 of the binary | `.github/actions/setup-mise/action.yml` (Renovate updates both together) |
| Go module dependencies | `go.mod`, `go.sum` (Renovate updates both) |
| GitHub Actions | `.github/workflows/*.yml` and `.github/actions/setup-mise/action.yml`, each `uses:` pinned to a full commit SHA |

Renovate proposes updates for these files (`renovate.json`).

## Next steps

- Tests, coverage and fuzzing: [testing.md](testing.md)
- Reproducible builds, release assets and provenance: [release.md](release.md)
