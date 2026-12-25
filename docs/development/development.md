# Development

The Go toolchain is selected from `go.mod` by [mise](https://mise.jdx.dev/), while `mise.toml` pins golangci-lint, actionlint, ShellCheck and promtool. From the repository root:

```bash
mise install
mise run verify
```

The existing `make build` and `make test` commands still work with an installed Go toolchain. What `mise run verify` runs, in order, and the individual tasks are in [testing.md](testing.md).

For the engineering, metrics, security, test and release-quality contracts, start with [AGENTS.md](../../AGENTS.md). Contribution rules are in [CONTRIBUTING.md](../../CONTRIBUTING.md). Releases are described in [release.md](release.md).
