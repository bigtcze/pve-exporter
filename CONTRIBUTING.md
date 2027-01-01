# Contributing

Thank you for helping improve pve-exporter. This project is maintained by one person (see [GOVERNANCE.md](GOVERNANCE.md)), so clear reports and focused changes make the biggest difference.

## Reporting Bugs and Requesting Features

Use [GitHub Issues](https://github.com/bigtcze/pve-exporter/issues). Before filing:

- search existing issues;
- include the exporter version (`pve-exporter -version`), the installation method and the Proxmox VE version;
- describe the observed and expected behaviour, and the metric names or configuration keys involved.

**Never post credentials, API tokens, passwords, hostnames you consider private, or dumps of real metrics.** Redact them first. A minimal, synthetic example is always preferred.

Security problems must not be reported in issues. Follow [SECURITY.md](.github/SECURITY.md).

Discussions are not enabled for this repository; use Issues for questions as well.

## Pull Request Workflow

1. Open an issue first for anything beyond a small fix, so the change can be discussed.
2. Fork or branch from `main`, and keep each pull request focused on one change.
3. Run the local checks described below. CI runs the same gates on every pull request to `main`.
4. Describe what changed, why, and how it was verified. Link the related issue.
5. Expect review feedback. The maintainer reviews and merges pull requests, and CI is expected to pass first. Branch rules require the `required` CI check and a pull request for changes to `main`, and the branch must be up to date. They do not require an approving review; see [GOVERNANCE.md](GOVERNANCE.md#review-and-merge).

## Acceptable Contributions

Before writing code, read [AGENTS.md](AGENTS.md) and the contracts in [`.agents/`](.agents/). In particular:

- **Metrics compatibility:** do not rename, retype, relabel or remove published `pve_*` metrics, and do not change HELP text, units or documented omission semantics without an explicit compatibility plan. See `.agents/METRICS_CONTRACT.md`.
- **Configuration and CLI compatibility:** existing configuration keys, environment variables and flags must keep working.
- **Scope:** the project is in maintenance mode (see [docs/ROADMAP.md](docs/ROADMAP.md)). New features need prior agreement in an issue.
- **No live infrastructure:** tests must not require a live Proxmox host, real credentials, production disks or privileged hardware.

## Coding Standards

- Format with `mise run fmt` and check with `mise run fmt-check` (gofmt for Go, shfmt for covered shell scripts). Layout settings are in [`.editorconfig`](.editorconfig). Lint with the pinned `golangci-lint` (no `.golangci` file is present; the default linter set is used). Workflows and shell scripts are checked by `mise run lint-shell` (actionlint and ShellCheck). `mise run check` runs the formatting check, lint, shell lint and tests in one step.
- Follow [Effective Go](https://go.dev/doc/effective_go) and the [Go Code Review Comments](https://go.dev/wiki/CodeReviewComments) guide.
- Use the Go version in `go.mod`, with [mise](https://mise.jdx.dev/) as the tool runner.
- Keep package boundaries as described in [AGENTS.md](AGENTS.md); avoid unused abstraction.
- Do not weaken checks. A `#nosec` annotation goes on the line above the flagged statement, with a specific justification after `--`. Do not disable gosec rules globally.

## Testing Policy

- New behaviour needs tests. Bug fixes need behavioural regression coverage of the reported failure and its boundary, judged against the acceptance criteria and expected behaviour; an existing test may serve. No one may ask for or require proof that a test fails on old or broken code (mutants, reverting working code, deliberately broken implementations or pre-fix runs). A concrete behavioural coverage gap is a review finding; the absence of such proof is not.
- Tests must be deterministic: use `httptest` servers, fixtures and temporary files, not live services.
- Statement coverage must stay at or above **80%**. `mise run coverage` enforces this gate.
- Do not skip, delete or weaken existing assertions to make a change pass. Explain any removed test in the pull request.
- Race-detector runs are required (`mise run test` and `mise run coverage` use `-race`).
- Collector metric changes are checked by the golden scrape contract (`collector/testdata/complete_scrape.prom`, see `.agents/TEST_STRATEGY.md`). After an intentional metric change, regenerate it with `PVE_UPDATE_GOLDEN=1 go test -run TestCompleteScrapeGoldenContract ./collector/` and review the diff. Do not add a new lint exception to silence a finding; the exception list in `collector/scrape_contract_test.go` is for published legacy names only.

## Local Commands

From the repository root:

```bash
mise install            # Go, golangci-lint, actionlint, ShellCheck, promtool, gosec, govulncheck, gitleaks and nFPM at pinned versions
mise run verify         # full gate: coverage, lint, lint-shell, check-assets, security, build, reproducible-build check, Debian package check (needs Docker)
```

Each individual task, and the order `mise run verify` runs them in, is listed in [docs/development/testing.md](docs/development/testing.md).

## Developer Certificate of Origin

Every commit must carry a `Signed-off-by` line certifying the [Developer Certificate of Origin 1.1](https://developercertificate.org/). Create it with `git commit -s`, which uses your own Git identity. Do not add a sign-off for another person.

## Licensing of Contributions

The project is licensed under the [MIT License](LICENSE). By submitting a contribution, you agree that it is provided under the same license.

## Code of Conduct

Participation is governed by the [Code of Conduct](CODE_OF_CONDUCT.md).
