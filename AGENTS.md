# pve-exporter — engineering guidance

pve-exporter is an existing Go Prometheus exporter for Proxmox VE and local Linux hardware. Preserve its published metrics, configuration, installation and update compatibility. This repository defines technical/product requirements—not employee assignments, work selection or release schedules.

## Project contracts

- Product and architecture: `.agents/CHARTER.md`, `.agents/PRODUCT_SCOPE.md`, `.agents/ARCHITECTURE.md`.
- Prometheus compatibility: `.agents/METRICS_CONTRACT.md`.
- Security and safety: `.agents/SECURITY.md`, `.agents/GUARDRAILS.md`.
- Code/test quality: `.agents/CODE_QUALITY.md`, `.agents/TEST_STRATEGY.md`.
- Delivery, documentation and release qualification: `.agents/DEFINITION_OF_DONE.md`, `.agents/DOCUMENTATION.md`, `.agents/RELEASE_QUALITY.md`.
- `.agents/ROADMAP.md` is not a work backlog.
- Contract standard version: `.agents/STANDARD_VERSION`.

## Working in this repository

`go.mod` defines the Go version and module requirements. `mise.toml` reads Go from `go.mod` and pins golangci-lint. Run `mise install` first. Then:

- `mise run fmt` formats Go and shell scripts; `mise run fmt-check` checks without changing files.
- `mise run check` is the fast local gate (fmt-check, lint, lint-shell, test). It needs no Docker.
- `mise run verify` is the full gate. `check-deb` inside it needs Docker. Task order is in [docs/development/testing.md](docs/development/testing.md); tool setup is in [docs/development/development.md](docs/development/development.md).

Preserve the existing PR tests, Go race detector, release CI and Renovate.

Release mechanics: publication is pushing an annotated stable `vX.Y.Z` tag on a `main` commit whose `required` CI is green. `.github/workflows/release.yml` validates the tag and notes (`scripts/release-notes.sh`), checks that CI, then builds, attests and publishes the GitHub Release. The maintainer creates the tag from a notes file (a subject line, a blank line, then a non-placeholder body): `git tag -a vX.Y.Z -F notes.txt`, then `git push origin vX.Y.Z`. The full procedure is in [docs/development/release.md](docs/development/release.md). Do not run these commands as part of ordinary work.

Verify collector changes using deterministic simulated Proxmox API responses and local test fixtures, without a real PVE host, credentials or privileged hardware. Review all changes through PRs; don't suppress meaningful tests, weaken protected checks or claim unobserved success. The metric inventory in `docs/reference/metrics.md` and the guides in `docs/admin/` document actual user-facing metrics and installation.

Assignments, task permissions, and release cadence are managed outside the repository.
