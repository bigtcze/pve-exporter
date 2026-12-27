# Security contract

## Secrets and authentication
Keep API token/password credentials out of logs, test output and release artifacts. Preserve existing authentication precedence and Proxmox ACL behavior; restricted visibility must not be reported as complete cluster coverage. Validate and encode all dynamic API path segments and untrusted response data.

## Network
The exporter serves unauthenticated plain HTTP metrics by default: document the need for trusted network placement, bind/firewall or reverse-proxy isolation. The Proxmox API uses HTTPS. `insecure_skip_verify` currently defaults to true for self-signed deployments; this is a documented compatibility/security tradeoff, not permission to suppress TLS warnings or silently change behavior. Verified TLS is preferable when configured.

## Filesystem and update safety
Keep ordinary exporter execution unprivileged. Optional SMART collection is separate and privileged only where necessary; validate data files, ownership and staleness. Protect filesystem paths, symlink resolution and temporary-file cleanup in self-update. Download the expected asset and checksums from the same GitHub release and verify SHA-256 before replacing an executable. Do not claim rollback is available where it is not.

Test authentication failures, expired tickets, TLS options, path escaping, response-size and timeout limits, malformed JSON, checksum failures and relevant file-permission cases. No tests against real production credentials or devices.

## Reporting and threat model
Report suspected vulnerabilities privately, never in issues or pull requests: [.github/SECURITY.md](../.github/SECURITY.md). The threat model is in [docs/security/threat-model.md](../docs/security/threat-model.md).

## Least privilege and dependencies
The exporter runs as the `pve-exporter` system account from the Debian package (`packaging/debian/pve-exporter.service`). On a fresh package install, `postinst.sh` does not enable or start the service. On upgrade it restarts the service only if it is already active. The SMART collector runs separately as root from cron, and the exporter only reads its output file.

## Supply-chain and security controls
Each control is either met or stated with its reason. Owner-only settings are listed as such.

| Control | Status | How it is met, or why not |
|---------|--------|---------------------------|
| Pinned GitHub Actions | Met | Every non-local `uses:` is pinned to a full commit SHA. Local composite actions (`./.github/actions/setup-mise`) are in-repo. |
| Docker base image digest | Met | `packaging/debian/integration/Dockerfile` pins `debian:trixie-slim` by digest. |
| mise binary SHA-256 | Met | `.github/actions/setup-mise/action.yml` pins the mise version and SHA-256 together; Renovate updates both. |
| mise tool checksums (`mise.lock`) | Met, except govulncheck | Every locked tool except govulncheck has checksum entries per platform (`platforms.*` subtables). govulncheck has a version only (below). Go is not in the lock (below). |
| Go toolchain | Not in `mise.lock` | Deliberately excluded (`lockfile_idiomatic_version_files = false`). mise checks the archive against the `.sha256` on the same download host (`dl.google.com`). This is same-origin only and does not defend against a compromised host. |
| govulncheck `go:` backend | Version pinned, no checksum in `mise.lock` | The `go:golang.org/x/vuln/cmd/govulncheck` entry records the version only. mise's `go` backend runs `go install`, so the module is verified through the Go checksum database (`GOSUMDB`, default `sum.golang.org`) unless `GONOSUMDB` or `GOPRIVATE` disables it. This repository sets neither. |
| `go.sum` | Met | Module checksums are committed and used with the default module verification. |
| Test container apt packages | Not version-pinned | `apt-get install` installs the current trixie packages. Packages are verified by apt signatures, so the test image is not reproducible at the package level. |
| gosec | Met, gating | `gosec ./...` in the `security` job fails on any finding at its default threshold. There is no baseline of tolerated findings. A suppression (`#nosec`) must sit on the line above the statement and give a reason after `--`. |
| govulncheck, pull requests | Met, gating | `scripts/govulncheck.sh --new-since <base>` fails only on newly called findings. |
| govulncheck, push, schedule and dispatch | Met, gating | These runs scan the full module graph, so a newly published advisory can turn `main` red. |
| Weekly distribution audit | Met, not required | `distribution-audit.yml` runs weekly and on dispatch. It scans the latest release binaries at module level (stripped binaries) and runs zizmor online. It is not a required check. |
| zizmor | Met, gating (high severity offline) | The `security` job runs `zizmor --offline --min-severity high .github`, which fails on any high-severity finding. There is no baseline of tolerated findings. The audit workflow checks known-vulnerable actions online. |
| CodeQL | Configured, not required | The default setup is configured in repository settings. The `main` ruleset requires only the `required` status check, so CodeQL does not gate merges. |
| ShellCheck | Met, gating | `mise run lint-shell` runs ShellCheck on tracked shell scripts and on workflow `run:` blocks through actionlint. |
| gitleaks | Met, gating | The `security` job runs `gitleaks git --redact .`. |
| Renovate OSV alerts | Met, direct dependencies only | `osvVulnerabilityAlerts: true` in `renovate.json`. Renovate's configuration reference states that OSV-based alerts are given only for direct dependencies (`docs.renovatebot.com`, `osvVulnerabilityAlerts`). Transitive modules are covered by govulncheck, which reports called vulnerable code. |
| Dependabot alerts | Not enabled (owner) | Disabled in repository settings. Owner decision. |
| Release provenance | Met | Binaries, packages, `checksums.txt` and the collector are attested. The release job runs `gh attestation verify` on each one, after the attestation step and before the release step. |
| Immutable releases | Not enabled (owner) | Owner setting. |
| Secret scanning and push protection | Not enabled (owner) | Owner setting. gitleaks in CI is the current control. |

At the pinned SHA, `softprops/action-gh-release` with `draft: false` creates a non-prerelease release as a draft, uploads the assets, and then publishes it (`planCreation` and `finalizeRelease` in its `src/`). The workflow runs the attestation check before this step.

## Sensitive data
Do not put API tokens, passwords, real hostnames you consider private, or real metrics dumps in issues, pull requests, logs or test fixtures. Use synthetic examples.
