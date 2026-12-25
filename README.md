# Proxmox VE Exporter

<p align="center">
  <a href="https://github.com/bigtcze/pve-exporter/actions/workflows/required.yml"><img src="https://github.com/bigtcze/pve-exporter/actions/workflows/required.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/bigtcze/pve-exporter"><img src="https://api.scorecard.dev/projects/github.com/bigtcze/pve-exporter/badge" alt="OpenSSF Scorecard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/bigtcze/pve-exporter.svg" alt="License"></a>
  <a href="https://github.com/bigtcze/pve-exporter/releases"><img src="https://img.shields.io/github/release/bigtcze/pve-exporter.svg" alt="GitHub release"></a>
</p>

Prometheus exporter for Proxmox VE API metrics and local host hardware metrics, written in Go.

## Guides

| Task | Page |
|------|------|
| Install the binary and systemd service | [docs/admin/install.md](docs/admin/install.md) |
| Configure YAML, environment variables, endpoint exposure and TLS | [docs/admin/configuration.md](docs/admin/configuration.md) |
| Update, roll back or verify the running version | [docs/admin/update.md](docs/admin/update.md) |
| Remove the service, configuration or hardware job | [docs/admin/install.md#removal](docs/admin/install.md#removal) |
| Verify release artifacts | [docs/development/release.md](docs/development/release.md) |
| Enable the optional sensors and SMART collectors | [docs/admin/hardware.md](docs/admin/hardware.md) |
| Add the Prometheus scrape job | [docs/admin/prometheus.md](docs/admin/prometheus.md) |
| Import the Grafana dashboard | [docs/admin/grafana.md](docs/admin/grafana.md) |
| Troubleshoot missing or unexpected metrics | [docs/admin/troubleshooting.md](docs/admin/troubleshooting.md) |
| Look up metric names, labels and semantics | [docs/reference/metrics.md](docs/reference/metrics.md) |
| Set up a development environment and run tests | [docs/development/development.md](docs/development/development.md), [docs/development/testing.md](docs/development/testing.md) |
| Contribute, or understand project governance | [CONTRIBUTING.md](CONTRIBUTING.md), [GOVERNANCE.md](GOVERNANCE.md) |

## Systemd Installation

Installation steps are in [docs/admin/install.md](docs/admin/install.md). Add the Prometheus scrape job from [docs/admin/prometheus.md](docs/admin/prometheus.md).

## Updating

Self-update and manual update steps are in [docs/admin/update.md](docs/admin/update.md), which also covers saving a backup and rolling back. ARMv7 hosts must update manually.

## Verifying Release Artifacts

See [docs/development/release.md](docs/development/release.md) for checksum, attestation and rebuild verification.

## Configuration

See [docs/admin/configuration.md](docs/admin/configuration.md) for the YAML and environment options, authentication and TLS settings.

## Local Hardware Setup

Optional sensors and SMART collectors run on the exporter host. See [docs/admin/hardware.md](docs/admin/hardware.md).

## Metrics

The metric inventory, labels and missing-data semantics are in [docs/reference/metrics.md](docs/reference/metrics.md).

## Grafana Dashboard

Import the dashboard as described in [docs/admin/grafana.md](docs/admin/grafana.md).

## Security

- The metrics endpoint (`/metrics`, `/health`, and the root page) is plain HTTP with no authentication. Restrict network access to it.
- The exporter does not verify the Proxmox API certificate by default (`proxmox.insecure_skip_verify: true`).
- See [configuration.md](docs/admin/configuration.md#endpoint-exposure-tls-and-file-permissions) for details and mitigations.
- Report suspected vulnerabilities privately, as described in [SECURITY.md](.github/SECURITY.md).
- The [threat model](docs/security/threat-model.md) lists assets, trust boundaries, mitigations and residual risks. The [OpenSSF readiness assessment](docs/security/openssf-readiness.md) tracks project-level security criteria.

## Development

Toolchain setup is in [docs/development/development.md](docs/development/development.md). The `mise run verify` gate and individual tasks are in [docs/development/testing.md](docs/development/testing.md). Start with [AGENTS.md](AGENTS.md) for project contracts.

## Contributing and Governance

- [CONTRIBUTING.md](CONTRIBUTING.md): reporting bugs, opening pull requests, coding and testing requirements.
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md): community standards and how to report conduct concerns.
- [GOVERNANCE.md](GOVERNANCE.md): maintainership, decision making and releases.
- [docs/ROADMAP.md](docs/ROADMAP.md): maintenance priorities and known limitations.

## License

MIT License - see [LICENSE](LICENSE) for details.
