# Proxmox VE Exporter

<p align="center">
  <a href="https://github.com/bigtcze/pve-exporter/actions/workflows/required.yml"><img src="https://github.com/bigtcze/pve-exporter/actions/workflows/required.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/bigtcze/pve-exporter"><img src="https://api.scorecard.dev/projects/github.com/bigtcze/pve-exporter/badge" alt="OpenSSF Scorecard"></a>
  <a href="https://www.bestpractices.dev/projects/19032"><img src="https://www.bestpractices.dev/projects/19032/badge" alt="OpenSSF Best Practices"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/bigtcze/pve-exporter.svg" alt="License"></a>
  <a href="https://github.com/bigtcze/pve-exporter/releases"><img src="https://img.shields.io/github/release/bigtcze/pve-exporter.svg" alt="GitHub release"></a>
</p>

pve-exporter is a Prometheus exporter, written in Go, for Proxmox VE. It is for operators who run Proxmox VE and want its state in Prometheus, usually with Grafana. It serves metrics over plain HTTP at `/metrics` on port 9221 by default.

Through the Proxmox API, it collects cluster status and quorum, HA resource counts, node status, QEMU and LXC guests, storage, ZFS pools, replication jobs, backup timestamps and node certificate expiry. It sees only what the configured token or user is allowed to audit. The [metrics reference](docs/reference/metrics.md) lists every metric.

Some data comes from the exporter's own host, not from the Proxmox API:

- ZFS ARC and disk I/O, read from `/proc`. No extra software is needed.
- Sensors, which need `lm-sensors`.
- SMART, which needs a scheduled root helper script.

Running the exporter on another machine does not add these for the Proxmox nodes. Local metrics always describe the exporter's own host. [docs/admin/hardware.md](docs/admin/hardware.md) sets up the optional collectors.

## Dashboard

[![Grafana dashboard for pve-exporter, with cluster overview, guest, storage, ZFS and sensor panels](docs/images/grafana-dashboard.png)](https://grafana.com/grafana/dashboards/24550)

The dashboard is Grafana.com dashboard 24550. Import steps are in [Prometheus and Grafana](#prometheus-and-grafana).

## Quick Start

This path installs the amd64 binary on a systemd Linux host. Run the commands on the exporter host unless a step says otherwise. For arm64 or ARMv7, see [install.md step 2](docs/admin/install.md#2-install-the-binary-and-service-account), which lists the asset for each architecture. On Debian, the [Debian package](docs/admin/install.md#install-the-debian-package) installs the binary and service in one step; it is available from the first release after v1.17.0.

### 1. Create a scoped Proxmox token

Run as root on a Proxmox VE node. The user and its token both get read-only audit rights (`PVEAuditor`). Privilege separation (`-privsep 1`) limits the token to the rights that both grant.

```bash
pveum user add monitoring@pve
pveum acl modify / -user monitoring@pve -role PVEAuditor
pveum user token add monitoring@pve exporter -privsep 1
pveum acl modify / -token 'monitoring@pve!exporter' -role PVEAuditor
```

`pveum user token add` prints the token secret once. Copy it now. The ACL table for each path is in [install.md step 1](docs/admin/install.md#1-create-a-proxmox-user-and-api-token).

### 2. Install the binary

The script selects the latest release, downloads the binary and `checksums.txt`, and installs only if the SHA256 check passes. A failed download or a checksum mismatch installs nothing.

```bash
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin pve-exporter
(
  set -euo pipefail
  asset=pve-exporter-linux-amd64
  base=https://github.com/bigtcze/pve-exporter/releases/latest/download
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  curl -fsSL -o "$tmp/$asset" "$base/$asset"
  curl -fsSL -o "$tmp/checksums.txt" "$base/checksums.txt"
  (cd "$tmp" && grep "  ${asset}$" checksums.txt | sha256sum --check --strict -)
  sudo install -o root -g root -m 0755 "$tmp/$asset" /usr/local/bin/pve-exporter
  /usr/local/bin/pve-exporter -version
)
```

`-version` prints the version of the binary on disk. See [install.md step 2](docs/admin/install.md#2-install-the-binary-and-service-account) for details.

### 3. Create the configuration

The file is created with its owner and mode before any secret is written. The heredoc contains placeholders only.

```bash
sudo install -d -o root -g pve-exporter -m 0750 /etc/pve-exporter
sudo install -o root -g pve-exporter -m 0640 /dev/null /etc/pve-exporter/config.yml
sudo tee /etc/pve-exporter/config.yml > /dev/null <<'EOF'
proxmox:
  host: "proxmox.example.com"
  token_id: "monitoring@pve!exporter"
  token_secret: "your-token-secret"
EOF
sudoedit /etc/pve-exporter/config.yml
```

In the editor, set `host` to the host name or IP address of a Proxmox node (a PVE node name need not resolve in DNS), and set `token_secret` to the secret from step 1. Enter the secret in the editor, not on the command line. The API port defaults to 8006. The metrics listen on `:9221` on all interfaces, so bind to one address or firewall the port as described in [configuration.md](docs/admin/configuration.md#endpoint-exposure-tls-and-file-permissions).

The API certificate is not verified by default (`insecure_skip_verify: true`). After you install the Proxmox CA, set it to `false` as described in [Verified Proxmox CA Setup](docs/admin/configuration.md#verified-proxmox-ca-setup).

### 4. Create and start the service

Create the systemd unit from [install.md step 4](docs/admin/install.md#4-create-the-systemd-service). Then load it and start the service:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now pve-exporter
```

### 5. Check the first metrics

```bash
curl -fsS --retry 5 --retry-connrefused --retry-delay 1 http://localhost:9221/metrics \
  | grep -E '^(pve_exporter_up |pve_node_load1\{)'
```

Expect `pve_exporter_up 1` and a `pve_node_load1{node="..."}` line for each online node. `pve_exporter_up 1` only shows that authentication and node discovery worked. `pve_node_load1` needs `Sys.Audit` on the node, so it shows that the exporter can read node status. It does not cover guests or storage, which need `VM.Audit` and `Datastore.Audit`; [install.md step 5](docs/admin/install.md#5-start-verify-and-scrape) lists those checks.

If `pve_exporter_up 0` appears, authentication or node discovery failed, and the exporter skips all resource metrics. If `pve_node_load1` is missing for an online node, the node status request failed or the token lacks `Sys.Audit`. In both cases, read the journal with `sudo journalctl -u pve-exporter -n 50 --no-pager`. [Troubleshooting](docs/admin/troubleshooting.md) explains the other checks.

## Prometheus and Grafana

For one exporter, add this scrape job to Prometheus, replacing the target with the exporter host:

```yaml
scrape_configs:
  - job_name: 'proxmox'
    static_configs:
      - targets: ['pve-exporter:9221']
    scrape_interval: 30s
    scrape_timeout: 10s
```

For a multi-node cluster, use one full exporter in the `proxmox` job and the other nodes in a `proxmox-local` job, which drops the API data. Otherwise cluster series are counted once per exporter. [examples/prometheus.yml](examples/prometheus.yml) has both jobs, and [docs/admin/prometheus.md](docs/admin/prometheus.md) explains them, the timeouts and how to verify the scrape.

To add the dashboard, import [Grafana.com dashboard 24550](https://grafana.com/grafana/dashboards/24550) or [grafana/pve-exporter.json](grafana/pve-exporter.json). Then select your Prometheus data source in the dashboard's Data Source variable, which decides the queries. [docs/admin/grafana.md](docs/admin/grafana.md) covers the import, the Node variable and how to check that panels show real data.

## Updating

Save a backup of the binary and configuration first. Then update with `sudo /usr/local/bin/pve-exporter -selfupdate` on amd64 or arm64, or with the manual steps. ARMv7 hosts must update manually. A Debian package install is updated by installing the new `.deb`, and self-update refuses to run on it. Verify the running version afterwards. [docs/admin/update.md](docs/admin/update.md) covers backups, rollback and verification, and [Debian Package](docs/admin/update.md#debian-package) covers the package path.

## Guides

| Task | Page |
|------|------|
| Install the binary and systemd service | [docs/admin/install.md](docs/admin/install.md) |
| Install the Debian package (amd64, arm64, armhf) | [docs/admin/install.md](docs/admin/install.md#install-the-debian-package) |
| Move a manual installation to the Debian package | [docs/admin/install.md](docs/admin/install.md#migrate-a-manual-installation) |
| Choose a single-host, per-node or remote deployment | [docs/admin/install.md](docs/admin/install.md#choose-where-to-run-the-exporter) |
| Configure YAML, environment variables, endpoint exposure and TLS | [docs/admin/configuration.md](docs/admin/configuration.md) |
| Enable the optional sensors and SMART collectors | [docs/admin/hardware.md](docs/admin/hardware.md) |
| Add the Prometheus scrape job, for one target or several nodes without duplicates | [docs/admin/prometheus.md](docs/admin/prometheus.md) |
| Import the Grafana dashboard, select the data source, set variables and verify data | [docs/admin/grafana.md](docs/admin/grafana.md) |
| Update, roll back or verify the running version | [docs/admin/update.md](docs/admin/update.md) |
| Remove the service, configuration or hardware job | [docs/admin/install.md#removal](docs/admin/install.md#removal) |
| Verify release artifacts | [docs/development/release.md](docs/development/release.md) |
| Troubleshoot missing or unexpected metrics | [docs/admin/troubleshooting.md](docs/admin/troubleshooting.md) |
| Look up metric names, labels and semantics | [docs/reference/metrics.md](docs/reference/metrics.md) |
| Set up a development environment and run tests | [docs/development/development.md](docs/development/development.md), [docs/development/testing.md](docs/development/testing.md) |

## Security

- The metrics endpoint (`/metrics`, `/health`, and the root page) is plain HTTP with no authentication. Restrict network access to it.
- The exporter does not verify the Proxmox API certificate by default (`proxmox.insecure_skip_verify: true`). See [configuration.md](docs/admin/configuration.md#endpoint-exposure-tls-and-file-permissions) for mitigations.
- Report suspected vulnerabilities privately, as described in [SECURITY.md](.github/SECURITY.md).
- The [threat model](docs/security/threat-model.md) lists assets, trust boundaries, mitigations and residual risks. The [OpenSSF readiness assessment](docs/security/openssf-readiness.md) tracks project-level security criteria.

## Contributing and Governance

- [CONTRIBUTING.md](CONTRIBUTING.md): reporting bugs, opening pull requests, coding and testing requirements.
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md): community standards and how to report conduct concerns.
- [GOVERNANCE.md](GOVERNANCE.md): maintainership, decision making and releases.
- [docs/ROADMAP.md](docs/ROADMAP.md): maintenance priorities and known limitations.

## License

MIT License - see [LICENSE](LICENSE) for details.
