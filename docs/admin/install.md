# Systemd Installation

The commands below use Bash, `curl`, `sha256sum`, and `sudo` on a Linux host with systemd.
The exporter serves plain HTTP on `:9221` with no endpoint authentication and connects to the Proxmox API over HTTPS on port `8006` by default.

## 1. Create a Proxmox User and API Token

In the Proxmox web interface:

1. Under Datacenter > Permissions > Users, create `monitoring@pve`.
2. Under Datacenter > Permissions, add a user permission for `monitoring@pve` with role `PVEAuditor`. Use path `/` and enable propagation for cluster-wide audit access, or choose narrower ACL paths for the resources you want to expose.
3. Under Datacenter > Permissions > API Tokens, create a token named `exporter` for that user. Disable Privilege Separation to inherit the user's permissions. If you keep it enabled, also assign ACLs to the token; its effective permissions are limited by both user and token ACLs.
4. Record the full token ID, `monitoring@pve!exporter`, and its secret, which is shown only when the token is created.

`PVEAuditor` grants audit privileges within the assigned ACL scope, not guaranteed access to every endpoint used by the exporter. Check service logs for permission failures and the resulting missing or partial metrics.

## 2. Install the Binary and Service Account

Choose the release asset for the exporter host:

| Linux Architecture | Asset |
|--------------------|-------|
| amd64 (x86-64) | `pve-exporter-linux-amd64` |
| arm64 (AArch64) | `pve-exporter-linux-arm64` |
| ARMv7 (32-bit) | `pve-exporter-linux-armv7` |

Set `asset` below to the matching name. The download resolves the latest release once, then fetches the binary and `checksums.txt` from that same release. A download or SHA256 failure stops installation. To verify the download yourself, see [Verifying Release Artifacts](../development/release.md).

```bash
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin pve-exporter

(
  set -euo pipefail
  asset=pve-exporter-linux-amd64
  repo=https://github.com/bigtcze/pve-exporter
  release_url=$(curl -fsSL -o /dev/null -w '%{url_effective}' "$repo/releases/latest")
  release=${release_url##*/}
  base="$repo/releases/download/$release"
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT

  curl -fsSL "$base/$asset" -o "$tmp/$asset"
  curl -fsSL "$base/checksums.txt" -o "$tmp/checksums.txt"
  (cd "$tmp" && grep "  ${asset}$" checksums.txt | sha256sum --check --strict -)
  sudo install -o root -g root -m 0755 "$tmp/$asset" /usr/local/bin/pve-exporter
)
```

## 3. Create the Configuration

Replace the host and token secret before running this command. The file is created with owner `root`, group `pve-exporter`, and mode `0640` before credentials are written.

```bash
sudo install -d -o root -g pve-exporter -m 0750 /etc/pve-exporter
sudo install -o root -g pve-exporter -m 0640 /dev/null /etc/pve-exporter/config.yml
sudo tee /etc/pve-exporter/config.yml > /dev/null <<'EOF'
proxmox:
  host: "proxmox.example.com"
  port: 8006
  token_id: "monitoring@pve!exporter"
  token_secret: "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
  insecure_skip_verify: true
  timeout: 30s

server:
  listen_address: ":9221"
  metrics_path: "/metrics"
EOF
```

`insecure_skip_verify: true` is the intentional default for Proxmox installations using self-signed certificates. API traffic still uses HTTPS, but the certificate is not verified.

## 4. Create the Systemd Service

```bash
sudo tee /etc/systemd/system/pve-exporter.service > /dev/null <<'EOF'
[Unit]
Description=Proxmox VE Exporter for Prometheus
Documentation=https://github.com/bigtcze/pve-exporter
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=pve-exporter
Group=pve-exporter
ExecStart=/usr/local/bin/pve-exporter -config /etc/pve-exporter/config.yml
Restart=on-failure
RestartSec=5

ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ReadOnlyPaths=/
ReadWritePaths=

[Install]
WantedBy=multi-user.target
EOF
```

## 5. Start, Verify, and Scrape

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now pve-exporter
sudo systemctl status pve-exporter --no-pager
sudo journalctl -u pve-exporter -n 50 --no-pager
curl -fsS http://localhost:9221/metrics
```

Look for `pve_exporter_up 1`, build information, and the expected resource metrics. See [Exporter Metrics](../reference/metrics.md#exporter-metrics) for the limits of the health indicators.

Next, add the Prometheus scrape job in [prometheus.md](prometheus.md).
