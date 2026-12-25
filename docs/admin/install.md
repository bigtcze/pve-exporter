# Systemd Installation

This guide installs the exporter as a systemd service on a Linux host.

## Prerequisites

- A Linux host with systemd, Bash, `curl`, `sha256sum`, and `sudo`.
- Outbound HTTPS to `github.com` for the release download.
- Network access from the exporter host to the Proxmox API on TCP `8006`.
- Root access on a Proxmox VE node, or a web interface login with rights to manage users, ACLs and API tokens, to create the credentials in step 1.

The exporter serves plain HTTP on `:9221` with no endpoint authentication. See [Endpoint Exposure, TLS and File Permissions](configuration.md#endpoint-exposure-tls-and-file-permissions) before exposing it.

## 1. Create a Proxmox User and API Token

Run these as root on a Proxmox VE node. They create a user with no password, a token for it, and grant read-only audit rights to both.

```bash
pveum user add monitoring@pve
pveum acl modify / -user monitoring@pve -role PVEAuditor
pveum user token add monitoring@pve exporter -privsep 1
pveum acl modify / -token 'monitoring@pve!exporter' -role PVEAuditor
pveum user token permissions monitoring@pve exporter
```

`pveum user token add` prints the token secret once. Copy it now; you will paste it into the configuration in step 3. The final command shows the effective permissions of the token.

In the web interface, the same steps are under Datacenter > Permissions: add the user, add a user permission for path `/` with role `PVEAuditor`, add the API token with Privilege Separation enabled, and add a permission for the token with role `PVEAuditor`.

### Privilege separation

`-privsep 1` (the default) makes the token's effective rights the intersection of the user's and the token's ACLs. A token with privilege separation and no ACL of its own has no rights, even if the user has them. This guide grants `PVEAuditor` to both, so you can narrow or revoke the token without changing the user, and the reverse. Do not disable privilege separation for this token; it would give the token every right the user has.

Do not use `root@pam` or an administrator account for the exporter.

### ACL scope

`PVEAuditor` gives read-only audit rights. ACLs propagate down the path tree by default, so the grant on `/` covers every node, guest, storage and the cluster. A grant on a narrower path, such as `/nodes/pve1`, does not cover `/` or other nodes, so the metrics from those rows go missing. To restrict the exporter this way, grant the same paths to the user and the token.

| Path | Privilege | Enables |
|------|-----------|---------|
| `/` | `Sys.Audit` | Cluster status and quorum (`pve_cluster_*`), HA resource counts (`pve_ha_resources_*`), ZFS pools (`pve_zfs_pool_*`) |
| `/nodes/{node}` | `Sys.Audit` | Node status from `/nodes/{node}/status`: load (`pve_node_load1`, `pve_node_load5`, `pve_node_load15`), IO wait, idle, CPU details, rootfs, swap and KSM. Also backup timestamps (`pve_vm_last_backup_timestamp`, `pve_lxc_last_backup_timestamp`) from other users' `vzdump` tasks and logs |
| `/vms/{vmid}` | `VM.Audit` | Running guest status (`pve_vm_status`, `pve_lxc_status`, and the other guest metrics), guest counts (`pve_node_vm_count`, `pve_node_lxc_count`), and replication jobs (`pve_replication_*`). Guest lists include only guests you can audit |
| `/storage/{storage}` | `Datastore.Audit` | Storage metrics (`pve_storage_*`) |

Any valid login can read `/nodes` and the node certificate information (`pve_certificate_expiry_seconds`), and `pve_node_up` needs no ACL. Those metrics do not show whether the ACLs work. `pve_exporter_up 1` only means that authentication and initial node discovery succeeded. Check the metrics in step 5 to confirm the rest.

Without `Sys.Audit` on `/nodes/{node}`, Proxmox still lists the node but omits its uptime, CPU and memory values. The exporter then emits `pve_node_uptime_seconds`, `pve_node_cpu_load`, `pve_node_cpus_total` and `pve_node_memory_*` as `0`. These zeros are not measurements.

## 2. Install the Binary and Service Account

Choose the release asset for the host architecture. The download below selects it from `uname -m`:

| `uname -m` | Asset |
|------------|-------|
| `x86_64` | `pve-exporter-linux-amd64` |
| `aarch64` | `pve-exporter-linux-arm64` |
| `armv7l` | `pve-exporter-linux-armv7` |

The download resolves the latest release once, then fetches the binary and `checksums.txt` from that same release. A download or SHA256 failure stops installation. To verify the download yourself, see [Verifying Release Artifacts](../development/release.md). To pin a specific release, see [update.md](update.md#manual-update).

```bash
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin pve-exporter

(
  set -euo pipefail
  case "$(uname -m)" in
    x86_64) asset=pve-exporter-linux-amd64 ;;
    aarch64) asset=pve-exporter-linux-arm64 ;;
    armv7l) asset=pve-exporter-linux-armv7 ;;
    *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
  esac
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

/usr/local/bin/pve-exporter -version
```

`-version` prints the version of the binary on disk. It does not show the version of a running service; see [Verify the Running Version](update.md#verify-the-running-version).

## 3. Create the Configuration

The configuration uses the scoped token from step 1. The directory is owned by `root:pve-exporter` with mode `0750`, and the file by `root:pve-exporter` with mode `0640`. The file is created with these settings before any secret is written. The heredoc below contains only placeholders.

```bash
sudo install -d -o root -g pve-exporter -m 0750 /etc/pve-exporter
sudo install -o root -g pve-exporter -m 0640 /dev/null /etc/pve-exporter/config.yml
sudo tee /etc/pve-exporter/config.yml > /dev/null <<'EOF'
proxmox:
  host: "proxmox.example.com"
  port: 8006

  # Scoped monitoring token (recommended). See docs/admin/install.md, step 1.
  token_id: "monitoring@pve!exporter"
  token_secret: "your-token-secret"

  # Password alternative: remove the two token lines above and use these instead.
  # user: "monitoring@pve"
  # password: "your-password"

  # Verification is off by default. After installing the Proxmox CA, set this to false.
  # See docs/admin/configuration.md#verified-proxmox-ca-setup.
  insecure_skip_verify: true
  timeout: 30s

server:
  listen_address: ":9221"
  metrics_path: "/metrics"
EOF
```

Then edit the file to set your real values. Do not put the secret on the command line, where it would be kept in shell history:

```bash
sudoedit /etc/pve-exporter/config.yml
```

Replace `proxmox.example.com` with the host name or IP address of a Proxmox node, and `your-token-secret` with the secret from step 1. While `insecure_skip_verify` is `true`, the host name is not checked against the certificate. After you enable verification, the host must match a name in the certificate; see [Verified Proxmox CA Setup](configuration.md#verified-proxmox-ca-setup). The file is saved with the owner and mode set above, and `sudoedit` keeps them.

`insecure_skip_verify: true` is the default. The API traffic still uses HTTPS, but the certificate is not verified. Set it to `false` after you install the Proxmox CA, as described in [configuration.md](configuration.md#verified-proxmox-ca-setup).

### Password alternative

If you cannot use an API token, use the user's password. Remove the `token_id` and `token_secret` lines, then add `user` and `password`:

```yaml
proxmox:
  host: "proxmox.example.com"
  port: 8006
  user: "monitoring@pve"
  password: "your-password"
  insecure_skip_verify: true
  timeout: 30s
```

- Set the password on the Proxmox node with `pveum passwd monitoring@pve`, and do not use `root@pam`.
- The realm is part of `user`, for example `monitoring@pve`. Do not put the realm in a separate field.
- Grant the `PVEAuditor` role to the user only (`pveum acl modify / -user monitoring@pve -role PVEAuditor`). Skip the token commands in step 1.
- The exporter sends only the username and password. It has no second-factor handling, so use an account that does not require TFA.
- Edit the password with `sudoedit`, as above.

## 4. Create the Systemd Service

The unit runs the exporter as the `pve-exporter` account with the configuration from step 3.

| Path | Owner and mode | Purpose |
|------|----------------|---------|
| `/usr/local/bin/pve-exporter` | `root:root` `0755` | Binary (step 2) |
| `/etc/pve-exporter/` | `root:pve-exporter` `0750` | Configuration directory (step 3) |
| `/etc/pve-exporter/config.yml` | `root:pve-exporter` `0640` | Configuration with credentials (step 3) |
| `/etc/systemd/system/pve-exporter.service` | `root:root` `0644` | Unit file (this step) |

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

The service account has no login shell and no write access to the configuration. Changes to the unit or a drop-in need `sudo systemctl daemon-reload` followed by a restart; see [configuration.md](configuration.md#systemd-environment-and-restarts).

## 5. Start, Verify, and Scrape

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now pve-exporter
sudo systemctl status pve-exporter --no-pager
sudo journalctl -u pve-exporter -n 50 --no-pager
curl -fsS http://localhost:9221/metrics
```

Look for `pve_exporter_up 1` and `pve_exporter_build_info`. A bad configuration makes the service exit at start; the journal shows the reason.

`pve_exporter_up 1` does not show that the ACLs work. Check that the resource metrics below are present:

```bash
curl -fsS http://localhost:9221/metrics | grep -E '^(pve_node_load1|pve_vm_status|pve_lxc_status|pve_storage_total_bytes)\{'
```

- `pve_node_load1` needs `Sys.Audit` on `/nodes/{node}`. Without it, the node status metrics are missing, and `pve_node_uptime_seconds`, `pve_node_cpu_load` and `pve_node_memory_*` read `0`. Those zeros mean "not visible", not a measured value.
- `pve_vm_status` needs `VM.Audit` on the guest, and `pve_lxc_status` the same for containers. A host with no guests has no VM or LXC series, which is not a permission failure.
- `pve_storage_total_bytes` needs `Datastore.Audit` on the storage. Without it, storage metrics are missing.

Proxmox filters guest, storage, replication and task lists by the token's rights. Without the right, the list is shorter or empty, and the journal logs no error, so a missing guest or storage series does not show in the journal. Check the rights directly on a Proxmox node, as root:

```bash
pveum user token permissions monitoring@pve exporter
```

If a guest or storage you expect is missing, compare it with the ACL table in step 1. Node status, cluster status and ZFS pool requests that fail are logged as errors. Without `Sys.Audit` on `/`, the journal shows `failed to fetch cluster status`, with the HTTP status in the error text, and the cluster and HA metrics are missing, not zero. If node status, cluster or ZFS metrics are missing, check the journal for these errors. See [Troubleshooting](troubleshooting.md).

Next, add the Prometheus scrape job in [prometheus.md](prometheus.md).
