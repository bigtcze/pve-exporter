# Systemd Installation

This guide installs the exporter as a systemd service on a Linux host.

## Prerequisites

- A Linux host with systemd, Bash, `curl`, `sha256sum`, and `sudo`. `gh` is optional, for [provenance verification](../development/release.md#verify-build-provenance) before you install.
- Outbound HTTPS to `github.com` for the release download.
- Network access from the exporter host to the Proxmox API on TCP `8006`.
- Root access on a Proxmox VE node, or a web interface login with rights to manage users, ACLs and API tokens, to create the credentials in step 1.

The exporter serves plain HTTP on `:9221` with no endpoint authentication. See [Endpoint Exposure, TLS and File Permissions](configuration.md#endpoint-exposure-tls-and-file-permissions) before exposing it.

## Choose Where to Run the Exporter

Every exporter reads the whole cluster through the one `proxmox.host` it is configured with. Its local collectors read only the machine it runs on. Pick the layout before you start, because it decides whether cluster data is counted more than once.

| | Standalone PVE host | Single exporter for a cluster | One exporter per cluster node | Remote exporter |
|---|---|---|---|---|
| Where it runs | The standalone PVE node | One node of the cluster | Each cluster node | A separate machine or VM/container |
| `proxmox.host` | That node | Any node in the cluster | Its own node, so local collection does not depend on other nodes | Any node in the cluster |
| API data | This host's guests, storage, ZFS pools, backups, certificates, cluster, HA and replication | The whole cluster | The whole cluster, returned once per exporter | The whole cluster |
| Local data (ARC, disk I/O, sensors, SMART) | This host | The exporter's node only | Each node's own hardware | The remote machine only, not the PVE nodes |
| Watch for | Nothing to deduplicate: one exporter per standalone host | Local data for one node only; other nodes need their own exporter for hardware | Same cluster data from every exporter; keep one full exporter and drop API families from the others, see [prometheus.md](prometheus.md#one-full-exporter-and-local-only-exporters) | Local data describes the remote machine; see [Scope](hardware.md#scope) before using a container |

- The API has one host and no failover. If `proxmox.host` cannot be reached or does not authenticate, `pve_exporter_up` is 0 and the resource and local collectors are all skipped. Per-node exporters, even if you want them only for hardware data, each need working API credentials.
- There is no option to turn off the API collectors or the local collectors. Use Prometheus relabeling to keep only the series you want from each exporter.
- For SMART and sensors on every node, run a per-node exporter on each node and set up the hardware collectors on that node. See [hardware.md](hardware.md).

The steps below install one exporter. For per-node exporters, repeat them on each node with that node as `proxmox.host`, and use the Prometheus layout in [prometheus.md](prometheus.md#one-full-exporter-and-local-only-exporters).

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

## Install the Debian Package

Use this path on Debian or a Debian-based system with amd64, arm64 or armhf. The package installs the binary, the unit, the service account and the configuration skeleton. It does not install the SMART script, which is in [hardware.md](hardware.md#smart).

Complete [step 1](#1-create-a-proxmox-user-and-api-token) first, because the configuration needs the token. Releases from the first one after v1.17.0 attach the `.deb` files. v1.17.0 and earlier have no `.deb` files, so the download fails with HTTP 404 for those tags, and also with an empty `release` while v1.17.0 is the latest release. Until a newer release is published, use the manual steps from [step 2](#2-install-the-binary-and-service-account).

The block downloads the package for this host and `checksums.txt` from the same release, verifies the SHA-256, and installs only if the check passes. Set `release` to a tag, such as `vX.Y.Z`, to install that release. Leave it empty to install the latest release. The block runs in a subshell, so a failed download or checksum stops it before `apt` runs, and it does not change the directory or traps of your shell.

```bash
(
  set -euo pipefail
  release=
  repo=https://github.com/bigtcze/pve-exporter
  if [ -z "$release" ]; then
    release_url=$(curl -fsSL -o /dev/null -w '%{url_effective}' "$repo/releases/latest")
    release=${release_url##*/}
  fi
  deb="pve-exporter_${release#v}_$(dpkg --print-architecture).deb"
  base="$repo/releases/download/$release"
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  cd "$tmp"
  curl -fsSLO "$base/$deb"
  curl -fsSLO "$base/checksums.txt"
  grep "  ${deb}$" checksums.txt | sha256sum --check --strict -
  sudo apt install ./"$deb"
)
```

`dpkg --print-architecture` prints `amd64`, `arm64` or `armhf`. `apt install` needs the `./` prefix so that it reads the local file. The package is not in an APT repository, so `apt upgrade` does not find new releases; see [update.md](update.md#debian-package) for upgrades and rollbacks.

The install creates the account and `/etc/pve-exporter/config.yml` with placeholder values, and it does not enable or start the service. Then:

1. Edit the configuration, as in [step 3](#3-create-the-configuration). Set `host` and the token secret. Use `sudoedit`, which keeps the owner and mode the package set:

   ```bash
   sudoedit /etc/pve-exporter/config.yml
   ```

2. Enable and start the service:

   ```bash
   sudo systemctl enable --now pve-exporter
   ```

3. Check it with [step 5](#5-start-verify-and-scrape).

The package does not overwrite `config.yml` on upgrade. Compare your file with `/usr/share/pve-exporter/config.example.yml` when a release adds options; see [update.md](update.md#debian-package).

| Path | Owner and mode | Purpose |
|------|----------------|---------|
| `/usr/bin/pve-exporter` | `root:root` `0755` | Binary |
| `/usr/lib/systemd/system/pve-exporter.service` | `root:root` `0644` | Unit file (the package's copy; do not copy the step 4 unit into `/etc`) |
| `/usr/share/pve-exporter/config.example.yml` | `root:root` `0644` | Annotated example, for comparison |
| `/etc/pve-exporter/config.yml` | `root:pve-exporter` `0640` | Configuration with credentials, created on first install |
| `/etc/pve-exporter/` | `root:pve-exporter` `0750` | Configuration directory |

The package refuses to install over a manual installation, and it has no migration of its own. To move an existing manual installation to the package, see [Migrate a Manual Installation](#migrate-a-manual-installation).

## 2. Install the Binary and Service Account

On Debian and Debian-based systems, the [Debian package](#install-the-debian-package) installs the binary, the unit and the service account in one step, and it also creates the configuration in step 3 and the unit in step 4. Use the package or the manual steps below, not both. The rest of this step describes the manual install.

Choose the release asset for the host architecture. The download below selects it from `uname -m`:

| `uname -m` | Asset |
|------------|-------|
| `x86_64` | `pve-exporter-linux-amd64` |
| `aarch64` | `pve-exporter-linux-arm64` |
| `armv7l` | `pve-exporter-linux-armv7` |

Provenance verification is optional, and `gh` can run it on any machine, not only this host; see [Verifying Release Artifacts](../development/release.md) for amd64, arm64 and ARMv7. The block below downloads its own copy of the binary, so verifying a separate download does not cover the installed file. To check the installed file, compare `sha256sum /usr/local/bin/pve-exporter` with the SHA-256 of the file you verified, before you start the service. The last command in the block runs the new binary to print its version; to check the file before it runs at all, leave that command until after the comparison.

The download resolves the latest release once, then fetches the binary and `checksums.txt` from that same release. A download or SHA256 failure stops installation. To pin a specific release, see [update.md](update.md#manual-update).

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

## Migrate a Manual Installation

Use this to replace a manual installation, from [step 2](#2-install-the-binary-and-service-account) and [step 4](#4-create-the-systemd-service), with the Debian package. The package refuses to install while `/usr/local/bin/pve-exporter` or a unit in `/etc/systemd/system` exists, and a refused install changes nothing. The steps keep the configuration, the drop-ins and the service account, so the exporter keeps its settings.

1. Back up the configuration and drop-ins. They hold the token secret, so keep the backup root-only:

   ```bash
   sudo install -d -m 0700 /root/pve-exporter-migration
   sudo cp -a /etc/pve-exporter /root/pve-exporter-migration/pve-exporter-config
   if [ -d /etc/systemd/system/pve-exporter.service.d ]; then
     sudo cp -a /etc/systemd/system/pve-exporter.service.d /root/pve-exporter-migration/
   fi
   ```

2. Stop the service and stop it from starting again:

   ```bash
   sudo systemctl disable --now pve-exporter
   ```

3. Move the manual unit and binary out of the way. Do not move them into a systemd directory or a directory on `PATH`:

   ```bash
   sudo install -d -m 0700 /root/pve-exporter-migration/manual
   sudo mv /etc/systemd/system/pve-exporter.service /usr/local/bin/pve-exporter /root/pve-exporter-migration/manual/
   sudo systemctl daemon-reload
   ```

4. Check the drop-ins. A drop-in that sets `ExecStart` to `/usr/local/bin/pve-exporter` points to the moved binary, so the service cannot start. Either remove every `ExecStart` line from the drop-in, including the empty `ExecStart=`, or keep both lines and change the path to `/usr/bin/pve-exporter`. An empty `ExecStart=` left on its own clears the packaged command, and the service does not start. The packaged unit already runs `/usr/bin/pve-exporter -config /etc/pve-exporter/config.yml`:

   ```bash
   sudo grep -rn '^ExecStart' /etc/systemd/system/pve-exporter.service.d/ || true
   ```

   A drop-in that sets only `Environment=` or the CA file (see [configuration.md](configuration.md#verified-proxmox-ca-setup)) needs no change.

5. Install the package, as in [Install the Debian Package](#install-the-debian-package). The install keeps `/etc/pve-exporter/config.yml` and the existing account. It does not enable the service.

6. Compare the option names in `/etc/pve-exporter/config.yml` with `/usr/share/pve-exporter/config.example.yml`. Compare the names only, not the values, because the file holds secrets. Add any new option that you need.

7. Enable and start the service, then verify it as in [Verify the Running Version](update.md#verify-the-running-version):

   ```bash
   sudo systemctl enable --now pve-exporter
   /usr/bin/pve-exporter -version
   ```

8. After the new service is verified, delete the moved binary and unit. Delete the whole backup directory only when you no longer need the old configuration, because it holds the token secret:

   ```bash
   sudo rm -rf /root/pve-exporter-migration/manual
   ```

**To return to the manual installation** if the package does not work (only before step 8 has deleted the saved files), stop the service, remove the package (this keeps the configuration and the account), and move the saved files back:

```bash
sudo systemctl disable --now pve-exporter
sudo apt-get remove -y pve-exporter
sudo mv /root/pve-exporter-migration/manual/pve-exporter /usr/local/bin/pve-exporter
sudo mv /root/pve-exporter-migration/manual/pve-exporter.service /etc/systemd/system/pve-exporter.service
sudo systemctl daemon-reload
sudo systemctl enable --now pve-exporter
```

If you changed a drop-in in step 4, copy the saved version back from `/root/pve-exporter-migration/pve-exporter.service.d/` before you enable the service. Do not purge the package while the manual installation uses `/etc/pve-exporter/config.yml`, because purge deletes that file. This also applies later: after the removal, dpkg still lists the package with the state `config-files`, so a cleanup of residual packages would purge it.

## Removal

Removal has a required service cleanup and optional steps for configuration, backups, the SMART job, the service account and the Proxmox token. Run the blocks in order. This guide, [configuration.md](configuration.md), [hardware.md](hardware.md) and [update.md](update.md) create the paths these blocks remove. Skipping an optional block leaves the others valid. The service account block changes the group of any kept files, as described there.

### Debian Package

For a package install, use the package manager instead of the service cleanup below. `apt-get remove` stops and disables the service and removes the unit and the binary. It keeps `/etc/pve-exporter`, the service account, the drop-ins and the backups:

```bash
sudo apt-get remove pve-exporter
```

`apt-get purge` also deletes `/etc/pve-exporter/config.yml`, which holds the token secret or password, and removes `/etc/pve-exporter` only if it is then empty. It keeps any other file you added there, the account, the drop-ins, `/var/backups/pve-exporter` and `/var/lib/pve-exporter`:

```bash
sudo apt-get purge pve-exporter
```

The package does not remove drop-ins, and no optional block below removes them. The Service Cleanup block below does, but it is written for a manual installation. For a package install, remove the drop-in directory yourself, then reload systemd. This removes the drop-ins only, not the packaged unit, which `apt-get remove` already removed:

```bash
sudo rm -rf /etc/systemd/system/pve-exporter.service.d
sudo systemctl daemon-reload
```

Then run the other optional blocks below as needed: configuration and backups (this removes `/etc/pve-exporter`, `/var/backups/pve-exporter` and `/root/pve-exporter-migration`), the SMART job (this removes `/var/lib/pve-exporter`, if you installed the SMART collector), the service account and the Proxmox token.

### Service Cleanup

This applies to a manual installation. It stops the service and removes the unit, its drop-in directory and the binary. The drop-in directory exists only if you set up the CA or ran `systemctl edit` in [configuration.md](configuration.md); the block removes every drop-in in it. This block keeps the configuration and any backups.

```bash
sudo systemctl disable --now pve-exporter
sudo rm -f /etc/systemd/system/pve-exporter.service
sudo rm -rf /etc/systemd/system/pve-exporter.service.d
sudo systemctl daemon-reload
sudo rm -f /usr/local/bin/pve-exporter
```

Check that the service is gone. The expected result is `Unit pve-exporter.service could not be found.` If the service had failed before removal, the unit may still be listed. Then run `sudo systemctl reset-failed pve-exporter` and check again. Run it only in that case, because it fails when the unit is not loaded.

```bash
systemctl status pve-exporter --no-pager || true
```

### Optional: Configuration and Backups

The configuration in `/etc/pve-exporter` contains the Proxmox token secret or password. Deleting it cannot be undone, so keep a copy first if you may reinstall. The backups in `/var/backups/pve-exporter` (see [update.md](update.md#before-updating)) also contain that secret and, for a manual installation, a binary. `/root/pve-exporter-migration` exists only if you followed [Migrate a Manual Installation](#migrate-a-manual-installation), and it contains the secret too.

```bash
sudo rm -rf /etc/pve-exporter
sudo rm -rf /var/backups/pve-exporter
sudo rm -rf /root/pve-exporter-migration
```

### Optional: SMART Job

Remove the SMART job from [hardware.md](hardware.md#smart) in this order: the cron file, the script, then the data directory.

```bash
sudo rm -f /etc/cron.d/pve-smart-collector
sudo rm -f /usr/local/bin/pve-smart-collector.sh
sudo rm -rf /var/lib/pve-exporter
```

Skip this block if you did not install the SMART collector. The `/var/lib/pve-exporter` directory exists only for it, and it holds `smart.json` and a lock file.

### Optional: Service Account

The account owns no files. The configuration directory and the backups are `root`-owned with group `pve-exporter`. If you delete the account while they still exist, the freed group ID can be given to a later account, which could then read the credentials. The block therefore moves any remaining files to group `root` before it deletes the account. If that move fails, the account is kept.

The `useradd` command in [step 2](#2-install-the-binary-and-service-account) creates a group of the same name. `userdel` may already remove it, so the block removes the group only if it still exists.

```bash
(
  set -euo pipefail
  for d in /etc/pve-exporter /var/backups/pve-exporter; do
    if [ -e "$d" ]; then sudo chgrp -R root "$d"; fi
  done
  sudo userdel pve-exporter
  if getent group pve-exporter > /dev/null; then sudo groupdel pve-exporter; fi
)
```

To reinstall the **Debian package** with a kept configuration after this block:

1. Install the package, as in [Install the Debian Package](#install-the-debian-package). It creates the account again and does not change the kept `config.yml`.
2. Run `sudo chgrp -R pve-exporter /etc/pve-exporter` so the service can read the file.
3. Recreate the drop-ins you need, if you removed them. Do not add the step 4 unit, because it would shadow the packaged one.
4. Run `sudo systemctl enable --now pve-exporter`, then check it with [step 5](#5-start-verify-and-scrape).

To reinstall **manually** with a kept configuration, service cleanup has already removed the binary, the unit and the drop-ins. Follow these steps in order:

1. Run step 2. It creates the account and installs the binary.
2. Skip step 3, because it overwrites `config.yml`.
3. Run `sudo chgrp -R pve-exporter /etc/pve-exporter` so the service can read the file.
4. Recreate only the drop-in files. For the CA, use the first block of step 4 in [configuration.md](configuration.md#verified-proxmox-ca-setup). The kept configuration already has the CA file and the `insecure_skip_verify` setting. Do not run that section's restart, because step 5 reloads systemd and starts the service.
5. Run steps 4 and 5 of this guide.

After restoring configuration from a backup kept through the account removal, run the same `chgrp`. The account block set the backup's files to group `root`, and `cp -a` restores that group.

### Optional: Proxmox User and Token

Run these as root on a Proxmox VE node, not on the exporter host. They remove the token's ACL, the token, the user's ACL and the user, in that order. Only run them if no other tool uses this user or token.

```bash
pveum acl delete / --tokens 'monitoring@pve!exporter' --roles PVEAuditor
pveum user token delete monitoring@pve exporter
pveum acl delete / --users monitoring@pve --roles PVEAuditor
pveum user delete monitoring@pve
```

If you used the password alternative from [step 3](#password-alternative), there is no token. Skip the first two commands and run only the last two.

### Packages

The guides install `lm-sensors`, `smartmontools`, `python3` and `util-linux` ([hardware.md](hardware.md)). Leave them installed, because other software on the host may use them. Remove them only if you know nothing else needs them.
