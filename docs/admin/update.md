# Updating

To verify a release before installing it, see [Verifying Release Artifacts](../development/release.md).

## Choose a Path

If the exporter was installed from the Debian package, use [Debian Package](#debian-package) for every update and rollback. Self-update refuses to run on a package-managed binary, and the manual steps below would replace a file that dpkg owns. The rest of this page is for the manual installation in [install.md](install.md).

| `uname -m` | Asset | Recommended path |
|------------|-------|------------------|
| `x86_64` | `pve-exporter-linux-amd64` | [Self-update](#self-update) |
| `aarch64` | `pve-exporter-linux-arm64` | [Self-update](#self-update) |
| `armv7l` | `pve-exporter-linux-armv7` | [Manual update](#manual-update) (required) |

Use [Manual update](#manual-update) on amd64 or arm64 when self-update is unavailable, or when you want a specific release. Save a [backup](#before-updating) before any update, and run [Verify the Running Version](#verify-the-running-version) afterwards.

## Debian Package

Use this path when the exporter was installed with the package in [install.md](install.md#install-the-debian-package). The package is not in an APT repository, so `apt upgrade` does not find new releases.

**Upgrade:** run the block in [Install the Debian Package](install.md#install-the-debian-package) with `release=` set to the tag you want, or left empty for the latest release. The block downloads the `.deb` and `checksums.txt` from that release, verifies the SHA-256, and runs `sudo apt install ./<file>`. That is the whole upgrade. Make a configuration backup first, as described below.

The upgrade keeps `/etc/pve-exporter/config.yml`, the account, and whether the service is enabled. It does not overwrite the configuration. If the service was running, the package restarts it. If the restart fails, the package still installs, and it prints a warning instead of failing. Check the result with [Verify the Running Version](#verify-the-running-version), because the warning is easy to miss in apt's output. A stopped or disabled service stays that way.

When a release adds configuration options, compare the names in `/etc/pve-exporter/config.yml` with `/usr/share/pve-exporter/config.example.yml` afterwards. The package does not change your file.

Self-update does not apply here. `pve-exporter -selfupdate` refuses to replace a file that a Debian package owns, and its message names the path and links this section.

### Back Up the Configuration

Package upgrades and rollbacks do not restore the configuration. Save a copy of `/etc/pve-exporter` before you change the package. The block uses the installed package version for the directory name, and it keeps the owner, group and mode. The copy contains the token secret or password:

```bash
(
  set -euo pipefail
  version=$(dpkg-query -W -f='${Version}' pve-exporter)
  root=/var/backups/pve-exporter
  backup="$root/deb-$version"
  staging="$backup.partial"
  if sudo test -e "$backup"; then
    echo "backup $backup already exists; it was not changed" >&2
    exit 1
  fi
  if sudo test -e "$staging"; then
    echo "an unfinished backup exists at $staging; remove it with: sudo rm -rf $staging" >&2
    exit 1
  fi
  sudo install -d -o root -g root -m 0700 "$root"
  sudo mkdir -m 0700 "$staging"
  sudo cp -a /etc/pve-exporter "$staging/pve-exporter-config"
  sudo mv "$staging" "$backup"
  echo "saved configuration to $backup"
)
```

The package does not copy the binary, because rollback installs an older `.deb` from its release. The backup works the same way as the one in [Before Updating](#before-updating): it is complete only after the copy succeeds, and it is `root`-only.

### Roll Back a Package Install

Roll back with the block in [Install the Debian Package](install.md#install-the-debian-package), with two changes:

1. Set `release=` to the old tag, such as `vX.Y.Z`. Do not leave it empty, because that installs the latest release. The tag must be a release that publishes a `.deb`; v1.17.0 and earlier do not.
2. Add `--allow-downgrades` to the apt line, so that it reads `sudo apt install --allow-downgrades ./"$deb"`. The flag states that the older version is intended; with `-y`, apt refuses a downgrade without it.

The package does not roll back `config.yml`. If the configuration changed after the backup, restore it from the backup directory as described in [Roll Back](#roll-back) (the manual section), then restart the service. The `diff -rq` check and the `cp -a` commands there work for `/etc/pve-exporter` with the backup path `/var/backups/pve-exporter/deb-<version>/pve-exporter-config`.

Then run [Verify the Running Version](#verify-the-running-version). The `version` label must show the old release. For a release before the first `.deb`, there is no package to roll back to. Use the [manual rollback](#roll-back) with a saved binary, but only on a host that you migrate back to the manual installation, as described in [Migrate a Manual Installation](install.md#migrate-a-manual-installation).

## Before Updating

Save a known-good binary and configuration first, so you can [roll back](#roll-back) without a download.

Check that the running service uses the binary on disk. Compare the `version` label of `pve_exporter_build_info` with `-version`, as described in [Verify the Running Version](#verify-the-running-version); `build_info` needs v1.13.0 or later, and for an older release see the note in that section. If they differ, restart the service first and confirm that it works. Only then save the backup, so the backup holds a version you know works.

The following block copies the binary and `/etc/pve-exporter` into `/var/backups/pve-exporter/<version>`. The directory is `root`-only (mode `0700`), and the copies keep their owner, group and mode. The configuration copy contains the Proxmox token secret or password, so treat the backup as a secret. The block refuses to overwrite an existing backup, and it stops if the version cannot be read.

```bash
(
  set -euo pipefail
  version=$(/usr/local/bin/pve-exporter -version | sed -n 's/^pve-exporter version=\([^ ]*\) .*/\1/p')
  if ! [[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "cannot read a release version from pve-exporter -version: '$version'" >&2
    exit 1
  fi
  root=/var/backups/pve-exporter
  backup="$root/$version"
  staging="$backup.partial"
  if sudo test -e "$backup"; then
    echo "backup $backup already exists; it was not changed" >&2
    exit 1
  fi
  if sudo test -e "$staging"; then
    echo "an unfinished backup exists at $staging; remove it with: sudo rm -rf $staging" >&2
    exit 1
  fi
  sudo install -d -o root -g root -m 0700 "$root"
  sudo mkdir -m 0700 "$staging"
  sudo cp -aL /usr/local/bin/pve-exporter "$staging/pve-exporter"
  sudo cp -a /etc/pve-exporter "$staging/pve-exporter-config"
  sudo cmp /usr/local/bin/pve-exporter "$staging/pve-exporter"
  sudo mv "$staging" "$backup"
  echo "saved $version to $backup"
)
```

The backup is moved into place only after the copies succeed, so an interrupted run leaves a `.partial` directory and not a complete-looking backup. The binary is copied with `cp -aL`, so a symlinked installation saves the real file and not only the link.

If a backup for this version already exists and the configuration has changed since, move the old backup aside inside the root-only directory, then run the block again. Keep the old copy until the new one is verified:

```bash
sudo mv -T /var/backups/pve-exporter/vX.Y.Z /var/backups/pve-exporter/vX.Y.Z.old
```

`mv -T` fails if the `.old` name is already a non-empty directory; then pick another suffix. Replace `vX.Y.Z` with your version. A backup that still matches the installation can simply be kept.

## Self-Update

For the installation in [install.md](install.md) on Linux amd64 or arm64:

```bash
sudo /usr/local/bin/pve-exporter -selfupdate
```

Self-update checks the latest GitHub release and requires a matching SHA256 entry in that release's `checksums.txt`. Missing checksums, failed downloads, or checksum mismatches abort the update. It only installs a newer stable `vMAJOR.MINOR.PATCH` release: malformed or prerelease tags are refused before anything is downloaded, equal or older releases are never installed, and `dev` builds update to any stable release. It cannot select a version or downgrade. Running it again after a rollback re-installs the latest release, which can be the release you just rolled back from.

It replaces only the executable you invoke, resolving symlinks to their target. It needs permission to create and rename files in that executable's directory; root is used above because `/usr/local/bin` is root-owned, not because self-update universally requires root.

The replacement renames the current binary to `<exec>.bak`, installs the new one, and then deletes the `.bak` file. The `.bak` file is restored only if the install rename itself fails. After a successful update, no copy of the previous binary remains; keep a [backup](#before-updating) if you may need to roll back.

After replacement, self-update makes a best-effort `systemctl restart pve-exporter` attempt. A failed restart prints a warning, but it does not revert the binary, and the command still exits with status 0. Exit status 0 therefore does not prove that the service restarted or is running the new version. Other unit names or process supervisors need a manual restart. Always run [Verify the Running Version](#verify-the-running-version) afterwards.

**ARMv7 requires manual updates.** Self-update looks for `pve-exporter-linux-arm`, but the release workflow publishes `pve-exporter-linux-armv7`. On ARMv7, when a newer release exists, self-update fails before downloading a binary. If the binary is already current, it reports that and exits without error.

## Manual Update

Use this for ARMv7, when self-update is unavailable, or to install a specific release. The block selects the asset from `uname -m`, as [install.md](install.md) does. Set `release` to a published tag in the form `vX.Y.Z` to install that release. Leave it empty to install the latest release. Either way, the binary and `checksums.txt` come from the same release.

The block verifies SHA256 before installing. It installs to a temporary sibling and renames it into place, so the running executable's inode is not overwritten. A failed download or checksum leaves the installed binary unchanged. If `/usr/local/bin/pve-exporter` is a symlink, the install replaces the link itself, not its target.

```bash
(
  set -euo pipefail
  release=
  repo=https://github.com/bigtcze/pve-exporter
  if [ -z "$release" ]; then
    release_url=$(curl -fsSL -o /dev/null -w '%{url_effective}' "$repo/releases/latest")
    release=${release_url##*/}
  fi
  case "$(uname -m)" in
    x86_64) asset=pve-exporter-linux-amd64 ;;
    aarch64) asset=pve-exporter-linux-arm64 ;;
    armv7l) asset=pve-exporter-linux-armv7 ;;
    *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
  esac
  base="$repo/releases/download/$release"
  tmp=$(mktemp -d)
  staged=""
  trap 'rm -rf "$tmp"; if [ -n "$staged" ]; then sudo rm -f "$staged"; fi' EXIT

  curl -fsSL "$base/$asset" -o "$tmp/$asset"
  curl -fsSL "$base/checksums.txt" -o "$tmp/checksums.txt"
  (cd "$tmp" && grep "  ${asset}$" checksums.txt | sha256sum --check --strict -)
  staged=$(sudo mktemp /usr/local/bin/.pve-exporter.XXXXXX)
  sudo install -o root -g root -m 0755 "$tmp/$asset" "$staged"
  sudo mv -fT "$staged" /usr/local/bin/pve-exporter
  staged=""
  sudo systemctl restart pve-exporter
)
```

Then run [Verify the Running Version](#verify-the-running-version), and expect the release you installed.

To verify the release's provenance, or to rebuild it locally, see [Verifying Release Artifacts](../development/release.md). The block does not check attestations.

## Verify the Running Version

Run these after any update, including a package upgrade, and after a rollback. Replace `vX.Y.Z` with the release you intend to run. Check the service state, the journal, and the version the running process reports:

```bash
sudo systemctl is-active pve-exporter
sudo systemctl status pve-exporter --no-pager
sudo journalctl -u pve-exporter -n 50 --no-pager
expected=vX.Y.Z
curl -fsS --retry 5 --retry-connrefused --retry-delay 1 http://localhost:9221/metrics | grep '^pve_exporter_build_info{' | grep -F "version=\"$expected\""
```

The `curl` line retries briefly, because a service that has just restarted may not yet listen on the port. If the listen address or metrics path changed in `config.yml`, change the URL.

Expect `active`, a `starting pve-exporter` line from the latest start in the journal, and a `version` label that matches the intended release. `pve_exporter_build_info` is emitted before the Proxmox API is contacted, so the version normally appears even when the API fails fast. `pve_exporter_up` is a separate check that reports whether the API is reachable. `pve_exporter_build_info` needs v1.13.0 or later. For an older release, read the version from the `Starting pve-exporter` journal line or the root page.

If the API hangs, the scrape can run past the server's 60-second write limit, and `curl` then gets an empty reply. In that case, read the version from the `starting pve-exporter` journal line of the latest start, or from the root page `http://localhost:9221/`, which does not contact the API.

`-version` reports the binary on disk, not necessarily the version still running in the service. If `systemctl is-active` is not `active`, or the `version` label is wrong, read the journal, then restart once with `sudo systemctl restart pve-exporter` and check again. If it still fails, [roll back](#roll-back).

## Metric Changes After v1.17.0

Releases after v1.17.0 change the values or presence of these series. Names, labels and types stay the same. Review alerts and queries that use them before you update from v1.17.0 or earlier:

- **`pve_replication_status`** now reports the job state. In v1.17.0 and earlier it was always 1, so an alert on `pve_replication_status == 0` can now fire for the first time.
- **`pve_replication_last_sync_timestamp` and `pve_replication_duration_seconds`** now carry real values. In v1.17.0 and earlier the timestamp was never emitted and the duration was always 0. Both are absent for a job that has never run.
- **All `pve_replication_*` series** of a job are absent when its state cannot be read, for example when its node is offline or the cluster has no quorum. See [Replication Metrics](../reference/metrics.md#replication-metrics).
- **`pve_vm_disk_read_bytes_total` and `pve_vm_disk_write_bytes_total`** are absent for a stopped VM, a failed status request or a status response without these fields, where they used to be 0. Use `pve_vm_status` to find stopped VMs.
- **SMART series** change as described in the next section.

The **CPU IOWait / Idle** dashboard panel was also corrected; see [Known Panel Limitation](grafana.md#known-panel-limitation).

## SMART Script After v1.17.0

Releases after v1.17.0 change how the SMART script reports health and the ATA temperature fallback. A binary update does not change `/usr/local/bin/pve-smart-collector.sh`, so reinstall the script from the same release after the exporter update. Skip this if you do not run the SMART collector. The [backup](#before-updating) holds the binary and configuration, not the script.

Order matters:

1. Update the exporter with [Self-Update](#self-update), [Manual Update](#manual-update) or the [Debian Package](#debian-package), then run [Verify the Running Version](#verify-the-running-version).
2. Reinstall the script from the same release, as in [Get the Script](hardware.md#get-the-script) and [Install](hardware.md#install).

An exporter of v1.17.0 or earlier reads a missing `healthy` as 0. With the new script, it would report such a disk as failing, so the exporter must be updated first. The new exporter with the old script still reports health 1 for a disk without a pass/fail result. Until the script is reinstalled, though, the old script's attribute 194 fallback can write a raw 0 as the temperature, and the exporter now exports that as 0 °C.

To roll back, reverse the order. First install the older script from its release tag, as in [Get the Script](hardware.md#get-the-script) and [Install](hardware.md#install), and run it once. Then [roll back](#roll-back) the exporter. A new script with an older exporter reports a disk without a pass/fail result as failing.

After the update, these series change:

- Series can disappear: `pve_disk_health_status` for a disk with no pass/fail result, and `pve_disk_percentage_used` for an NVMe disk whose health log cannot be read.
- Zeros now appear: available spare, temperature, power-on hours and written bytes that the drive reports as 0. An alert such as `pve_disk_available_spare_percent < 10` can now fire at 0, so review it.
- An alert on `pve_disk_health_status == 0` keeps its meaning. A missing series does not fire it. To find disks with no health status, use the query in [Verify](hardware.md#verify).

## Roll Back

If the SMART script from a release after v1.17.0 is installed and the target is v1.17.0 or earlier, put the older script back first, as described in [SMART Script After v1.17.0](#smart-script-after-v1170).

For a package install, use [Roll Back a Package Install](#roll-back-a-package-install) instead of the binary steps here.

Roll back from the [backup](#before-updating) you made before the update. Replace `vX.Y.Z` with the version you saved. The block installs the saved binary with the same staged sibling and atomic rename as the manual update.

```bash
(
  set -euo pipefail
  backup=/var/backups/pve-exporter/vX.Y.Z
  staged=""
  trap 'if [ -n "$staged" ]; then sudo rm -f "$staged"; fi' EXIT

  if ! sudo test -f "$backup/pve-exporter"; then
    echo "no saved binary at $backup/pve-exporter; check the backup directory name" >&2
    exit 1
  fi
  staged=$(sudo mktemp /usr/local/bin/.pve-exporter.XXXXXX)
  sudo install -o root -g root -m 0755 "$backup/pve-exporter" "$staged"
  sudo mv -fT "$staged" /usr/local/bin/pve-exporter
  staged=""
  sudo cmp /usr/local/bin/pve-exporter "$backup/pve-exporter"
)
```

Restore the configuration only if it changed after the backup. Compare the whole directory first, because it can hold more than `config.yml`, such as `pve-root-ca.pem`. Use `diff -rq`, which lists the differing files without printing their contents, so secrets stay off the screen. It exits with status 1 when files differ, so run it on its own line:

```bash
sudo diff -rq /etc/pve-exporter /var/backups/pve-exporter/vX.Y.Z/pve-exporter-config
```

For each file that differs, including a file that exists only in the backup, copy the backup version back. `cp -a` keeps the owner, group and mode saved in the backup. For example, for `config.yml`:

```bash
sudo cp -a /var/backups/pve-exporter/vX.Y.Z/pve-exporter-config/config.yml /etc/pve-exporter/config.yml
```

If the account was removed and created again since the backup, the restored file can have the wrong group. Set the group again as described in [Optional: Service Account](install.md#optional-service-account).

A file that exists only in `/etc/pve-exporter`, because it was added after the backup, is not removed by this step. Review it, and remove it yourself if it is not needed.

Then restart, and check the state, logs and version as in [Verify the Running Version](#verify-the-running-version). The `version` label must show the old release.

```bash
sudo systemctl restart pve-exporter
```

Without a saved binary, install the older release with [Manual update](#manual-update). Set `release` to its tag, then run the same verify steps. Self-update cannot install an older release.
