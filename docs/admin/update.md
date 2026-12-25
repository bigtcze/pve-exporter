# Updating

To verify a release before installing it, see [Verifying Release Artifacts](../development/release.md).

## Self-Update

For the installation in [install.md](install.md) on Linux amd64 or arm64:

```bash
sudo /usr/local/bin/pve-exporter -selfupdate
```

Self-update checks the latest GitHub release and requires a matching SHA256 entry in that release's `checksums.txt`. Missing checksums, failed downloads, or checksum mismatches abort the update. It only installs a newer stable `vMAJOR.MINOR.PATCH` release: malformed or prerelease tags are refused before anything is downloaded, equal or older releases are never installed, and `dev` builds update to any stable release.

It replaces only the executable you invoke, resolving symlinks to their target. It needs permission to create and rename files in that executable's directory; root is used above because `/usr/local/bin` is root-owned, not because self-update universally requires root.

After replacement, it makes a best-effort `systemctl restart pve-exporter` attempt. A restart failure prints a warning but does not undo the replacement. Other unit names or process supervisors need a manual restart. The temporary `.bak` file is removed after a successful replacement; no rollback backup is retained.

**ARMv7 requires manual updates.** Self-update looks for `pve-exporter-linux-arm`, but the release workflow publishes `pve-exporter-linux-armv7`.

## Manual Update

Use this fallback for ARMv7 or when self-update is unavailable. Set `asset` to the matching name from the installation table in [install.md](install.md). This resolves one release for both downloads, verifies SHA256, then installs to a temporary sibling and renames it into place without overwriting the running executable's inode.

```bash
(
  set -euo pipefail
  asset=pve-exporter-linux-amd64
  repo=https://github.com/bigtcze/pve-exporter
  release_url=$(curl -fsSL -o /dev/null -w '%{url_effective}' "$repo/releases/latest")
  release=${release_url##*/}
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

To select a specific release instead of latest, replace the `release_url` and `release` assignments with `release=TAG`, using its published tag. Keep the binary and checksums on the same release.

## Verify the Running Version

After either update method, check the service and its live metrics:

```bash
sudo systemctl status pve-exporter --no-pager
sudo journalctl -u pve-exporter -n 50 --no-pager
curl -fsS http://localhost:9221/metrics | grep '^pve_exporter_build_info{'
```

Confirm the `version` label matches the intended release. `-version` reports the binary on disk, not necessarily the version still running in the service. If the automatic restart failed, run `sudo systemctl restart pve-exporter` and check again. Manual replacement also retains no rollback backup; an older release can be installed using the same matching-asset/checksum procedure.
