#!/usr/bin/env bash
# Usage: scripts/check-deb.sh
#
# Builds two release versions with scripts/build-release.sh into a temporary
# directory, checks the artifacts on the host, then runs the package lifecycle
# in a disposable Debian trixie container with systemd as PID 1
# (packaging/debian/integration). The container gets no host mount except the
# read-only package directory, has no network, and is removed on exit.
set -euo pipefail

repo_root="$(git rev-parse --show-toplevel)"
cd "$repo_root"

old_tag=v0.0.1
new_tag=v0.0.2
work="$(mktemp -d "${TMPDIR:-/tmp}/check-deb.XXXXXX")"
name="pve-exporter-deb-test-$$"
image="pve-exporter-deb-test:$$"
cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker rmi "$image" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

fail() { echo "check-deb: FAIL: $*" >&2; exit 1; }

scripts/build-release.sh "$old_tag" "$work/old" >/dev/null
scripts/build-release.sh "$new_tag" "$work/new" >/dev/null

# Host checks: checksums, control fields, file list, modes and owners, and the
# packaged binary against the standalone binary of the same release.
expected_files='./usr/bin/pve-exporter
./usr/lib/systemd/system/pve-exporter.service
./usr/share/doc/pve-exporter/copyright
./usr/share/pve-exporter/config.example.yml'

check_release() {
  local dir="$1" tag="$2"
  local count
  count=$(wc -l < "$dir/checksums.txt")
  # Both synthetic releases are built by build-release.sh, so each lists
  # three binaries, three packages and the collector.
  [ "$count" -eq 7 ] || fail "$tag checksums.txt lists $count files, want 7"
  # The collector is published as an asset and must match the committed script.
  cmp -s "$dir/pve-smart-collector.sh" scripts/pve-smart-collector.sh \
    || fail "$tag pve-smart-collector.sh differs from scripts/pve-smart-collector.sh"
  [ "$(stat -c %a "$dir/pve-smart-collector.sh")" = 755 ] || fail "$tag pve-smart-collector.sh is not mode 0755"
  (cd "$dir" && sha256sum --check --strict checksums.txt >/dev/null) || fail "$tag checksums.txt does not verify"

  local v="${tag#v}" arch deb debarch goarch
  for arch in amd64:amd64 arm64:arm64 armv7:armhf; do
    goarch="${arch%%:*}"
    debarch="${arch##*:}"
    deb="$dir/pve-exporter_${v}_${debarch}.deb"
    [ -f "$deb" ] || fail "$tag: missing $deb"
    [ "$(dpkg-deb -f "$deb" Architecture)" = "$debarch" ] || fail "$tag $debarch: wrong Architecture"
    [ "$(dpkg-deb -f "$deb" Version)" = "$v" ] || fail "$tag $debarch: wrong Version"
    local files
    files=$(dpkg-deb -c "$deb" | awk '$1 !~ /^d/ {print $6}' | sort)
    [ "$files" = "$(echo "$expected_files" | sort)" ] || fail "$tag $debarch: unexpected file list: $files"
    local bad
    bad=$(dpkg-deb -c "$deb" | awk '$2 != "root/root" {print $6}')
    [ -z "$bad" ] || fail "$tag $debarch: entries not owned by root: $bad"
    local modes
    modes=$(dpkg-deb -c "$deb" | awk '$1 !~ /^d/ {print $1, $6}' | sort)
    [ "$modes" = "$(printf '%s\n' '-rw-r--r-- ./usr/lib/systemd/system/pve-exporter.service' \
      '-rw-r--r-- ./usr/share/doc/pve-exporter/copyright' \
      '-rw-r--r-- ./usr/share/pve-exporter/config.example.yml' \
      '-rwxr-xr-x ./usr/bin/pve-exporter' | sort)" ] || fail "$tag $debarch: unexpected modes: $modes"
    local extract="$work/extract-$tag-$debarch"
    mkdir -p "$extract"
    dpkg-deb -x "$deb" "$extract"
    cmp -s "$extract/usr/bin/pve-exporter" "$dir/pve-exporter-linux-$goarch" \
      || fail "$tag $debarch: packaged binary differs from pve-exporter-linux-$goarch"
  done
  echo "check-deb: ok: $tag artifacts (checksums, collector asset, control fields, files, modes, binaries)"
}
check_release "$work/old" "$old_tag"
check_release "$work/new" "$new_tag"

# Container inputs: the amd64 debs and the guest script, read-only.
pkgs="$work/pkgs"
mkdir -p "$pkgs"
cp "$work/new"/pve-exporter_0.0.2_amd64.deb "$pkgs/"
cp "$work/old"/pve-exporter_0.0.1_amd64.deb "$pkgs/"
cp packaging/debian/integration/guest.sh "$pkgs/guest.sh"

docker build -q -t "$image" packaging/debian/integration >/dev/null

# The container drops the default AppArmor profile (systemd needs it to
# mount cgroup and fs state) but keeps default seccomp; it gets SYS_ADMIN and
# a private cgroup namespace, and runs with no network.
docker run -d --name "$name" \
  --network none \
  --cgroupns private \
  --cap-add SYS_ADMIN \
  --security-opt apparmor=unconfined \
  --tmpfs /run --tmpfs /run/lock \
  -v "$pkgs:/pkgs:ro" \
  --entrypoint /bin/sh "$image" \
  -c 'mount -o remount,rw /sys/fs/cgroup && exec /sbin/init' >/dev/null

state=""
for _ in $(seq 1 90); do
  state=$(docker exec "$name" systemctl is-system-running 2>/dev/null || true)
  case "$state" in running|degraded) break ;; esac
  sleep 1
done
case "$state" in running|degraded) ;; *) fail "systemd did not start (state '$state')" ;; esac

docker exec "$name" sh /pkgs/guest.sh "$old_tag" "/pkgs/pve-exporter_0.0.1_amd64.deb" \
  "$new_tag" "/pkgs/pve-exporter_0.0.2_amd64.deb"
echo "check-deb: all checks passed"
