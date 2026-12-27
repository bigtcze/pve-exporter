#!/usr/bin/env bash
# Usage: scripts/build-release.sh VERSION OUTDIR
#
# Builds the documented release assets into OUTDIR:
#   pve-exporter-linux-amd64, pve-exporter-linux-arm64, pve-exporter-linux-armv7
#   pve-exporter_<debversion>_{amd64,arm64,armhf}.deb, packaged from the same
#   three binaries (packaging/debian/nfpm.yaml, nfpm pinned in mise.toml)
#   pve-smart-collector.sh (copied from scripts/, mode 0755; run as root by hardware operators)
#   checksums.txt (sha256sum format, the three binaries, the three packages and the collector)
#
# The build is intended to be reproducible: it uses CGO_ENABLED=0, -trimpath,
# -buildvcs=false and a build date taken from the commit time (UTC), not the
# wall clock. Packages use the commit time as SOURCE_DATE_EPOCH. Run from a git
# checkout.
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "usage: $0 VERSION OUTDIR" >&2
  exit 2
fi

version="$1"
outdir="$2"

# Debian version: strip the v prefix and turn the first "-" into "~", so the
# CI build v0.0.0-<sha> sorts before v0.0.0 and stays valid. Debian versions
# must start with a digit and may contain only alphanumerics and . + ~ here.
deb_version="${version#v}"
deb_version="${deb_version/-/\~}"
if [[ ! $deb_version =~ ^[0-9][0-9A-Za-z.+~]*$ ]]; then
  echo "VERSION '$version' does not yield a valid Debian version (got '$deb_version'); expected vMAJOR.MINOR.PATCH, optionally with one -suffix" >&2
  exit 2
fi

mkdir -p "$outdir"
outdir="$(cd "$outdir" && pwd)"

repo_root="$(git rev-parse --show-toplevel)"
cd "$repo_root"

commit="$(git rev-parse --short HEAD)"
# Commit time in UTC, so the same commit always yields the same date.
build_date="$(TZ=UTC git log -1 --format=%cd --date=format-local:%Y-%m-%dT%H:%M:%SZ HEAD)"
source_date_epoch="$(git log -1 --format=%ct HEAD)"

ldflags="-s -w -X main.version=${version} -X main.commit=${commit} -X main.date=${build_date}"

build() {
  local goarch="$1" goarm="$2" out="$3"
  echo "building $out (GOOS=linux GOARCH=$goarch${goarm:+ GOARM=$goarm})"
  env CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" ${goarm:+GOARM="$goarm"} \
    go build -trimpath -buildvcs=false -ldflags "$ldflags" -o "$outdir/$out" .
}

# package NFPM_ARCH DEB_ARCH BINARY: NFPM_ARCH is the Go-style name nfpm maps.
package() {
  local nfpm_arch="$1" deb_arch="$2" binary="$3"
  local deb="pve-exporter_${deb_version}_${deb_arch}.deb"
  echo "packaging $deb from $binary"
  SOURCE_DATE_EPOCH="$source_date_epoch" \
    NFPM_VERSION="$deb_version" NFPM_ARCH="$nfpm_arch" \
    PVE_EXPORTER_BINARY="$outdir/$binary" \
    nfpm package --packager deb --config packaging/debian/nfpm.yaml --target "$outdir/$deb"
}

# The collector is published as a separate asset so operators can verify the exact
# script that runs as root. Git stores it without the executable bit, so the mode
# is set here: the asset is always 0755 whatever the checkout's mode.
install -m 0755 "$repo_root/scripts/pve-smart-collector.sh" "$outdir/pve-smart-collector.sh"

binaries=(pve-exporter-linux-amd64 pve-exporter-linux-arm64 pve-exporter-linux-armv7)
build amd64 "" pve-exporter-linux-amd64
build arm64 "" pve-exporter-linux-arm64
build arm 7 pve-exporter-linux-armv7

package amd64 amd64 pve-exporter-linux-amd64
package arm64 arm64 pve-exporter-linux-arm64
package arm7 armhf pve-exporter-linux-armv7

debs=("pve-exporter_${deb_version}_amd64.deb" "pve-exporter_${deb_version}_arm64.deb" "pve-exporter_${deb_version}_armhf.deb")

(
  cd "$outdir"
  sha256sum "${binaries[@]}" "${debs[@]}" pve-smart-collector.sh >checksums.txt
)

echo "Release assets written to $outdir:"
cat "$outdir/checksums.txt"
