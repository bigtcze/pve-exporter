# Verifying Release Artifacts

How releases are published is described in [GOVERNANCE.md](../../GOVERNANCE.md#releases). The commands below were run on 2026-12-26 with GitHub CLI 2.108.0 unless a version is named.

## What a release contains

Release v1.17.0 publishes five assets. From the first release after it, the table also lists the SMART collector script:

| Asset | Contents |
|-------|----------|
| `pve-exporter-linux-amd64` | Binary for `x86_64` |
| `pve-exporter-linux-arm64` | Binary for `aarch64` |
| `pve-exporter-linux-armv7` | Binary for `armv7l` |
| `checksums.txt` | SHA-256 sums of the three binaries; from the first release with packages, also of the three `.deb` files; from the first release after v1.17.0, also of the SMART collector script |
| `release-provenance.intoto.jsonl` | Sigstore bundle with the build provenance, for verification without fetching it from GitHub |
| `pve-smart-collector.sh` | SMART collector script, from the first release after v1.17.0; also listed in `checksums.txt` and covered by the same provenance |

From the first release after v1.17.0, the release also publishes three Debian packages, `pve-exporter_<X.Y.Z>_amd64.deb`, `pve-exporter_<X.Y.Z>_arm64.deb` and `pve-exporter_<X.Y.Z>_armhf.deb`. They are built from the same three binaries, listed in `checksums.txt` alongside the binaries and covered by the same provenance. v1.17.0 and earlier have no `.deb` files. Installing the package is described in [install.md](../admin/install.md#install-the-debian-package).

v1.15.0 and v1.16.0 publish the first four. v1.14.4 publishes the same four but has no provenance attestation. Release tags are annotated and not GPG-signed.

Self-update and the manual update steps in [update.md](../admin/update.md) check the downloaded binary's SHA-256 against that release's `checksums.txt`.

## Download the release files

The examples use v1.17.0 and `pve-exporter-linux-amd64`. For another release, replace `v1.17.0`. For an arm64 or ARMv7 host, replace the asset name with `pve-exporter-linux-arm64` or `pve-exporter-linux-armv7`.

```bash
curl -fsSLO https://github.com/bigtcze/pve-exporter/releases/download/v1.17.0/pve-exporter-linux-amd64
curl -fsSLO https://github.com/bigtcze/pve-exporter/releases/download/v1.17.0/checksums.txt
curl -fsSLO https://github.com/bigtcze/pve-exporter/releases/download/v1.17.0/release-provenance.intoto.jsonl
```

## Check the checksum

Run this in the directory with the downloaded files:

```bash
grep "  pve-exporter-linux-amd64$" checksums.txt | sha256sum --check --strict -
```

Exit status 0 and the line `pve-exporter-linux-amd64: OK` mean the file matches the checksum list. Both files come from the same release, so this check alone does not show who published them. Use the provenance check below for that.

## Verify build provenance

Provenance verification needs the [GitHub CLI](https://cli.github.com/) (`gh`). It does not run the binary, so you can verify any architecture's file on another machine (for example your workstation) after copying it there.

```bash
gh attestation verify pve-exporter-linux-amd64 --repo bigtcze/pve-exporter
```

With only `--repo`, exit status 0 means the file has an attestation created in this repository. It does not check which workflow or which tag produced the file. Check the exit status, not the output.

The online form above asks GitHub for the attestation, so it needs a `gh` login. Without one, `gh` exits 4 and asks you to run `gh auth login`.

From v1.17.0, you can verify with the published bundle instead. It needs no login (observed exit 0 while logged out):

```bash
gh attestation verify pve-exporter-linux-amd64 --repo bigtcze/pve-exporter \
  --bundle release-provenance.intoto.jsonl
```

With `--bundle`, `gh` compares the repository name only with the name recorded in the certificate. It cannot detect that the repository has since been renamed or that another repository now uses that name. Use the online form when that matters.

To check the signing workflow and the tag as well, use the strict form. Use it when you install a specific version:

```bash
gh attestation verify pve-exporter-linux-amd64 --repo bigtcze/pve-exporter \
  --signer-workflow bigtcze/pve-exporter/.github/workflows/release.yml \
  --source-ref refs/tags/v1.17.0
```

A wrong `--source-ref` makes `gh` exit 1. To run the strict form without a login, add `--bundle release-provenance.intoto.jsonl`.

Results on 2026-12-26 (exit status 0 = verified):

- v1.17.0: all three binaries and `checksums.txt` verified with the online form; the bundle form verified all three binaries and `checksums.txt`; the strict form verified `pve-exporter-linux-amd64`.
- v1.15.0 and v1.16.0: `pve-exporter-linux-amd64` verified.
- v1.14.4: `pve-exporter-linux-amd64` failed with HTTP 404 (no attestation).

Provenance verification does not replace the checksum check; run both.

## Rebuild and compare

Release binaries are built by [`scripts/build-release.sh`](../../scripts/build-release.sh) with `CGO_ENABLED=0`, `-trimpath` and `-buildvcs=false`, and a build date taken from the commit time. The Go toolchain is the one `mise install` selects from `go.mod`. From the first release with packages, the same script packages each binary as a `.deb` with nFPM, pinned in `mise.toml` and installed by `mise install`, using the commit time as `SOURCE_DATE_EPOCH`. The package build needs no Docker. To rebuild a tag and compare it with the published `checksums.txt`:

```bash
git clone --branch vX.Y.Z https://github.com/bigtcze/pve-exporter.git
cd pve-exporter
mise install
mise exec -- scripts/build-release.sh vX.Y.Z "$HOME/pve-exporter-rebuild"
diff "$HOME/pve-exporter-rebuild/checksums.txt" /path/to/downloaded/checksums.txt
```

`diff` prints nothing and exits 0 when the checksums match. On 2026-12-26, this block was run on linux/amd64 with a temporary directory in place of `$HOME`. The rebuilds of v1.15.0 (Go 1.27.4), v1.16.0 and v1.17.0 (Go 1.27.5) matched their published `checksums.txt`. v1.14.4 was not rebuilt.

For releases with packages, the `diff` above compares all seven entries in `checksums.txt`: the three binaries, the three `.deb` files and, from the first release after v1.17.0, the SMART collector script. v1.17.0 and earlier have no collector entry.

`mise run repro` is a different check. It builds HEAD of your checkout twice with [`scripts/check-reproducible.sh`](../../scripts/check-reproducible.sh) and fails unless both builds are byte-identical. It uses only committed content, not uncommitted changes, and the version string `v0.0.0-repro`, so its checksums do not match a published release. Use the block above to compare with a published release.

## Static linking and name resolution

From v1.15.0 the amd64 binary is statically linked and uses Go's pure-Go resolver. It does not load glibc NSS modules such as mdns, LDAP or nss-resolve. If your host relied on them for name lookups, use an IP address in the configuration, or a name that `/etc/hosts` or DNS resolves.

The arm64 and armv7 binaries were already statically linked in v1.14.4. The v1.14.4 amd64 binary is dynamically linked, and a rebuild of it will not match the published checksums. A binary built with a different toolchain or a plain `go build` will not match either. On 2026-12-26, `file` reported the v1.17.0 amd64 and armv7 binaries as statically linked.

## What release.yml checks

`.github/workflows/release.yml` publishes only when the tag is a stable annotated `vX.Y.Z` on the commit being released, the tag message has real release notes, and `required` CI succeeded on that commit on `main`. Before publishing, it attests the three binaries and `checksums.txt`, and from the first release after v1.17.0 also the three `.deb` files and the SMART collector script, and verifies each one against the bundle. The `.deb` files are named with the version from the tag, without the `v`. The gates are described in [GOVERNANCE.md](../../GOVERNANCE.md#releases).

The `required` workflow runs the package check, `mise run check-deb`, as its `debian-package` job, and the `required` aggregate fails if that job does not succeed.

[`distribution-audit.yml`](../../.github/workflows/distribution-audit.yml) runs weekly and on demand. It is not a required check. It downloads the latest release and checks each binary against `checksums.txt`. When the release lists the SMART collector script there, it checks that too. It runs `gh attestation verify` with the release workflow as signer on each of those files, and scans each binary with `govulncheck -mode binary`; the script is not scanned.
