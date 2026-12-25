# Verifying Release Artifacts

How releases are published is described in [GOVERNANCE.md](../../GOVERNANCE.md#releases).

Each release publishes `pve-exporter-linux-amd64`, `pve-exporter-linux-arm64`, `pve-exporter-linux-armv7`, and `checksums.txt`. Self-update and the manual update steps in [update.md](../admin/update.md) both check the binary's SHA256 against that release's `checksums.txt`.

To check a download yourself, run this in the directory that holds the binary and its `checksums.txt`, replacing the asset name with the one you downloaded:

```bash
grep "  pve-exporter-linux-amd64$" checksums.txt | sha256sum --check --strict -
```

This confirms that the file matches the checksum list. Both files come from the same release, so this check alone does not show who published them.

Releases built after the build-provenance change carry a GitHub artifact attestation (Sigstore-backed build provenance). Older releases, including v1.14.4, have none. For a release that has one, verify the downloaded binary with the GitHub CLI:

```bash
gh attestation verify pve-exporter-linux-amd64 --repo bigtcze/pve-exporter
```

When a release includes `release-provenance.intoto.jsonl`, download it alongside the binary and add `--bundle release-provenance.intoto.jsonl` to verify using the published Sigstore bundle instead of retrieving the attestation from GitHub.

Release binaries are built by [`scripts/build-release.sh`](../../scripts/build-release.sh) with `CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false`, and a build date taken from the commit time. To rebuild a tag locally with the Go version from `go.mod`:

```bash
git clone --branch vX.Y.Z https://github.com/bigtcze/pve-exporter.git
cd pve-exporter
mise install
mise exec -- scripts/build-release.sh vX.Y.Z "$HOME/pve-exporter-rebuild"
diff "$HOME/pve-exporter-rebuild/checksums.txt" /path/to/downloaded/checksums.txt
```

Releases published before this static build change were built with the default CGO setting. For example, the v1.14.4 amd64 binary is dynamically linked, so it will not match a rebuild. Only the amd64 binary changes from dynamically linked to static; arm64 and armv7 were already effectively static. The pure-Go resolver no longer uses glibc NSS modules (such as mdns, LDAP or nss-resolve), so operators who rely on them should use an IP address or a name that `/etc/hosts` or DNS can resolve. Whether a CI-built release matches a local rebuild has not been confirmed yet.
