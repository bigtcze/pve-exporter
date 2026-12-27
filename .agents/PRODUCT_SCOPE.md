# Existing product scope

The shipped README, the guides under `docs/` and source code define the current feature inventory, not a new feature wish list.

- Proxmox API collectors: cluster/HA, nodes, QEMU/LXC guests, storage, ZFS pools, replication, backup timestamps and certificates as available through the configured ACLs.
- Local host collectors: ZFS ARC, disk I/O, lm-sensors and optional SMART JSON produced by a separately scheduled privileged helper.
- Server: configurable plain-HTTP Prometheus `/metrics`, `/health` and informational root endpoint.
- Configuration: YAML overrides environment defaults; Proxmox token and password authentication; TLS settings and request timeouts.
- Operations: standalone Go binary, systemd installation, Grafana dashboard, Prometheus example, self-update, release binaries/checksums for documented architectures, and Debian packages (`.deb` for amd64, arm64 and armhf, from the first release after v1.17.0) installed with `apt`.

Preserve metric families, names, labels, types, CLI/config keys, update expectations and documented failure semantics. An unapproved compatibility break is not routine maintenance. Do not add dependencies on a database, GUI, container platform or privileged HTTP server. Note known limitations honestly—for example, the ARMv7 self-update asset-name mismatch is documented in `docs/admin/update.md`.

## Non-goals

- Feature work. The project is in maintenance mode ([docs/ROADMAP.md](../docs/ROADMAP.md)); new features need prior agreement in an issue.
- Write operations against Proxmox. The exporter only reads, apart from the ticket login.
- Scraping hosts other than the one it runs on for local hardware data.

## Known limitations

- ARMv7 self-update looks for `pve-exporter-linux-arm`, but the release publishes `pve-exporter-linux-armv7`. Manual update is required on ARMv7 ([docs/admin/update.md](../docs/admin/update.md)); the mismatch is listed in [docs/ROADMAP.md](../docs/ROADMAP.md).

## Open unknowns

- The `.deb` packages are published from the first release after v1.17.0, not before. Install, upgrade and removal are exercised in a disposable Debian trixie container (`mise run check-deb`), not on a live PVE host.
- Live Proxmox VE versions and hardware are not part of CI. Each supported version and hardware layout is unverified unless a release note says otherwise.
