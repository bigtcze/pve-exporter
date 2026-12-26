# Roadmap

pve-exporter is in **maintenance mode**. This page describes what the maintainer intends to keep doing. It makes no feature promises and no release dates.

## Priorities

1. **Compatibility.** Keep published Prometheus metric names, types, labels and HELP text, configuration keys, environment variables, CLI flags and release asset names stable. Breaking changes need an explicit, documented compatibility plan.
2. **Security fixes.** Handle reports made under [SECURITY.md](../.github/SECURITY.md) and ship fixes in the latest release line.
3. **Dependency and toolchain maintenance.** Keep Go, module dependencies, GitHub Actions and the pinned tools current through Renovate, with CI gates on every change.
4. **Documentation accuracy.** Keep the README, the guides under `docs/`, examples and dashboards consistent with the shipped behaviour.

## Known Limitations

- **ARMv7 self-update.** `-selfupdate` looks for the asset `pve-exporter-linux-arm`, but the release publishes `pve-exporter-linux-armv7`. ARMv7 hosts must update manually, as documented in [docs/admin/update.md](admin/update.md). This is a documented limitation, not yet fixed.
- **Replication status.** The exporter reads only job configuration, so replication failures are not visible. See [Replication Metrics](reference/metrics.md#replication-metrics) and [issue #83](https://github.com/bigtcze/pve-exporter/issues/83).
- **VM disk I/O zeros.** `pve_vm_disk_read_bytes_total` and `pve_vm_disk_write_bytes_total` are `0` for a stopped VM or a failed status request, not measured values. See [VM Metrics](reference/metrics.md#vm-metrics-qemu) and [issue #86](https://github.com/bigtcze/pve-exporter/issues/86).
- **Idle CPU metric.** `pve_node_idle` is cumulative idle seconds, not a ratio, although its HELP text says "ratio". See [Idle Time Is Not a Ratio](reference/metrics.md#idle-time-is-not-a-ratio) and [issue #84](https://github.com/bigtcze/pve-exporter/issues/84).

## Open Readiness Items

The security and project-readiness work tracked in [issue #11](https://github.com/bigtcze/pve-exporter/issues/11) is assessed in [docs/security/openssf-readiness.md](security/openssf-readiness.md). It includes owner actions that are not yet complete, such as requiring pull requests on the default branch.

## Not Planned Right Now

No new features are scheduled. Proposals can be raised as [GitHub Issues](https://github.com/bigtcze/pve-exporter/issues); the maintainer decides whether they fit the maintenance scope.
