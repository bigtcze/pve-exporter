# Architecture

## Components
- `main.go` owns CLI flags, HTTP server, registration and shutdown.
- `config/` handles YAML/environment defaults and validation.
- `collector/` owns Proxmox API authentication/requests, metric descriptors, resource collectors, local hardware readers and scrape coordination.
- `selfupdate.go` handles release discovery, artifact verification and executable replacement. It refuses to replace a binary that a dpkg package owns (`dpkg-query -S`).
- `packaging/debian/` holds the nFPM configuration and the dpkg maintainer scripts for the Debian package. These run as root during install, upgrade and removal, and they create the service account and `/etc/pve-exporter/config.yml`; they never enable or start the service.
- `scripts/pve-smart-collector.sh` is an optional, separately privileged JSON producer—not a root subprocess of the exporter.
- `grafana/` and `examples/` are user-facing observability assets.

## Data flow and boundaries
Prometheus requests trigger a scrape; the exporter authenticates to Proxmox and collects multiple metric families, some concurrently. Optional local sources are limited to the exporter's actual host, not all nodes visible through the Proxmox API. Node labels from local sources may differ from API node names.

## Interfaces and trust boundaries
- Inbound: plain HTTP on `LISTEN_ADDRESS` (default `:9221`) serving `METRICS_PATH` (default `/metrics`), `/health` and the root page. No authentication; keep it on a trusted network (see `.agents/SECURITY.md`).
- Outbound to Proxmox: HTTPS to `proxmox.host`. Requests are `GET`, except the ticket login (`POST /access/ticket`, `collector/api.go`). Dynamic path segments are escaped.
- Local reads: `/proc/spl/kstat/zfs/arcstats` and `/proc/diskstats` (`collector/zfs.go`, `collector/disk.go`), `/usr/bin/sensors -j` (`collector/sensors.go`), and the SMART JSON file `/var/lib/pve-exporter/smart.json` (`collector/disk.go`). The exporter does not write this file.
- Self-update writes a temporary file beside the executable, verifies SHA-256 against the same release's `checksums.txt`, then renames the old binary to `<exec>.bak`, moves the new one into place and removes the backup on success (`selfupdate.go`). If the second rename (install) fails, it renames the backup back. A failed restart after a successful replacement does not roll back. No rollback command is provided.
- Deployment layouts (single host, one exporter per cluster node, remote) are described in [docs/admin/install.md#choose-where-to-run-the-exporter](../docs/admin/install.md#choose-where-to-run-the-exporter).

Keep authentication, API request handling and metric construction testable separately. Bound fan-out, response sizes, timeouts, retries and task-history scans. A successful HTTP scrape does not imply that every subcollector succeeded; preserve explicit partial-failure/omission semantics. Avoid needless extra architectural layers and shared mutable state.
