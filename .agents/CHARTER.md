# Charter

**Purpose:** Export dependable Prometheus metrics from Proxmox VE APIs and optional local Linux hardware using a small, self-hosted Go service.

The project is already released and in production use. Preserve functioning cluster/node/guest/storage/HA/replication/backup observability, local host collection and the documented operating experience. Do not reinterpret maintenance as an invitation to rewrite the exporter or add unrelated services.

Permanent goals: compatible Prometheus metrics, bounded collection overhead, honest missing-data semantics, secure handling of credentials, unprivileged normal operation and verifiable Linux binaries. Improvements to functionality or architecture require explicit authorization; new ideas alone do not establish a backlog.

**Audience:** operators who run the exporter on Proxmox VE hosts or clusters and scrape it with Prometheus, and the maintainer who ships it.

**Fundamental invariants:** published `pve_*` metric names, types, labels and HELP text; configuration keys, environment variables and CLI flags; release asset names and checksums; and unprivileged normal operation. The exporter is read-only toward the Proxmox API: its only non-GET request is the ticket login (`collector/api.go`).

**Boundaries:** the exporter does not run a database, GUI, container platform or privileged HTTP server. Local hardware data covers only the host it runs on. The optional SMART collector is a separate script, not part of the exporter process.

**Product-decision ownership:** the maintainer decides product, compatibility, security-contract and release questions, as set out in [GOVERNANCE.md](../GOVERNANCE.md#decision-making). Repository contracts do not assign work or set release timing.
