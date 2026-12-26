# Prometheus Scrape Job

This page covers the scrape configuration. The metric names are in [metrics.md](../reference/metrics.md), and the dashboard is in [grafana.md](grafana.md).

## Single Target

If the exporter is the only target, or you only have one Proxmox host, add one job. Replace the target with the exporter host:

```yaml
scrape_configs:
  - job_name: 'proxmox'
    static_configs:
      - targets: ['pve-exporter:9221']
    scrape_interval: 30s
    scrape_timeout: 10s
```

This is the complete minimum. It has no labels and no relabeling.

## Example File

[`examples/prometheus.yml`](../../examples/prometheus.yml) is a complete file for a multi-node cluster. It has two jobs:

- `proxmox` scrapes the one full exporter. It sets `environment` and `datacenter` target labels.
- `proxmox-local` scrapes the other nodes' exporters. It drops the API families at scrape time (see [below](#one-full-exporter-and-local-only-exporters)). It is the same job used in the examples on this page.

Both jobs relabel `instance` to the host name without the port, for example `pve1` instead of `pve1:9221`. Both use the same intervals and timeouts. For a single target, delete the `proxmox-local` job.

The inline snippets on this page are shorter than the file. They leave out the target labels and the `instance` relabeling. The file is the one to start from for a multi-node setup.

To check an edited configuration before reloading Prometheus, run:

```bash
promtool check config prometheus.yml
```

The scrape timeout covers the whole collection; `proxmox.timeout` applies to individual API requests. Check scrape duration when choosing the scrape timeout.

## One Full Exporter and Local-Only Exporters

Each exporter returns the API data of the whole cluster it is configured for. So for each cluster, or standalone host, keep exactly one full exporter in the data. Scraping a second exporter of the same cluster repeats every cluster series. See [Choose Where to Run the Exporter](install.md#choose-where-to-run-the-exporter) for the layouts.

Exporters for different clusters or standalone hosts are not duplicates of each other. Each one is its own full exporter.

For one cluster, the `proxmox` job scrapes the full exporter, which returns API data and its own local data. The `proxmox-local` job scrapes the other nodes' exporters and drops the API families at scrape time:

```yaml
scrape_configs:
  - job_name: 'proxmox'
    static_configs:
      - targets: ['pve1:9221']
    scrape_interval: 30s
    scrape_timeout: 10s

  - job_name: 'proxmox-local'
    static_configs:
      - targets: ['pve2:9221', 'pve3:9221']
    scrape_interval: 30s
    scrape_timeout: 10s
    metric_relabel_configs:
      - source_labels: [__name__]
        regex: 'pve_(cluster|ha|node|vm|lxc|storage|zfs_pool|replication|certificate)_.*'
        action: drop
```

- The relabeling drops the API families. `pve_exporter_*`, `pve_disk_*`, `pve_sensor_*` and `pve_zfs_arc_*` are kept, so each node's hardware data stays.
- Dropping happens in Prometheus, after the scrape. Each exporter still queries the whole cluster API on every scrape, so the exporter load does not go down.
- Cluster data depends on the full exporter. If `pve1:9221` is down, the `proxmox` job stops returning cluster and guest data, and the `proxmox-local` job does not replace it.
- Do not remove ACLs from the other exporters to avoid the duplication. Without `Sys.Audit` on a node, its uptime, CPU and memory series read `0`, and those zeros are not measurements. See [ACL scope](install.md#acl-scope).

### Verify the Scrape

Check the two signals separately:

- `up{job="proxmox"}` is 1 when Prometheus can reach the exporter. It does not show that the Proxmox API works.
- `pve_exporter_up` is 1 when the exporter authenticated and discovered the nodes. It is 0 when authentication or node discovery failed, and the exporter then skips the resource metrics. See [Exporter Metrics](../reference/metrics.md#exporter-metrics).

To check for duplicate cluster data, run this query. Within one cluster it should return nothing:

```promql
count by (node) (pve_node_up) > 1
```

A result means that the same node name is reported by more than one exporter, so a second full exporter is probably scraped. The query also matches same-named nodes in different clusters, so check the result against your layout before removing a job.

### Remote Exporter

A remote exporter can be the full one. Then put every PVE node of the cluster in `proxmox-local`, and drop the remote machine's own local series, which describe that machine and not the cluster. Add a drop rule for those families to the `proxmox` job:

```yaml
scrape_configs:
  - job_name: 'proxmox'
    static_configs:
      - targets: ['remote-exporter:9221']
    scrape_interval: 30s
    scrape_timeout: 10s
    metric_relabel_configs:
      - source_labels: [__name__]
        regex: 'pve_(disk|sensor|zfs_arc)_.*'
        action: drop

  - job_name: 'proxmox-local'
    static_configs:
      - targets: ['pve1:9221', 'pve2:9221', 'pve3:9221']
    scrape_interval: 30s
    scrape_timeout: 10s
    metric_relabel_configs:
      - source_labels: [__name__]
        regex: 'pve_(cluster|ha|node|vm|lxc|storage|zfs_pool|replication|certificate)_.*'
        action: drop
```

### Shared Storage

Shared storage appears once per node that can see it, with the same `storage` name, so it is counted again in a sum over `pve_storage_total_bytes`. Within one cluster, count it once with a series that matches `pve_storage_shared == 1` on `node` and `storage`:

```promql
max by (storage) (pve_storage_total_bytes and on (node, storage) (pve_storage_shared == 1))
```

Each `storage` name appears once in the result. Run the query per cluster: `max by (storage)` also merges same-named shared storage from different clusters. Non-shared storage with the same name on different nodes, such as `local`, is a separate disk on each node, so it is not counted here. Sum those per node instead.
