# Metrics

Metrics are exposed at `/metrics` by default. Each table gives the Prometheus type of every family. API collectors cover the nodes and resources visible to the configured credentials. ZFS ARC, `/proc/diskstats`, sensors, and SMART describe only the local exporter host. Their `node` labels use the local hostname (SMART uses the script's hostname, preferably an FQDN), which may differ from Proxmox API node names.

Each API section has an ACL line that names the privilege it needs; local hardware metrics need no Proxmox privilege. The full table of paths and privileges is in [ACL scope](../admin/install.md#acl-scope). Do not read a missing metric as a zero, and do not read a zero as a measurement unless the section says the zero is a real value. Sections state the failure behaviour for the cases that apply to them. The general rules below cover the rest.

General rules:

- A failed API request omits the series it feeds, except where a section says a zero is emitted (see the cluster, HA and node count rules below).
- Requests that Proxmox must forward to an offline node normally fail. So for an offline node, its detailed node, guest, storage, ZFS pool, certificate, backup-task and replication data is missing, and its guest counts are `0`. Its `pve_node_up` is `0`.
- A missing numeric field in most API responses is decoded as `0` and is emitted as `0`. Such a zero is not an observed value. Exceptions are listed in each section: the node load averages and CPU frequency are parsed from strings and omitted when absent or not numeric, LXC PSI values are omitted when they do not parse as numbers, and the QEMU disk I/O counters are omitted when the status response does not carry them.
- If authentication or initial node discovery fails, all resource and local hardware collectors are skipped. Only exporter build, status, and scrape-duration metrics are exposed.
- Cumulative I/O values are totals, not throughput; for example, `rate(pve_disk_read_bytes_total[5m])` gives bytes per second.
- The HELP text in the exporter output can be wrong or out of date. Where this page and the HELP text differ, this page is right. Known cases: `pve_node_idle` and the PSI metrics (HELP says "ratio"; PSI is a percent), `pve_node_cpu_cores` (HELP says "per socket"; it is the total over all sockets), and `pve_vm_balloon_bytes` (HELP says "target"; it is the current balloon size).
- The type column is the Prometheus type from the collector code. A `_total` suffix alone does not establish the type: node, cluster, HA and guest counts are gauges, and I/O totals are counters.
- SMART is different: a zero there is the value the drive reported, and an absent field has no series (see [Disk SMART](#disk-smart)).

Logs show the collector failures that do not change the HTTP status. Check them alongside the metrics (see [Troubleshooting](../admin/troubleshooting.md)).

## Exporter Metrics

ACL: none. These metrics are always emitted.

| Metric | Type | Description |
|--------|------|-------------|
| `pve_exporter_up` | gauge | 1 after authentication and initial node discovery succeed, 0 if either fails; later collector failures do not change it |
| `pve_exporter_build_info` | gauge | Fixed at 1, with `version`, `commit`, and `goversion` labels for the running process |
| `pve_exporter_scrape_duration_seconds` | gauge | Elapsed collection time in seconds for the current scrape, including early authentication/discovery failures |

`/health` returns HTTP 200 while the process can serve HTTP requests. It does not check API access or collector results.

## Node Metrics

Label: `node` from the Proxmox API.

ACL: `pve_node_up` needs no ACL. The `/nodes` list also gives uptime, CPU and memory, but only with `Sys.Audit` on `/nodes/{node}`. The detailed metrics come from `/nodes/{node}/status` and need `Sys.Audit` on the node. Guest counts need `VM.Audit` on the guests (see [ACL scope](../admin/install.md#acl-scope)).

Missing versus zero:

- Without `Sys.Audit` on the node, Proxmox still lists it but omits its uptime, CPU and memory. The exporter then emits `pve_node_uptime_seconds`, `pve_node_cpu_load`, `pve_node_cpus_total` and `pve_node_memory_*` as `0`. These zeros are not measurements.
- If the status request fails, the detailed series (`pve_node_load*`, `pve_node_iowait`, `pve_node_idle`, `pve_node_cpu_mhz`, `pve_node_cpu_cores`, `pve_node_cpu_sockets`, `pve_node_rootfs_*`, `pve_node_ksm_shared_bytes`, `pve_node_swap_*`) are omitted for that scrape.
- The load averages (`pve_node_load1`, `pve_node_load5`, `pve_node_load15`) and `pve_node_cpu_mhz` are parsed from strings. They are omitted when the API value is absent or not a number. They are not emitted as `0`.
- An offline node has `pve_node_up` 0. Proxmox omits uptime, CPU and used memory for an offline node, so `pve_node_uptime_seconds`, `pve_node_cpu_load` and `pve_node_memory_used_bytes` are `0`, and `pve_node_memory_free_bytes` then equals the total. These are not measurements. The detailed status request also normally fails, so the detailed series above are omitted.
- If the `/nodes/{node}/qemu` or `/nodes/{node}/lxc` request fails, the count is emitted as `0`. That zero means "not known", not "no guests". Check the journal.
- Guest counts include stopped guests, and only guests the token can audit.

| Metric | Type | Description |
|--------|------|-------------|
| `pve_node_up` | gauge | Node status (1=online) |
| `pve_node_uptime_seconds` | gauge | Node uptime in seconds |
| `pve_node_cpu_load` | gauge | CPU usage fraction (0-1), not a load average |
| `pve_node_cpus_total` | gauge | Number of logical CPUs |
| `pve_node_memory_total_bytes` | gauge | Total memory in bytes |
| `pve_node_memory_used_bytes` | gauge | Used memory in bytes |
| `pve_node_memory_free_bytes` | gauge | Free memory in bytes (total minus used, from the `/nodes` list) |
| `pve_node_swap_total_bytes` | gauge | Total swap in bytes |
| `pve_node_swap_used_bytes` | gauge | Used swap in bytes |
| `pve_node_swap_free_bytes` | gauge | Free swap in bytes |
| `pve_node_vm_count` | gauge | Number of QEMU VMs the token can audit, stopped VMs included; `0` if the list request fails |
| `pve_node_lxc_count` | gauge | Number of LXC containers the token can audit, stopped containers included; `0` if the list request fails |
| `pve_node_load1` | gauge | 1-minute load average, not a percentage |
| `pve_node_load5` | gauge | 5-minute load average, not a percentage |
| `pve_node_load15` | gauge | 15-minute load average, not a percentage |
| `pve_node_iowait` | gauge | I/O wait fraction (0-1) |
| `pve_node_idle` | gauge | Idle CPU time in seconds, summed over all cores, cumulative since boot. It is not a ratio; see below |
| `pve_node_cpu_mhz` | gauge | CPU frequency in MHz |
| `pve_node_rootfs_total_bytes` | gauge | Root filesystem total size in bytes |
| `pve_node_rootfs_used_bytes` | gauge | Root filesystem used bytes |
| `pve_node_rootfs_free_bytes` | gauge | Root filesystem free bytes |
| `pve_node_cpu_cores` | gauge | Physical CPU cores reported by the API, summed over all sockets |
| `pve_node_cpu_sockets` | gauge | Number of CPU sockets |
| `pve_node_ksm_shared_bytes` | gauge | KSM shared memory in bytes |

### Idle Time Is Not a Ratio

`pve_node_idle` is passed through from the `idle` field of `/nodes/{node}/status`. That field is the second value of `/proc/uptime`: idle seconds summed over all cores since boot. It is not a fraction, and its HELP text says "ratio" in error. To get an idle fraction, use the rate over a window divided by the logical CPU count:

```promql
rate(pve_node_idle[5m]) / pve_node_cpus_total
```

Use `pve_node_iowait` for I/O wait; it is a real 0-1 fraction. The HELP text of `pve_node_idle` still says "ratio". This is tracked in [issue #84](https://github.com/bigtcze/pve-exporter/issues/84).

## VM Metrics (QEMU)

Labels: `node`, `vmid`, `name`. Block metrics add `device`; NIC metrics add `interface`.

ACL: `VM.Audit` on the guest (`/vms/{vmid}`). Without it the guest is not listed and no VM series exist for it (see [ACL scope](../admin/install.md#acl-scope)).

Missing versus zero:

- If the `/nodes/{node}/qemu` list request fails, all VM series for that node are omitted, not only the ones fed by the status request.
- The list entry (`/nodes/{node}/qemu`) gives status, uptime, CPU, memory, disk size and network counters for every listed VM. A stopped VM has status `0`, and its uptime, CPU and memory values are as the API returns them. The list has no disk I/O counters.
- The status request (`/status/current`) is made only for running VMs. Balloon, free and host memory, HA, PID, PSI, disk I/O, block and NIC metrics need it. For a stopped VM, or a running VM whose status request fails, these series are omitted.
- The disk I/O counters are omitted for a stopped VM, and for a running VM whose status request fails or cannot be decoded.
- If the status response has no `diskread` or `diskwrite` field, the matching counter is omitted. Proxmox sets these fields only in the QMP block statistics callback, so they are absent if QMP times out or the VM stops between the list and status requests.
- An explicit `0` in the status response is emitted as `0`. It is a value the API reported.
- Omitting the counters avoids a false counter reset. A `0` for a missing value would look like a reset to `rate()` and `increase()`.
- Block and NIC series exist only for the devices and interfaces the API returns.
- A missing numeric field in the status response is decoded as `0` and emitted as `0`, except `diskread` and `diskwrite`, which are omitted when missing. This includes the balloon statistics and `pve_vm_memory_free_bytes`: a guest whose balloon driver does not report them shows `0`, which is not a measurement.
- `pve_vm_balloon_bytes` is the current balloon size from the API field `balloon`, normally the same value as `pve_vm_balloon_actual_bytes`. It is not a target.
- PSI values are the kernel `avg10` numbers: percent (0-100) of time stalled, averaged over 10 seconds. A missing PSI field is emitted as `0`.

| Metric | Type | Description |
|--------|------|-------------|
| `pve_vm_status` | gauge | VM status (1=running, 0=stopped) |
| `pve_vm_uptime_seconds` | gauge | VM uptime in seconds |
| `pve_vm_cpu_usage` | gauge | VM CPU usage, fraction of the VM's allocated CPUs (0.0-1.0) |
| `pve_vm_cpus` | gauge | Number of CPUs allocated |
| `pve_vm_memory_used_bytes` | gauge | Memory in bytes from the list entry `mem`, which is the VM's host memory usage (its cgroup), not memory used inside the guest |
| `pve_vm_memory_max_bytes` | gauge | Maximum configured memory in bytes |
| `pve_vm_memory_free_bytes` | gauge | Free memory reported by the API in bytes (`freemem`); needs a running VM and a balloon driver report |
| `pve_vm_memory_host_bytes` | gauge | Host memory allocation in bytes |
| `pve_vm_balloon_bytes` | gauge | Current balloon size in bytes, from the API `balloon` field |
| `pve_vm_balloon_actual_bytes` | gauge | Actual balloon memory in bytes |
| `pve_vm_balloon_max_bytes` | gauge | Maximum balloon memory in bytes |
| `pve_vm_balloon_total_bytes` | gauge | Total guest memory from balloon statistics in bytes |
| `pve_vm_balloon_major_page_faults_total` | counter | Cumulative major page faults |
| `pve_vm_balloon_minor_page_faults_total` | counter | Cumulative minor page faults |
| `pve_vm_balloon_mem_swapped_in_bytes` | gauge | Cumulative memory swapped in, in bytes, from the balloon statistics (exported as a gauge) |
| `pve_vm_balloon_mem_swapped_out_bytes` | gauge | Cumulative memory swapped out, in bytes, from the balloon statistics (exported as a gauge) |
| `pve_vm_disk_max_bytes` | gauge | Maximum disk size reported by the API in bytes |
| `pve_vm_network_in_bytes_total` | counter | Cumulative received network bytes |
| `pve_vm_network_out_bytes_total` | counter | Cumulative transmitted network bytes |
| `pve_vm_disk_read_bytes_total` | counter | Cumulative disk read bytes |
| `pve_vm_disk_write_bytes_total` | counter | Cumulative disk written bytes |
| `pve_vm_ha_managed` | gauge | Managed by HA (1=yes) |
| `pve_vm_pid` | gauge | Process ID |
| `pve_vm_pressure_cpu_full` | gauge | CPU pressure, full, percent (0-100), 10-second average |
| `pve_vm_pressure_cpu_some` | gauge | CPU pressure, some, percent (0-100), 10-second average |
| `pve_vm_pressure_io_full` | gauge | I/O pressure, full, percent (0-100), 10-second average |
| `pve_vm_pressure_io_some` | gauge | I/O pressure, some, percent (0-100), 10-second average |
| `pve_vm_pressure_memory_full` | gauge | Memory pressure, full, percent (0-100), 10-second average |
| `pve_vm_pressure_memory_some` | gauge | Memory pressure, some, percent (0-100), 10-second average |
| `pve_vm_block_read_bytes_total` | counter | Cumulative block device read bytes, per `device` |
| `pve_vm_block_write_bytes_total` | counter | Cumulative block device written bytes, per `device` |
| `pve_vm_block_read_ops_total` | counter | Cumulative block device read operations, per `device` |
| `pve_vm_block_write_ops_total` | counter | Cumulative block device write operations, per `device` |
| `pve_vm_block_failed_read_ops_total` | counter | Cumulative failed block device read operations, per `device` |
| `pve_vm_block_failed_write_ops_total` | counter | Cumulative failed block device write operations, per `device` |
| `pve_vm_block_flush_ops_total` | counter | Cumulative block device flush operations, per `device` |
| `pve_vm_nic_in_bytes_total` | counter | Cumulative received NIC bytes, per `interface` |
| `pve_vm_nic_out_bytes_total` | counter | Cumulative transmitted NIC bytes, per `interface` |
| `pve_vm_last_backup_timestamp` | gauge | Latest discovered successful backup, Unix seconds; see [Backup Timestamps](#backup-timestamps) |

## LXC Metrics (Containers)

Labels: `node`, `vmid`, `name`.

ACL: `VM.Audit` on the container (`/vms/{vmid}`), as for VMs.

Missing versus zero:

- If the `/nodes/{node}/lxc` list request fails, all LXC series for that node are omitted, not only the ones fed by the status request.
- The list entry (`/nodes/{node}/lxc`) gives status, uptime, CPU, memory, disk and network counters for every listed container. A stopped container has status `0`.
- The status request (`/status/current`) is made only for running containers. Swap, HA, PID and PSI need it, so they are omitted for a stopped container or a failed status request.
- PSI is an exception to the zero rule: the API returns these as strings, and a PSI series is emitted only when its value parses as a number. Other missing numeric fields are decoded as `0`.
- A status response that cannot be decoded omits the swap, HA, PID and PSI series.

| Metric | Type | Description |
|--------|------|-------------|
| `pve_lxc_status` | gauge | LXC status (1=running, 0=stopped) |
| `pve_lxc_uptime_seconds` | gauge | LXC uptime in seconds |
| `pve_lxc_cpu_usage` | gauge | LXC CPU usage, fraction of the container's allocated CPUs (0.0-1.0) |
| `pve_lxc_cpus` | gauge | Number of CPUs allocated |
| `pve_lxc_memory_used_bytes` | gauge | Used memory in bytes |
| `pve_lxc_memory_max_bytes` | gauge | Maximum configured memory in bytes |
| `pve_lxc_disk_used_bytes` | gauge | Used disk space in bytes |
| `pve_lxc_disk_max_bytes` | gauge | Total disk space in bytes |
| `pve_lxc_swap_used_bytes` | gauge | Used swap in bytes; needs a running container |
| `pve_lxc_swap_max_bytes` | gauge | Maximum swap in bytes; needs a running container |
| `pve_lxc_network_in_bytes_total` | counter | Cumulative received network bytes |
| `pve_lxc_network_out_bytes_total` | counter | Cumulative transmitted network bytes |
| `pve_lxc_disk_read_bytes_total` | counter | Cumulative disk read bytes |
| `pve_lxc_disk_write_bytes_total` | counter | Cumulative disk written bytes |
| `pve_lxc_ha_managed` | gauge | Managed by HA (1=yes) |
| `pve_lxc_pid` | gauge | Process ID |
| `pve_lxc_pressure_cpu_full` | gauge | CPU pressure, full, percent (0-100), 10-second average |
| `pve_lxc_pressure_cpu_some` | gauge | CPU pressure, some, percent (0-100), 10-second average |
| `pve_lxc_pressure_io_full` | gauge | I/O pressure, full, percent (0-100), 10-second average |
| `pve_lxc_pressure_io_some` | gauge | I/O pressure, some, percent (0-100), 10-second average |
| `pve_lxc_pressure_memory_full` | gauge | Memory pressure, full, percent (0-100), 10-second average |
| `pve_lxc_pressure_memory_some` | gauge | Memory pressure, some, percent (0-100), 10-second average |
| `pve_lxc_last_backup_timestamp` | gauge | Latest discovered successful backup, Unix seconds; see [Backup Timestamps](#backup-timestamps) |

### Backup Timestamps

ACL: `Sys.Audit` on `/nodes/{node}` and `VM.Audit` on the guest. Timestamps are emitted only for guests the exporter knows (from the cluster resource list, which needs `VM.Audit`). Without `Sys.Audit` on the node, only the token's or user's own `vzdump` tasks and logs are visible, so other users' backups are missing. See [ACL scope](../admin/install.md#acl-scope).

Backup collection examines up to 50 recent `vzdump` tasks per node and at most five successful batch-task logs per node. It emits the latest successful backup timestamp it discovers for each known guest. If none is found, or the task list request fails, the series is omitted, not set to zero. This is a bounded task-history lookup, not a complete backup or Proxmox Backup Server inventory.

Single-guest tasks use the API's `endtime`. Batch-log completion times are parsed as UTC; if a log uses another local timezone, the exported timestamp can be offset.

## Storage Metrics

Labels: `node`, `storage`, `type`.

ACL: `Datastore.Audit` (or `Datastore.AllocateSpace`) on the storage (`/storage/{storage}`). Without it the storage is not listed and no storage series exist for it.

Missing versus zero:

- A failed `/nodes/{node}/storage` request omits that node's storage metrics. Other nodes are not affected.
- A disabled or inactive storage is still listed. Its total, used and available values are `0`, and `pve_storage_active` is `0`. Those zeros are not measurements.
- `used_fraction` is absent from the API when total is `0`. The exporter then emits `0`.
- Shared storage appears once per node that can see it. See [Shared Storage](../admin/prometheus.md#shared-storage) before summing.

| Metric | Type | Description |
|--------|------|-------------|
| `pve_storage_total_bytes` | gauge | Total storage size in bytes |
| `pve_storage_used_bytes` | gauge | Used storage in bytes |
| `pve_storage_available_bytes` | gauge | Available storage in bytes |
| `pve_storage_active` | gauge | Storage is active (1=yes, 0=inactive) |
| `pve_storage_enabled` | gauge | Storage is enabled on this node (1=yes, 0=disabled or restricted to other nodes) |
| `pve_storage_shared` | gauge | Storage is shared (1=yes, 0=local) |
| `pve_storage_used_fraction` | gauge | Used fraction (0.0-1.0) |

## ZFS Metrics

Pool metrics come from the API with labels `node`, `pool`. ARC metrics come from the local `/proc/spl/kstat/zfs/arcstats` file with label `node`. ARC hit ratio uses cumulative hits and misses, not a recent time window.

ACL: pool metrics need `Sys.Audit` on `/`.

Missing versus zero:

- A failed `/nodes/{node}/disks/zfs` request omits that node's pool metrics.
- ARC metrics are omitted when the local file is unavailable. A host without ZFS has no ARC series.
- `pve_zfs_arc_hit_ratio_percent` is emitted only when hits + misses is greater than 0.
- Pool health is `1` only for `ONLINE`. Any other state, including a value the exporter does not know, is `0`.

| Metric | Type | Description |
|--------|------|-------------|
| `pve_zfs_pool_health_status` | gauge | Pool health (1=ONLINE, 0=other) |
| `pve_zfs_pool_size_bytes` | gauge | Pool total size in bytes |
| `pve_zfs_pool_alloc_bytes` | gauge | Pool allocated bytes |
| `pve_zfs_pool_free_bytes` | gauge | Pool free bytes |
| `pve_zfs_pool_frag_percent` | gauge | Pool fragmentation in percent |
| `pve_zfs_arc_size_bytes` | gauge | ARC size in bytes |
| `pve_zfs_arc_min_size_bytes` | gauge | ARC minimum size in bytes |
| `pve_zfs_arc_max_size_bytes` | gauge | ARC maximum size in bytes |
| `pve_zfs_arc_hits_total` | counter | Cumulative ARC hits |
| `pve_zfs_arc_misses_total` | counter | Cumulative ARC misses |
| `pve_zfs_arc_hit_ratio_percent` | gauge | ARC hit ratio in percent (0-100), emitted when hits + misses > 0 |
| `pve_zfs_arc_target_size_bytes` | gauge | ARC target size (`c`) in bytes |
| `pve_zfs_arc_l2_hits_total` | counter | Cumulative L2ARC hits |
| `pve_zfs_arc_l2_misses_total` | counter | Cumulative L2ARC misses |
| `pve_zfs_arc_l2_size_bytes` | gauge | L2ARC size in bytes |
| `pve_zfs_arc_l2_header_size_bytes` | gauge | L2ARC header size in bytes |

## Cluster/HA Metrics

No exporter-defined labels.

ACL: `Sys.Audit` on `/` for cluster status and HA resources. Without it, the cluster and HA request fails (see the missing-versus-zero rules below).

Missing versus zero:

- A failed `/cluster/status` request omits all `pve_cluster_*` series, and the HA lookup is not made, so the `pve_ha_resources_*` series are omitted too.
- If the status response has no cluster entry, quorum is reported as `1` and the node entries supply the total count. This is a fallback, not a quorum check.
- A failed `/cluster/ha/resources` request emits `pve_ha_resources_total` and `pve_ha_resources_active` as `0`. Those zeros mean "not known", not "no HA resources".
- `state` from `/cluster/ha/resources` is the requested (configured) state, not the runtime state. `pve_ha_resources_active` counts only entries whose returned `state` is exactly `started`. It is not a health check.

| Metric | Type | Description |
|--------|------|-------------|
| `pve_cluster_quorate` | gauge | Cluster has quorum (1=yes, 0=no) |
| `pve_cluster_nodes_total` | gauge | Number of nodes in cluster (a gauge despite the `_total` suffix) |
| `pve_cluster_nodes_online` | gauge | Number of online nodes |
| `pve_ha_resources_total` | gauge | Number of HA-managed resources (a gauge despite the `_total` suffix) |
| `pve_ha_resources_active` | gauge | Number of HA resources with requested state `started` |

## Replication Metrics

Labels: `guest`, `job`.

Sources: the exporter lists the jobs from `/cluster/replication`, which returns only the job configuration. It reads each job's state from `/nodes/{node}/replication` on every node that `/nodes` does not report as offline. A job is emitted once, from the first node in the node list that returns it, so a guest that moves during a scrape does not produce a duplicate series.

ACL: replication jobs are listed only for guests the token can audit (`VM.Audit`, `/vms/{vmid}`). The per-node requests use the same filter.

Missing versus zero:

- If `/cluster/replication` fails or lists no jobs, no replication series are emitted. With no jobs, the exporter makes no per-node requests.
- Without quorum, the exporter does not request replication state, because Proxmox cannot take the cluster lock that the per-node endpoint needs. No replication series are emitted, and the journal logs `replication status is skipped because the cluster has no quorum`.
- A node that `/nodes` reports as offline is not queried, so its jobs are missing.
- If the `/nodes/{node}/replication` request for a node fails, the jobs of that node are omitted for that scrape, and the journal logs `failed to fetch replication status` with the node name. Jobs on other nodes are still emitted. Jobs on an offline or failing node are therefore missing, not healthy: `pve_replication_status == 0` does not catch them. Check the journal, or alert on a job's series disappearing.
- If `/cluster/status` fails, usually because the token lacks `Sys.Audit` on `/`, the exporter cannot check quorum and still requests replication state. During quorum loss, each request waits for the cluster lock, so the scrape can take longer than the scrape timeout. Grant `Sys.Audit` on `/` (see [ACL scope](../admin/install.md#acl-scope)).
- A disabled job is still listed, with the state it last recorded.
- A job that has never run has no `pve_replication_last_sync_timestamp` and no `pve_replication_duration_seconds` series. Its `pve_replication_status` is `1`, because no failure has been recorded. Before you read a `1` as a successful sync, check that the job has a last-sync series.

| Metric | Type | Description |
|--------|------|-------------|
| `pve_replication_last_sync_timestamp` | gauge | Last successful sync in Unix seconds (`last_sync`). Emitted only when the value is positive |
| `pve_replication_duration_seconds` | gauge | Duration of the last run in seconds (`duration`). Emitted only once a run has ended |
| `pve_replication_status` | gauge | 0 if the failure count is positive or an error is present, otherwise 1. Not emitted when the API omits the failure count |

## Certificate Metrics

Label: `node`.

ACL: any valid login can read the node certificate information (`/nodes/{node}/certificates/info`).

The exporter selects one certificate per node. It takes the first API entry named `pve-ssl.pem` or `pveproxy-ssl.pem`, in the order the API returns them. If neither exists, it takes the first returned certificate. Proxmox returns `pve-root-ca.pem` first, then `pve-ssl.pem`, then `pveproxy-ssl.pem`. So when both `pve-ssl.pem` and a custom `pveproxy-ssl.pem` exist, the exporter reports `pve-ssl.pem`, not the certificate the web UI serves.

Missing versus zero: an empty or failed response omits the series. This is not a series for every certificate.

| Metric | Type | Description |
|--------|------|-------------|
| `pve_certificate_expiry_seconds` | gauge | Seconds until the selected certificate expires; negative when expired |

## Hardware Sensor Metrics

Labels: `node`, `chip`, `adapter`, `sensor`. Metrics require local readings from [`sensors -j`](../admin/hardware.md#sensors). The host name is the exporter's local host name.

Missing versus zero: if `sensors -j` fails or prints nothing that parses, no sensor series are emitted and nothing is logged for a command failure. A reading that is not a number is skipped.

| Metric | Type | Description |
|--------|------|-------------|
| `pve_sensor_temperature_celsius` | gauge | Temperature reading in Celsius |
| `pve_sensor_fan_rpm` | gauge | Fan speed in RPM |
| `pve_sensor_voltage_volts` | gauge | Voltage reading in volts |
| `pve_sensor_power_watts` | gauge | Power reading in watts. Uses `power*_input`, or `power*_average` when no input is present |

## Disk Metrics

### Disk I/O

Labels: `node`, `device`. These local metrics require readable `/proc/diskstats`, not root privileges. If `/proc/diskstats` is unreadable or malformed, the disk I/O series are omitted for that scrape rather than reported as zero. The collector filters partition-like names and the `loop`, `ram`, `zd`, and `dm-` device prefixes.

| Metric | Type | Description |
|--------|------|-------------|
| `pve_disk_read_bytes_total` | counter | Total bytes read from disk |
| `pve_disk_write_bytes_total` | counter | Total bytes written to disk |
| `pve_disk_reads_completed_total` | counter | Total read operations |
| `pve_disk_writes_completed_total` | counter | Total write operations |
| `pve_disk_io_time_seconds_total` | counter | Cumulative time spent doing I/O in seconds |

### Disk SMART

Labels: `node`, `device`, `model`, `serial`, `type`. These metrics require the local data file described in [SMART Setup](../admin/hardware.md#smart). Each series is emitted only when the file has its field; a reported 0 is exported as 0. A missing field, such as a disk without a pass/fail result or an NVMe disk without a health log, has no series. A data file older than 10 minutes is skipped, so its series are absent. See [Missing or Unavailable Inputs](../admin/hardware.md#missing-or-unavailable-inputs).

| Metric | Type | Description |
|--------|------|-----------|
| `pve_disk_temperature_celsius` | gauge | Disk temperature in Celsius |
| `pve_disk_power_on_hours` | gauge | Power-on time in hours |
| `pve_disk_health_status` | gauge | 1=healthy, 0=failing; present only when SMART reports a pass/fail result |
| `pve_disk_data_written_bytes` | counter | Cumulative NVMe written bytes, converted from data units written (512000 bytes per unit) |
| `pve_disk_available_spare_percent` | gauge | NVMe available spare in percent |
| `pve_disk_percentage_used` | gauge | NVMe estimated percentage of endurance used. Emitted only for `nvme` disks |
