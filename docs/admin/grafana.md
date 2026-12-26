# Grafana Dashboard

The dashboard is published as Grafana.com dashboard [24550](https://grafana.com/grafana/dashboards/24550). The repository has its own copy, [`grafana/pve-exporter.json`](../../grafana/pve-exporter.json), which is the current version. Title: "Proxmox VE - pve-exporter". UID: `pve-exporter`.

## Prerequisites

- Prometheus scrapes the exporter. See [Prometheus Scrape Job](prometheus.md).
- Grafana has a Prometheus data source that points at that Prometheus. In Grafana, open the data source and select **Save & test**. Do not continue until the test succeeds.
- The dashboard JSON declares Grafana 10.0.0. Use that version or later. The declaration does not show that older versions fail.

## Import the Dashboard

Use either method. Menu labels can differ between Grafana versions.

1. **From Grafana.com:** in Grafana, go to Dashboards > New > Import dashboard. Enter `24550` in the Grafana.com ID field and select **Load**.
2. **From the repository:** go to Dashboards > New > Import dashboard, select **Upload dashboard JSON file**, and choose `grafana/pve-exporter.json`.

The two sources are not identical. Grafana.com revision 1 differs from the repository file in the `gnetId` field and in the **CPU IOWait / Idle** query (see [Known Panel Limitation](#known-panel-limitation)). The repository file has the corrected panel.

On the import form, the input labelled **Prometheus** is a template input from the JSON. It is not what the panels use (see below). You can select your Prometheus data source there, but the dashboard's Data Source variable decides the queries.

## Select the Data Source

The panels do not use the data source chosen on the import form. Every panel uses the dashboard variable `datasource` (labelled **Data Source**). Its value decides which Prometheus the queries run against.

At the top of the dashboard, set **Data Source** to your Prometheus data source. If you have more than one Prometheus, the queries run only against the one selected here. Check this first when panels show data from a different system than expected.

## Variables

- **Data Source**: the Prometheus data source used by all panels (see above).
- **Node** (`node`): a multi-select list of the node names from `label_values(pve_node_up, node)`. It includes **All**, which matches every node.

The Node variable filters some panels and not others:

- Guest, node and storage panels match `node=~"$node"`. The node name must equal the API node name, such as `pve1`.
- ZFS pool panels match `node=~"$node.*"`. The pool metrics carry the API node name, so these panels work whatever the exporter host is called. The pattern also matches `pve1` against `pve10`.
- ZFS ARC, sensor and disk panels match `node=~"$node.*"` too. Those metrics use the exporter host's local host name, which is often an FQDN such as `pve1.example.com`. The pattern matches `pve1.example.com` because it starts with `pve1`. The side effect is that `pve1` also matches `pve10`.
- If the local host name does not start with the API node name, for example with a remote exporter, the ARC, sensor and disk panels are empty unless **All** is selected. The pool panels still work. The introduction of the [metrics reference](../reference/metrics.md) explains where local metrics come from.

The overview panels ignore the Node variable. They are **Nodes Online**, **Total VMs**, **Total LXC**, **Cluster CPU**, **Cluster Memory** and **Total Memory**. Each one aggregates over every series in the data source: **Nodes Online** counts the online nodes, **Total VMs**, **Total LXC** and **Total Memory** sum their values, **Cluster CPU** averages the node CPU load, and **Cluster Memory** divides the sum of used memory by the sum of total memory. A second full exporter of the same cluster inflates **Nodes Online**, **Total VMs**, **Total LXC** and **Total Memory**. **Cluster CPU** is an average and **Cluster Memory** a ratio, so they stay about the same. Several clusters in one data source are combined into one figure in all six panels. There is no cluster or job variable. Use one full exporter per cluster, as described in [Prometheus Scrape Job](prometheus.md#one-full-exporter-and-local-only-exporters).

## Verify Actual Data

The asset checks in CI (`mise run check-assets`, see [testing.md](../development/testing.md#asset-checks)) check PromQL syntax, metric names and labels against fixtures. They do not start Grafana or Prometheus, do not test the import, and do not show that a panel displays correct data. Only the steps below, on your own Grafana, do that.

1. **Check the scrape in Explore.** In Grafana, open Explore with your Prometheus data source and run these queries:
   - `up{job="proxmox"}`: 1 means Prometheus reaches the exporter.
   - `pve_exporter_up`: 1 means the exporter authenticated and found the nodes.
   - `pve_node_up`: one series per node, value 1 when the node is online.
   - `pve_node_load1`: one series per node the token can read.
2. **Compare one value with the source.** Pick a node and compare `pve_node_load1` with the load average shown in the Proxmox web UI for that node. Or run `curl -fsS http://<exporter>:9221/metrics | grep '^pve_node_load1'` on the exporter host and compare the number. Values change between scrapes, so compare values taken close together.
3. **Check the dashboard.** Open the dashboard and set **Node** to the node you checked. The **Load Averages** panel should show the same line as step 2.
4. **Check the rate panels.** Panels with `rate(...[5m])`, such as VM Network I/O, need at least two samples in the last five minutes. After a fresh start or a long scrape interval they can be empty for a few minutes.

### Panels That Can Be Empty

Some panels are empty by design when the source data does not exist on your system:

- **ZFS** (pool, fragmentation, ARC size and hit ratio): needs ZFS on the exporter host for ARC, and ZFS pools reported by the API for the pool panels.
- **Sensors** (temperature, fan, power, voltage): need `lm-sensors` and a working `sensors -j`. See [Sensors](hardware.md#sensors).
- **Disk SMART** (health, temperature, NVMe life, disk details): need the SMART data file. See [SMART](hardware.md#smart).
- **Backup columns** in the VM and LXC tables: need a successful `vzdump` task or log that the exporter can find. Without one, the series is absent, and the time-since-backup value is empty, not zero.

An empty panel is not an error by itself. Check the journal and the metrics page as described in [Troubleshooting](troubleshooting.md).

## Known Panel Limitation

This applies only to a dashboard imported from Grafana.com revision 1, or from an older copy of the repository file. In those, the **CPU IOWait / Idle** panel plots the raw `pve_node_idle` value, which is cumulative idle seconds, as a percentage. Its idle line is not a valid percentage. The repository file has the corrected query. To fix an older import, either re-import `grafana/pve-exporter.json` from the repository, or change the Idle query (`refId` B) in that panel to:

```promql
rate(pve_node_idle{node=~"$node"}[5m]) / pve_node_cpus_total{node=~"$node"}
```

See [Idle Time Is Not a Ratio](../reference/metrics.md#idle-time-is-not-a-ratio).
