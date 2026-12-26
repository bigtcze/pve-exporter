# Troubleshooting

Start with the service checks from [install.md](install.md#5-start-verify-and-scrape):

```bash
sudo systemctl status pve-exporter --no-pager
sudo journalctl -u pve-exporter -n 50 --no-pager
curl -fsS http://localhost:9221/metrics
```

`/health` returns HTTP 200 while the process can serve HTTP requests. It does not check API access or collector results. `pve_exporter_up 1` means authentication and initial node discovery succeeded; later collector failures do not change it. See [Exporter Metrics](../reference/metrics.md#exporter-metrics).

## Symptoms

- **All resource metrics are missing.** Authentication or initial node discovery failed, so the API and local hardware collectors were skipped. Check `pve_exporter_up` and the journal. Check the token or password and the ACLs in [install.md](install.md#1-create-a-proxmox-user-and-api-token). See [Metrics](../reference/metrics.md#metrics).
- **Cluster totals are too high, or guests or nodes appear more than once.** More than one exporter is returning the same API data. Keep the API data from one exporter and drop it from the others, as described in [Prometheus Scrape Job](prometheus.md#one-full-exporter-and-local-only-exporters).
- **Some metrics are missing or zero.** Check the ACL scope and the journal for permission failures. Some zeros are substitutes for failed or missing data, not observed states. See [Metrics](../reference/metrics.md#metrics) for when each case applies. An NVMe `pve_disk_percentage_used` of 0 can be a real value or a health log that could not be read; the metric alone does not show which. See [Missing or Unavailable Inputs](hardware.md#missing-or-unavailable-inputs).
- **SMART metrics are missing.** Check the journal and the data file as described in [Local Hardware Setup](hardware.md#smart). Some causes, such as a missing `smartctl` or `lsblk`, or a disk that cannot be parsed, leave no journal entry; see [Missing or Unavailable Inputs](hardware.md#missing-or-unavailable-inputs).
- **Sensor metrics are missing.** Check that `sudo -u pve-exporter /usr/bin/sensors -j` works, as described in [Local Hardware Setup](hardware.md#sensors). A failing `sensors` command leaves no journal entry; see [Missing or Unavailable Inputs](hardware.md#missing-or-unavailable-inputs).
- **The old version is still running after an update.** `-version` reports the binary on disk, not the running service. Check the `version` label of `pve_exporter_build_info` and restart the service if needed. See [Verify the Running Version](update.md#verify-the-running-version).
- **ARMv7 self-update does not install a new release.** ARMv7 self-update looks for an asset that is not published. Update manually. See [Manual Update](update.md#manual-update).
