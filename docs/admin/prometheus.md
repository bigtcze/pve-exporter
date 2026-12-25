# Prometheus Scrape Job

Add a scrape job to Prometheus, replacing the target with the exporter host:

```yaml
scrape_configs:
  - job_name: 'proxmox'
    static_configs:
      - targets: ['pve-exporter:9221']
    scrape_interval: 30s
    scrape_timeout: 10s
```

An example with target labels and relabeling is in [`examples/prometheus.yml`](../../examples/prometheus.yml). The scrape timeout covers the whole collection; `proxmox.timeout` applies to individual API requests. Check scrape duration when choosing the scrape timeout.
