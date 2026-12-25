# Local Hardware Setup

These optional collectors run on the exporter host, not through the Proxmox API. Local disk I/O and ZFS ARC statistics need no helper when their `/proc` files are readable.

## Sensors

Install `lm-sensors` and verify that the service user can run `/usr/bin/sensors -j`. On a Debian/Proxmox host:

```bash
sudo apt-get install lm-sensors
sudo -u pve-exporter /usr/bin/sensors -j
```

The exporter reads the available temperature, fan, voltage, and power readings on each scrape. If `sensors -j` fails, sensor metrics are omitted.

## SMART

The [`scripts/pve-smart-collector.sh`](../../scripts/pve-smart-collector.sh) script needs `smartmontools`, Python 3, and `lsblk`/`flock` from `util-linux`. It runs as root outside the unprivileged exporter and writes `/var/lib/pve-exporter/smart.json`.

Run the following from a checkout of this repository on the exporter host:

```bash
sudo apt-get install smartmontools python3 util-linux
sudo install -o root -g root -m 0755 scripts/pve-smart-collector.sh /usr/local/bin/pve-smart-collector.sh
sudo install -d -o root -g root -m 0755 /var/lib/pve-exporter
sudo tee /etc/cron.d/pve-smart-collector > /dev/null <<'EOF'
*/5 * * * * root /usr/local/bin/pve-smart-collector.sh
EOF
sudo chmod 0644 /etc/cron.d/pve-smart-collector
sudo /usr/local/bin/pve-smart-collector.sh
sudo -u pve-exporter test -r /var/lib/pve-exporter/smart.json
curl -fsS http://localhost:9221/metrics | grep '^pve_disk_'
```

Ensure cron is running. The script writes the data file with mode `0644`, so the exporter can read it. A missing file omits SMART metrics; a file whose modification time is more than 10 minutes old logs a warning and is skipped. Read and JSON errors are logged and also omit SMART metrics.
