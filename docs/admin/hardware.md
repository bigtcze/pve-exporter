# Local Hardware Setup

Local hardware collectors read the machine the exporter runs on. They are not Proxmox API data.

## Scope

- **API data** (`pve_cluster_*`, `pve_node_*`, `pve_vm_*`, `pve_lxc_*`, `pve_storage_*`, `pve_zfs_pool_*`, `pve_replication_*`, `pve_certificate_*`, `pve_ha_*`) comes from the Proxmox API. Each exporter returns it for the whole cluster, whichever node it runs on.
- **Local data** (`pve_disk_*`, `pve_sensor_*`, `pve_zfs_arc_*`) comes from the exporter's host only. On a separate VM it describes that VM, not the PVE nodes. A container shares its host's kernel, so `/proc` and `/sys` values read inside a container can partly reflect the host it runs on. Do not use a container's local data as a substitute for an exporter on the node.

How this applies to each layout is in [Choose Where to Run the Exporter](install.md#choose-where-to-run-the-exporter). To run sensors and SMART for every node, run an exporter on each node and set up these collectors there. Avoid counting cluster data twice in Prometheus; see [prometheus.md](prometheus.md#one-full-exporter-and-local-only-exporters).

Local disk I/O (`/proc/diskstats`) and ZFS ARC (`/proc/spl/kstat/zfs/arcstats`) need no setup when those files are readable. Sensors and SMART are optional.

Local series use the host's own name as `node`. SMART uses `hostname -f` (falling back to `hostname`), and ARC, disk I/O and sensors use the system hostname. These names can differ from each other and from the Proxmox API node name. See [Metrics](../reference/metrics.md).

Commands below that run as `sudo -u pve-exporter` run outside the unit's sandbox, so they do not prove that the running service can read the data. The series on `/metrics` from the running service are the final proof.

## Sensors

Sensors need `lm-sensors`. The exporter runs `/usr/bin/sensors -j` as its service user on each scrape, so no root access or helper script is needed:

```bash
sudo apt-get install lm-sensors
sudo -u pve-exporter /usr/bin/sensors -j
curl -fsS http://localhost:9221/metrics | grep '^pve_sensor_'
```

The last command reads the running service. If it prints nothing, the exporter is not getting readings; see [Missing or Unavailable Inputs](#missing-or-unavailable-inputs).

If your chips do not appear in the output, the kernel modules for them may not be loaded. Run `sudo sensors-detect` once and answer its questions. This is a manual step for the operator; the exporter never runs it.

The exporter reads the temperature, fan, voltage and power readings on each scrape, so sensor data is always current. If `sensors -j` fails or exits non-zero, all sensor series are omitted. Nothing is written to the journal in that case.

## SMART

The SMART collector is an optional root cron job. It is separate from the exporter, which only reads its output file.

| Path | Owner and mode | Purpose |
|------|----------------|---------|
| `/usr/local/bin/pve-smart-collector.sh` | `root:root` `0755` | Collector script |
| `/etc/cron.d/pve-smart-collector` | `root:root` `0644` | Cron job, every 5 minutes |
| `/var/lib/pve-exporter/` | `root:root` `0755` | Output directory |
| `/var/lib/pve-exporter/smart.json` | `root:root` `0644` | Data file the exporter reads |

Do not run the exporter as root, and do not give it sudo rules, capabilities or the `disk` group to read SMART data. The data file is world-readable on the host. It contains disk models and serial numbers, and the same values appear as labels on the `pve_disk_*` series.

### Get the Script

The script runs as root, so get it from a source whose content you can verify. Replace `vX.Y.Z` with the release you run, as shown by `pve-exporter -version`.

**From the first release after v1.17.0**, which publishes the script as an asset, download the script and `checksums.txt` from that release and check the SHA-256 before you install it:

```bash
release=vX.Y.Z
tmp=$(mktemp -d)
base="https://github.com/bigtcze/pve-exporter/releases/download/$release"
curl -fsSL -o "$tmp/pve-smart-collector.sh" "$base/pve-smart-collector.sh"
curl -fsSL -o "$tmp/checksums.txt" "$base/checksums.txt"
(cd "$tmp" && grep '  pve-smart-collector.sh$' checksums.txt | sha256sum --check --strict -)
less "$tmp/pve-smart-collector.sh"
```

To also check build provenance, run `gh attestation verify "$tmp/pve-smart-collector.sh" --repo bigtcze/pve-exporter` with the [GitHub CLI](https://cli.github.com/). See [Verifying Release Artifacts](../development/release.md).

**For v1.17.0 and earlier**, the release does not include the script, and `checksums.txt` does not cover it. Take it from a clone of that release's tag instead. The clone yields the script as committed at that tag, which is the source the release was built from:

```bash
release=vX.Y.Z
tmp=$(mktemp -d)
git clone --quiet --depth 1 --branch "$release" https://github.com/bigtcze/pve-exporter.git "$tmp/src"
cp "$tmp/src/scripts/pve-smart-collector.sh" "$tmp/pve-smart-collector.sh"
less "$tmp/pve-smart-collector.sh"
```

This path is not checksum-covered: a git tag is not a checksum, so it does not verify the script against a release artifact. Read the script before you install it.

### Install

Install the packages and the script, then create the cron job. Run this block from `$tmp`, the directory that holds the script after either download above.

```bash
sudo apt-get install smartmontools python3 util-linux
sudo install -o root -g root -m 0755 pve-smart-collector.sh /usr/local/bin/pve-smart-collector.sh
sudo install -d -o root -g root -m 0755 /var/lib/pve-exporter
sudo tee /etc/cron.d/pve-smart-collector > /dev/null <<'EOF'
*/5 * * * * root /usr/local/bin/pve-smart-collector.sh
EOF
sudo chmod 0644 /etc/cron.d/pve-smart-collector
sudo /usr/local/bin/pve-smart-collector.sh
```

The script needs `smartctl` (from `smartmontools`), `python3`, and `lsblk` and `flock` (from `util-linux`). Cron must be running.

If you downloaded the script, remove the temporary directory after the install. Use the same shell that ran the download, so `$tmp` is set:

```bash
rm -rf "$tmp"
```

### Verify

```bash
ls -l /var/lib/pve-exporter/smart.json
sudo -u pve-exporter python3 -m json.tool /var/lib/pve-exporter/smart.json > /dev/null && echo "valid JSON"
curl -fsS http://localhost:9221/metrics | grep '^pve_disk_health_status'
```

The first command should show mode `-rw-r--r--` and owner `root`. The last command prints `pve_disk_health_status` lines only when the exporter reads a fresh SMART file and a disk reports a pass/fail result. Do not check `^pve_disk_` instead: disk I/O series (`pve_disk_read_bytes_total` and others) come from `/proc/diskstats` and appear without SMART data. A missing or unreadable file, invalid JSON, or a stale file is not an error in the metrics output; see [Missing or Unavailable Inputs](#missing-or-unavailable-inputs).

To list disks that have no health status, run this query in Prometheus:

```promql
pve_disk_read_bytes_total unless on (instance, device) pve_disk_health_status
```

The query also lists devices that SMART does not cover, such as devices the script skips. A missing or stale SMART file makes it list every disk.

Check that the file is updated: `stat -c '%y' /var/lib/pve-exporter/smart.json` should show a time within the last 5 to 10 minutes.

## Freshness

The exporter decides whether the file is fresh from its modification time, not from the `timestamp` field inside the JSON. If the modification time is more than 10 minutes old, the exporter logs a warning, skips the file and omits all SMART series. No metric shows the age of the file.

Between cron runs, SMART values can be up to one interval (5 minutes) old. Sensor, ARC and disk I/O data are read on every scrape.

To find exporters that should have SMART data but do not, use the query below. It also returns any exporter where SMART was never set up, so the `job` matcher limits it to the exporters that should have SMART. It also returns an exporter whose disks all lack a pass/fail result, because such a disk has no `pve_disk_health_status` series. `job=~"proxmox|proxmox-local"` covers the full exporter and the per-node exporters of the layout in [prometheus.md](prometheus.md#one-full-exporter-and-local-only-exporters). In the remote layout, the `proxmox` job holds the remote exporter, so use `job="proxmox-local"` there to leave it out:

```promql
pve_exporter_up{job=~"proxmox|proxmox-local"} == 1 unless on (instance) pve_disk_health_status
```

## Missing or Unavailable Inputs

A local collector omits its series when its input is missing, unreadable or invalid. A stale SMART file also omits its series. API data is different: it can read 0 when a request or permission fails. See [Metrics](../reference/metrics.md) and [ACL scope](install.md#acl-scope).

SMART is checked field by field. The script leaves out a field it cannot read, and the exporter then omits that series. A value the drive reports is exported as is, including 0. See [Disk SMART](../reference/metrics.md#disk-smart).

- `healthy` comes from `smart_status.passed`, the drive's overall health assessment, not a self-test result. A disk without `smart_status.passed` has no `pve_disk_health_status` series. It is not reported as healthy or failing.
- `pve_disk_percentage_used` is exported for every NVMe disk whose `smart.json` entry has it. When the health log cannot be read, the field is absent and so is the series. A disk that `smartctl` cannot open has no series at all.
- When the health log is absent, the script does not take temperature or power-on hours from it. Those series then appear only if another field supplies the value: `temperature`, `power_on_time`, or ATA attribute 194. A raw value of 0 for attribute 194 is treated as unknown, so no temperature series is written.
- Temperature, power-on hours, written bytes and available spare are exported whenever the file has them, including 0. An exhausted available spare reads 0.

| Input | Condition | What the exporter does | Exporter journal |
|-------|-----------|------------------------|---------|
| API | Authentication or node discovery fails | Skips all API and local collectors; `pve_exporter_up 0` | Error logged |
| Sensors | `sensors -j` fails or exits non-zero | Omits all `pve_sensor_*` | None |
| Sensors | Output is not valid JSON | Omits all `pve_sensor_*` | Error logged |
| SMART | `smart.json` missing | Omits all `pve_disk_*` SMART series | None |
| SMART | File older than 10 minutes | Omits all SMART series | Warning logged |
| SMART | File unreadable | Omits all SMART series | Error logged |
| SMART | File is not valid JSON | Omits all SMART series | Error logged |
| SMART | `lsblk`, `smartctl` or `python3` missing | The script exits 0 and writes a fresh file without disks; the series are absent | None |
| SMART | `flock` missing | The script exits 0 before writing: no `smart.json` is created, and an existing one is not updated, so it goes stale | None if there is no file; a stale warning on each scrape after an existing file is over 10 minutes old |
| SMART | A disk's output cannot be parsed, or its JSON has no `device` object (for example, `smartctl` cannot open the disk) | The script leaves that disk out; the series are absent | None |
| SMART | Device opens, but its JSON has no `smart_status.passed` | The disk stays in the file without `healthy`; it has no `pve_disk_health_status` series | None |
| SMART | NVMe device opens, but its JSON has no health log | The file has no `percentage_used`, available spare or written bytes for the disk; those series are absent. Temperature and power-on hours appear only from other fields | None |
| Disk I/O | `/proc/diskstats` unreadable | Omits all `pve_disk_*` I/O series | None |
| Disk I/O | `/proc/diskstats` malformed | Omits all `pve_disk_*` I/O series | Warning logged |
| ZFS ARC | `arcstats` missing or unreadable | Omits all `pve_zfs_arc_*` series | None |

Script messages, such as `lsblk: command not found`, go to the script's stderr, which cron handles. They do not appear in the exporter journal. The script discards the stderr of `smartctl` and `python3`, so those two print nothing.

The SMART script writes a file even when it cannot read every disk. The file being fresh does not mean that every disk is present. Check the series for each disk you expect.

The script calls `smartctl` without `-d`, so disks behind some RAID controllers may not be shown individually.
