# Troubleshooting

Find your symptom, run its diagnostic, and compare the result with the expected result. Setup steps are in the linked guides and are not repeated here.

The commands assume the default `listen_address` `:9221` and `metrics_path` `/metrics`. If you changed either in `/etc/pve-exporter/config.yml`, change the URL to match. Run the commands on the exporter host.

Two rules apply to every command below:

- Do not run `cat` on `/etc/pve-exporter/config.yml`. It holds the token secret or the password. The `grep` commands here print only the settings they need.
- Review journal and metrics output before you share it. It can contain host, guest and node names, disk names and serial numbers.

## Signals

Each signal answers a different question:

| Signal | How to check | Shows | Does not show |
|--------|--------------|-------|---------------|
| `/health` | `curl -s -o /dev/null -w '%{http_code}\n' http://localhost:9221/health` | The HTTP server answers (200) | API access or collector results |
| Prometheus `up{job="proxmox"}` | Prometheus or Grafana Explore | The last scrape of `/metrics` succeeded | Whether the API works |
| `pve_exporter_up` | `curl -fsS http://localhost:9221/metrics \| grep '^pve_exporter_up '` | `1`: authentication and node discovery succeeded. `0`: one of them failed, and the local collectors are skipped too | Later collector failures. If the API hangs, the scrape can end before this value is returned |
| Collector series | `curl -fsS http://localhost:9221/metrics \| grep '^pve_vm_status'` | Whether that collector returned data in this scrape | Why a series is missing |
| Journal `ERROR` lines | `sudo journalctl -u pve-exporter -n 200 --no-pager` | Which request or parser failed, with the HTTP status or TLS error | Local-input failures, which often log nothing |

Combine the signals to find the section to read:

| What you see | Meaning | Check next |
|--------------|---------|------------|
| Service is not `active`, or `/health` does not answer | The process is not running or not listening | [Service running but metrics missing](#service-running-but-metrics-missing) |
| `/metrics` times out or returns an empty reply | The API is probably not answering, and the scrape runs past a time limit | [Service running but metrics missing](#service-running-but-metrics-missing) |
| `/health` 200, `pve_exporter_up 0` | Authentication or node discovery failed. All API and local collectors are skipped | [API 401](#api-401), [API 403](#api-403), [TLS failures](#tls-failures), or the network causes in [Service running but metrics missing](#service-running-but-metrics-missing), by the `ERROR` line |
| `/health` 200, `pve_exporter_up 1`, some series missing | Authentication works. One collector failed or lacks a privilege | The journal line that names the collector, then [API 403](#api-403), [Missing VM or container data](#missing-vm-or-container-data), [Absent SMART readings](#absent-smart-readings) or [Absent sensor readings](#absent-sensor-readings) |
| `/health` 200, Prometheus `up` 0 | The scrape failed or timed out | [Service running but metrics missing](#service-running-but-metrics-missing) |
| Prometheus `up` 1, Grafana panels empty | The data was scraped. The problem is in the dashboard or query | [Grafana "No data"](#grafana-no-data) |
| `apt` refuses to install the package with `refusing to install` | A manual binary or unit exists in a path the package owns | [Package install refused](#package-install-refused) |
| `-selfupdate` says the binary is `owned by a Debian package`, or `cannot determine whether` | Self-update stops before it changes anything | [Failed self-update](#failed-self-update) |
| `-version` and the running service report different versions | The binary was replaced, but the service runs the old one | [Stale running version](#stale-running-version) |
| Cluster totals are too high | Two full exporters return the same cluster data | [Duplicate cluster totals](#duplicate-cluster-totals) |
| A metric reads 0 with no error | The zero may mean "not known" | [Zeros that are not measurements](#zeros-that-are-not-measurements) |

## Service running but metrics missing

Diagnostic:

```bash
sudo systemctl status pve-exporter --no-pager
sudo journalctl -u pve-exporter -n 50 --no-pager
curl -fsS --max-time 60 http://localhost:9221/metrics | grep -E '^(pve_exporter_up|pve_exporter_scrape_duration_seconds) '
```

Expected result: the unit is `active (running)`, `pve_exporter_up 1` is present, and the scrape duration is below the Prometheus `scrape_timeout`. The journal has no `ERROR` line from the latest start.

Interpret the result:

- **The unit is not `active`.** Read the reason in the journal. It is not always a configuration error:
  - Configuration error: `ERROR failed to load configuration error="..."`, exit status 1. Fix the named setting as in [step 3 of install.md](install.md#3-create-the-configuration).
  - Port in use: `ERROR HTTP server failed error="listen tcp 127.0.0.1:9221: bind: address already in use"`, exit status 1. Find the other listener with `sudo ss -ltnp 'sport = :9221'`, then stop that process or change `listen_address`.
  - With `Restart=on-failure`, the unit can show `activating (auto-restart)` between attempts. Read the journal for the reason, not only the status.

  After the fix, run `sudo systemctl restart pve-exporter`.
- **`pve_exporter_up 0`.** The exporter answered, and an API request failed. Read the `ERROR` line:
  - `status: 401`: [API 401](#api-401).
  - `status: 403`: [API 403](#api-403).
  - `x509` or `tls:`: [TLS failures](#tls-failures).
  - `connect: connection refused` or `no such host`: the network causes below.
  - `context deadline exceeded`: the API did not answer in time; see the timeout bullet below.

  With token authentication, these errors appear on `failed to fetch nodes`. With password authentication, a failed login appears on `failed to authenticate`, whatever the cause. Choose the section by the status or error text, not by the start of the line.
- **`pve_exporter_up 1`, but some metrics are missing.** Find the collector in the journal, then use its section.
- **The `curl` works, but Prometheus `up` is 0.** The problem is between Prometheus and the exporter. Run the `/health` check from the Prometheus host, not from the exporter host, with your exporter's name: `curl -s -o /dev/null -w '%{http_code}\n' http://pve-exporter:9221/health`. A `listen_address` on loopback, such as `127.0.0.1:9221`, is unreachable from other hosts, and a firewall can block port 9221. Check `listen_address` with `sudo grep -E '^\s*listen_address:' /etc/pve-exporter/config.yml`, and see [Endpoint Exposure, TLS and File Permissions](configuration.md#endpoint-exposure-tls-and-file-permissions). Then compare the scrape duration in `pve_exporter_scrape_duration_seconds` with the job's `scrape_timeout` in [Verify the Scrape](prometheus.md#verify-the-scrape).
- **A series is on `/metrics` but not in Prometheus.** Check the job's `metric_relabel_configs`. The `proxmox-local` job drops the API families by design; see [One Full Exporter and Local-Only Exporters](prometheus.md#one-full-exporter-and-local-only-exporters).
- **The `curl` times out or returns an empty reply.** The API is probably not answering, for example because a firewall silently drops the connection. `/health` still returns 200. The result depends on the request that gets no answer, here with the default `proxmox.timeout` of 30s:
  - Node discovery, with a token or with a password login from the last hour: the exporter tries three times, about 90 seconds in total, which is longer than the server's [60-second write limit](update.md#verify-the-running-version). `curl --max-time 60` exits 28, and `curl` without a limit exits 52 with `Empty reply from server`. The journal shows `ERROR failed to fetch nodes ... context deadline exceeded` only after about 90 seconds.
  - Password login: the exporter tries once, so `pve_exporter_up 0` arrives after about 30 seconds, with `ERROR failed to authenticate ... context deadline exceeded`.

  Prometheus shows `up` 0 when the scrape takes longer than its `scrape_timeout`. Run the network checks below.

Network causes that give `pve_exporter_up 0`:

- Connection refused, for example a wrong `port`: `ERROR failed to fetch nodes error="max retries exceeded: Get \"https://proxmox.example.com:8006/api2/json/nodes\": dial tcp <address>:8006: connect: connection refused"`.
- Unknown host name: `ERROR failed to fetch nodes error="... dial tcp: lookup proxmox.example.com on <dns-server>: no such host"`.

Network checks, also for a timeout: read the configured values, then connect to the API from the exporter host. Replace `proxmox.example.com:8006` with your `host` and `port`. The second command sends no credentials, and `-k` skips certificate verification because this checks only the connection:

```bash
sudo grep -E '^\s*(host|port|timeout):' /etc/pve-exporter/config.yml
curl -sSk -o /dev/null -w '%{http_code}\n' --max-time 10 https://proxmox.example.com:8006/api2/json/version
```

Expected result: an HTTP status such as `401`. Otherwise, the exit status shows what to fix:

- **6, unknown host:** correct `host`, or fix name resolution on the exporter host.
- **7, connection refused:** correct `port`, or start the API service on the Proxmox node. Check it there with `systemctl status pveproxy`.
- **28, timeout:** allow TCP port 8006 from the exporter host in every firewall on the path. If the port is open, check `pveproxy` on the node.

If you changed the configuration, run `sudo systemctl restart pve-exporter`. Then run the diagnostic at the start of this section again and expect `pve_exporter_up 1`.

## API 401

Diagnostic:

```bash
sudo journalctl -u pve-exporter -n 50 --no-pager | grep -E 'failed to (fetch nodes|authenticate)'
sudo grep -E '^\s*(host|port|user|token_id|insecure_skip_verify):' /etc/pve-exporter/config.yml
curl -fsS http://localhost:9221/metrics | grep '^pve_exporter_up '
```

Expected result:

- Token authentication: `ERROR failed to fetch nodes error="API request failed with status: 401"`.
- Password authentication: `ERROR failed to authenticate error="authentication failed with status: 401"`.
- `pve_exporter_up 0`. `/health` still returns 200.

Token or password: the exporter uses the token when both `token_id` and `token_secret` are set. A `token_id` without a secret falls back to the password. See [Edge Cases](configuration.md#edge-cases).

Corrective action:

- Compare `token_id` with the token in Proxmox, in the form `user@realm!tokenname`. A typo gives 401.
- If the token was removed, expired, or its secret is lost, create a new token as in [step 1 of install.md](install.md#1-create-a-proxmox-user-and-api-token). Put the new secret in the file with `sudoedit /etc/pve-exporter/config.yml`, not on the command line.
- For password authentication, update `password` the same way after a password change.
- If the service stops at startup with `either password or token authentication must be configured`, the token pair is incomplete and no password is set.
- Restart, then check again: `sudo systemctl restart pve-exporter`, then the `curl` above.

## API 403

A 403 means the token or user lacks a privilege on a path. With privilege separation (`-privsep 1`, the default), the effective rights are the intersection of the user's ACL and the token's ACL. The missing role must be granted on the same path to both the user and the token. With password authentication, the user's ACL alone applies. See [Privilege separation](install.md#privilege-separation) and [ACL scope](install.md#acl-scope).

Diagnostic:

```bash
# As root on a Proxmox node, with token authentication
pveum user token permissions monitoring@pve exporter
# As root on a Proxmox node, with password authentication
pveum user permissions monitoring@pve
# On the exporter host
sudo journalctl -u pve-exporter -n 200 --no-pager | grep 'status: 403'
```

Expected result: each `pveum` command lists the paths and the effective privileges of the token or user. Compare them with the privileges in the [ACL scope](install.md#acl-scope) table. The journal names each request that failed with 403, in this form:

- `ERROR failed to fetch cluster status error="API request failed with status: 403"`
- `ERROR failed to fetch node status node=pve1 error="API request failed with status: 403"`

`pve_exporter_up` stays 1 for a 403 on a collector request. The other requests that can fail this way follow the same pattern: resources, storage, ZFS pools, certificates, backup tasks and replication.

Two permission gaps log nothing:

- A 403 on `/cluster/ha/resources` sets `pve_ha_resources_total` and `pve_ha_resources_active` to 0.
- Proxmox leaves guests and storage that the token cannot see out of its lists, with no error. See [Missing VM or container data](#missing-vm-or-container-data).

A 403 on `/nodes` is different: it sets `pve_exporter_up` to 0 and logs `ERROR failed to fetch nodes error="API request failed with status: 403"`.

Corrective action: grant the missing role on the path named in the [ACL scope](install.md#acl-scope) table, to both the user and the token. Then check the metrics after the next scrape.

## Missing VM or container data

Diagnostic:

```bash
curl -fsS http://localhost:9221/metrics | grep -E '^pve_(vm|lxc)_status\{|^pve_node_(vm|lxc)_count'
sudo journalctl -u pve-exporter -n 200 --no-pager | grep -E 'failed to fetch (resources|resource details)'
```

Expected result: there is one `pve_vm_status` or `pve_lxc_status` series for each running or stopped guest the token can audit. `pve_node_vm_count` and `pve_node_lxc_count` count the same guests.

Four causes give different results:

- **The guest list request fails.** The journal shows `ERROR failed to fetch resources type=qemu node=pve1 ...`. The guest series for that type and node are absent, and the count is `0`. The `0` means "not known", not "no guests".
- **The token cannot audit the guest.** Proxmox leaves the guest out of the list. There is no journal line and no series. Check with `pveum user token permissions` in [API 403](#api-403).
- **The guest is stopped.** It keeps all list-based series: status, uptime, CPU, memory, maximum disk, and network. It has no detail series, by design, so the detail-only series listed below are absent for it.
- **The node is offline.** Its guests are missing, and its guest counts are `0`. See [Metrics](../reference/metrics.md).

If the per-guest detail request fails, the journal shows `ERROR failed to fetch resource details node=pve1 type=qemu vmid=100 ...`. The list-based series remain, and these detail series are removed:

- QEMU: balloon, PID, memory host, memory free, pressure, HA managed, disk read and write, the block-device series (`pve_vm_block_*`), and the NIC series (`pve_vm_nic_*`).
- LXC: swap, HA managed, PID and pressure. Disk read and write fall back to the list values, so they stay present.

Corrective action: if the list request fails, see [API 403](#api-403). If guests are missing without an error, check the token's `VM.Audit` on `/vms/{vmid}` in [ACL scope](install.md#acl-scope). The metric rules are in [VM Metrics](../reference/metrics.md#vm-metrics-qemu) and [LXC Metrics](../reference/metrics.md#lxc-metrics-containers).

## TLS failures

Diagnostic: run the first command as the service user. It needs no credentials. Replace `proxmox.example.com` with the `host` value from your configuration, and use the CA file you installed. The other two commands read the exporter's journal and its environment:

```bash
sudo -u pve-exporter curl -sS -o /dev/null -w '%{http_code}\n' --cacert /etc/pve-exporter/pve-root-ca.pem https://proxmox.example.com:8006/api2/json/version
sudo journalctl -u pve-exporter -n 200 --no-pager | grep -E 'x509|tls:'
systemctl show -p Environment pve-exporter | grep -o 'SSL_CERT_FILE=[^ ]*'
```

If the CA file is not installed yet, leave out `--cacert`. curl then uses the system store, and the result shows only whether the system store trusts the certificate.

The curl check proves that the CA file trusts the certificate for this host name. It does not prove that the service trusts it. The exporter does not read the file that you pass to curl. It uses the system store, and the CA file only if its unit sets `SSL_CERT_FILE`. So curl can succeed while the journal still shows `unknown authority`.

Expected result: an HTTP status such as `401` means that the TLS handshake and verification succeeded for curl. Exit status 60 means verification failed, and curl prints the reason on stderr. The third command prints `SSL_CERT_FILE=/etc/pve-exporter/pve-root-ca.pem` when the service uses the CA. It prints nothing when the variable is not set.

Compare the curl result and the journal together. Some causes differ in only one of them:

| Cause | curl (exit status and stderr) | Exporter journal |
|-------|-------------------------------|------------------|
| Trusted CA, matching name, and the service uses the CA | Exit 0, `401` | No `x509` line |
| Trusted CA, matching name, but the service does not use the CA | Exit 0, `401` | `x509: certificate signed by unknown authority` |
| Certificate from an untrusted CA | Exit 60, `unable to get local issuer certificate` | `x509: certificate signed by unknown authority` |
| Name not in the certificate | Exit 60, `no alternative certificate subject name matches target hostname 'proxmox.example.com'` | `x509: certificate is valid for <names in certificate>, not <host>` |
| Expired certificate | Exit 60, `certificate has expired` | `x509: certificate has expired or is not yet valid` |
| `host` is an IP address, and the certificate lists other IP addresses | Exit 60, `no alternative certificate subject name matches target ipv4 address '192.0.2.10'` | `x509: certificate is valid for <IP addresses in certificate>, not 192.0.2.10` |
| `host` is an IP address, and the certificate has no IP SANs | Exit 60, same as the row above | `x509: cannot validate certificate for 192.0.2.10 because it doesn't contain any IP SANs` |

With token authentication, the TLS message appears on `failed to fetch nodes`. With password authentication, it appears on `failed to authenticate`. In both cases `pve_exporter_up` is 0.

Corrective action:

- **Untrusted CA, or curl passes but the journal shows `unknown authority`:** install and check the CA as in steps 1 to 3 of [Verified Proxmox CA Setup](configuration.md#verified-proxmox-ca-setup). Then complete step 4 there: create the drop-in that sets `SSL_CERT_FILE`, set `insecure_skip_verify: false`, and run `sudo systemctl daemon-reload` and `sudo systemctl restart pve-exporter`. A restart alone does not load a new drop-in.
- **Name not in the certificate, or an IP address the certificate does not list:** set `host` to a name that the certificate lists in its Subject Alternative Names. The check is in [step 2 of that procedure](configuration.md#verified-proxmox-ca-setup).
- **Expired certificate:** renew the certificate on the Proxmox node, then run the curl check again.
- **Verification is off:** `insecure_skip_verify: true` hides all of these failures, and the exporter logs `WARN TLS certificate verification is disabled, this is insecure for production use` at startup. After the CA is installed and the name matches, set it to `false`. See [Endpoint Exposure, TLS and File Permissions](configuration.md#endpoint-exposure-tls-and-file-permissions).

After a fix, restart with `sudo systemctl restart pve-exporter`. Run `sudo systemctl daemon-reload` first if you changed a drop-in or the unit. Then check `pve_exporter_up` and the journal of the new run, not only the curl result. [Step 5 of that procedure](configuration.md#verified-proxmox-ca-setup) prints only the journal of the current run.

## Absent SMART readings

SMART series need two things: `pve_exporter_up` must be 1, because at 0 the local collectors are skipped too, and the data file `/var/lib/pve-exporter/smart.json` must be present and fresh.

Diagnostic:

```bash
curl -fsS http://localhost:9221/metrics | grep '^pve_exporter_up '
ls -l /var/lib/pve-exporter/smart.json
stat -c '%y' /var/lib/pve-exporter/smart.json
sudo journalctl -u pve-exporter -n 200 --no-pager | grep -i 'smart'
curl -fsS http://localhost:9221/metrics | grep '^pve_disk_health_status'
```

Expected result: `pve_exporter_up 1`. The file exists, is owned by `root` with mode `-rw-r--r--`, and its modification time is within the last 10 minutes. `pve_disk_health_status` appears for each disk that reports a pass/fail result. Disk I/O series such as `pve_disk_read_bytes_total` come from `/proc/diskstats`, not SMART, so do not use them as a check.

Journal messages by cause:

- **File older than 10 minutes:** `WARN SMART data file is stale, skipping`. All SMART series are omitted.
- **File cannot be checked:** `ERROR failed to check SMART data file`. All SMART series are omitted.
- **File unreadable:** `ERROR failed to read SMART data file`.
- **File not valid JSON:** `ERROR failed to parse SMART data JSON`.
- **File missing:** no line. All SMART series are absent.
- **Fresh file with no disks:** no line. The file exists, but it has an empty `disks` list. This happens when `smartctl`, `lsblk` or `python3` is missing, because the script still writes the file. Cron receives the script's own errors, such as `lsblk: command not found`, not the exporter journal. The script discards the stderr of `smartctl` and `python3`, so those print nothing.

Corrective action:

- **Missing file:** install the collector as in [SMART](hardware.md#smart), and run it once as root: `sudo /usr/local/bin/pve-smart-collector.sh`. Then check the file again. If `flock` is missing, the script exits before it writes, so no file is created. Install `util-linux`.
- **Stale file:** check that `/etc/cron.d/pve-smart-collector` exists and runs every 5 minutes. If `flock` is missing, the file is not updated, so install `util-linux`. Run the collector once, as above, then check the modification time with `stat`.
- **Fresh file with no disks:** check the tools. The script calls `/usr/sbin/smartctl` by full path, so check that path with `ls -l /usr/sbin/smartctl`, and the others with `command -v lsblk python3`. Install the missing ones as in [SMART](hardware.md#smart), then run the collector once.
- **Single disk missing:** a disk that the script cannot read, or a field it cannot parse, has no series. See [Missing or Unavailable Inputs](hardware.md#missing-or-unavailable-inputs).

Do not give the exporter root, sudo rules or the `disk` group to read SMART data. See [SMART](hardware.md#smart).

## Absent sensor readings

Sensor series also need `pve_exporter_up` at 1.

Diagnostic:

```bash
curl -fsS http://localhost:9221/metrics | grep '^pve_sensor_'
sudo -u pve-exporter /usr/bin/sensors -j
```

Expected result: the `curl` prints `pve_sensor_*` lines. The `sensors` command prints JSON.

The `sudo -u` check runs outside the unit's sandbox, so it is only a hint. The `/metrics` series are the proof that the exporter reads the sensors.

Interpret the result:

- **`/usr/bin/sensors` is missing or exits non-zero.** All sensor series are omitted, and the journal has no line about it. Run the command above to see its error.
- **The output is not valid JSON.** The journal shows `ERROR failed to parse sensors JSON`.

Corrective action: install `lm-sensors` and check the command as in [Sensors](hardware.md#sensors). If your chips are missing from the output, run `sudo sensors-detect` once, as described in the same section. The exporter runs `sensors -j` on every scrape, so no restart is needed. Check `/metrics` again after the next scrape.

## Grafana "No data"

Diagnostic: in Grafana Explore, with your Prometheus data source, run these one at a time:

```promql
up{job="proxmox"}
pve_exporter_up
pve_node_up
pve_node_load1
```

Expected result: `up` and `pve_exporter_up` are 1. `pve_node_up` has one series per node, with the value 1 when the node is online. `pve_node_load1` has one series per node, with the 1-minute load average as a plain number, not a percentage.

Corrective action, by result:

- **The dashboard shows another system's data, or nothing.** The most common cause is the dashboard's **Data Source** variable. The panels do not use the data source chosen on the import form. Set **Data Source** at the top of the dashboard to your Prometheus. See [Select the Data Source](grafana.md#select-the-data-source).
- **`up` is missing or 0:** Prometheus cannot scrape the exporter. See [Verify the Scrape](prometheus.md#verify-the-scrape) and [Service running but metrics missing](#service-running-but-metrics-missing).
- **`pve_exporter_up` is 0:** see [API 401](#api-401), [API 403](#api-403), [TLS failures](#tls-failures), or the network causes in [Service running but metrics missing](#service-running-but-metrics-missing).
- **The Node variable is empty or filters the wrong panels:** it reads `label_values(pve_node_up, node)`. Guest, node and storage panels need the API node name, such as `pve1`. ARC, sensor and disk panels use the exporter host's local name, which is often an FQDN. A name that does not start with the API node name leaves those panels empty unless **All** is selected. See [Variables](grafana.md#variables).
- **A panel is empty by design:** see [Panels That Can Be Empty](grafana.md#panels-that-can-be-empty).
- **A rate panel is empty after a restart:** wait for at least two samples in the last five minutes. See [Verify Actual Data](grafana.md#verify-actual-data).
- **A panel shows wrong data although its query returns values:** see [Known Panel Limitation](grafana.md#known-panel-limitation).

## Package install refused

Diagnostic: the install prints `refusing to install; these paths exist and are not owned by a package`, followed by the paths. Nothing is changed. These commands change nothing:

```bash
ls -l /etc/systemd/system/pve-exporter.service /usr/local/lib/systemd/system/pve-exporter.service /usr/local/bin/pve-exporter /usr/bin/pve-exporter 2>&1
systemctl cat pve-exporter --no-pager
```

Interpret the result:

- **A manual binary or unit in `/usr/local/bin` or `/etc/systemd/system`.** This is a manual installation. Follow [Migrate a Manual Installation](install.md#migrate-a-manual-installation), which moves these files aside before the install.
- **A unit in `/etc/systemd/system` on a reinstall.** The package is removed, and an operator unit is left in `/etc/systemd/system`, for example from `systemctl edit --full`. That unit would shadow the packaged one. Remove it, or move it aside, then run `sudo systemctl daemon-reload` and install again. Drop-ins in `pve-exporter.service.d` do not block the install.
- **A file at `/usr/bin/pve-exporter` or in `/usr/lib/systemd/system`, not from the package.** Move it aside in the same way.

The refusal applies to every fresh install, including a reinstall after `apt-get remove`. It does not apply to an upgrade of an installed package. A full override in `/etc/systemd/system` still shadows the packaged unit after an upgrade. Check it with `systemctl cat pve-exporter --no-pager`, which shows the file that is used.

## Failed self-update

Self-update replaces the binary on disk. It runs when you start the exporter with `-selfupdate`. Run it in a terminal as root, so you can read its messages. A failure ends with `self-update failed` and the reason, and exit status 1.

A failure before the binary is replaced leaves the installed binary and the running service unchanged. The new binary is first written to a temporary file in the same directory. The exporter removes that file when a later check fails.

Diagnostic: these commands change nothing. They assume the manual installation in `/usr/local/bin`. For a package install, use `command -v pve-exporter` and `dpkg-query -S "$(command -v pve-exporter)"` in place of the first two paths.

```bash
/usr/local/bin/pve-exporter -version
ls -ld /usr/local/bin
curl -fsS https://api.github.com/repos/bigtcze/pve-exporter/releases/latest | grep -E '"tag_name"|"name": "pve-exporter-linux'
uname -m
```

Expected result: `-version` shows the release you had before. The release lists an asset for your architecture. On ARMv7 (`uname -m` prints `armv7l`), see [ARMv7 self-update](#armv7-self-update). `/usr/local/bin` is owned by root, so self-update must be able to create and rename files there. That is why the update runs as root.

Messages, grouped by the next step:

| Message | Next step |
|---------|-----------|
| `refusing self-update: ... is owned by a Debian package` | The binary came from the `.deb`. Self-update never replaces it. Install the new `.deb` with `sudo apt install ./pve-exporter_<version>_<arch>.deb`, as in [Debian Package](update.md#debian-package). Nothing was downloaded or changed |
| `refusing self-update: cannot determine whether ... is owned by a package` | `dpkg-query` failed in a way other than "not owned", for example because its database is unreadable, or it timed out after 10 seconds. Nothing was changed. Wait, check `sudo dpkg --audit`, then retry. If the binary is not from a package, use [Manual Update](update.md#manual-update) |
| `failed to check for updates`, `failed to query GitHub API`, `GitHub API returned status`, `failed to download binary`, or `download failed with status ...` | GitHub is unreachable, rate-limited, or refused the download. Retry later, or use [Manual Update](update.md#manual-update) |
| `refusing update: latest release tag ... is not a stable vMAJOR.MINOR.PATCH version` | The latest tag is a prerelease or not canonical. Nothing is downloaded. Use [Manual Update](update.md#manual-update) with a stable tag |
| `cannot compare current version ...` | The version of the binary you invoked is not a valid version. Use [Manual Update](update.md#manual-update) |
| `no binary found for platform linux/...` | The release has no asset for this platform. See [ARMv7 self-update](#armv7-self-update) |
| `failed to create temp file`, `failed to chmod binary`, or `failed to backup current binary` | A permission problem in `/usr/local/bin`. Run as root with `sudo`, check the directory permissions, then retry |
| `failed to write binary` | A full disk, or a download that was interrupted or larger than the size limit. Check disk space, then retry. If it repeats, use [Manual Update](update.md#manual-update) |
| `checksums.txt not found`, `failed to download checksums`, `no checksum found for ...`, or `checksum verification failed` | The binary cannot be verified, so the update is refused. Retry later. If the checksum fails, do not install that binary. Check the release, or use [Manual Update](update.md#manual-update) |
| `downloaded file is not a valid executable` | The new file does not run. Do not install it. Use [Manual Update](update.md#manual-update) |
| `failed to install new binary`, `CRITICAL: Failed to restore backup`, or `Warning: Failed to restart service` | The binary was replaced or partly moved. See the corrective action below |

Failures in the middle of replacement:

- `failed to install new binary`: the old binary is moved back from `.bak`. Check `-version`, then retry.
- `CRITICAL: Failed to restore backup`: the old binary could not be moved back, so the executable may be missing. Check with `ls -l /usr/local/bin/pve-exporter*`. If `/usr/local/bin/pve-exporter` is missing and `/usr/local/bin/pve-exporter.bak` exists, run `sudo mv /usr/local/bin/pve-exporter.bak /usr/local/bin/pve-exporter`, then restart the service.
- `Warning: Failed to restart service`: the binary was replaced, and `-selfupdate` still exits with status 0. Run `sudo systemctl restart pve-exporter`, then [Verify the Running Version](update.md#verify-the-running-version).

Corrective action: for most messages, fix the cause and use [Manual Update](update.md#manual-update). Keep the [backup](update.md#before-updating) you made first. After a successful update, check the version with [Verify the Running Version](update.md#verify-the-running-version).

## Stale running version

Diagnostic, for a manual installation. For a package install, use `/usr/bin/pve-exporter` in the first command:

```bash
/usr/local/bin/pve-exporter -version
curl -fsS http://localhost:9221/metrics | grep '^pve_exporter_build_info'
sudo systemctl show -p ExecStart -p MainPID pve-exporter
sudo ss -ltnp 'sport = :9221'
```

Expected result: the `-version` output and the `version` label of `pve_exporter_build_info` match the release you installed. `ExecStart` names `/usr/local/bin/pve-exporter` for a manual install, or `/usr/bin/pve-exporter` for the Debian package, and the `MainPID` is the process that listens on port 9221.

`-version` reads the binary on disk. `pve_exporter_build_info` describes the running process. They differ after an update that was not followed by a restart.

Interpret the result:

- **The versions differ and `ExecStart` names another path.** The unit starts a different binary. For a package install, a full override in `/etc/systemd/system/pve-exporter.service` shadows the packaged unit; remove that file and run `sudo systemctl daemon-reload`. Otherwise, correct the path in the unit with `sudo systemctl edit --full pve-exporter`, then run `sudo systemctl daemon-reload` and restart.
- **The `ss` output names a process other than the `MainPID`.** Another process holds port 9221, and the scrape reaches that process. Stop that process, or change `listen_address`, then restart the service.
- **`-version` and `pve_exporter_build_info` both show the old release.** The binary was not replaced: either the update did not run, or it failed before replacement. Read the messages in [Failed self-update](#failed-self-update), then install the release again. Use [Manual Update](update.md#manual-update) if self-update keeps failing.
- **The versions still differ after a restart, and `ExecStart` and the listener are correct.** Confirm that the restart succeeded: `sudo systemctl is-active pve-exporter` should print `active`, and the last `starting pve-exporter` line in `sudo journalctl -u pve-exporter -n 50 --no-pager` carries the version it started with. If the unit is not `active`, or the line is missing or shows the old version, read the journal for the error.

Corrective action: run `sudo systemctl restart pve-exporter`, then repeat the diagnostic. Use [roll back](update.md#roll-back) only when the new version is installed and running, and it does not work. `pve_exporter_build_info` needs v1.13.0 or later. For an older release, see the note in [Verify the Running Version](update.md#verify-the-running-version).

## Duplicate cluster totals

Cause: more than one full exporter returns the same cluster data, so each cluster series is counted twice.

Diagnostic, in Prometheus:

```promql
count by (node) (pve_node_up) > 1
```

Expected result: no rows within one cluster. A row means that the same node name appears on more than one exporter. The query also matches same-named nodes in different clusters, so check the result against your layout.

Corrective action: keep one full exporter for each cluster, and remove the API data from the others. See [One Full Exporter and Local-Only Exporters](prometheus.md#one-full-exporter-and-local-only-exporters).

## Zeros that are not measurements

Some API zeros mean "not known" or "not visible", not a measured value:

- A failed guest list sets `pve_node_vm_count` or `pve_node_lxc_count` to 0. The journal shows `failed to fetch resources`.
- Without `Sys.Audit` on `/nodes/{node}`, `pve_node_uptime_seconds`, `pve_node_cpu_load`, `pve_node_cpus_total` and `pve_node_memory_*` read 0. The node status request then fails with 403, and the journal shows `failed to fetch node status`.
- An offline node reports `pve_node_up` 0, and its uptime, CPU and used memory read 0. See [Metrics](../reference/metrics.md).
- A failed `/cluster/ha/resources` request sets `pve_ha_resources_total` and `pve_ha_resources_active` to 0. Nothing is logged.

Diagnostic:

```bash
curl -fsS http://localhost:9221/metrics | grep -E '^(pve_node_vm_count|pve_node_lxc_count|pve_ha_resources_total|pve_node_uptime_seconds)'
sudo journalctl -u pve-exporter -n 200 --no-pager | grep -E 'failed to fetch'
```

Expected result: a 0 with a matching `failed to fetch` line is a failed request. A 0 with no such line has one of three causes:

- A true value.
- Guests that the token cannot see. Proxmox leaves them out of a filtered list, so the count is `0` with no error.
- The HA request failed. It logs nothing, so the `pve_ha_resources_*` zeros are silent.

To tell them apart, check the token's permissions with `pveum user token permissions` as in [API 403](#api-403), and compare them with the [ACL scope](install.md#acl-scope) table.

The NVMe `pve_disk_percentage_used` of 0 is a value the drive reported. If the health log cannot be read, the series is absent instead. See [Missing or Unavailable Inputs](hardware.md#missing-or-unavailable-inputs). The full rules are in [Metrics](../reference/metrics.md).

## ARMv7 self-update

Symptom: `-selfupdate` fails with `no binary found for platform linux/arm` on an ARMv7 host (`uname -m` prints `armv7l`) when a newer release exists.

Cause: self-update requests an asset name that the release does not publish.

Fix: update manually. [Self-Update](update.md#self-update) explains that ARMv7 requires manual updates, and [Manual Update](update.md#manual-update) selects the correct asset.
