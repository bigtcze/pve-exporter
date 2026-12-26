# Configuration

The exporter reads its settings from a YAML file, from environment variables, or from both. The installation in [install.md](install.md) uses the YAML file. The annotated [`config.example.yml`](../../config.example.yml) shows the token configuration.

## Command Line

- `-config PATH` reads the YAML file at `PATH`. Without `-config`, no file is read: the exporter uses environment variables and built-in defaults only.
- `-version` prints the version, commit and build date of the binary on disk, then exits.
- `-selfupdate` replaces the binary with the latest stable release. It refuses to run for a Debian package install; see [update.md](update.md) and [Debian Package](update.md#debian-package).

## Precedence and Options

Settings are applied in this order: built-in defaults, then environment variables, then YAML fields present in the file. The YAML file therefore wins over the environment.

| YAML Option | Environment Variable | Default | Meaning |
|-------------|----------------------|---------|---------|
| `proxmox.host` | `PVE_HOST` | `localhost` | API hostname or IP address, without scheme or port |
| `proxmox.port` | None | `8006` | HTTPS API port; no `PVE_PORT` variable is supported |
| `proxmox.user` | `PVE_USER` | `root@pam` | Full `user@realm` name for password authentication |
| `proxmox.password` | `PVE_PASSWORD` | Empty | Password for that user |
| `proxmox.token_id` | `PVE_TOKEN_ID` | Empty | Full `user@realm!tokenname` token ID |
| `proxmox.token_secret` | `PVE_TOKEN_SECRET` | Empty | API token secret |
| `proxmox.realm` | `PVE_REALM` | `pam` | Stored setting; not used to change authentication |
| `proxmox.insecure_skip_verify` | `PVE_INSECURE_SKIP_VERIFY` | `true` | Skip verification of the API's TLS certificate |
| `proxmox.timeout` | None | `30s` | API request timeout; durations below `1s` reset to `30s` |
| `server.listen_address` | `LISTEN_ADDRESS` | `:9221` | Plain HTTP listen address |
| `server.metrics_path` | `METRICS_PATH` | `/metrics` | Metrics endpoint path, beginning with `/` |

Configure either a password or both token fields. The exporter uses the token only when both `token_id` and `token_secret` are set. If both are set, the token is used even when a password is also set. For password authentication, `proxmox.user` must include the realm, such as `monitoring@pve`; setting `proxmox.realm` does not append it. The `!` in a token ID is part of Proxmox token syntax.

For `PVE_INSECURE_SKIP_VERIFY`, `true`, `1`, and `yes` enable the option. Any other value, including `TRUE` or `no`, disables it.

### Edge Cases

- **YAML overrides the environment.** A field present in the YAML file is not changed by an environment variable. For example, `insecure_skip_verify: true` in the file stays `true` even with `PVE_INSECURE_SKIP_VERIFY=false`.
- **Empty environment variables count as unset.** `PVE_PASSWORD=` leaves the default in place.
- **An explicit empty YAML value overrides the environment.** `password: ""` clears a password set in `PVE_PASSWORD`, and validation then fails if no other credential is set. `host: ""` fails with `proxmox host is required`.
- **A null YAML value keeps the current value.** A bare `password:` leaves a `PVE_PASSWORD` value in place. A bare `insecure_skip_verify:` keeps the environment or default value. `timeout:` with no value keeps `30s`.
- **A token from the environment wins over a password in YAML.** With `password` in the file and `PVE_TOKEN_ID` plus `PVE_TOKEN_SECRET` set, the token is used.
- **An incomplete token pair falls back to the password.** With `token_id` set and no secret, validation passes and the exporter authenticates with the password. With no password either, startup fails.
- **Unknown YAML keys are ignored.** A misspelled key does not stop the exporter, so a setting may silently do nothing. Check the spelling against the table.
- **`timeout` needs a unit.** `timeout: 30s` is valid. `timeout: 45` fails with `failed to parse config file`. `timeout: 500ms` is accepted and reset to `30s`.
- **`metrics_path` must be a usable path.** `metrics` (no leading `/`) stops the exporter with `must start with '/'`. An empty value, `/`, and `/health` stop it at startup with a panic, because the HTTP mux cannot register them: `/` and `/health` clash with the built-in root and health endpoints. Use a path such as `/metrics` or `/prom`.

## Systemd: Environment and Restarts

Environment variables exported in your login shell do not reach the service. To set variables for the service, add them in a drop-in, then reload and restart:

```bash
sudo systemctl edit pve-exporter
```

Enter:

```ini
[Service]
Environment=LISTEN_ADDRESS=127.0.0.1:9221
```

A YAML field set in `/etc/pve-exporter/config.yml` still wins over an environment variable, as described above. The installed `config.yml` sets `server.listen_address` and `server.metrics_path`, so the `LISTEN_ADDRESS` drop-in above has no effect until you remove that field from the file. To change the listen address, edit `listen_address` in `config.yml` with `sudoedit` and restart, and skip the drop-in.

- After a YAML change, run `sudo systemctl restart pve-exporter`. The exporter does not reload its configuration.
- After a unit or drop-in change, run `sudo systemctl daemon-reload`, then restart.
- A configuration error makes the service exit at startup. Check the reason with `sudo journalctl -u pve-exporter -n 50 --no-pager`.

## Endpoint Exposure, TLS and File Permissions

- The metrics endpoint (`/metrics`, `/health`, and the root page) is plain HTTP with no authentication. `/health` and the root page also need no credentials, and the root page shows the version, commit and build date. Anyone who can reach the port can read the metrics, which include host, node, guest and disk names.
- `server.listen_address` defaults to `:9221`, which listens on all interfaces. Bind to one address instead. For a Prometheus server on the same host, use a loopback address:

  ```yaml
  server:
    listen_address: "127.0.0.1:9221"
  ```

  To accept connections on one interface only, use that interface's address, for example `listen_address: "192.0.2.10:9221"`.
- Restrict the port to the Prometheus host with a firewall. A ufw rule restricts nothing unless ufw is active and denies incoming traffic by default, so check `sudo ufw status verbose` first; the rule itself is `sudo ufw allow from 192.0.2.20 to any port 9221 proto tcp`, with your own address. Or put the exporter behind a reverse proxy that terminates TLS and authenticates clients.
- The exporter connects to the Proxmox API over HTTPS but does not verify its certificate by default (`proxmox.insecure_skip_verify: true`). Set `insecure_skip_verify: false` and trust your Proxmox CA as described below.
- The configuration contains the token secret or password. Keep it readable only by `root` and the service group. The installation in [install.md](install.md) creates it with mode `0640`. The exporter warns about a world-readable file but does not change its mode.

## Verified Proxmox CA Setup

Use this procedure to verify the API certificate. It applies when pveproxy uses the default certificate, which is signed by the cluster CA. The Proxmox CA is public, but the private key is not: copy only `/etc/pve/pve-root-ca.pem`, never `/etc/pve/priv/`.

1. **Copy the CA certificate** from a Proxmox node over a trusted channel. The service user cannot read `/etc/pve`, so copy the file even when the exporter runs on the node itself. Install it as `root:pve-exporter` with mode `0640`:

   ```bash
   ca_tmp=$(mktemp)
   scp root@proxmox.example.com:/etc/pve/pve-root-ca.pem "$ca_tmp"
   sudo install -o root -g pve-exporter -m 0640 "$ca_tmp" /etc/pve-exporter/pve-root-ca.pem
   rm -f "$ca_tmp"
   ```

   On the node itself, install directly from the source: `sudo install -o root -g pve-exporter -m 0640 /etc/pve/pve-root-ca.pem /etc/pve-exporter/pve-root-ca.pem`.

2. **Check the host name.** `proxmox.host` must match a name or IP address in the certificate's Subject Alternative Names. Read the names that the node serves:

   ```bash
   echo | openssl s_client -connect proxmox.example.com:8006 -servername proxmox.example.com 2>/dev/null | openssl x509 -noout -ext subjectAltName
   ```

   Use the same host name in `proxmox.host`. If the list does not contain it, use a name from the list, or install a certificate that includes the name.

3. **Test before switching.** Run curl as the service user, using the CA file. Without credentials, the API normally returns HTTP 401. Any HTTP status means that the TLS handshake and verification succeeded:

   ```bash
   sudo -u pve-exporter curl -sS -o /dev/null -w '%{http_code}\n' --cacert /etc/pve-exporter/pve-root-ca.pem https://proxmox.example.com:8006/api2/json/version
   ```

   A certificate error (curl exits with code 60, "SSL certificate problem") means verification failed. Fix steps 1 and 2 before continuing.

4. **Point the service at the CA and enable verification.** Create a drop-in that sets `SSL_CERT_FILE`:

   ```bash
   sudo install -d -o root -g root -m 0755 /etc/systemd/system/pve-exporter.service.d
   sudo tee /etc/systemd/system/pve-exporter.service.d/proxmox-ca.conf > /dev/null <<'EOF'
   [Service]
   Environment=SSL_CERT_FILE=/etc/pve-exporter/pve-root-ca.pem
   EOF
   ```

   Then set `insecure_skip_verify: false` in `/etc/pve-exporter/config.yml` with `sudoedit`, and reload and restart:

   ```bash
   sudo systemctl daemon-reload
   sudo systemctl restart pve-exporter
   ```

   `SSL_CERT_FILE` replaces the CA bundle file that Go reads for this service only. Go still reads the default certificate directories, so the service keeps trusting the system CAs. The variable does not restrict the service to the Proxmox CA.

5. **Confirm.** Check that the API is reachable, then print the current run's journal:

   ```bash
   curl -fsS http://localhost:9221/metrics | grep '^pve_exporter_up'
   sudo journalctl _SYSTEMD_INVOCATION_ID="$(systemctl show -p InvocationID --value pve-exporter)" --no-pager
   ```

   Expect `pve_exporter_up 1`. The journal output starts with the `starting pve-exporter` line for this start and must not contain `TLS certificate verification is disabled`, which is logged at startup only when verification is disabled. The `InvocationID` filter limits the output to the current start, so a warning from before the restart does not appear.

If the Proxmox node uses a custom or ACME certificate from a public CA, you do not need the CA file or `SSL_CERT_FILE`. Set `insecure_skip_verify: false` and restart.

To trust the Proxmox CA for the whole host instead, copy the file to `/usr/local/share/ca-certificates/pve-root-ca.crt` (the `.crt` extension is required) and run `sudo update-ca-certificates` on Debian-based systems. This also affects every other program on the host, so the drop-in above is the narrower option.
