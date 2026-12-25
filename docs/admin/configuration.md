# Configuration

Pass `-config /etc/pve-exporter/config.yml` to load YAML, or omit `-config` to use environment variables and defaults. Environment variables initialize the defaults; fields supplied in YAML override them. See [`config.example.yml`](../../config.example.yml) for a password-authentication example.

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

Configure either a password or both token fields. A complete token pair takes precedence over a password. For password authentication, `proxmox.user` must include the realm, such as `monitoring@pve`; setting `proxmox.realm` does not append it. The `!` in a token ID is part of Proxmox token syntax.

For `PVE_INSECURE_SKIP_VERIFY`, `true`, `1`, and `yes` enable the option; any other nonempty value disables it. Restart the service after configuration changes; there is no runtime configuration reload.

## Endpoint Exposure, TLS and File Permissions

- The metrics endpoint (`/metrics`, `/health`, and the root page) is plain HTTP with no authentication. Bind `LISTEN_ADDRESS` to a trusted interface, restrict the port with a firewall to your Prometheus host, or place it behind a reverse proxy that terminates TLS and authenticates clients.
- The exporter connects to the Proxmox API over HTTPS but does not verify its certificate by default (`proxmox.insecure_skip_verify: true`). Set `insecure_skip_verify: false` and trust your Proxmox CA when you can.
- Keep the configuration file readable only by the service group. The installation steps in [install.md](install.md) create it with mode `0640`.
