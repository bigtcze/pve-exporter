#!/bin/sh
# dpkg postrm for pve-exporter. Only purge deletes configuration. The service
# account, systemd drop-ins, /var/backups/pve-exporter and /var/lib/pve-exporter
# are never deleted: the account keeps its group ID out of reuse, and the others
# hold operator or SMART data.
set -e

if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || echo "pve-exporter: warning: systemctl daemon-reload failed" >&2
fi

if [ "$1" = purge ]; then
  rm -f /etc/pve-exporter/config.yml
  if [ -d /etc/pve-exporter ]; then
    if ! rmdir /etc/pve-exporter 2>/dev/null; then
      echo "pve-exporter: kept /etc/pve-exporter, which still contains:" >&2
      ls -A /etc/pve-exporter >&2
    fi
  fi
fi

exit 0
