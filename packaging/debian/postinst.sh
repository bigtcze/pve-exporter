#!/bin/sh
# dpkg postinst for pve-exporter. Creates the account and the configuration
# when they are missing, and restarts a running service after an upgrade.
# Existing configuration content, owner and mode are never changed, and the
# service is never enabled or started here.
set -e

case "$1" in
  configure) ;;
  *) exit 0 ;;
esac

systemd_running() {
  [ -d /run/systemd/system ]
}

# The group comes first: an account may exist without it (useradd -N), and the
# configuration below needs it. An existing account is never modified; the unit
# sets Group= explicitly, so its primary group does not matter to the service.
if ! getent group pve-exporter >/dev/null; then
  addgroup --system pve-exporter
fi
if ! getent passwd pve-exporter >/dev/null; then
  adduser --system --ingroup pve-exporter --home /nonexistent --no-create-home \
    --shell /usr/sbin/nologin pve-exporter
fi

if [ ! -e /etc/pve-exporter ] && [ ! -L /etc/pve-exporter ]; then
  install -d -o root -g pve-exporter -m 0750 /etc/pve-exporter
fi

config=/etc/pve-exporter/config.yml
if [ ! -e "$config" ] && [ ! -L "$config" ]; then
  install -o root -g pve-exporter -m 0640 /usr/share/pve-exporter/config.example.yml "$config"
fi

active=0
if systemd_running; then
  systemctl daemon-reload || echo "pve-exporter: warning: systemctl daemon-reload failed" >&2
  # try-restart restarts only a running unit and honours policy-rc.d.
  if ! deb-systemd-invoke try-restart pve-exporter.service; then
    echo "pve-exporter: warning: could not restart the service; check: systemctl status pve-exporter" >&2
  fi
  if systemctl is-active --quiet pve-exporter.service; then
    active=1
  fi
fi

if [ "$active" = 0 ]; then
  cat >&2 <<EOF
pve-exporter: the service is not running. To start it:
  1. Review $config (Proxmox host and token or password).
  2. Enable and start it: systemctl enable --now pve-exporter
  3. Check it: systemctl status pve-exporter
EOF
fi

exit 0
