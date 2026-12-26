#!/bin/sh
# dpkg prerm for pve-exporter. Stops and disables the service on removal only;
# an upgrade keeps the enabled and running state.
set -e

case "$1" in
  remove)
    if [ -d /run/systemd/system ]; then
      systemctl stop pve-exporter.service || echo "pve-exporter: warning: could not stop the service" >&2
      systemctl disable pve-exporter.service || echo "pve-exporter: warning: could not disable the service" >&2
    fi
    ;;
esac

exit 0
