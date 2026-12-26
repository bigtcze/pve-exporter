#!/bin/sh
# dpkg preinst for pve-exporter. A fresh install must not overwrite a manual
# installation: dpkg would replace unowned files silently, and a unit in /etc
# would shadow the packaged one. Upgrades are not checked.
set -e

case "$1" in
  install)
    conflicts=""
    for path in \
      /etc/systemd/system/pve-exporter.service \
      /usr/local/lib/systemd/system/pve-exporter.service \
      /usr/lib/systemd/system/pve-exporter.service \
      /lib/systemd/system/pve-exporter.service \
      /usr/local/bin/pve-exporter \
      /usr/bin/pve-exporter
    do
      if [ -e "$path" ] || [ -L "$path" ]; then
        conflicts="$conflicts  $path
"
      fi
    done
    if [ -n "$conflicts" ]; then
      echo "pve-exporter: refusing to install; these paths exist and are not owned by a package:" >&2
      printf '%s' "$conflicts" >&2
      echo "Move them aside or remove them, then run the install again. Migration steps: https://github.com/bigtcze/pve-exporter/blob/main/docs/admin/install.md#migrate-a-manual-installation" >&2
      exit 1
    fi
    ;;
esac

exit 0
