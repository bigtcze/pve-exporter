#!/bin/sh
# Guest side of scripts/check-deb.sh. Runs inside the disposable Debian container
# with systemd as PID 1; the host feeds this file on stdin:
#   sh -s -- OLD_TAG OLD_DEB NEW_TAG NEW_DEB
set -eu

old_tag=$1
old_deb=$2
new_tag=$3
new_deb=$4

unit=/etc/systemd/system/pve-exporter.service
manual_bin=/usr/local/bin/pve-exporter
cfg_dir=/etc/pve-exporter
cfg=$cfg_dir/config.yml
metrics=http://127.0.0.1:9221/metrics
aside=/root/manual-aside

fail() { echo "check-deb: FAIL: $*" >&2; exit 1; }
pass() { echo "check-deb: ok: $*"; }
sha() { sha256sum "$1" | cut -d' ' -f1; }
own() { stat -c '%U:%G %a' "$1"; }
pkg_installed() { [ "$(dpkg-query -W -f='${Status}' pve-exporter 2>/dev/null)" = "install ok installed" ]; }

# Waits until /metrics reports the given build version in pve_exporter_build_info.
wait_metrics() {
  i=0
  until curl -fsS "$metrics" 2>/dev/null | grep -qF "version=\"$1\""; do
    i=$((i + 1))
    if [ "$i" -gt 60 ]; then
      echo "check-deb: diagnostics for expected version $1:" >&2
      systemctl status pve-exporter --no-pager >&2 || true
      journalctl -u pve-exporter -n 40 --no-pager >&2 || true
      curl -sS "$metrics" 2>&1 | grep build_info >&2 || true
      /usr/bin/pve-exporter -version >&2 || true
      fail "metrics do not report version $1"
    fi
    sleep 1
  done
  pass "running service reports version $1"
}

# Installs a deb with apt, or fails with apt's output.
apt_install() {
  if ! apt-get install -y "$@" > /tmp/apt.log 2>&1; then
    cat /tmp/apt.log >&2
    fail "apt-get install $* failed"
  fi
}

# Puts a manual unit and binary in place, as a pre-package installation has.
place_manual() {
  printf 'manual unit\n' > "$unit"
  printf 'manual binary\n' > "$manual_bin"
  chmod 0755 "$manual_bin"
}

# Expects the install of $1 to be refused by preinst, with both manual files unchanged.
refused_install() {
  u=$(sha "$unit")
  b=$(sha "$manual_bin")
  if apt-get install -y "$1" > /tmp/apt.log 2>&1; then
    fail "install of $1 succeeded with manual unit and binary in place"
  fi
  grep -q 'refusing to install' /tmp/apt.log || { cat /tmp/apt.log >&2; fail "refusal message missing from apt output"; }
  [ "$(sha "$unit")" = "$u" ] || fail "manual unit changed by the refused install"
  [ "$(sha "$manual_bin")" = "$b" ] || fail "manual binary changed by the refused install"
  if pkg_installed; then fail "package is installed despite the refusal"; fi
  pass "install refused with manual unit and binary; both files unchanged"
}

# Moves the manual unit and binary out of the way, as the operator would.
move_manual_aside() {
  mkdir -p "$aside"
  mv "$unit" "$manual_bin" "$aside/"
}

# Asserts the state after an upgrade or rollback: config untouched, enabled, running $1.
assert_running() {
  [ "$(sha "$cfg")" = "$2" ] || fail "config content changed on $1 install"
  [ "$(own "$cfg")" = "root:pve-exporter 640" ] || fail "config owner or mode changed: $(own "$cfg")"
  [ "$(systemctl is-enabled pve-exporter 2>/dev/null || true)" = enabled ] || fail "service is not enabled after $1 install"
  systemctl is-active --quiet pve-exporter || { journalctl -u pve-exporter -n 50 --no-pager >&2; fail "service is not active after $1 install"; }
  wait_metrics "$1"
}

# A. Refused install over manual files on a clean system.
place_manual
refused_install "$new_deb"
move_manual_aside

# B. Fresh install of the old release: account, configuration, no start.
apt_install "$old_deb"
getent passwd pve-exporter > /tmp/passwd.line || fail "service account pve-exporter was not created"
[ "$(cut -d: -f6 /tmp/passwd.line)" = /nonexistent ] || fail "service account home is not /nonexistent"
case "$(cut -d: -f7 /tmp/passwd.line)" in
  */nologin|*/false) ;;
  *) fail "service account has a login shell" ;;
esac
[ "$(own "$cfg_dir")" = "root:pve-exporter 750" ] || fail "$cfg_dir is $(own "$cfg_dir"), want root:pve-exporter 750"
[ "$(own "$cfg")" = "root:pve-exporter 640" ] || fail "$cfg is $(own "$cfg"), want root:pve-exporter 640"
cmp -s "$cfg" /usr/share/pve-exporter/config.example.yml || fail "created config differs from config.example.yml"
[ "$(systemctl is-enabled pve-exporter 2>/dev/null || true)" != enabled ] || fail "service enabled by a fresh install"
if systemctl is-active --quiet pve-exporter; then fail "service started by a fresh install"; fi
pass "fresh install: account, configuration created, service neither enabled nor active"

# C. Edit the configuration (keeps the inode and its owner), then enable and start.
sed -e 's/proxmox.example.com/127.0.0.1/' \
  -e 's/listen_address: ":9221"/listen_address: "127.0.0.1:9221"/' "$cfg" > /tmp/config.edit
cat /tmp/config.edit > "$cfg"
rm -f /tmp/config.edit
cfg_sha=$(sha "$cfg")
[ "$(own "$cfg")" = "root:pve-exporter 640" ] || fail "edit changed the config owner or mode"
systemctl enable --now pve-exporter.service || fail "systemctl enable --now pve-exporter failed"
wait_metrics "$old_tag"
pass "enabled and started with the edited configuration"

# D. Self-update must refuse a package-managed binary, before any change.
bin_sha=$(sha /usr/bin/pve-exporter)
pid=$(systemctl show -p MainPID --value pve-exporter)
if /usr/bin/pve-exporter -selfupdate > /tmp/selfupdate.log 2>&1; then
  cat /tmp/selfupdate.log >&2
  fail "-selfupdate succeeded on a package-managed binary"
fi
grep -q 'owned by a Debian package' /tmp/selfupdate.log || { cat /tmp/selfupdate.log >&2; fail "-selfupdate did not name the package"; }
grep -q 'docs/admin/update.md#debian-package' /tmp/selfupdate.log || { cat /tmp/selfupdate.log >&2; fail "-selfupdate did not link the package docs"; }
[ "$(sha /usr/bin/pve-exporter)" = "$bin_sha" ] || fail "-selfupdate changed the binary"
[ "$(systemctl show -p MainPID --value pve-exporter)" = "$pid" ] || fail "-selfupdate restarted the service"
pass "-selfupdate refused with package guidance; binary and service unchanged"

# E. Upgrade keeps the configuration, enablement and running state, and runs the new release.
apt_install "$new_deb"
assert_running "$new_tag" "$cfg_sha"
pass "upgrade to $new_tag: configuration identical, enabled, running the new version"

# F. Rollback to the older release with downgrades allowed.
apt_install --allow-downgrades "$old_deb"
assert_running "$old_tag" "$cfg_sha"
pass "rollback to $old_tag: configuration identical, enabled, running the old version"

# G. Upgrade while stopped and disabled stays stopped and disabled.
systemctl disable --now pve-exporter.service
apt_install "$new_deb"
[ "$(systemctl is-enabled pve-exporter 2>/dev/null || true)" != enabled ] || fail "upgrade enabled a disabled service"
if systemctl is-active --quiet pve-exporter; then fail "upgrade started a stopped service"; fi
[ "$(sha "$cfg")" = "$cfg_sha" ] || fail "config changed on upgrade while stopped"
pass "upgrade while stopped and disabled: still stopped and disabled"
systemctl enable --now pve-exporter.service
wait_metrics "$new_tag"

# H. Remove: unit and binary gone, service stopped, configuration kept.
apt-get remove -y pve-exporter > /tmp/apt.log 2>&1 || { cat /tmp/apt.log >&2; fail "apt-get remove failed"; }
[ ! -e "$unit" ] || fail "unit still present after remove"
[ ! -e /usr/bin/pve-exporter ] || fail "binary still present after remove"
if systemctl is-active --quiet pve-exporter; then fail "service still active after remove"; fi
[ "$(sha "$cfg")" = "$cfg_sha" ] || fail "config changed by remove"
pass "remove: unit and binary gone, service stopped, configuration kept"

# I. Reinstall with an existing configuration. A manual unit and binary block it;
#    once moved away, the install succeeds and keeps the configuration's bytes,
#    owner and mode, even when the operator has changed the owner and mode.
chown root:root "$cfg"
chmod 0600 "$cfg"
place_manual
refused_install "$new_deb"
move_manual_aside
apt_install "$new_deb"
[ "$(sha "$cfg")" = "$cfg_sha" ] || fail "reinstall changed the configuration content"
[ "$(own "$cfg")" = "root:root 600" ] || fail "reinstall changed the configuration owner or mode: $(own "$cfg")"
[ "$(systemctl is-enabled pve-exporter 2>/dev/null || true)" != enabled ] || fail "reinstall enabled the service"
pass "reinstall with kept configuration: configuration preserved, service not enabled"

# J. Purge: config.yml removed, operator file kept, directory kept, account kept.
printf 'operator CA\n' > "$cfg_dir/ca.pem"
systemctl disable --now pve-exporter.service 2>/dev/null || true
apt-get purge -y pve-exporter > /tmp/apt.log 2>&1 || { cat /tmp/apt.log >&2; fail "apt-get purge failed"; }
[ ! -e "$cfg" ] || fail "config.yml still present after purge"
[ -e "$cfg_dir/ca.pem" ] || fail "operator-added file removed by purge"
[ -d "$cfg_dir" ] || fail "configuration directory removed while it still holds files"
getent passwd pve-exporter >/dev/null || fail "service account removed by purge"
grep -q 'kept /etc/pve-exporter' /tmp/apt.log || { cat /tmp/apt.log >&2; fail "purge did not report the kept directory"; }
pass "purge: config.yml gone, operator file and account kept"

echo "check-deb: guest lifecycle passed"
