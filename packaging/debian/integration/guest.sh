#!/bin/sh
# Guest side of scripts/check-deb.sh. Runs inside the disposable container with
# systemd as PID 1. check-deb.sh copies this file next to the packages in the
# read-only directory mounted at /pkgs and runs it there:
#   docker exec NAME sh /pkgs/guest.sh OLD_TAG OLD_DEB NEW_TAG NEW_DEB
set -eu

old_tag=$1
old_deb=$2
new_tag=$3
new_deb=$4

unit=/etc/systemd/system/pve-exporter.service
packaged_unit=/usr/lib/systemd/system/pve-exporter.service
enable_link=/etc/systemd/system/multi-user.target.wants/pve-exporter.service
dropin_dir=/etc/systemd/system/pve-exporter.service.d
manual_bin=/usr/local/bin/pve-exporter
cfg_dir=/etc/pve-exporter
cfg=$cfg_dir/config.yml
metrics=http://127.0.0.1:9221/metrics
aside=/root/manual-aside

fail() { echo "check-deb: FAIL: $*" >&2; exit 1; }
pass() { echo "check-deb: ok: $*"; }
sha() { sha256sum "$1" | cut -d' ' -f1; }
own() { stat -c '%U:%G %a' "$1"; }
enabled() { [ "$(systemctl is-enabled pve-exporter 2>/dev/null || true)" = enabled ]; }
active() { systemctl is-active --quiet pve-exporter; }
pkg_installed() { [ "$(dpkg-query -W -f='${Status}' pve-exporter 2>/dev/null)" = "install ok installed" ]; }

# Waits until pve_exporter_build_info (the metric line, not any other output)
# reports the given version.
wait_metrics() {
  i=0
  until curl -fsS "$metrics" 2>/dev/null | grep '^pve_exporter_build_info{' | grep -qF "version=\"$1\""; do
    i=$((i + 1))
    if [ "$i" -gt 60 ]; then
      echo "check-deb: diagnostics for expected version $1:" >&2
      systemctl status pve-exporter --no-pager >&2 || true
      journalctl -u pve-exporter -n 40 --no-pager >&2 || true
      curl -sS "$metrics" 2>&1 | grep build_info >&2 || true
      /usr/bin/pve-exporter -version >&2 || true
      fail "metrics do not report version $1 on pve_exporter_build_info"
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
  pass "install refused over manual unit and binary; both files unchanged"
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
  enabled || fail "service is not enabled after $1 install"
  active || { journalctl -u pve-exporter -n 50 --no-pager >&2; fail "service is not active after $1 install"; }
  wait_metrics "$1"
}

# A. Migration from a manual installation, set up as docs/admin/install.md describes.
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin pve-exporter
manual_uid=$(id -u pve-exporter)
install -d -o root -g pve-exporter -m 0750 "$cfg_dir"
install -o root -g pve-exporter -m 0600 /dev/null "$cfg"
cat > "$cfg" <<'EOF'
proxmox:
  host: "pve.lan.example"
  port: 8006
  token_id: "monitoring@pve!manual"
  token_secret: "manual-secret"
  insecure_skip_verify: false
  timeout: 45s
server:
  listen_address: ":9300"
  metrics_path: "/metrics"
EOF
manual_cfg=$(sha "$cfg")
place_manual

# The refused install must leave the manual unit, binary, configuration and account unchanged.
refused_install "$old_deb"
[ "$(id -u pve-exporter)" = "$manual_uid" ] || fail "service account changed by the refused install"
[ "$(sha "$cfg")" = "$manual_cfg" ] || fail "manual config changed by the refused install"
[ "$(own "$cfg")" = "root:pve-exporter 600" ] || fail "manual config owner or mode changed by the refused install"
move_manual_aside

apt_install "$old_deb"
[ "$(id -u pve-exporter)" = "$manual_uid" ] || fail "migration changed the service account UID"
[ "$(sha "$cfg")" = "$manual_cfg" ] || fail "migration changed the config content"
[ "$(own "$cfg")" = "root:pve-exporter 600" ] || fail "migration changed the config owner or mode"
if enabled; then fail "migration enabled the service"; fi
if active; then fail "migration started the service"; fi
pass "migration from manual install: account UID and config kept; service neither enabled nor active"

# Purge with no operator files: the migrated config and the directory it leaves empty go.
apt-get purge -y pve-exporter > /tmp/apt.log 2>&1 || { cat /tmp/apt.log >&2; fail "purge after migration failed"; }
[ ! -e "$cfg" ] || fail "config.yml still present after purge"
[ ! -e "$cfg_dir" ] || fail "$cfg_dir still present after purge with no operator files"
if grep -q 'kept /etc/pve-exporter' /tmp/apt.log; then cat /tmp/apt.log >&2; fail "purge reported a kept directory with no operator files"; fi
pass "purge after migration: config.yml and $cfg_dir removed"

# Delete the account so that the next install is a true fresh install.
userdel pve-exporter
if getent group pve-exporter >/dev/null; then groupdel pve-exporter; fi
if getent passwd pve-exporter >/dev/null; then fail "service account still exists after userdel"; fi
pass "service account deleted"

# A2. An account without its group (useradd -N, as some manual installs do) must
#     install: postinst creates the group and leaves the existing account alone.
useradd --system -N --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin pve-exporter
legacy_uid=$(id -u pve-exporter)
if getent group pve-exporter >/dev/null; then fail "fixture error: group pve-exporter exists before the install"; fi
apt_install "$old_deb"
[ "$(id -u pve-exporter)" = "$legacy_uid" ] || fail "install changed the UID of the existing account"
getent group pve-exporter >/dev/null || fail "install did not create group pve-exporter"
[ "$(dpkg-query -W -f='${Status}' pve-exporter)" = "install ok installed" ] || fail "package not 'install ok installed' with an account lacking its group"
[ "$(own "$cfg_dir")" = "root:pve-exporter 750" ] || fail "$cfg_dir is $(own "$cfg_dir"), want root:pve-exporter 750"
[ "$(own "$cfg")" = "root:pve-exporter 640" ] || fail "$cfg is $(own "$cfg"), want root:pve-exporter 640"
if enabled; then fail "service enabled by an install over an account lacking its group"; fi
if active; then fail "service started by an install over an account lacking its group"; fi
pass "install over an account lacking its group: group created, UID unchanged, service neither enabled nor active"
apt-get purge -y pve-exporter > /tmp/apt.log 2>&1 || { cat /tmp/apt.log >&2; fail "purge after the account-without-group install failed"; }
userdel pve-exporter
if getent group pve-exporter >/dev/null; then groupdel pve-exporter; fi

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
if enabled; then fail "service enabled by a fresh install"; fi
if active; then fail "service started by a fresh install"; fi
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
if enabled; then fail "upgrade enabled a disabled service"; fi
if active; then fail "upgrade started a stopped service"; fi
[ "$(sha "$cfg")" = "$cfg_sha" ] || fail "config changed on upgrade while stopped"
pass "upgrade while stopped and disabled: still stopped and disabled"
systemctl enable --now pve-exporter.service
wait_metrics "$new_tag"

# G2. A restart that fails on upgrade must not leave the package half-configured.
# The drop-in makes every start fail at ExecStartPre without auto-restart, so
# postinst's try-restart fails deterministically.
mkdir -p "$dropin_dir"
printf '[Service]\nRestart=no\nExecStartPre=/bin/false\n' > "$dropin_dir/zz-fail.conf"
systemctl daemon-reload
apt_install --allow-downgrades "$old_deb"
grep -q 'could not restart the service' /tmp/apt.log || { cat /tmp/apt.log >&2; fail "postinst did not report the failed restart"; }
[ "$(dpkg-query -W -f='${Status}' pve-exporter)" = "install ok installed" ] || fail "package not 'install ok installed' after a failed restart"
[ "$(dpkg-query -W -f='${Version}' pve-exporter)" = "${old_tag#v}" ] || fail "installed version is not ${old_tag#v} after the failed restart"
[ -z "$(dpkg --audit)" ] || fail "dpkg --audit reports problems after a failed restart: $(dpkg --audit)"
rm -f "$dropin_dir/zz-fail.conf"
rmdir "$dropin_dir"
systemctl daemon-reload
systemctl reset-failed pve-exporter.service 2>/dev/null || true
systemctl restart pve-exporter.service || fail "restart after removing the drop-in failed"
wait_metrics "$old_tag"
pass "failed restart on upgrade: package left 'install ok installed', warning printed"

# H. Remove: unit, binary and enablement gone, service stopped, configuration kept.
apt-get remove -y pve-exporter > /tmp/apt.log 2>&1 || { cat /tmp/apt.log >&2; fail "apt-get remove failed"; }
[ ! -e "$packaged_unit" ] || fail "packaged unit still present after remove"
[ ! -e /usr/bin/pve-exporter ] || fail "binary still present after remove"
if [ -e "$enable_link" ] || [ -L "$enable_link" ]; then fail "enablement symlink still present after remove"; fi
if active; then fail "service still active after remove"; fi
[ "$(sha "$cfg")" = "$cfg_sha" ] || fail "config changed by remove"
pass "remove: packaged unit, binary and enablement gone, service stopped, configuration kept"

# I. Reinstall with the configuration kept: configuration untouched, service stays disabled.
apt_install "$new_deb"
[ "$(sha "$cfg")" = "$cfg_sha" ] || fail "reinstall changed the configuration content"
[ "$(own "$cfg")" = "root:pve-exporter 640" ] || fail "reinstall changed the configuration owner or mode: $(own "$cfg")"
if enabled; then fail "reinstall enabled the service"; fi
pass "reinstall with kept configuration: configuration preserved, service not enabled"

# J. Purge with an operator-added file: config.yml goes; the file, directory and account stay.
printf 'operator CA\n' > "$cfg_dir/ca.pem"
systemctl disable --now pve-exporter.service 2>/dev/null || true
apt-get purge -y pve-exporter > /tmp/apt.log 2>&1 || { cat /tmp/apt.log >&2; fail "apt-get purge failed"; }
[ ! -e "$cfg" ] || fail "config.yml still present after purge"
[ -e "$cfg_dir/ca.pem" ] || fail "operator-added file removed by purge"
[ -d "$cfg_dir" ] || fail "configuration directory removed while it still holds files"
getent passwd pve-exporter >/dev/null || fail "service account removed by purge"
if ! grep -q 'kept /etc/pve-exporter' /tmp/apt.log; then cat /tmp/apt.log >&2; fail "purge did not report the kept directory"; fi
pass "purge with operator file: config.yml gone, operator file and account kept"

echo "check-deb: guest lifecycle passed"
