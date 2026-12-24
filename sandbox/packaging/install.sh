#!/bin/sh
# Installs or removes the sandbox on a systemd machine. Not for real use yet:
# so far only the test VMs (vm/system) run it.
#   install.sh install FILE USER  FILE is thrianta-sandbox; USER may create sandboxes
#   install.sh remove             keeps the log in /var/lib/thrianta, and the
#                                 group thrianta and the user thrianta-proxy
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "run this as root" >&2; exit 1; }
units=/etc/systemd/system
profile=/etc/apparmor.d/thrianta-sandbox

case ${1:-} in
install)
  [ $# = 3 ] || { sed -n 4,6p "$0" >&2; exit 2; }
  id -u "$3" >/dev/null
  getent group thrianta >/dev/null || groupadd --system thrianta
  usermod --append --groups thrianta "$3"
  # PRX-01: the proxies run as this user, who owns nothing.
  getent passwd thrianta-proxy >/dev/null ||
    useradd --system --user-group --no-create-home --home-dir / --shell /usr/sbin/nologin thrianta-proxy
  # PKG-02: root's, no setuid, no file capabilities. The new file replaces the
  # old one in one step, so running sandboxes keep theirs.
  install -o root -g root -m 0755 "$2" /usr/bin/.thrianta-sandbox.new
  mv -f /usr/bin/.thrianta-sandbox.new /usr/bin/thrianta-sandbox
  for unit in thriantad.service thrianta-proxy.socket thrianta-proxy@.service; do
    install -m 0644 "systemd/$unit" "$units/$unit"
    ! command -v restorecon >/dev/null || restorecon "$units/$unit"
  done
  # SELinux: give the files the labels of their new place.
  ! command -v restorecon >/dev/null || restorecon /usr/bin/thrianta-sandbox
  if [ -e /proc/sys/kernel/apparmor_restrict_unprivileged_userns ]; then
    install -m 0644 apparmor/thrianta-sandbox "$profile"
    apparmor_parser --replace "$profile"
  fi
  systemctl daemon-reload
  systemctl enable --now thrianta-proxy.socket
  systemctl enable thriantad
  systemctl restart thriantad
  echo "installed; $3 must log in again to use it" ;;
remove)
  systemctl disable --now thriantad thrianta-proxy.socket || true
  systemctl stop 'thrianta-proxy@*.service' || true
  [ ! -x /usr/bin/thrianta-sandbox ] || /usr/bin/thrianta-sandbox doctor --unload
  [ ! -e "$profile" ] || apparmor_parser --remove "$profile"
  rm -f "$units/thriantad.service" "$units/thrianta-proxy.socket" "$units/thrianta-proxy@.service" \
    "$profile" /usr/bin/thrianta-sandbox
  systemctl daemon-reload
  echo "removed; the log is still in /var/lib/thrianta" ;;
*) sed -n 4,6p "$0" >&2; exit 2 ;;
esac
