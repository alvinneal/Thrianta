#!/bin/sh
# Installs or removes the sandbox on a systemd machine. The install.sh of a release calls it,
# after it has checked everything, and so do the test VMs (vm/system).
#   install.sh install FILE USER  FILE is thrianta-sandbox; USER may create sandboxes.
#                                 Also for a new version, while sandboxes run. If it does
#                                 not start, the version from before is put back (DMN-03).
#   install.sh remove             keeps the log in /var/lib/thrianta, and the
#                                 group thrianta and the user thrianta-proxy
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "run this as root" >&2; exit 1; }
units=/etc/systemd/system
profile=/etc/apparmor.d/thrianta-sandbox
names="thriantad.service thrianta-proxy.socket thrianta-proxy@.service"
# The program and units that ran before, while a new version is tried.
previous=/var/lib/thrianta/previous

# put DIR: program and units from there. Each new file replaces the old one in one step,
# so running sandboxes keep their program. SELinux: a file gets the label of its place.
put() {
  for file in thrianta-sandbox $names; do
    to=$units/$file mode=0644
    [ "$file" != thrianta-sandbox ] || { to=/usr/bin/$file mode=0755; }
    # PKG-02: root's, no setuid, no file capabilities.
    install -o root -g root -m "$mode" "$1/$file" "${to%/*}/.$file.new"
    mv -f "${to%/*}/.$file.new" "$to"
    ! command -v restorecon >/dev/null || restorecon "$to"
  done
  systemctl daemon-reload
}

case ${1:-} in
install)
  [ $# = 3 ] || { sed -n 4,8p "$0" >&2; exit 2; }
  id -u "$3" >/dev/null
  getent group thrianta >/dev/null || groupadd --system thrianta
  usermod --append --groups thrianta "$3"
  # PRX-01: the proxies run as this user, who owns nothing.
  getent passwd thrianta-proxy >/dev/null ||
    useradd --system --user-group --no-create-home --home-dir / --shell /usr/sbin/nologin thrianta-proxy
  # What is there already is from an installation that was interrupted. Then the files in
  # use are the ones that were never tried.
  if [ ! -d "$previous" ] && [ -e "$units/thriantad.service" ] && [ -d "${previous%/*}" ]; then
    rm -rf "$previous.new"; mkdir -m 0700 "$previous.new"
    cp /usr/bin/thrianta-sandbox "$previous.new/"
    for unit in $names; do cp "$units/$unit" "$previous.new/"; done
    mv "$previous.new" "$previous"
  fi
  new=$(mktemp -d)
  trap 'rm -rf "$new"' EXIT
  cp "$2" "$new/thrianta-sandbox"
  for unit in $names; do cp "systemd/$unit" "$new/"; done
  put "$new"
  if [ -e /proc/sys/kernel/apparmor_restrict_unprivileged_userns ]; then
    install -m 0644 apparmor/thrianta-sandbox "$profile"
    apparmor_parser --replace "$profile"
  fi
  systemctl enable --now thrianta-proxy.socket
  systemctl enable thriantad
  # Waits until the daemon has taken over. Until then the kernel goes on with the rules
  # and programs that it has.
  if ! systemctl restart thriantad; then
    echo "the new version did not start. Its last messages:" >&2
    journalctl -u thriantad --no-pager -o cat -n 8 >&2 || true
    if [ ! -d "$previous" ]; then
      echo "there is no version from before to go back to; \"$0 remove\" removes this one" >&2
      exit 1
    fi
    put "$previous"
    systemctl reset-failed thriantad || true
    if systemctl restart thriantad; then
      rm -rf "$previous"
      echo "the version from before is back and works; sandboxes that run kept their rules" >&2
    else
      echo "the version from before does not start either; see: journalctl -u thriantad" >&2
    fi
    exit 1
  fi
  rm -rf "$previous"
  echo "installed; $3 must log in again to use it" ;;
remove)
  systemctl disable --now thriantad thrianta-proxy.socket || true
  systemctl stop 'thrianta-proxy@*.service' || true
  systemctl stop thrianta.slice || true # ends sandboxes that still run
  [ ! -x /usr/bin/thrianta-sandbox ] || /usr/bin/thrianta-sandbox doctor --unload
  [ ! -e "$profile" ] || apparmor_parser --remove "$profile"
  for unit in $names; do rm -f "$units/$unit"; done
  rm -f "$profile" /usr/bin/thrianta-sandbox
  rm -rf "$previous" "$previous.new"
  systemctl daemon-reload
  echo "removed; the log is still in /var/lib/thrianta" ;;
*) sed -n 4,8p "$0" >&2; exit 2 ;;
esac
