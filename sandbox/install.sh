#!/bin/sh
# Installs the Thrianta sandbox from a GitHub release, or removes it.
#
#   sudo sh install.sh [--user NAME]   install or update. NAME may create sandboxes
#                                      (default: who called sudo)
#   sh install.sh check                only look whether this machine can run it.
#                                      Changes nothing and needs no root
#   sudo sh install.sh uninstall       remove it. The log stays
#   sudo sh install.sh uninstall --purge    the log, the user and the group as well
#
# It installs the version of the release that it comes from. Nothing of a download is
# unpacked or run before its signature and its checksum are right. Nothing about how
# your system starts is changed: if that is needed, it says how.
#
# More: https://github.com/alvinneal/Thrianta/blob/main/sandbox/docs/INSTALL.md
set -eu

# Each of the next lines is changed by the release workflow or by tests/install.
version=0.0.0-dev
public_key=none
releases=https://github.com/alvinneal/Thrianta/releases/download
PATH=/usr/sbin:/usr/bin:/sbin:/bin
fs=

export PATH LC_ALL=C
umask 022
name=thrianta-sandbox
file=$name-$version-linux-x86_64.tar.gz
# With the name of what is ours at the end, also if `fs` is empty.
lib=$fs/usr/lib/thrianta
min_kernel=6.1

say() { printf '%s\n' "$*"; }
die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }
has() { command -v "$1" >/dev/null 2>&1; }

# The family of the distribution, for the commands in messages.
family() {
  id='' like=''
  if [ -r "$fs/etc/os-release" ]; then
    # Only these two, in a process of its own.
    # shellcheck disable=SC1091
    id=$(. "$fs/etc/os-release" >/dev/null 2>&1; printf '%s' "${ID:-}")
    # shellcheck disable=SC1091
    like=$(. "$fs/etc/os-release" >/dev/null 2>&1; printf '%s' "${ID_LIKE:-}")
  fi
  for d in $id $like; do
    case $d in
      fedora) say fedora; return ;;
      rhel | centos | rocky | almalinux) say rhel; return ;;
      debian | ubuntu) say debian; return ;;
      arch) say arch; return ;;
      opensuse* | suse) say suse; return ;;
    esac
  done
  say other
}

# packages NAME...: how to install them. They have the same names everywhere.
packages() {
  case $(family) in
    fedora) say "sudo dnf install $*" ;;
    rhel)
      # minisign is in EPEL.
      case " $* " in *" minisign "*) say "sudo dnf install epel-release" ;; esac
      say "sudo dnf install $*" ;;
    debian) say "sudo apt install $*" ;;
    arch) say "sudo pacman -S $*" ;;
    suse) say "sudo zypper install $*" ;;
    *) say "install with your package manager: $*" ;;
  esac
}

# How to add an option to the kernel's command line for good.
boot_option() {
  option=$1
  case $(family) in
    fedora | rhel) say "sudo grubby --update-kernel=ALL --args='$option'" ;;
    debian)
      say "echo 'GRUB_CMDLINE_LINUX=\"\$GRUB_CMDLINE_LINUX $option\"' | sudo tee /etc/default/grub.d/99-bpf-lsm.cfg"
      say "sudo update-grub" ;;
    suse)
      if grep -qE '^LOADER_TYPE="?(systemd-boot|grub2-bls)' "$fs/etc/sysconfig/bootloader" 2>/dev/null; then
        say "sudo sed -i '1s/\$/ $option/' /etc/kernel/cmdline"
        say "sudo sdbootutil update-all-entries"
      else
        say "sudo update-bootloader --add-option '$option'"
        say "sudo update-bootloader --config"
      fi ;;
    arch)
      say "Depending on your boot loader, add   $option"
      say "  GRUB:          to GRUB_CMDLINE_LINUX_DEFAULT in /etc/default/grub, then: sudo grub-mkconfig -o /boot/grub/grub.cfg"
      say "  systemd-boot:  to the line 'options' of your entry in /boot/loader/entries"
      say "  unified image: to /etc/kernel/cmdline, then: sudo mkinitcpio -P" ;;
    *) say "Add   $option   to the kernel's command line in your boot loader." ;;
  esac
}

# good TEXT, or bad TEXT with what to do about it on stdin.
good() { say "  ok    $1"; }
bad() { say "  FAIL  $1"; sed '/^$/d; s/^/          /'; failed=1; }
# The same, for what the sandbox can do without.
warn() { say "  warn  $1"; sed '/^$/d; s/^/          /'; }

# DST-01, DST-02, DOC-03: what can be seen without root and without the program.
# `thrianta-sandbox doctor` looks more closely once it is installed.
check() {
  failed=0
  say "This machine:"
  arch=$(uname -m)
  if [ "$(uname -s)" = Linux ] && [ "$arch" = x86_64 ]; then good "Linux on x86_64"
  else bad "$(uname -s) on $arch" <<M
There is only a release for Linux on x86_64.
M
  fi

  release=$(uname -r)
  major=${release%%.*} minor=
  case $release in *.*) minor=${release#*.} ;; esac
  minor=${minor%%[!0-9]*}
  case ${major:-x}${minor:-x} in *[!0-9]*) major=0 minor=0 ;; esac
  if [ "$major" -gt "${min_kernel%.*}" ] || { [ "$major" = "${min_kernel%.*}" ] && [ "$minor" -ge "${min_kernel#*.}" ]; }; then
    good "kernel $release"
  else bad "kernel $release" <<M
Linux $min_kernel or later is needed. Update your system, restart, and try again.
M
  fi

  if [ -d "$fs/run/systemd/system" ]; then good "systemd"
  else bad "systemd does not run here" <<M
The daemon is started by systemd. Containers and WSL without systemd are not supported.
M
  fi

  modules=$(cat "$fs/sys/kernel/security/lsm" 2>/dev/null || true)
  config=$(grep -hE '^CONFIG_BPF_LSM=|^# CONFIG_BPF_LSM ' "$fs/boot/config-$release" "$fs/lib/modules/$release/config" 2>/dev/null | head -n 1 || true)
  case ,$modules, in
    ,,) bad "BPF LSM: cannot be seen" <<M
/sys/kernel/security/lsm cannot be read. Mount it, and try again:
sudo mount -t securityfs securityfs /sys/kernel/security
M
      ;;
    *,bpf,*) good "BPF LSM is on" ;;
    *) case $config in
      '# '*) bad "BPF LSM is not in this kernel" <<M
It was built without CONFIG_BPF_LSM. Use the kernel of your distribution.
M
        ;;
      *) bad "BPF LSM is off" <<M
The kernel can only enforce the rules for an agent with it. It has to be named when the
system starts. Now active: $modules
$(boot_option "lsm=$modules,bpf")
$(grep -qE '(^| )lsm=' "$fs/proc/cmdline" 2>/dev/null && say "There is a list in the command line already (cat /proc/cmdline). The last one counts, so if this does not help, change that one.")
Then restart, and run this again. To undo it, take the option out again the same way.
M
        ;;
    esac ;;
  esac

  if [ -r "$fs/sys/kernel/btf/vmlinux" ]; then good "kernel type information (BTF)"
  else bad "no kernel type information (BTF)" <<M
/sys/kernel/btf/vmlinux is missing. Use the kernel of your distribution.
M
  fi

  controllers=$(cat "$fs/sys/fs/cgroup/cgroup.controllers" 2>/dev/null || true)
  missing=
  for c in cpu io memory pids; do
    case " $controllers " in *" $c "*) ;; *) missing="$missing $c" ;; esac
  done
  if [ -z "$missing" ]; then good "cgroup v2"
  else bad "cgroup v2 does not have:$missing" <<M
Take 'systemd.unified_cgroup_hierarchy=0' and 'cgroup_disable=' out of the kernel's command
line, if one of them is there: cat /proc/cmdline
M
  fi

  userns=$(cat "$fs/proc/sys/user/max_user_namespaces" 2>/dev/null || true)
  clone=$(cat "$fs/proc/sys/kernel/unprivileged_userns_clone" 2>/dev/null || true)
  if [ "$userns" = 0 ] || [ "$clone" = 0 ]; then
    bad "user namespaces are off" <<M
The sandbox is made of them. Somebody has turned them off on this machine:
$([ "$userns" != 0 ] || say "sudo sysctl user.max_user_namespaces=15000")
$([ "$clone" != 0 ] || say "sudo sysctl kernel.unprivileged_userns_clone=1")
To keep it, put the setting into a file in /etc/sysctl.d.
M
  else good "user namespaces"; fi

  tools=
  for t in curl tar gzip minisign; do has "$t" || tools="$tools $t"; done
  if [ -z "$tools" ]; then good "programs for the installation"
  else
    # shellcheck disable=SC2086
    bad "not installed:$tools" <<M
$(packages $tools)
$(case $tools in *minisign*) say "minisign checks that a release was signed by its author. There is no way around it." ;; esac)
M
  fi

  # Where the sandbox shows it.
  if [ -x "$fs/usr/bin/git" ] || [ -x "$fs/usr/local/bin/git" ]; then good "git"
  else warn "git is not installed" <<M
Thrianta does not need it, but most agents use it.
$(packages git)
M
  fi
  return "$failed"
}

need_root() {
  [ "$(id -u)" = 0 ] || die "this needs root, to install a system service: sudo sh install.sh $*"
}

fetch() {
  curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 --max-time 600 --max-filesize 209715200 \
    -o "$work/$1" "$releases/sandbox-v$version/$1" || die "could not download $1 of version $version"
}

# Of two versions like 1.2.3, whether the first one is older.
older() {
  [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n 1)" = "$1" ]
}

install_it() {
  user=${SUDO_USER:-${DOAS_USER:-}} downgrade=
  while [ $# -gt 0 ]; do
    case $1 in
      --user) [ $# -ge 2 ] || die "--user needs a name"; user=$2; shift 2 ;;
      --downgrade) downgrade=1; shift ;;
      *) die "'$1' is not understood; see the first lines of this file" ;;
    esac
  done
  case $public_key in
    RW*) ;;
    *) die "this is not from a release: it has no key to check one with" ;;
  esac
  check || die "this machine is not ready. Nothing was changed"
  need_root "--user NAME"
  { [ -n "$user" ] && [ "$user" != root ]; } || die "who may create sandboxes? sh install.sh --user NAME"
  id -u -- "$user" >/dev/null 2>&1 || die "there is no user '$user'"
  now=$(cat "$lib/version" 2>/dev/null || true)
  if [ -n "$now" ] && [ -z "$downgrade" ] && older "$version" "$now"; then
    die "version $now is installed, and this is the older $version. To go back: --downgrade"
  fi

  # Root's from the beginning, so nobody can exchange a file after it was checked.
  work=$(mktemp -d /tmp/thrianta-install.XXXXXXXXXX)
  trap 'rm -rf "${work:?}"' EXIT
  trap 'exit 1' HUP INT TERM
  say "Downloading version $version"
  fetch SHA256SUMS
  fetch SHA256SUMS.minisig
  # The signed comment has the version, so an old release cannot pose as this one.
  signed=$(minisign -V -Q -P "$public_key" -x "$work/SHA256SUMS.minisig" -m "$work/SHA256SUMS" 2>/dev/null) ||
    die "THE SIGNATURE IS WRONG. Nothing was installed. Please report this: https://github.com/alvinneal/Thrianta/issues"
  [ "$signed" = "$name $version" ] || die "the signature is for another version. Nothing was installed"
  fetch "$file"
  grep -E "^[0-9a-f]{64} [ *]$file\$" "$work/SHA256SUMS" >"$work/sum" || die "the release does not name $file"
  (cd "$work" && sha256sum --check --strict --status sum) || die "THE CHECKSUM OF $file IS WRONG. Nothing was installed"
  say "Signature and checksum are right"

  mkdir "$work/new"
  tar -xzf "$work/$file" -C "$work/new" --no-same-owner --no-same-permissions
  new=$work/new/$name-$version
  { [ -f "$new/$name" ] && [ -f "$new/packaging/install.sh" ]; } || die "the release is not complete"

  # Kept for the uninstallation, which needs no network then. Before the installation, as
  # that can fail halfway.
  mkdir -p "$lib"
  rm -rf "${lib:?}/packaging.new"
  cp -R "$new/packaging" "$lib/packaging.new"
  # It goes back to the version from before if the new one does not start (DMN-03).
  if ! sh "$new/packaging/install.sh" install "$new/$name" "$user"; then
    if [ -d "$lib/packaging" ]; then rm -rf "${lib:?}/packaging.new"
    else
      mv "$lib/packaging.new" "$lib/packaging"
      say "To remove what is there: sudo sh install.sh uninstall" >&2
    fi
    die "version $version was not installed"
  fi
  rm -rf "${lib:?}/packaging"
  mv "$lib/packaging.new" "$lib/packaging"
  say "$version" >"$lib/version"

  say
  # With the program in its place, or AppArmor refuses some of what it looks at.
  home=$(getent passwd "$user" | cut -d: -f6)
  if runuser -u "$user" -- "$fs/usr/bin/$name" doctor --project "${home:-/}" >"$work/doctor" 2>&1; then
    say "Version $version is installed, and this machine can enforce everything."
  else
    cat "$work/doctor"
    say
    say "Version $version is installed, but see above for what is missing. After that: $name doctor"
  fi
  say "$user has to log in again, and can then start with: $name --help"
}

uninstall() {
  purge=
  case ${1:-} in
    '') ;;
    --purge) purge=1 ;;
    *) die "'$1' is not understood; see the first lines of this file" ;;
  esac
  need_root "uninstall${1:+ $1}"
  # The daemon knows a sandbox before anything runs in it. If the daemon is down, the
  # kernel still knows the ones where something does. The agent is in "run"; next to it is
  # a process of ours, which can be there for longer.
  known=$("$fs/usr/bin/$name" ls 2>/dev/null | grep -c . || true)
  running=0
  for d in "$fs"/sys/fs/cgroup/thrianta.slice/sbx-*.scope/run; do
    if grep -qs '^populated 1' "$d/cgroup.events"; then running=$((running + 1)); fi
  done
  [ "$running" -ge "$known" ] || running=$known
  [ "$running" = 0 ] || die "$running sandbox(es) still run. End them first: $name ls, $name kill ID"
  if [ -f "$lib/packaging/install.sh" ]; then
    sh "$lib/packaging/install.sh" remove
  elif [ -e "$fs/usr/bin/$name" ]; then
    die "$lib/packaging is missing. Install the version again, and then remove it"
  else say "It is not installed"; fi
  rm -rf "${lib:?}" "$fs/run/thrianta"
  if [ -n "$purge" ]; then
    rm -rf "$fs/var/lib/thrianta"
    if getent passwd thrianta-proxy >/dev/null; then userdel thrianta-proxy; fi
    if getent group thrianta >/dev/null; then groupdel thrianta; fi
    say "The log, the user thrianta-proxy and the group thrianta are gone as well"
  else
    say "Still there: the log in /var/lib/thrianta, the user thrianta-proxy, the group thrianta."
    say "To remove these too: sudo sh install.sh uninstall --purge"
  fi
  say "Yours, and never touched: ~/.config/thrianta, and ~/.local/state/thrianta with the changes"
  say "that agents have made and you have not taken over."
}

# The last line starts it, so half a download does nothing.
main() {
  case ${1:-} in
    check) shift; [ $# = 0 ] || die "check takes nothing more"
      if check; then say "It can run the sandbox."; else exit 1; fi ;;
    uninstall) shift; uninstall "$@" ;;
    install) shift; install_it "$@" ;;
    -h | --help) sed -n '2,16s/^# \{0,1\}//p' "$0" ;;
    *) install_it "$@" ;;
  esac
}
main "$@"
