#!/bin/sh
# Tests of install.sh on one distribution. Only for a container that is thrown away:
# it installs packages and makes a user. CI: .github/workflows/sandbox-release.yml.
#   podman run --rm -v "$PWD:/src:ro" docker.io/library/debian:stable sh /src/tests/install/test.sh
# The system and the releases are made up. minisign, tar, sha256sum and the shell are the
# real ones of the distribution.
# The $ in single quotes are for the programs that are made here.
# shellcheck disable=SC2016
set -u
[ -e /run/.containerenv ] || [ -e /.dockerenv ] || { echo "only in a container" >&2; exit 1; }
src=$(cd "$(dirname "$0")/../.." && pwd)
# Everything below is in here.
T=/tmp/install-test
mkdir "$T" && chmod 755 "$T" && cd "$T" || exit 1
count=0 failed=0
id tester >/dev/null 2>&1 || useradd -m tester
# What a container does not have and a system does.
command -v su >/dev/null || dnf install -yq util-linux >/dev/null 2>&1
command -v find >/dev/null || zypper --non-interactive install findutils >/dev/null 2>&1

# expect NAME CODE TEXT COMMAND...: how it ends, and a text that it prints.
expect() {
  what=$1 code=$2 text=$3; shift 3
  "$@" >out 2>&1; got=$?
  count=$((count + 1))
  if [ "$got" = "$code" ] && grep -qF -- "$text" out; then echo "ok    $what"
  else echo "FAIL  $what: ended with $got, not $code, or without: $text"; sed 's/^/        /' out; failed=$((failed + 1)); fi
}
ok() { what=$1; shift; count=$((count + 1)); if "$@"; then echo "ok    $what"; else echo "FAIL  $what"; failed=$((failed + 1)); fi; }
no() { ! "$@"; }

mkdir bin web
cat >bin/uname <<'S'
#!/bin/sh
case ${1:-} in -r) cat "$FAKE/release" ;; -m) cat "$FAKE/arch" ;; *) echo Linux ;; esac
S
# The address is the last argument. As with -f, what is not there is an error.
cat >curl <<'S'
#!/bin/sh
echo "$*" >>"$FAKE/curl.log"
while [ $# -gt 1 ]; do [ "$1" != -o ] || to=$2; shift; done
cp "$FAKE/web/${1#https://test.invalid/}" "$to" 2>/dev/null || exit 22
S
cat >bin/runuser <<'S'
#!/bin/sh
shift 3; exec "$@"
S
for f in userdel groupdel; do printf '#!/bin/sh\necho "%s $*" >>"$FAKE/calls"\n' $f >bin/$f; done
cat >bin/getent <<'S'
#!/bin/sh
echo "$2:x:1:1::/home/$2:/bin/sh"
S
chmod 755 bin/*
export FAKE="$T"

system() { # a machine that can run it
  rm -rf /tmp/install-test/fs
  mkdir -p fs/etc fs/run/systemd/system fs/sys/kernel/security fs/sys/kernel/btf fs/sys/fs/cgroup \
    fs/proc/sys/user fs/usr/bin fs/var/lib/thrianta/audit fs/run/thrianta fs/boot
  cp /etc/os-release fs/etc/os-release
  echo lockdown,capability,yama,bpf >fs/sys/kernel/security/lsm
  echo x >fs/sys/kernel/btf/vmlinux
  echo "cpuset cpu io memory hugetlb pids" >fs/sys/fs/cgroup/cgroup.controllers
  echo 1000 >fs/proc/sys/user/max_user_namespaces
  echo 7.0.1-test >release; echo x86_64 >arch; : >calls
}
installer() { # VERSION KEY: install.sh as the workflow makes it, for the fake system
  sed -e "s|^version=.*|version=$1|" -e "s|^public_key=.*|public_key=$2|" -e "s|^releases=.*|releases=https://test.invalid|" \
    -e "s|^PATH=.*|PATH=$T/bin:/usr/sbin:/usr/bin:/sbin:/bin|" -e "s|^fs=.*|fs=$T/fs|" "$src/install.sh" >"install-$1.sh"
}
release() { # VERSION: a signed one, whose own installer only writes down what it is told
  d=thrianta-sandbox-$1; mkdir -p "$d/packaging" "web/sandbox-v$1"
  printf '#!/bin/sh\n[ "$1" != ls ] || { cat "$FAKE/listed"; exit; }\necho "doctor $*" >>"$FAKE/calls"\ncat "$FAKE/doctor" 2>/dev/null; [ ! -e "$FAKE/doctor" ]\n' >"$d/thrianta-sandbox"
  cat >"$d/packaging/install.sh" <<'S'
#!/bin/sh
echo "inner $1 ${3:-}" >>"$FAKE/calls"
case $1 in
  install) [ ! -e "$FAKE/broken" ] || exit 1; cp "$2" "$FAKE/fs/usr/bin/thrianta-sandbox"; chmod 755 "$FAKE/fs/usr/bin/thrianta-sandbox" ;;
  # systemd removes the cgroups when the slice stops.
  remove) rm -rf "${FAKE:?}/fs/usr/bin/thrianta-sandbox" "$FAKE/fs/sys/fs/cgroup/thrianta.slice" ;;
esac
S
  tar -czf "web/sandbox-v$1/$d-linux-x86_64.tar.gz" "$d"
  (cd "web/sandbox-v$1" && sha256sum "$d-linux-x86_64.tar.gz" >SHA256SUMS)
  sign "$1" ours "thrianta-sandbox $1"
}
sign() { # VERSION KEY COMMENT
  minisign -S -s "$2.key" -t "$3" -x "web/sandbox-v$1/SHA256SUMS.minisig" -m "web/sandbox-v$1/SHA256SUMS" </dev/null >/dev/null
}
nothing() { [ ! -s calls ] && [ ! -e fs/usr/lib/thrianta ] && [ ! -e fs/usr/bin/thrianta-sandbox ]; }
as_tester() { su tester -s /bin/sh -c "FAKE=$T sh $*"; }

# --- what is missing, and that the command for it is right
system; installer 1.0.0 RWnone
command -v minisign >/dev/null && { echo "minisign is there already, so its hint cannot be tested" >&2; exit 1; }
expect "without minisign and curl" 1 "not installed:" sh install-1.0.0.sh --user tester
ok "nothing was downloaded without minisign" test ! -e curl.log
sed -n 's/^ *sudo \(dnf\|apt\|pacman\|zypper\) /\1 /p' out >hints
ok "there is a command for this distribution" test -s hints
[ ! -x /usr/bin/apt ] || apt-get update -qq >/dev/null 2>&1
[ ! -x /usr/bin/pacman ] || pacman -Sy >/dev/null 2>&1
# Rocky's list of mirrors was empty for a while on 1 Jan 2027. Its own server is in the same files.
if [ -e /etc/rocky-release ]; then sed -i 's/^mirrorlist=/#&/; s/^#baseurl=/baseurl=/' /etc/yum.repos.d/rocky*.repo; fi
while read -r tool rest; do
  case $tool in dnf | apt) set -- "$tool" -y ;; zypper) set -- zypper --non-interactive ;; pacman) set -- pacman --noconfirm ;; esac
  # shellcheck disable=SC2086
  "$@" $rest </dev/null >hint.log 2>&1 || { echo "FAIL  the command: $tool $rest"; tail -n 20 hint.log; exit 1; }
done <hints
ok "the command works: $(tr '\n' ';' <hints)" command -v minisign
minisign -v
mv curl bin/curl; chmod 755 bin/curl

# Ed25519, which every version can check. minisign 2 needs -E for it.
for k in ours other; do
  minisign -G -W -E -p $k.pub -s $k.key >/dev/null 2>&1 || minisign -G -W -p $k.pub -s $k.key >/dev/null || exit 1
done
key=$(tail -n 1 ours.pub)
for v in 1.0.0 1.10.0 1.9.0; do release $v; installer $v "$key"; done
I=install-1.0.0.sh

# The key of the releases, once there is one: this minisign can check what it signs.
K=$src/packaging/minisign.pub
if [ -e "$K" ]; then
  ok "the key of the releases" test "$(minisign -V -Q -P "$(sed -n 2p "$K")" -x "$K.minisig" -m "$K")" = "the key of the Thrianta releases"
fi

# --- the machine
system; expect "check" 0 "It can run the sandbox" sh $I check
ok "a missing git is only a warning" grep -q "warn  git is not installed" out
ok "  with the command" grep -qE "(dnf install|apt install|pacman -S|zypper install) git$" out
echo x >fs/usr/bin/git; chmod 755 fs/usr/bin/git; expect "git" 0 "ok    git" sh $I check
chmod 644 $I; expect "check without root" 0 "It can run the sandbox" as_tester "$T/$I check"
expect "installation without root" 1 "this needs root" as_tester "$T/$I"
echo 6.0.19 >release; expect "an old kernel" 1 "Linux 6.1 or later is needed" sh $I check
for r in 5.15.0-1 garbage 6; do echo $r >release; expect "kernel $r" 1 "Linux 6.1" sh $I check; done
for r in 6.1.0-9-amd64 6.12 10.0-rc1; do echo $r >release; expect "kernel $r" 0 "ok    kernel $r" sh $I check; done
system; echo aarch64 >arch; expect "another processor" 1 "only a release for Linux on x86_64" sh $I check
system; mv fs/run/systemd fs/run/other; expect "no systemd" 1 "started by systemd" sh $I check
system; echo "cpu memory pids" >fs/sys/fs/cgroup/cgroup.controllers; expect "a controller is missing" 1 "does not have: io" sh $I check
system; echo 0 >fs/proc/sys/user/max_user_namespaces; expect "no user namespaces" 1 "sysctl user.max_user_namespaces" sh $I check
system; mv fs/sys/kernel/btf fs/sys/kernel/other; expect "no BTF" 1 "BTF" sh $I check
system; mv fs/sys/kernel/security fs/sys/kernel/other; expect "no securityfs" 1 "mount -t securityfs" sh $I check
system; echo landlock,yama,bpfx >fs/sys/kernel/security/lsm
echo "# CONFIG_BPF_LSM is not set" >fs/boot/config-7.0.1-test; expect "a kernel without BPF LSM" 1 "built without" sh $I check
echo "CONFIG_BPF_LSM=y" >fs/boot/config-7.0.1-test

# --- BPF LSM is off, on every distribution
off() { # NAME ID ID_LIKE TEXT
  printf 'ID=%s\nID_LIKE="%s"\n' "$2" "$3" >fs/etc/os-release
  expect "BPF LSM is off on $1" 1 "$4" sh $I check
  ok "  with the list" grep -q "lsm=landlock,yama,bpfx,bpf" out
}
off Fedora fedora "" "sudo grubby --update-kernel=ALL"
off Rocky rocky "rhel centos fedora" "sudo grubby --update-kernel=ALL"
off Ubuntu ubuntu debian "sudo update-grub"
off Debian debian "" "/etc/default/grub.d/99-bpf-lsm.cfg"
off Mint linuxmint "ubuntu debian" "sudo update-grub"
off Arch arch "" "grub-mkconfig -o /boot/grub/grub.cfg"
off "something else" gentoo "" "in your boot loader"
off "Tumbleweed with GRUB" opensuse-tumbleweed "opensuse suse" "update-bootloader --add-option"
mkdir -p fs/etc/sysconfig; echo 'LOADER_TYPE="grub2-bls"' >fs/etc/sysconfig/bootloader
off "Tumbleweed with BLS" opensuse-tumbleweed "opensuse suse" "sdbootutil update-all-entries"
expect "no list in the command line" 1 "BPF LSM is off" sh $I check
ok "  so nothing about one" no grep -q "The last one counts" out
echo "root=/dev/vda1 lsm=landlock,yama,bpfx quiet" >fs/proc/cmdline
expect "a list in the command line" 1 "The last one counts" sh $I check
expect "no installation then" 1 "Nothing was changed" sh $I --user tester
ok "and nothing is" nothing
# The line for GRUB is right for a shell, twice.
printf 'ID=debian\n' >fs/etc/os-release
line=$(sh $I check | sed -n "s/^ *\(echo 'GRUB.*'\) | sudo tee.*/\1/p")
sh -c "$line" >grub.cfg
# shellcheck disable=SC1091
ok "the file for GRUB" test "$(GRUB_CMDLINE_LINUX=quiet; . ./grub.cfg; echo "$GRUB_CMDLINE_LINUX")" = "quiet lsm=landlock,yama,bpfx,bpf"

# --- what is downloaded
system; expect "nobody named" 1 "who may create sandboxes" env -u SUDO_USER sh $I
expect "no such user" 1 "there is no user" sh $I --user nobody-here
refused() { expect "$1" 1 "$2" sh $I --user tester; ok "  and nothing is installed" nothing; }
W=web/sandbox-v1.0.0 A=thrianta-sandbox-1.0.0-linux-x86_64.tar.gz
echo x >>$W/$A; refused "the file was changed" "THE CHECKSUM"; release 1.0.0
echo x >>$W/$A; (cd $W && sha256sum $A >SHA256SUMS); refused "the checksums too" "THE SIGNATURE IS WRONG"; release 1.0.0
sign 1.0.0 other "thrianta-sandbox 1.0.0"; refused "the key of somebody else" "THE SIGNATURE IS WRONG"
sign 1.0.0 ours "thrianta-sandbox 0.9.0"; refused "the signature of another version" "another version"
sed -i 's/^trusted comment: .*/trusted comment: thrianta-sandbox 1.0.0/' $W/SHA256SUMS.minisig; refused "with a comment that was changed" "THE SIGNATURE IS WRONG"
mv $W/SHA256SUMS.minisig $W/other; refused "no signature" "could not download SHA256SUMS.minisig"; release 1.0.0
echo "$(printf '0%.0s' $(seq 64))  another.tar.gz" >$W/SHA256SUMS; sign 1.0.0 ours "thrianta-sandbox 1.0.0"; refused "the file is not named" "does not name"; release 1.0.0
mv $W/$A $W/other; refused "no file" "could not download $A"; release 1.0.0
sed 's/^public_key=.*/public_key=none/' $I >nokey.sh; expect "no key in the installer" 1 "has no key" sh nokey.sh --user tester
for n in 40 60 80 99; do
  head -c $(($(wc -c <$I) * n / 100)) $I >part.sh; sh part.sh --user tester >/dev/null 2>&1
  ok "$n % of the installer do nothing" nothing
done
ok "no file is left in /tmp" test -z "$(find /tmp -maxdepth 1 -name 'thrianta-install.*')"

# --- installation, update, removal
expect "installation" 0 "Version 1.0.0 is installed, and this machine can enforce everything" env SUDO_USER=tester sh $I
ok "  for who called sudo" grep -qx "inner install tester" calls
ok "  only over https" no grep -qv -- "--proto =https --proto-redir =https --tlsv1.2" curl.log
ok "  what removes it is kept" test -f fs/usr/lib/thrianta/packaging/install.sh
expect "update" 0 "Version 1.10.0 is installed" sh install-1.10.0.sh --user tester
expect "an older version" 1 "To go back: --downgrade" sh install-1.9.0.sh --user tester
expect "with --downgrade" 0 "Version 1.9.0 is installed" sh install-1.9.0.sh --user tester --downgrade
touch broken; expect "a version that does not start" 1 "version 1.10.0 was not installed" sh install-1.10.0.sh --user tester; mv broken unbroken
ok "  the one from before stays" test "$(cat fs/usr/lib/thrianta/version)" = 1.9.0
ok "  without leftovers" test ! -e fs/usr/lib/thrianta/packaging.new
echo "FAIL something" >doctor; expect "doctor finds something" 0 "see above for what is missing" sh install-1.10.0.sh --user tester; mv doctor undoctor
# The scope has a process of ours, which can be there for longer than the agent in "run".
S=fs/sys/fs/cgroup/thrianta.slice/sbx-1.scope; mkdir -p $S/run
echo "populated 1" | tee $S/cgroup.events >$S/run/cgroup.events
expect "removal while a sandbox runs" 1 "1 sandbox(es) still run" sh $I uninstall
ok "  removes nothing" test -e fs/usr/bin/thrianta-sandbox
echo "populated 0" >$S/run/cgroup.events; printf 'one\ntwo\n' >listed
expect "removal while sandboxes start" 1 "2 sandbox(es) still run" sh $I uninstall
mv listed unlisted
expect "removal when the agent has ended" 0 "Still there: the log" sh $I uninstall
ok "  nothing but the log is left" test -z "$(find fs -name '*thrianta*' ! -path '*/var/lib/*')"
ok "  the log is" test -d fs/var/lib/thrianta/audit
expect "removal when there is nothing" 0 "It is not installed" sh $I uninstall --purge
ok "  nothing at all is left" test -z "$(find fs -name '*thrianta*')"
ok "  the user and the group" test "$(grep -c "^userdel thrianta-proxy\|^groupdel thrianta" calls)" = 2
touch broken; expect "the first installation fails" 1 "To remove what is there" sh $I --user tester; mv broken unbroken
expect "and is removed" 0 "Still there" sh $I uninstall
expect "a word that it does not know" 1 "is not understood" sh $I --yes
expect "help" 0 "sudo sh install.sh uninstall" sh $I --help

# --- the real curl knows the options, and says what is wrong
mkdir stubs; cp bin/uname bin/getent stubs/
sed -e "s|^PATH=.*|PATH=$T/stubs:/usr/sbin:/usr/bin:/sbin:/bin|" -e "s|^releases=.*|$(grep '^releases=' "$src/install.sh")|" $I >real.sh
expect "a version that does not exist" 1 "error: 404" sh real.sh --user tester

echo "$count tests, $failed failed"
[ "$failed" = 0 ]
