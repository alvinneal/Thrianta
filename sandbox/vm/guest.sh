#!/bin/sh
# Runs inside vm/box, after vm/build: boots this image's own kernel and runs the
# tests as root in the guest. Arguments: a command to run in the guest
# instead of the test suite (vm/experiments), --part N/OF for a part of the suite,
# and before those --nolsm to boot without BPF LSM.
set -eu
lsm=
[ "${1:-}" != --nolsm ] || { lsm="--append lsm=lockdown,yama,landlock"; shift; }
kernel=$(ls -d /usr/lib/modules/*/ | sort -V | head -n 1)   # k61 also holds Fedora's kernel
cmd="/static/out/thrianta-vm-tests /static/out/thrianta-sandbox"
if [ "${1:-}" = --part ]; then cmd="$cmd $2"; elif [ $# -gt 0 ]; then cmd=$*; fi
# Red Hat's kernel has neither 9P nor the devices of a "microvm".
root=--force-9p; [ -d "${kernel}kernel/fs/9p" ] || root=--disable-microvm
cd /
# shellcheck disable=SC2086
exec vng -r "${kernel}vmlinuz" $root --user root --memory "${THR_MEM:-2G}" --cpus 2 --append thrianta.vmtest=1 $lsm -e "export RUST_BACKTRACE=1; $cmd"
