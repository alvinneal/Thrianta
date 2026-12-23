#!/bin/sh
# Runs inside vm/box: builds the tests, then boots this image's own kernel and
# runs them as root in the guest. Arguments: a command to run in the guest
# instead of the test suite (vm/experiments), or --nolsm to boot without BPF LSM.
set -eu
lsm=
[ "${1:-}" != --nolsm ] || { lsm="--append lsm=lockdown,yama,landlock"; shift; }
kernel=$(ls -d /usr/lib/modules/*/ | sort -V | head -n 1)   # k61 also holds Fedora's kernel
cargo build --offline --locked --quiet --workspace
cmd="/target/debug/thrianta-vm-tests /target/debug/thrianta-sandbox"
[ $# -eq 0 ] || cmd=$*
cd /
# shellcheck disable=SC2086
exec vng -r "${kernel}vmlinuz" --force-9p --user root --memory 2G --cpus 2 --append thrianta.vmtest=1 $lsm -e "$cmd"
