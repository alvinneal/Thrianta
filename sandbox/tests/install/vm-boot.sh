#!/bin/sh
# Runs in the container of tests/install/vm: boots a fresh copy of a cloud image, and runs
# the steps of vm-guest.py in it over ssh, as an ordinary user with sudo.
set -eu
os=$1 old=$2 new=$3
# Claude Code needs some. Its project is a repository, and the image of Fedora has no git.
memory=1536 claude='' steps="install task update"
[ "$os" != ubuntu ] || { memory=2304 claude=claude steps="install task claude update"; }
d=$(mktemp -d); cd "$d"
qemu-img create -q -f qcow2 -b "/images/$os" -F qcow2 disk 12G
ssh-keygen -q -t ed25519 -N '' -f key
cat >user-data <<U
#cloud-config
users:
  - name: dev
    uid: 1000
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys: ["$(cat key.pub)"]
U
echo "instance-id: install" >meta-data
mkfs.vfat -C -n CIDATA seed 512 >/dev/null
mcopy -i seed user-data meta-data ::
# As in vm/system-boot.sh: without a network, nothing may wait for one. The product name is
# how the tests know that they are in a test VM.
dropin=$(printf '[Service]\nExecStart=\nExecStart=/usr/bin/true\n' | base64 -w0)
set --
for unit in systemd-time-wait-sync systemd-networkd-wait-online; do
  set -- "$@" -smbios "type=11,value=io.systemd.credential.binary:systemd.unit-dropin.$unit.service=$dropin"
done
qemu-system-x86_64 -machine q35,accel=kvm -cpu host -smp 2 -m "$memory" -display none -serial file:console \
  -smbios type=1,product=thrianta-vmtest "$@" -device virtio-rng-pci \
  -drive if=none,id=system,file=disk,cache=unsafe -device virtio-blk-pci,drive=system,bootindex=1 \
  -drive if=virtio,file=seed,format=raw,readonly=on \
  -nic user,model=virtio-net-pci,restrict=on,hostfwd=tcp:127.0.0.1:2222-:22 &
in_vm() {
  ssh -q -i key -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=3 -o ServerAliveInterval=5 dev@127.0.0.1 "$@"
}
wait_for() {
  n=0
  until in_vm "$1"; do
    n=$((n + 1)); [ $n -lt 90 ] || { echo "the VM did not start"; tr '\r' '\n' <console | tail -n 40 | cut -c1-200; exit 1; }
    sleep 1
  done
}
step() { in_vm python3 -I t/test/vm-guest.py "$@" || { echo "step $1 failed"; exit 1; }; }
restart() {
  before=$(in_vm cat /proc/sys/kernel/random/boot_id)
  in_vm sudo systemctl reboot || true
  # Written out here, or a connection that fails looks like a new start.
  wait_for "test \"\$(cat /proc/sys/kernel/random/boot_id)\" != $before"
}
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=localhost -addext subjectAltName=DNS:localhost \
  -keyout server.pem -out server.crt 2>/dev/null
wait_for true
mkdir more; cp server.pem server.crt more/
# shellcheck disable=SC2086
tar -C / -cf - test web fake_api.py $claude "minisign/$os" -C "$d" more |
  in_vm "python3 -Ic 'import sys, tarfile; tarfile.open(fileobj=sys.stdin.buffer, mode=\"r|\").extractall(\"t\", filter=\"data\")'"

step prepare "$old" "$new"
step turn-off "$old" "$new"; restart
step turn-on "$old" "$new"; restart
# Each is a new login, as the group needs one.
for s in $steps uninstall purge; do step "$s" "$old" "$new"; done
echo INSTALL-TESTS-PASSED
in_vm sudo poweroff || true
wait
