#!/bin/sh
# Runs in the container of vm/system: boots a fresh copy of a cloud image and
# runs vm/system.py in it, over ssh, as an ordinary user with sudo.
set -eu
os=$1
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
echo "instance-id: test" >meta-data
mkfs.vfat -C -n CIDATA seed 512 >/dev/null
mcopy -i seed user-data meta-data ::
# Some systems wait for a time server, or for the network to be complete, and
# here there is neither. systemd takes these overrides from the firmware.
dropin=$(printf '[Service]\nExecStart=\nExecStart=/usr/bin/true\n' | base64 -w0)
set --
for unit in systemd-time-wait-sync systemd-networkd-wait-online; do
  set -- "$@" -smbios "type=11,value=io.systemd.credential.binary:systemd.unit-dropin.$unit.service=$dropin"
done
# The product name is how the tests know that they are in a test VM. The guest
# gets an address from QEMU but cannot reach any network.
qemu-system-x86_64 -machine q35,accel=kvm -cpu host -smp 2 -m 1536 -display none -serial file:console \
  -smbios type=1,product=thrianta-vmtest "$@" -device virtio-rng-pci \
  -drive if=virtio,file=disk,cache=unsafe -drive if=virtio,file=seed,format=raw,readonly=on \
  -nic user,model=virtio-net-pci,restrict=on,hostfwd=tcp:127.0.0.1:2222-:22 &
in_vm() {
  ssh -q -i key -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=3 dev@127.0.0.1 "$@"
}
n=0
until in_vm true; do
  n=$((n + 1)); [ $n -lt 60 ] || { echo "the VM did not start"; tr '\r' '\n' <console | grep -v 'start running' | tail -n 40 | cut -c1-200; exit 1; }
  sleep 1
done
tar -C / -cf - src/vm src/packaging src/tests/vm/src -C /static/out thrianta-sandbox | in_vm 'mkdir t && tar -C t -xf -'
# Every step is a new login, as group membership needs one.
for step in ${THR_STEPS:-before lockdown install after isolated files programs network limits upgrade remove}; do
  in_vm python3 -I t/src/vm/system.py "$step" || { echo "step $step failed"; exit 1; }
done
[ -n "${THR_STEPS:-}" ] || echo SYSTEM-TESTS-PASSED
in_vm sudo poweroff || true
wait
