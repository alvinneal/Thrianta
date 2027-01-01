#!/bin/sh
# Runs in the container of vm/system: boots a fresh copy of a cloud image and
# runs vm/system.py in it, over ssh, as an ordinary user with sudo.
set -eu
os=$1
d=$(mktemp -d); cd "$d"; : >console

# What the VM wrote to its serial console, with nothing in it that a terminal obeys.
serial() {
  echo "----- the end of the serial console, of $(wc -l <console) lines"
  tr '\r' '\n' <console | tr -cd '\11\12\40-\176' | grep -v '^$' | tail -n 150 | cut -c1-200
  echo "-----"
}
trap '[ $? = 0 ] || serial' EXIT
# stage NAME SECONDS: what begins now, and how long it may take. If it takes longer, a process
# beside this one says which it was and what the VM is doing, and ends everything: this
# script may hang in a command, and could not do it. All of it has 580 s, as vm/system ends it at 600 s.
begun=$(date +%s) watcher=
stage() {
  [ -z "$watcher" ] || kill "$watcher" 2>/dev/null || true
  now=$(($(date +%s) - begun)) limit=$2
  [ $((now + limit)) -le 580 ] || limit=$((580 - now))
  [ "$limit" -gt 0 ] || limit=1
  echo "stage $1: begins at $now s, may take $limit s"
  (
    sleep "$limit"
    echo "STOPPED in stage $1: not done after $limit s"
    kill -0 "$(cat qemu.pid)" 2>/dev/null && echo "QEMU runs" || echo "QEMU has ended"
    echo "----- asked over ssh:"
    timeout -k 1 10 ssh -i key -p 2222 -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 dev@127.0.0.1 \
      'uptime; systemctl is-system-running; systemctl list-jobs --no-pager; ps -eo pid,etimes,stat,wchan:20,args --sort=etimes | head -n 25' </dev/null 2>&1 | cut -c1-200 || true
    serial
    kill -9 $$
  ) &
  watcher=$!
}
stage prepare 60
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
# DST-01: Fedora has its home on an encrypted disk.
qemu-img create -q -f qcow2 second 8G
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
# The firmware tries only one disk, and without `bootindex` not the first one here.
qemu-system-x86_64 -machine q35,accel=kvm -cpu host -smp 2 -m 1536 -display none -serial file:console \
  -smbios type=1,product=thrianta-vmtest "$@" -device virtio-rng-pci \
  -drive if=none,id=system,file=disk,cache=unsafe -device virtio-blk-pci,drive=system,bootindex=1 \
  -drive if=virtio,file=seed,format=raw,readonly=on \
  -drive if=none,id=second,file=second,cache=unsafe -device virtio-blk-pci,drive=second,serial=second \
  -nic user,model=virtio-net-pci,restrict=on,hostfwd=tcp:127.0.0.1:2222-:22 &
echo $! >qemu.pid
# A VM that restarts may not close the connection. Then ssh would wait for ever, so it asks now and then.
in_vm() {
  ssh -q -i key -o ServerAliveInterval=10 -o ServerAliveCountMax=6 -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=3 dev@127.0.0.1 "$@"
}
# until CONDITION holds in the VM, or the stage has no time left
wait_for() {
  until in_vm "$1"; do
    kill -0 "$(cat qemu.pid)" || { echo "QEMU has ended"; exit 1; }
    sleep 1
  done
}
stage "first start" 150
wait_for true
# into DIR, from a tar file. Not every system comes with `tar`.
unpack='import sys, tarfile; tarfile.open(fileobj=sys.stdin.buffer, mode="r|").extractall(sys.argv[1], filter="data")'
case $os in
ubuntu24)
  stage "install the HWE kernel" 150
  tar -C /hwe -cf - . | in_vm "python3 -Ic '$unpack' hwe"
  in_vm 'sudo dpkg -i hwe/*.deb >hwe/log 2>&1 || { cat hwe/log; exit 1; }; rm -r hwe'
  before=$(in_vm cat /proc/sys/kernel/random/boot_id)
  stage "restart with the HWE kernel" 150
  in_vm sudo systemctl reboot || true
  wait_for "! grep -q $before /proc/sys/kernel/random/boot_id" ;;
fedora)
  stage "encrypt the home" 90
  tar -C /luks -cf - . | in_vm "python3 -Ic '$unpack' luks"
  in_vm sudo sh -e <<'V'
# rpm installs nothing without the key, and only dnf imports that by itself.
rpm --import /usr/share/pki/rpm-gpg/RPM-GPG-KEY-fedora-45-x86_64
rpm -U --oldpackage /home/dev/luks/*.rpm
rm -r /home/dev/luks
disk=/dev/disk/by-id/virtio-second key=/root/key
head -c 32 /dev/urandom >$key
cryptsetup luksFormat --batch-mode --pbkdf pbkdf2 --pbkdf-force-iterations 1000 $disk $key
cryptsetup open --key-file $key $disk home
mkfs.btrfs -q /dev/mapper/home
mount /dev/mapper/home /mnt
cp -a /home/. /mnt
umount /mnt
mount /dev/mapper/home /home
restorecon -RF /home
V
  ;;
opensuse)
  stage "a home on btrfs" 60
  # An installed Tumbleweed has btrfs. The image is on xfs.
  in_vm sudo sh -e <<'V'
disk=/dev/disk/by-id/virtio-second
mkfs.btrfs -q $disk
mount $disk /mnt
cp -a /home/. /mnt
umount /mnt
mount $disk /home
restorecon -RF /home
V
  ;;
esac
stage "copy git and the tests" 90
# As a user would install a program that the system does not have.
if ! in_vm 'command -v git' >/dev/null; then
  tar -C /git -cf - . | in_vm "sudo python3 -Ic '$unpack' /usr/local"
  in_vm 'if command -v restorecon; then sudo restorecon -RF /usr/local; fi; git --version'
fi
tar -C / -cf - src/vm src/packaging src/tests/vm/src -C /static/out thrianta-sandbox | in_vm "python3 -Ic '$unpack' t"
# Every step is a new login, as group membership needs one.
for step in ${THR_STEPS:-before lockdown install after isolated files programs commits network asks limits upgrade remove}; do
  stage "$step" 240
  in_vm python3 -I t/src/vm/system.py "$step" || { echo "step $step failed"; exit 1; }
done
[ -n "${THR_STEPS:-}" ] || echo SYSTEM-TESTS-PASSED
stage "switch off" 60
in_vm sudo poweroff || true
wait "$(cat qemu.pid)" || true
kill "$watcher" 2>/dev/null || true
