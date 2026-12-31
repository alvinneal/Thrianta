#!/bin/bash
# Q10: which way of making our cgroups does systemd leave alone? In a test VM only:
#   vm/box fedora sh vm/guest.sh bash /src/vm/experiments/slice.sh
# Starts a systemd of its own in namespaces of the guest. The results are in docs/DECISIONS.md.
C=/sys/fs/cgroup
mountpoint -q $C || mount -t cgroup2 none $C
echo "+cpu +memory +pids +io" > $C/cgroup.subtree_control; mkdir -p $C/box; echo "+cpu +memory +pids" > $C/cgroup.subtree_control
cat > /tmp/inner.sh <<'I'
mount -t proc proc /proc; mount -t cgroup2 none /sys/fs/cgroup; mount -t tmpfs t /run; mkdir -p /run/systemd/system /run/lock
cd /run/systemd/system
printf '[Unit]\nDefaultDependencies=no\nAllowIsolate=yes\n' > t.target
printf '[Slice]\n' > thrianta.slice
printf '[Slice]\nDelegate=yes\n' > thdeleg.slice
printf '[Unit]\nDefaultDependencies=no\n[Service]\nType=oneshot\nRemainAfterExit=yes\nDelegate=cpu memory pids io\nSlice=thrianta.slice\nExecStart=/usr/bin/true\n' > thrianta-sandboxes.service
printf '[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/usr/bin/sleep 999\nMemoryMax=50M\n' > other.service
export container=vmtest; exec /usr/lib/systemd/systemd --unit=t.target --log-target=console --log-level=info
I
chmod +x /tmp/inner.sh
sh -c 'echo $$ > /sys/fs/cgroup/box/cgroup.procs; exec unshare -C -m -p --fork sh /tmp/inner.sh' > /tmp/sd.log 2>&1 &
sleep 6
P=$(pgrep -f 'systemd --unit=t.target' | head -1); P=$(pgrep -x systemd | head -1)
cat > /tmp/probe.sh <<'I'
exec 2>&1
C=/sys/fs/cgroup; sc() { systemctl "$@" 2>&1; }
r() { cat "$1" 2>&1 | tr '\n' ' '; }
st() { echo "  [$1] root=$(r $C/cgroup.subtree_control) ctl=$(r $2/cgroup.subtree_control) max=$(r $2/sbx-1/memory.max) pids=$(r $2/sbx-1/pids.max) $(head -1 $2/sbx-1/cgroup.events 2>&1) empty=$(ls -d $2/sbx-empty >/dev/null 2>&1 && echo there || echo GONE)"; }
mk() { [ "$2" ] || echo "+cpu +memory +pids" > $C/cgroup.subtree_control; for d in $3 $1; do echo "+cpu +memory +pids" > $d/cgroup.subtree_control; done; mkdir $1/sbx-1 $1/sbx-empty; echo 90000000 > $1/sbx-1/memory.max; echo 77 > $1/sbx-1/pids.max; sh -c "echo \$\$ > $1/sbx-1/cgroup.procs; exec sleep 9999" & sleep 0.3; }
churn() { st made $1; sc daemon-reload; st reload $1; sc start other; st other-start $1; sc set-property --runtime other.service MemoryMax=60M CPUWeight=50; st setprop $1; sc set-property --runtime system.slice CPUWeight=50; sc stop other; sleep .3; st other-stop $1; sc daemon-reexec; sleep 1; st reexec $1; }
clean() { pkill -f 'sleep 9999'; sleep .3; rmdir $1/sbx-*; }
echo "controllers here: $(r $C/cgroup.controllers)"

more() { sc set-property --runtime system.slice CPUWeight=; sc set-property --runtime other.service CPUWeight=; sc daemon-reload; sc start other; sc stop other; sleep .3; st no-cpu-unit $1; }
echo "== H by hand, a name systemd has no unit type for"; mkdir $C/thrianta; mk $C/thrianta; churn $C/thrianta; more $C/thrianta; clean $C/thrianta; rmdir $C/thrianta
rm /run/systemd/system/thrianta.slice /run/systemd/system/thrianta-sandboxes.service; sc daemon-reload
echo "== A2 thrianta.slice by hand, no unit file"; mkdir $C/thrianta.slice; mk $C/thrianta.slice; sc status thrianta.slice | head -3; st status $C/thrianta.slice; sc daemon-reload; st reload $C/thrianta.slice; sc set-property --runtime thrianta.slice CPUWeight=90; st set-property $C/thrianta.slice; sc start thrianta.slice; st started $C/thrianta.slice; sc daemon-reload; st reload $C/thrianta.slice; clean $C/thrianta.slice; sc stop thrianta.slice; sleep .5
cat > /run/systemd/system/thh.service <<'U'
[Unit]
DefaultDependencies=no
RefuseManualStop=yes
[Service]
Slice=thrianta.slice
Delegate=cpu memory pids io
DelegateSubgroup=holder
ExecStart=/usr/bin/sleep infinity
CapabilityBoundingSet=
OOMScoreAdjust=-1000
Restart=always
RestartSec=0
U
printf '[Unit]\nDefaultDependencies=no\nRequires=thh.service\nAfter=thh.service\n[Service]\nExecStart=/usr/bin/sleep 8888\n' > /run/systemd/system/thd.service
sc daemon-reload
echo "== F a service that only holds the delegated part"; sc start thd; H=$C/thrianta.slice/thh.service; mk $H no; churn $H; more $H
sc restart thd; sleep .5; st daemon-restart $H; sc stop thd; sleep .3; st daemon-stopped $H; echo "$(systemctl is-active thh)"; sc start thd
sc stop thh; st stop-refused $H; echo 'Nice=1' >> /run/systemd/system/thh.service; sc daemon-reload; sc start thh; st unit-file-changed $H
kill -9 $(cat $H/holder/cgroup.procs); sleep .7; st holder-killed $H; echo "$(systemctl is-active thh)"
I
for p in $(cat $C/box/cgroup.procs); do echo $p > $C/cgroup.procs; done
nsenter -t $P -p -m -C sh /tmp/probe.sh
echo "== log"; grep -iE "delegat|thrianta|thdeleg|ignor" /tmp/sd.log | tail -20; tail -5 /tmp/sd.log
