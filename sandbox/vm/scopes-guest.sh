#!/bin/bash
# The part of vm/scopes in the test VM: starts the systemd of /sd/NAME there, with that
# directory as its root, and goes on in there.
if [ "${1:-}" != inside ]; then
  R=/sd/$1 C=/sys/fs/cgroup
  mountpoint -q $C || mount -t cgroup2 none $C
  mountpoint -q /sys/fs/bpf || mount -t bpf none /sys/fs/bpf
  cat >/tmp/start.sh <<I
mount --bind $R $R; cd $R; mount -t proc proc proc; mount --rbind /dev dev; mount --rbind /sys sys
for d in run tmp var/lib var/log home; do mount -t tmpfs t \$d; done
mkdir -p run/systemd/system run/lock run/dbus run/old run/src var/lib/thrianta var/lib/systemd home/tester/project
chown -R 1777:1777 home/tester; chmod 700 home/tester; chmod 1777 tmp
tr -d - </proc/sys/kernel/random/uuid >run/machine-id; mount --bind run/machine-id etc/machine-id
cp /static/out/thrianta-sandbox run/program; mount --bind run/program usr/bin/thrianta-sandbox
cp /src/packaging/systemd/* run/systemd/system/; cp /src/vm/scopes-guest.sh run/
cd run/systemd/system
printf '[Unit]\nDefaultDependencies=no\nAllowIsolate=yes\nWants=dbus.socket thrianta-proxy.socket\n' >t.target
printf '[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/usr/bin/sleep 999\nMemoryMax=50M\n' >other.service
# The rest of the system is not there to wait for.
for u in thriantad.service thrianta-proxy.socket thrianta-proxy@.service; do sed -i 's/^\[Unit\]/[Unit]\nDefaultDependencies=no/' \$u; done
cd $R; pivot_root . run/old; umount -l /run/old
export container=vmtest; exec /usr/lib/systemd/systemd --unit=t.target --log-target=console --log-level=info
I
  unshare -m -p --propagation private --fork sh /tmp/start.sh >/tmp/systemd.log 2>&1 &
  for _ in $(seq 100); do P=$(head -n 1 $C/init.scope/cgroup.procs 2>/dev/null); [ -z "$P" ] || break; sleep .1; done
  [ -n "$P" ] || { echo "FAIL systemd did not start"; tail -n 20 /tmp/systemd.log; exit 1; }
  sleep 1
  nsenter -t "$P" -m -p env -i PATH=/usr/bin:/usr/sbin:/bin:/sbin /bin/bash /run/scopes-guest.sh inside "${2:-}"
  grep -iE "sbx-|thrianta" /tmp/systemd.log | grep -iE "fail|denied|refus|warn" | tail -n 8
  exit
fi

C=/sys/fs/cgroup/thrianta.slice bad=0
ok() { if eval "$2"; then echo "PASS $1"; else echo "FAIL $1 $(eval "${3:-true}" 2>&1 | tail -n 12)"; bad=1; fi; }
until_() { for _ in $(seq 100); do eval "$1" && return; sleep .05; done; return 1; }
how=--no-isolate
as() { setpriv --reuid=1777 --regid=1777 --groups=990 env HOME=/home/tester USER=tester PATH=/usr/bin:/bin "$@"; }
agent() { (cd /home/tester/project; exec setpriv --reuid=1777 --regid=1777 --groups=990 env HOME=/home/tester USER=tester PATH=/usr/bin:/bin \
  thrianta-sandbox run $how --grant /home/tester/grant.toml -- /bin/sh -c "$1") >/tmp/agent 2>&1 & 
  until_ 'grep -q "^ready" /tmp/agent'; id=$(as thrianta-sandbox ls | cut -c1-32); H=$C/sbx-$id.scope; }
limits() { echo "$(cat $H/memory.max $H/memory.swap.max $H/pids.max $H/cpu.max $H/cgroup.freeze $H/io.max | tr '\n' ' ')$(stat -c '%i %U %a' $H) $(grep populated $H/run/cgroup.events) $(cat $H/run/cgroup.procs | wc -l)"; }
same() { ok "limits stay: $1" '[ "$id" ] && [ "$(limits)" = "$was" ]' 'echo "$was"; limits'; }
log() { journalctl -u thriantad --no-pager 2>/dev/null | tail -n 5; }
gone() { until_ '! ls $C | grep -q sbx-' && until_ '! systemctl list-units --all --no-legend "sbx-*" | grep -q .' && until_ '! pgrep -f "[/]proc/self/exe hold" >/dev/null'; }
last() { grep -h '"sandbox.killed"' /var/lib/thrianta/audit/*.jsonl 2>/dev/null | tail -n 1; }

until_ 'systemctl is-active -q dbus.socket 2>/dev/null' || { echo "FAIL systemd is not ready"; exit 1; }
systemctl --version | head -n 1
printf 'version = 1\n[task]\ndescription = ""\nagent = "a"\n[limits]\nmemory_mb = 80\npids = 30\ncpu_pct = 150\n' >/home/tester/grant.toml
chown 1777 /home/tester/grant.toml
systemctl start thriantad; ok "the daemon starts" 'systemctl is-active -q thriantad' 'systemctl status thriantad'
# DMN-11: nothing is left, also after systemd and the daemon both began again.
if [ "${2:-}" ]; then
  # With all there is around a sandbox, also its proxy.
  how="--kind change --project /home/tester/project"
  for n in $(seq "$2"); do
    t0=$(date +%s%N); step() { T="$T $1 $((($(date +%s%N) - t0) / 1000000))"; }; T=
    agent 'echo ready; sleep 9999'; step started
    [ "$n" != 1 ] || { cat /tmp/agent; systemctl list-units --no-legend "thrianta-proxy@*"; cat $H/run/cgroup.procs | wc -l; }
    [ -d $H/run ] || { echo "FAIL $n: no sandbox"; cat /tmp/agent; bad=1; break; }
    systemctl daemon-reload; systemctl daemon-reexec; systemctl set-property --runtime user.slice CPUWeight=$((n % 90 + 5)); step systemd
    until_ 'systemctl is-active -q thriantad'; systemctl reset-failed thriantad; systemctl restart thriantad; step daemon
    until_ 'as thrianta-sandbox ls 2>/dev/null | grep -q $id'; step known; as thrianta-sandbox kill $id
    # The kill has returned. Who is still in there, and for how long?
    k0=$(date +%s%N); left=$(cat $H/cgroup.procs $H/run/cgroup.procs $H/run/*/cgroup.procs 2>/dev/null | tr '\n' ' ')
    if [ "$left" ]; then
      for p in $left; do who="$who $(tr '\0' ' ' </proc/$p/cmdline 2>/dev/null | cut -c1-40)($(sed -n 's/^State:.\(.\).*/\1/p' /proc/$p/status 2>/dev/null))"; done
      until_ '[ -z "$(cat $H/cgroup.procs $H/run/cgroup.procs $H/run/*/cgroup.procs 2>/dev/null)" ]'
      busy=$((busy + 1)); echo "round $n: at the return of kill still there:$who; empty after $((($(date +%s%N) - k0) / 1000000)) ms"; who=
    fi
    step killed
    gone && step gone && { [ $((n % 10)) != 0 ] || echo "$n done after $SECONDS s; ms:$T"; continue; }
    bad=1; echo "FAIL $n: something is left"; ls $C; systemctl status --no-pager "sbx-$id.scope"; systemctl show -p ActiveState,SubState,ControlGroup,Result,Job sbx-$id.scope
    for f in $H/cgroup.events $H/cgroup.procs $H/run/cgroup.events $H/run/cgroup.procs; do echo "$f: $(cat $f 2>&1 | tr '\n' ' ')"; done
    systemctl list-jobs --no-legend; pgrep -af "hold|sleep"; as thrianta-sandbox ls; journalctl --no-pager 2>/dev/null | tail -n 25; break
  done
  echo "$n of $2 rounds on $(uname -r); a process was there when kill returned: ${busy:-0}"; [ $bad = 0 ] && echo "SCOPES-PASSED"; exit
fi
begun=$(date +%s%N); agent 'echo ready; sleep 9999'; echo "MEASURED a start takes $((($(date +%s%N) - begun) / 1000000)) ms"
ok "the sandbox is a scope" '[ "$(systemctl show -P ActiveState sbx-$id.scope)$(systemctl show -P Delegate sbx-$id.scope)" = activeyes ]' 'cat /tmp/agent; ls $C'
[ $bad = 0 ] || exit 1
was=$(limits); echo "limits: $was"
ok "with the limits of the grant" '[[ $was == "83886080 0 31 150000 100000 0"*"root 755 populated 1 "* ]]'
systemctl daemon-reload; same daemon-reload
echo 1 >$H/cgroup.freeze; was=$(limits); systemctl daemon-reload; same "daemon-reload while paused"; echo 0 >$H/cgroup.freeze; was=$(limits)
systemctl start other; systemctl set-property --runtime other.service MemoryMax=60M CPUWeight=50; systemctl set-property --runtime system.slice CPUWeight=50; systemctl stop other
same "other units"; systemctl daemon-reload; same "daemon-reload after that"
systemctl set-property --runtime thrianta.slice CPUWeight=90; same "a property of the slice"
systemctl daemon-reexec; until_ 'systemctl is-active -q thriantad'; same daemon-reexec
systemctl restart thriantad; same "restart of the daemon"
ok "and it knows the sandbox" 'as thrianta-sandbox ls | grep -q $id' log
systemctl kill -s KILL thriantad; sleep .2; same "the daemon is killed"; until_ 'as thrianta-sandbox ls 2>/dev/null | grep -q $id'
ok "it is started again and knows the sandbox" 'as thrianta-sandbox ls | grep -q $id' log
systemctl stop thriantad; same "the daemon is stopped"; systemctl daemon-reload; same "daemon-reload without the daemon"
# Another version: other kernel programs, and another unit.
before=$(ls /sys/fs/bpf/thrianta); LC_ALL=C sed 's#Dual BSD/GPL#Dual MIT/GPL#g' /run/program >/run/other; chmod 755 /run/other
mount --bind /run/other /usr/bin/thrianta-sandbox; sed -i 's/^LockPersonality=yes/&\nNice=1/' /run/systemd/system/thriantad.service
systemctl daemon-reload; systemctl start thriantad
ok "another version takes over" '[ "$(ls /sys/fs/bpf/thrianta)" != "$before" ] && as thrianta-sandbox ls | grep -q $id' 'systemctl status thriantad'
same "version takeover"
as thrianta-sandbox kill $id; ok "a kill leaves nothing" gone 'ls $C; systemctl list-units --all "sbx-*"; pgrep -af hold'

agent 'echo ready; i=0; while [ $i -lt 40 ]; do sleep 9999 & i=$((i+1)); done; sleep 1; kill $(jobs -p)'
until_ '! kill -0 $! 2>/dev/null'; ok "the end leaves nothing" gone 'ls $C'
ok "what was counted is in the log" 'last | grep -q "new processes refused at the process limit"' last

agent 'echo ready; sleep 9999'; systemctl stop sbx-$id.scope; ok "stopping one scope ends that sandbox" gone; ok "and the daemon sees it" 'until_ "! as thrianta-sandbox ls | grep -q $id"'
agent 'echo ready; sleep 9999'; systemctl stop thrianta.slice; ok "stopping the slice ends all" gone
until_ 'systemctl is-active -q thriantad && [ -d $C ] && as thrianta-sandbox ls >/dev/null 2>&1'; sleep 1.5; until_ 'as thrianta-sandbox ls >/dev/null 2>&1'
agent 'echo ready; sleep 9999'; ok "after that, a new one starts" '[ -d $H/run ]' 'cat /tmp/agent; log'
ok "and is observed" 'grep -h "\"proc.exec\"" /var/lib/thrianta/audit/*.jsonl | grep -q $id' 'ls /var/lib/thrianta/audit'
systemctl stop thriantad; pkill -f "sleep 9999"; sleep .3; ok "without the daemon, what was counted stays" '[ -e $H/pids.events ]'
systemctl start thriantad; ok "until it is back" gone
[ $bad = 0 ] && echo "SCOPES-PASSED"
