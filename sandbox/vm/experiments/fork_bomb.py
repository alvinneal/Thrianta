"""E16: what fills the memory of a fork bomb that is stopped at its limit for processes.
In a test VM: THR_TTY=1 vm/box ubuntu sh vm/guest.sh python3 -I /src/vm/experiments/fork_bomb.py"""
import os, signal, subprocess, sys, time

if "thrianta.vmtest=1" not in open("/proc/cmdline").read().split():
    sys.exit("refusing to run: this is not a Thrianta test VM")
BOMB = """import os, signal
open("/sys/fs/cgroup/bomb/cgroup.procs", "w").write("0")
os.setgid(1000); os.setuid(1000)
signal.signal(signal.SIGTERM, signal.SIG_IGN)
while True:
    try: os.fork()
    except OSError: pass
"""
G = "/sys/fs/cgroup/bomb/"
read = lambda f: open(G + f).read()
open("/sys/fs/cgroup/cgroup.subtree_control", "w").write("+memory +pids")
print(os.uname().release, "limit MB:", sys.argv[1:] or [1000])
for n in range(8):
    os.mkdir(G)
    for name, value in (("pids.max", "150"), ("memory.max", str(int((sys.argv[1:] or [1000])[0]) << 20)), ("memory.oom.group", "1")):
        open(G + name, "w").write(value)
    p = subprocess.Popen(["python3", "-I", "-c", BOMB])
    begun, most, at = time.monotonic(), 0, {}
    while time.monotonic() - begun < 6 and p.poll() is None:
        now = int(read("memory.current"))
        if now > most:
            most = now
            stat = dict(l.split() for l in read("memory.stat").splitlines())
            at = {k: round(int(stat[k]) / 2**20, 1) for k in ("anon", "file", "kernel", "kernel_stack", "pagetables", "percpu", "slab_unreclaimable", "sock") if k in stat}
            when = time.monotonic() - begun
        time.sleep(0.01)
    refused = read("pids.events").split()[1]
    print(f"run {n}: most {most / 2**20:.0f} MB after {when:.1f} s, at the end {int(read('memory.current')) / 2**20:.0f} MB, refused {refused},",
          read("memory.events").split()[-3:], at, flush=True)
    open(G + "cgroup.kill", "w").write("1")
    p.wait()
    while "populated 1" in read("cgroup.events"): time.sleep(0.01)
    os.rmdir(G)
