"""Which common programs miss something in the sandbox, compared to outside of
it. /proc has only processes there (LCH-05), so no meminfo, cpuinfo or stat.
  vm/build; THR_TTY=1 vm/box agents sh vm/guest.sh python3 /src/vm/experiments/tools.py"""
import os, subprocess, sys, time

if "thrianta.vmtest=1" not in open("/proc/cmdline").read().split():
    sys.exit("refusing to run: this is not a Thrianta test VM")
CLI, W = "/run/t/thrianta-sandbox", "/run/b/p"
sh = lambda *a, **k: subprocess.run(a, check=True, capture_output=True, **k)
os.makedirs("/run/t"); os.makedirs(W)
sh("cp", "/static/out/thrianta-sandbox", "/run/t"); sh("chown", "-R", "1000:1000", "/run/b")
subprocess.run(["mount", "-t", "bpf", "bpf", "/sys/fs/bpf"], capture_output=True)
sh("mount", "-t", "tmpfs", "tmpfs", "/var/lib")
os.makedirs("/sys/fs/cgroup/thrianta.slice", exist_ok=True)
subprocess.Popen(["/static/out/thrianta-vm-tests", "__proxy-host"])
while not os.path.exists("/run/thrianta-proxy.sock"): time.sleep(0.05)
d = subprocess.Popen(["setpriv", "--regid", "1000", "--clear-groups", "--inh-caps=-all", "--bounding-set=-all,+bpf,+perfmon,+net_admin",
                      "--", CLI, "daemon"], stdout=subprocess.PIPE, env={})
assert d.stdout.readline() == b"thriantad: ready\n"
TOOLS = {
    "ps": ["ps", "-e"], "ps aux": ["ps", "aux"], "top": ["top", "-b", "-n1"], "free": ["free"], "uptime": ["uptime"], "nproc": ["nproc"], "pgrep": ["pgrep", "-l", "."],
    "df": ["df", "/workspace"], "id": ["id"], "whoami": ["whoami"], "hostname": ["uname", "-n"], "date": ["date"], "mount": ["mount"],
    "python": ["python3", "-c", "import os, multiprocessing as m, tempfile, socket; print(os.cpu_count(), m.cpu_count(), tempfile.gettempdir(), socket.gethostname()); m.Pool(2).map(abs, [1]); m.Lock()"],
    "node": ["node", "-e", "const o=require('os'); console.log(o.cpus().length, o.availableParallelism(), o.totalmem()>0, o.freemem()>0, o.loadavg().length, o.uptime()>0, o.homedir(), o.userInfo().username, Object.keys(o.networkInterfaces()))"],
    "node workers": ["node", "-e", "const {Worker}=require('worker_threads'); new Worker('1',{eval:true}).on('exit',c=>console.log('worker',c)); require('child_process').fork('/dev/null').on('exit',c=>console.log('fork',c))"],
    "npm": ["npm", "--version"], "git": ["git", "--version"], "make": ["make", "-j", "--version"], "gcc": ["gcc", "--version"], "cargo": ["cargo", "--version"],
    "claude": ["claude", "--version"], "codex": ["codex", "--version"],
    "codex sandbox": ["codex", "sandbox", "--", "true"], "bwrap": ["bwrap", "--ro-bind", "/", "/", "true"],
}
user = ["setpriv", "--reuid", "1000", "--regid", "1000", "--clear-groups", "--inh-caps=-all", "--"]
env = {"PATH": os.environ["PATH"], "HOME": "/run/b", "TERM": "dumb"}
for name, tool in TOOLS.items():
    out = []
    for how in ([], [CLI, "run", "--kind", "change", "--"]):
        r = subprocess.run([*user, *how, *tool], cwd=W, env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL)
        lines = [l for l in (r.stdout + r.stderr).splitlines() if not how or "thrianta-sandbox: sandbox" not in l]
        out.append((r.returncode, lines))
    (a, _), (b, inside) = out
    print("RESULT", "same  " if a == b else "DIFFER", name, (a, b), " | ".join(inside[-(4 if a != b else 2):])[:300], flush=True)
