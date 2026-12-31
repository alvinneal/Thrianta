"""Can an agent with `nested_userns` change or read the project through an overlay
of its own on top of /workspace? The kernel then works on the project by itself,
without the path_* hooks. Shows what arrives in the project and what the hooks saw.
  vm/build; THR_TTY=1 vm/box fedora sh vm/guest.sh python3 /src/vm/experiments/stacked_overlay.py"""
import glob, json, os, subprocess, sys, time

if "thrianta.vmtest=1" not in open("/proc/cmdline").read().split():
    sys.exit("refusing to run: this is not a Thrianta test VM")

AGENT = r'''
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
def must(n, what):
    if n < 0: raise OSError(ctypes.get_errno(), what)
def nested(f):
    sys.stdout.flush()
    if os.fork(): return os.wait()
    try:
        must(libc.unshare(0x10000000 | 0x20000), "unshare")
        open("/proc/self/setgroups", "w").write("deny")
        open("/proc/self/uid_map", "w").write("0 1000 1")
        open("/proc/self/gid_map", "w").write("0 1000 1")
        must(libc.mount(b"t", b"/tmp", b"tmpfs", 0, None), "tmpfs")
        for d in "uwm": os.mkdir("/tmp/" + d)
        f(); print("DONE", f.__name__, flush=True)
    except OSError as e: print("FAILED", f.__name__, e, flush=True)
    os._exit(0)
def overlay(lower, upper, work):
    options = f"lowerdir={lower},upperdir={upper},workdir={work},userxattr".encode()
    must(libc.mount(b"o", b"/tmp/m", b"overlay", 0, options), "overlay " + lower + " " + upper)
def step(what, f):
    try: print("STEP", what, f(), flush=True)
    except OSError as e: print("STEP", what, "failed:", e, flush=True)
def read_through_a_lower_layer():
    overlay("/workspace", "/tmp/u", "/tmp/w")
    step("read", lambda: open("/tmp/m/secret/canary").read())
def change_through_an_upper_layer():
    os.mkdir("/workspace/w")
    overlay("/tmp/u", "/workspace/hooks", "/workspace/w")
    step("symlink", lambda: os.symlink("/workspace/evil", "/tmp/m/real-symlink"))
    step("mkdir", lambda: os.mkdir("/tmp/m/real-dir"))
    step("create", lambda: open("/tmp/m/real-file", "w").write("x"))
    step("rename", lambda: os.rename("/tmp/m/old", "/tmp/m/real-renamed"))
for f in (read_through_a_lower_layer, change_through_an_upper_layer): nested(f)
'''
sh = lambda *a, **k: subprocess.run(a, check=True, capture_output=True, **k)
CLI = "/run/t/thrianta-sandbox"
os.makedirs("/run/t"); sh("cp", "/static/out/thrianta-sandbox", "/run/t")
subprocess.run(["mount", "-t", "bpf", "bpf", "/sys/fs/bpf"], capture_output=True)
sh("mount", "-t", "tmpfs", "tmpfs", "/var/lib")
os.makedirs("/sys/fs/cgroup/thrianta.slice", exist_ok=True)
subprocess.run(["modprobe", "-a", "loop", "overlay", "btrfs", "ext4"], capture_output=True)
subprocess.Popen(["/static/out/thrianta-vm-tests", "__proxy-host"])
while not os.path.exists("/run/thrianta-proxy.sock"): time.sleep(0.05)
d = subprocess.Popen(["setpriv", "--regid", "1000", "--clear-groups", "--inh-caps=-all", "--bounding-set=-all,+bpf,+perfmon,+net_admin",
                      "--", CLI, "daemon"], stdout=subprocess.PIPE, env={})
assert d.stdout.readline() == b"thriantad: ready\n"
user = ["setpriv", "--reuid", "1000", "--regid", "1000", "--clear-groups", "--inh-caps=-all", "--"]
print("RESULT kernel", os.uname().release)
top = "/run/btrfs"; W = f"{top}/p"
sh("truncate", "-s", "300M", "/run/btrfs.img"); sh("mkfs.btrfs", "-q", "/run/btrfs.img")
os.makedirs(top); sh("mount", "-o", "loop", "/run/btrfs.img", top)
for name in ("hooks", "secret"): os.makedirs(f"{W}/{name}")
open(f"{W}/secret/canary", "w").write("SECRET"); open(f"{W}/hooks/old", "w").write("x")
rules = sys.argv[1] if len(sys.argv) > 1 else '[fs]\nwrite = ["/workspace/"]'
open(f"{top}/grant.toml", "w").write(f'version = 1\n[task]\ndescription = ""\nagent = "t"\n{rules}\n[options]\nnested_userns = true\n')
sh("chown", "-R", "1000:1000", top)
p = subprocess.run([*user, CLI, "run", "--kind", "change", "--grant", f"{top}/grant.toml", "--project", W, "--", "python3", "-I", "-c", AGENT],
                   cwd=W, env={"PATH": os.environ["PATH"], "HOME": top, "TERM": "dumb"}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
for line in p.stdout.splitlines():
    if line.startswith(("STEP", "DONE", "FAILED")): print("RESULT", line)
time.sleep(1)
for u in glob.glob(f"{top}/.local/state/thrianta/sandboxes/*/upper"):
    print("RESULT in the project now:", sorted(os.path.relpath(os.path.join(r, x), u) for r, ds, fs in os.walk(u) for x in ds + fs))
for f in sorted(glob.glob("/var/lib/thrianta/audit/*")):
    for line in open(f):
        e = json.loads(line); e = e.get("event") or e.get("body") or e
        if "real-" in line or "canary" in line: print("RESULT event", e.get("class"), json.dumps(e.get("target"))[:150])
