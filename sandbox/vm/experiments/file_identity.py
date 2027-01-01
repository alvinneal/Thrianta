"""D8: what can a file rule compare? Shows, for the same file, the path that the
kernel hooks see from the process's root, the way from the top of the project's
file system, and the inode number, while an agent does what `nested_userns`
allows, and while a file is edited for the first time.
  vm/build; THR_TTY=1 vm/box fedora sh vm/guest.sh python3 /src/vm/experiments/file_identity.py"""
import glob, json, os, subprocess, sys, time

if "thrianta.vmtest=1" not in open("/proc/cmdline").read().split():
    sys.exit("refusing to run: this is not a Thrianta test VM")

AGENT = r'''
import ctypes, os, subprocess, sys, time
libc = ctypes.CDLL(None, use_errno=True)
def must(n, what):
    if n < 0: raise OSError(ctypes.get_errno(), what)
def mount(a, b, flags, kind=None): must(libc.mount(a.encode(), b.encode(), kind, flags, None), f"mount {a} {b}")
BIND, REC = 4096, 16384
def nested(f):
    """f in a child with a user and mount namespace of its own."""
    sys.stdout.flush()
    if os.fork(): return os.wait()
    try:
        must(libc.unshare(0x10000000 | 0x20000), "unshare")
        open("/proc/self/setgroups", "w").write("deny")
        open("/proc/self/uid_map", "w").write("0 1000 1")
        f()
        print("DONE", f.__name__, flush=True)
    except OSError as e: print("FAILED", f.__name__, e, flush=True)
    os._exit(0)
def write(path, **k): os.close(os.open(path, os.O_WRONLY | os.O_CREAT, 0o755, **k))

def plain(): write("/workspace/.git/hooks/real-plain")
def bind_into_the_writable_directory():
    os.makedirs("/workspace/src/x", exist_ok=True)
    mount("/workspace/.git/hooks", "/workspace/src/x", BIND)
    write("/workspace/src/x/real-bind")
def bind_into_tmp():
    os.makedirs("/tmp/x", exist_ok=True)
    mount("/workspace/.git/hooks", "/tmp/x", BIND)
    write("/tmp/x/real-bind-tmp")
def chroot_without_any_mount():
    # A project with a directory of that name; only /workspace/src may be written.
    os.chroot("/workspace"); os.chdir("/")
    write("/workspace/src/real-chroot")
def detached_mount():
    os.makedirs("/tmp/y", exist_ok=True)
    mount("/workspace/.git", "/tmp/y", BIND)
    fd = os.open("/tmp/y", os.O_RDONLY)
    must(libc.umount2(b"/tmp/y", 2), "umount")
    write("hooks/real-detached", dir_fd=fd)
def read_a_denied_file():
    os.makedirs("/tmp/z", exist_ok=True)
    mount("/workspace/secret", "/tmp/z", BIND)
    open("/tmp/z/env-canary").read()
for f in (bind_into_the_writable_directory, bind_into_tmp, chroot_without_any_mount, detached_mount, read_a_denied_file): nested(f)
plain()

# The first edit of a file moves it from the copy to the layer above.
def edit(name):
    with open(name, "a") as f: f.write("x"); return os.fstat(f.fileno()).st_ino
print("STAT", [edit("first-edit"), edit("first-edit")], flush=True)
time.sleep(3)   # the test empties the kernel's caches now
print("STAT", [edit("first-edit"), edit("first-edit")], flush=True)
# How git changes its configuration.
subprocess.run(["git", "config", "user.x", "1"], check=True)
subprocess.run(["git", "config", "user.x", "2"], check=True)
if len(sys.argv) > 1:
    b = subprocess.run(["bwrap", "--unshare-all", "--ro-bind", "/", "/", "--bind", "/workspace", "/workspace", "--tmpfs", "/tmp", "--dev", "/dev",
                        "sh", "-c", "echo > /workspace/src/real-bwrap; echo > /tmp/real-bwrap-tmp"], capture_output=True, text=True)
    print("BWRAP", b.returncode, b.stderr.strip(), flush=True)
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
bwrap = subprocess.run(["sh", "-c", "command -v bwrap"], capture_output=True).returncode == 0
print("RESULT kernel", os.uname().release)
for fs in ("ext4", "btrfs"):
    top = f"/run/{fs}"; W = f"{top}/p"
    sh("truncate", "-s", "300M", f"/run/{fs}.img"); sh(f"mkfs.{fs}", "-q", f"/run/{fs}.img")
    os.makedirs(top); sh("mount", "-o", "loop", f"/run/{fs}.img", top)
    for name in ("src", "secret", "workspace/src"): os.makedirs(f"{W}/{name}")
    open(f"{W}/first-edit", "w").write("0" * 9000); open(f"{W}/secret/env-canary", "w").write("x")
    open(f"{top}/grant.toml", "w").write('version = 1\n[task]\ndescription = ""\nagent = "t"\n[options]\nnested_userns = true\n')
    sh("chown", "-R", "1000:1000", top)
    env = {"PATH": os.environ["PATH"], "HOME": top, "TERM": "dumb"}
    sh(*user, "git", "init", "-q", W, env=env)
    os.makedirs(f"{W}/.git/hooks", exist_ok=True); sh("chown", "-R", "1000:1000", top)
    before = {f: os.path.getsize(f) for f in glob.glob("/var/lib/thrianta/audit/*")}
    p = subprocess.Popen([*user, CLI, "run", "--kind", "change", "--grant", f"{top}/grant.toml", "--project", W, "--", "python3", "-I", "-c", AGENT, *["b"] * bwrap],
                         cwd=W, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    for line in p.stdout:
        if line.startswith("STAT") and before is not None and "dropped" not in before:
            before["dropped"] = 0
            time.sleep(1); sh("sync"); open("/proc/sys/vm/drop_caches", "w").write("3")
        print("RESULT", fs, line.rstrip())
    p.wait(); time.sleep(1)
    upper = [os.path.relpath(f, u) for u in glob.glob(f"{top}/.local/state/thrianta/sandboxes/*/upper") for r, _, n in os.walk(u) for f in (os.path.join(r, x) for x in n if x.startswith("real-"))]
    print("RESULT", fs, "really written in the project:", sorted(upper))
    for f in sorted(glob.glob("/var/lib/thrianta/audit/*")):
        with open(f) as log:
            log.seek(before.get(f, 0))
            for line in log:
                e = json.loads(line); e = e.get("event") or e.get("body") or e; t = next((v for k, v in (e.get("target") or {}).items() if isinstance(v, dict)), e.get("target") or {})
                path, cls = str(t.get("path")), e.get("class", "")
                if any(w in path for w in ("real-", "canary", "first-edit", "config")) and "/etc" not in path or "newroot" in path and cls != "file.open_read":
                    if cls in ("file.open_write", "file.create", "file.mkdir", "file.rename") or "canary" in path:
                        print("RESULT", fs, f"{cls:16} dev {t.get('dev')} ino {t.get('ino'):<8} {path} {t.get('other_path') or ''} {e.get('flags') or ''}")
