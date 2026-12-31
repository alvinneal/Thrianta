"""PRF-01, PRF-02: wall clock of three workloads
  bare       no Thrianta programs loaded, in a cgroup as systemd makes it
  uncounted  the same in the root cgroup, as nothing runs on a complete system
  host       programs loaded and a sandbox alive, workload outside of it
  observed   workload started with `run --no-isolate`
  sandboxed  workload started with `run`, from the start of the sandbox to its end
Two more, not for "build", split the cost: "overlay" is an overlay like the sandbox's,
with nothing else of it, and "both" is that, observed. Then the kernel's own count
of the time in each BPF program, in a round of its own, as counting costs time too.
Rounds are interleaved, so that drift hits every case alike. See vm/overhead."""
import ctypes, functools, http.server, os, shutil, ssl, statistics, subprocess, sys, threading, time

if "thrianta.vmtest=1" not in open("/proc/cmdline").read().split():
    sys.exit("refusing to run: this is not a Thrianta test VM")
BUDGET = int(sys.argv[1]) if len(sys.argv) > 1 else 60  # seconds of measuring
CLI, W = "/run/t/thrianta-sandbox", "/run/b"
P, WORK = f"{W}/p", sys.argv[2]  # the project; the workload
sh = lambda *a, **k: subprocess.run(a, check=True, capture_output=True, **k)
os.makedirs("/run/t"); os.makedirs(W)
sh("cp", "/static/out/thrianta-sandbox", "/run/t")
subprocess.run(["mount", "-t", "bpf", "bpf", "/sys/fs/bpf"], capture_output=True)
sh("mount", "-t", "tmpfs", "tmpfs", "/var/lib")
os.makedirs("/sys/fs/cgroup/thrianta.slice", exist_ok=True)
os.makedirs(f"{W}/in"); os.makedirs(P)
for i in range(4000):
    d = f"{W}/in/d{i % 200}"; os.makedirs(d, exist_ok=True)
    with open(f"{d}/f{i}.js", "w") as f: f.write("x" * 2000)
sh("tar", "cf", f"{P}/in.tar", "-C", f"{W}/in", ".")
# The guest reads its root over 9p without a cache. Time spent there would hide
# the overhead, so everything the build uses is put into memory first.
def to_memory(path):
    copy = f"/run/m{path}"
    if os.path.exists(copy): return
    os.makedirs(os.path.dirname(copy), exist_ok=True)
    sh("cp", "-a" if os.path.isdir(path) else "-aL", path, copy); sh("mount", "--bind", copy, path)
if WORK == "npm":
    npm = os.path.dirname(os.path.dirname(os.path.realpath(shutil.which("npm"))))
    hot = [shutil.which("node"), npm]
else:
    hot = [shutil.which(b) for b in ("unshare", "sh", "mount", "mkdir", "true")]
sysroot = sh("rustc", "--print", "sysroot", text=True).stdout.strip()
gcc = os.path.dirname(sh("gcc", "-print-prog-name=collect2", text=True).stdout.strip())
bins = [shutil.which(b) for b in ("rustc", "cargo", "gcc", "ld", "tar", "grep", "python3", "rm")] + [f"{gcc}/collect2"]
bins += [h for h in hot if os.path.isfile(h)]
libs = {w for b in bins for w in sh("ldd", b, text=True).stdout.split() if w.startswith("/")}
for f in sorted({os.path.realpath(x) for x in [*bins, *libs, *hot]}): to_memory(f)
to_memory(f"{sysroot}/lib/rustlib/x86_64-unknown-linux-gnu")
sh("tar", "xf", sys.argv[3], "-C", "/run/m")
for d in ("/cargo/registry", "/src"): sh("mount", "--bind", f"/run/m{d}", d)
print("RESULT in memory", sh("du", "-shx", "/run/m", text=True).stdout.split()[0], flush=True)
# Many small files without pause, a compiler run, and an installation.
FILES = ["python3", "-c", """
import subprocess, shutil, os
for i in range(8):
    os.mkdir('o'); subprocess.run(['tar', 'xf', 'in.tar', '-C', 'o'], check=True)
    subprocess.run(['grep', '-r', 'y', 'o']); shutil.rmtree('o')
"""]
BUILD = ["cargo", "build", "--quiet", "--offline", "--locked", "--manifest-path", "/src/Cargo.toml",
         "-p", "thrianta-common", "--target-dir", "target"]
NPM = ["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund", "--registry", "https://registry.example:8443/", "--cafile", "ca.pem"]


class Registry(http.server.SimpleHTTPRequestHandler):
    """The packages that vm/Containerfile.agents downloaded, over TLS as from the real one."""
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass


if WORK == "npm":
    for f in ("package.json", "package-lock.json"): shutil.copy(f"/bench/npm/{f}", P)
    sh("cp", "-a", "/bench/registry", f"{W}/registry")
    sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2", "-subj", "/CN=registry.example",
       "-addext", "subjectAltName=DNS:registry.example", "-keyout", f"{W}/key.pem", "-out", f"{P}/ca.pem")
    open(f"{W}/hosts", "w").write("127.0.0.1 localhost registry.example\n")
    sh("mount", "--bind", f"{W}/hosts", "/etc/hosts"); sh("ip", "link", "set", "lo", "up")
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 8443), functools.partial(Registry, directory=f"{W}/registry"))
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); tls.load_cert_chain(f"{P}/ca.pem", f"{W}/key.pem")
    server.socket = tls.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=server.serve_forever, daemon=True).start()
sh("chown", "1000:1000", W); sh("chown", "-R", "1000:1000", P)
ENV = {"PATH": os.environ["PATH"], "HOME": W, "CARGO_HOME": os.environ.get("CARGO_HOME", "/cargo")}
GRANT = f'version = 1\n[task]\ndescription = ""\nagent = "bench"\n[env]\npass = ["CARGO_HOME"]\n[limits]\ncpu_pct = 400\nmemory_mb = 2048\n' \
        '[fs]\nextra_ro_binds = ["/src", "/cargo/registry"]\n' \
        'write = ["/workspace/"]\nask = ["/workspace/.git/config"]\nread_only = ["/workspace/.git/hooks/"]\n' \
        '[net]\nallow_hosts = ["registry.example:8443"]\nallow_private = ["registry.example:8443"]\n'
open(f"{W}/g", "w").write(GRANT)
user = lambda c: ["setpriv", "--reuid", "1000", "--regid", "1000", "--clear-groups", "--inh-caps=-all", "--"] + c
run_in = lambda c, *how: [CLI, "run", *(how or ["--kind", "change"]), "--grant", f"{W}/g", "--"] + c

# On a system with systemd, everything a user runs is in a cgroup whose memory and
# processes are counted, and that costs time as well. In this VM nothing is, so
# "bare" gets such a cgroup too. "uncounted" is without it.
SESSION = "/sys/fs/cgroup/user.slice/session.scope"
open("/sys/fs/cgroup/cgroup.subtree_control", "w").write("+memory +pids")
os.makedirs(os.path.dirname(SESSION))
open(os.path.dirname(SESSION) + "/cgroup.subtree_control", "w").write("+memory +pids")
os.makedirs(SESSION)


def timed(cmd, session=True):
    subprocess.run(["rm", "-rf", *(f"{P}/{d}" for d in ("target", "o", "node_modules")), f"{W}/.npm", f"{W}/.local/state"])
    join = ["sh", "-c", f'echo $$ >{SESSION if session else "/sys/fs/cgroup"}/cgroup.procs; exec "$@"', "sh"]
    t = time.monotonic()
    r = subprocess.run(join + user(cmd), env=ENV, cwd=P, capture_output=True, text=True)
    t = time.monotonic() - t
    # The daemon may still be writing. Its work must not be timed as the next case.
    while cmd[0] == CLI and len(subprocess.run([CLI, "ls"], capture_output=True).stdout.splitlines()) > 1:
        time.sleep(.05)
    if r.returncode: sys.exit("RESULT failed: " + r.stderr[-600:])
    return t

def daemon():
    d = subprocess.Popen(["setpriv", "--regid", "1000", "--clear-groups", "--inh-caps=-all",
        "--bounding-set=-all,+bpf,+perfmon,+net_admin", "--", "/run/t/thrianta-sandbox", "daemon"], stdout=subprocess.PIPE, env={})
    assert d.stdout.readline() == b"thriantad: ready\n"
    return d

work = {WORK: {"files": FILES, "build": BUILD, "npm": NPM}[WORK]}
CASES = ("uncounted", "bare", "host", "observed", "sandboxed") if WORK == "build" else ("uncounted", "bare", "overlay", "host", "observed", "both", "sandboxed")
OVERLAY = ["unshare", "-Urm", "sh", "-c", f"""mkdir -p {W}/.local/state/u {W}/.local/state/w
mount -t overlay overlay -o userxattr,lowerdir={P},upperdir={W}/.local/state/u,workdir={W}/.local/state/w {P} && cd {P} &&
exec unshare -U --map-user=1000 --map-group=1000 -- "$@" """, "sh"]


def in_programs():
    """Calls of our BPF programs and the nanoseconds in them, by name."""
    call = lambda cmd, a: ctypes.CDLL(None, use_errno=True).syscall(321, cmd, a, len(a))  # bpf(2) on x86_64
    out, id = {}, 0
    while True:
        a = ctypes.create_string_buffer(id.to_bytes(4, sys.byteorder), 64)
        if call(11, a) != 0: return out  # BPF_PROG_GET_NEXT_ID
        id = int.from_bytes(a.raw[4:8], sys.byteorder)
        fd = call(13, ctypes.create_string_buffer(id.to_bytes(4, sys.byteorder), 64))  # BPF_PROG_GET_FD_BY_ID
        info = ctypes.create_string_buffer(224)
        a = b"".join((fd.to_bytes(4, sys.byteorder), len(info).to_bytes(4, sys.byteorder), ctypes.addressof(info).to_bytes(8, sys.byteorder)))
        assert call(15, ctypes.create_string_buffer(a, 64)) == 0  # BPF_OBJ_GET_INFO_BY_FD
        os.close(fd)
        name = info.raw[64:80].split(b"\0")[0].decode()
        if name.startswith("thr_"): out[name] = [int.from_bytes(info.raw[at:at + 8], sys.byteorder) for at in (200, 192)]


def cpu_time(cmd):
    """Seconds of processor time that each of our processes needs meanwhile, by role."""
    seen, done = {}, threading.Event()

    def look():
        while not done.wait(.05):
            for pid in filter(str.isdigit, os.listdir("/proc")):
                try:
                    args = open(f"/proc/{pid}/cmdline").read().split("\0")
                    if "thrianta" not in args[0] and args[1][:2] != "__": continue
                    f = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
                    seen.setdefault(pid, [args[1][:9], int(f[11]) + int(f[12]), 0])[2] = int(f[11]) + int(f[12])
                except (OSError, IndexError): pass
    before = {pid: 0 for pid in os.listdir("/proc")}
    watcher = threading.Thread(target=look); watcher.start()
    t = timed(cmd); done.set(); watcher.join()
    roles = {}
    for pid, (role, first, last) in seen.items():
        roles[role] = roles.get(role, 0) + last - (first if pid in before else 0)
    return t, {k: round(v / os.sysconf("SC_CLK_TCK"), 2) for k, v in sorted(roles.items(), key=lambda x: -x[1])}


times = {(w, c): [] for w in work for c in CASES}
subprocess.Popen(["/static/out/thrianta-vm-tests", "__proxy-host"])  # what systemd does on a complete system
while not os.path.exists("/run/thrianta-proxy.sock"): time.sleep(0.05)
for w in work: timed(work[w])  # warm the caches
AUDIT = "/var/lib/thrianta/audit"
events, size, lost = 0, 0, []
start, r = time.monotonic(), 0
while time.monotonic() - start < BUDGET:
    r += 1
    for w, c in work.items():
        for case in ("bare", "uncounted") if r % 2 else ("uncounted", "bare"):
            times[w, case].append(timed(c, case == "bare"))
        if "overlay" in CASES: times[w, "overlay"].append(timed(OVERLAY + c))
    d = daemon()
    idle = subprocess.Popen(user(run_in(["sleep", "1000"], "--no-isolate")), env=ENV, cwd=P, stderr=subprocess.DEVNULL)
    time.sleep(.3)
    for w, c in work.items():
        how = {"host": c, "observed": run_in(c, "--no-isolate"), "sandboxed": run_in(c)}
        if "both" in CASES: how["both"] = run_in(OVERLAY + c, "--no-isolate")
        for case in (list(how) if r % 2 else list(how)[::-1]):
            times[w, case].append(timed(how[case]))
    idle.kill(); idle.wait(); time.sleep(.5); d.kill(); d.wait()
    for name in os.listdir(AUDIT):
        size += os.path.getsize(f"{AUDIT}/{name}")
        for line in open(f"{AUDIT}/{name}"):
            events += 1
            if "were lost" in line: lost.append(line.split('text":"')[1][:40])
    shutil.rmtree("/var/lib/thrianta")
    sh(CLI, "doctor", "--unload")
print("RESULT kernel", os.uname().release, "rounds", r)
for w in work:
    base = statistics.median(times[w, "bare"])
    for c in CASES:
        t = times[w, c]; m = statistics.median(t)
        print(f"RAW {c}", *(f"{x:.3f}" for x in t))
        print(f"RESULT {w:6} {c:9} median {m:6.2f} s  {100 * (m / base - 1):+5.1f} %  min {min(t):.2f} max {max(t):.2f}")
open("/proc/sys/kernel/bpf_stats_enabled", "w").write("1")
d = daemon()
one = work[WORK]
counted = {"observed": run_in(one, "--no-isolate"), "sandboxed": run_in(one)}
if "both" in CASES: counted["both"] = run_in(OVERLAY + one, "--no-isolate")
for case, c in counted.items():
    before = in_programs(); (t, cpu) = cpu_time(c); after = in_programs()
    spent = sorted(((n[1] - before[p][1], n[0] - before[p][0], p) for p, n in after.items()), reverse=True)
    print(f"RESULT {case}: {sum(s for s, _, _ in spent) / 1e9:.3f} s of {t:.2f} s in {sum(n for _, n, _ in spent)} calls of BPF programs:",
          ", ".join(f"{p[4:]} {s / 1e6:.0f} ms/{n}" for s, n, p in spent[:7]))
    print(f"RESULT {case}: processor time of", cpu)
if "overlay" in CASES:
    print("RESULT start and end of the overlay alone:", " ".join(f"{timed(OVERLAY + ['true']):.2f}" for _ in range(5)), "s")
print("RESULT start and end of a sandbox:", " ".join(f"{timed(run_in(['true'])):.2f}" for _ in range(5)), "s")
d.kill(); d.wait()
print("RESULT events per round", events // r, "bytes per event", size // events, "lost:", lost[:5])
