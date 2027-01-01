"""PRF-01, PRF-02: wall clock of two workloads
  bare      no Thrianta programs loaded
  host      programs loaded and a sandbox alive, workload outside of it
  observed  workload started with `run --no-isolate`
Rounds are interleaved, so that drift hits every case alike. See vm/overhead."""
import os, shutil, statistics, subprocess, sys, time

if "thrianta.vmtest=1" not in open("/proc/cmdline").read().split():
    sys.exit("refusing to run: this is not a Thrianta test VM")
BUDGET = int(sys.argv[1]) if len(sys.argv) > 1 else 60  # seconds of measuring
CLI, W = "/run/t/thrianta-sandbox", "/run/b"
sh = lambda *a, **k: subprocess.run(a, check=True, capture_output=True, **k)
os.makedirs("/run/t"); os.makedirs(W)
sh("cp", "/target/release/thrianta-sandbox", "/target/release/thriantad", "/run/t")
subprocess.run(["mount", "-t", "bpf", "bpf", "/sys/fs/bpf"], capture_output=True)
sh("mount", "-t", "tmpfs", "tmpfs", "/var/lib")
os.makedirs("/sys/fs/cgroup/thrianta.slice", exist_ok=True)
os.makedirs(f"{W}/in"); os.chmod(W, 0o777)
for i in range(4000):
    d = f"{W}/in/d{i % 200}"; os.makedirs(d, exist_ok=True)
    with open(f"{d}/f{i}.js", "w") as f: f.write("x" * 2000)
sh("tar", "cf", f"{W}/in.tar", "-C", f"{W}/in", ".")
# The guest reads its root over 9p without a cache. Time spent there would hide
# the overhead, so everything the build uses is put into memory first.
def to_memory(path):
    copy = f"/run/m{path}"
    if os.path.exists(copy): return
    os.makedirs(os.path.dirname(copy), exist_ok=True)
    sh("cp", "-aL", path, copy); sh("mount", "--bind", copy, path)
sysroot = sh("rustc", "--print", "sysroot", text=True).stdout.strip()
gcc = os.path.dirname(sh("gcc", "-print-prog-name=collect2", text=True).stdout.strip())
bins = [shutil.which(b) for b in ("rustc", "cargo", "gcc", "ld", "tar", "grep", "python3", "rm")] + [f"{gcc}/collect2"]
libs = {w for b in bins for w in sh("ldd", b, text=True).stdout.split() if w.startswith("/")}
for f in sorted({os.path.realpath(x) for x in [*bins, *libs]}): to_memory(f)
to_memory(f"{sysroot}/lib/rustlib/x86_64-unknown-linux-gnu")
sh("tar", "xf", f"/target/bench-{sys.argv[2]}.tar", "-C", "/run/m")
for d in ("/cargo/registry", "/src"): sh("mount", "--bind", f"/run/m{d}", d)
print("RESULT in memory", sh("du", "-shx", "/run/m", text=True).stdout.split()[0], flush=True)
# Many small files, like `npm ci` (no network here), and a compiler run.
FILES = ["python3", "-c", f"""
import subprocess, shutil, os
for i in range(8):
    os.mkdir('{W}/o'); subprocess.run(['tar', 'xf', '{W}/in.tar', '-C', '{W}/o'], check=True)
    subprocess.run(['grep', '-r', 'y', '{W}/o']); shutil.rmtree('{W}/o')
"""]
BUILD = ["cargo", "build", "--quiet", "--offline", "--locked", "--manifest-path", "/src/Cargo.toml",
         "-p", "thrianta-common", "--target-dir", f"{W}/target"]
ENV = {"PATH": os.environ["PATH"], "HOME": W, "CARGO_HOME": os.environ.get("CARGO_HOME", "/cargo")}
GRANT = f'version = 1\n[task]\ndescription = ""\nagent = "bench"\n[env]\npass = ["CARGO_HOME"]\n[limits]\ncpu_pct = 400\nmemory_mb = 2048\n'
open(f"{W}/g", "w").write(GRANT)
user = lambda c: ["setpriv", "--reuid", "1000", "--regid", "1000", "--clear-groups", "--inh-caps=-all", "--"] + c
run_in = lambda c: [CLI, "run", "--no-isolate", "--grant", f"{W}/g", "--"] + c

def timed(cmd):
    subprocess.run(["rm", "-rf", f"{W}/target", f"{W}/o"])
    t = time.monotonic()
    r = subprocess.run(user(cmd), env=ENV, cwd=W, capture_output=True, text=True)
    t = time.monotonic() - t
    # The daemon may still be writing. Its work must not be timed as the next case.
    while cmd[0] == CLI and len(subprocess.run([CLI, "ls"], capture_output=True).stdout.splitlines()) > 1:
        time.sleep(.05)
    if r.returncode: sys.exit("RESULT failed: " + r.stderr[-600:])
    return t

def daemon():
    d = subprocess.Popen(["setpriv", "--regid", "1000", "--clear-groups", "--inh-caps=-all",
        "--bounding-set=-all,+bpf,+perfmon,+net_admin", "--", "/run/t/thriantad"], stdout=subprocess.PIPE, env={})
    assert d.stdout.readline() == b"thriantad: ready\n"
    return d

work = {"files": FILES, "build": BUILD}
if len(sys.argv) > 2: work = {sys.argv[2]: work[sys.argv[2]]}
times = {(w, c): [] for w in work for c in ("bare", "host", "observed")}
for w in work: timed(work[w])  # warm the caches
AUDIT = "/var/lib/thrianta/audit"
events, size, lost = 0, 0, []
start, r = time.monotonic(), 0
while time.monotonic() - start < BUDGET:
    r += 1
    for w, c in work.items(): times[w, "bare"].append(timed(c))
    d = daemon()
    idle = subprocess.Popen(user(run_in(["sleep", "1000"])), env=ENV, stderr=subprocess.DEVNULL)
    time.sleep(.3)
    for w, c in work.items():
        for case in (("host", "observed") if r % 2 else ("observed", "host")):
            times[w, case].append(timed(run_in(c) if case == "observed" else c))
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
    for c in ("bare", "host", "observed"):
        t = times[w, c]; m = statistics.median(t)
        print(f"RESULT {w:6} {c:9} median {m:6.2f} s  {100 * (m / base - 1):+5.1f} %  min {min(t):.2f} max {max(t):.2f}")
print("RESULT events per round", events // r, "bytes per event", size // events, "lost:", lost[:5])
