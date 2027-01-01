"""The guest's side of vm/demo."""
import base64, glob, json, os, shutil, subprocess, sys, time

if "thrianta.vmtest=1" not in open("/proc/cmdline").read().split():
    sys.exit("refusing to run: this is not a Thrianta test VM")
command = base64.b64decode(sys.argv[1]).decode().split("\0")[:-1]
subprocess.run(["mount", "-t", "bpf", "bpf", "/sys/fs/bpf"], capture_output=True)
subprocess.run(["mount", "-t", "tmpfs", "tmpfs", "/var/lib"], check=True)
os.makedirs("/run/t/home/project")
for d in ("/run/t/home", "/run/t/home/project"):
    os.chown(d, 1000, 1000)
shutil.copy("/static/out/thrianta-sandbox", "/run/t/")
os.makedirs("/sys/fs/cgroup/thrianta.slice", exist_ok=True)
open("/run/t/grant.toml", "w").write('version = 1\n[task]\ndescription = ""\nagent = "demo"\n[fs]\nwrite = ["/workspace/"]\n')

# As packaging/systemd/thriantad.service starts it.
daemon = subprocess.Popen(
    ["setpriv", "--regid", "1000", "--clear-groups", "--inh-caps=-all",
     "--bounding-set=-all,+bpf,+perfmon,+net_admin", "--no-new-privs", "--", "/run/t/thrianta-sandbox", "daemon"],
    env={}, stdout=subprocess.PIPE, text=True)
if daemon.stdout.readline() != "thriantad: ready\n":
    sys.exit("the daemon did not start")
subprocess.Popen(["/static/out/thrianta-vm-tests", "__proxy-host"])  # what systemd does on a complete system
while not os.path.exists("/run/thrianta-proxy.sock"): time.sleep(0.05)
print("\n=== the agent's own output", flush=True)
run = subprocess.run(
    ["setpriv", "--reuid", "1000", "--regid", "1000", "--clear-groups", "--inh-caps=-all", "--",
     "/run/t/thrianta-sandbox", "run", "--kind", "change", "--grant", "/run/t/grant.toml", "--", *command],
    env={"PATH": "/usr/bin:/bin", "HOME": "/run/t/home"}, cwd="/run/t/home/project")

deadline = time.monotonic() + 20
while True:
    raw = b"".join(open(f, "rb").read() for f in sorted(glob.glob("/var/lib/thrianta/audit/audit-*.jsonl")))
    events = [json.loads(l)["event"] for l in raw.splitlines(keepends=True) if l.endswith(b"\n") and b'"audit.checkpoint"' not in l]
    if any(e["class"] == "sandbox.killed" for e in events) or time.monotonic() > deadline:
        break
    time.sleep(0.1)
daemon.kill()

# Everything a program loads at its start. Counted here, not left out of the log.
NOISE = ("/usr/", "/lib", "/etc/", "/proc/", "/dev/", "/sys/")
def text(raw):
    """{"text": ...}, or {"b64": ...} when it is not valid UTF-8."""
    return next(iter(raw.values())) if raw else ""

hidden = 0
# What builds the sandbox is recorded, too: a hundred mounts and files.
started = next((i for i, e in enumerate(events) if text((e.get("proc") or {}).get("exe")).endswith("/thrianta-sandbox")), 0)
print(f"\n=== what the daemon recorded (exit status {run.returncode})")
for i, e in enumerate(events):
    if 0 < i < started and e["class"] != "sandbox.created":
        hidden += 1
        continue
    kind, t = next(iter((e.get("target") or {"other": {}}).items()))
    proc = e.get("proc") or {}
    path = text(t.get("path"))
    checked = e["class"] == "proc.exec" and not proc.get("argv")
    if checked or e["class"] == "file.open_read" and path.startswith(NOISE):
        hidden += 1
        continue
    if proc.get("argv"):
        what = " ".join(map(text, proc["argv"]))
    elif kind == "net":
        what = f'{t.get("ip") or t.get("host")} port {t.get("port")}'
    elif t.get("other_path"):
        what = f'{path} -> {text(t["other_path"])}'
    else:
        what = path or text(t.get("detail"))
    who = os.path.basename(text(proc.get("exe"))) or "-"
    # json.dumps escapes control characters (SEC-14).
    print(f'{e["class"]:16} {json.dumps(who)[1:-1]:12} {json.dumps(what)[1:-1][:120]}')
print(f"({hidden} not shown: making the sandbox, system file reads, exec checks; {len(events)} events in total)")
