"""BPF-02: loads each program of an object by itself and prints what the
verifier says about its cost."""
import glob, os, re, subprocess, sys

if "thrianta.vmtest=1" not in open("/proc/cmdline").read().split():
    sys.exit("refusing to run: this is not a Thrianta test VM")
subprocess.run(["mount", "-t", "bpf", "bpf", "/sys/fs/bpf"], capture_output=True)
obj = max(glob.glob("/target/debug/build/thrianta-bpf/*/out/observe.bpf.o"), key=os.path.getmtime)
r = subprocess.run(["bpftool", "-d", "prog", "loadall", obj, "/sys/fs/bpf/v"], capture_output=True, text=True, errors="replace")
name = "?"
lines = (r.stdout + r.stderr).splitlines()
for i, l in enumerate(lines):
    if m := re.search(r"prog '(\w+)': (-- BEGIN|failed)", l):
        name = m[1]
    if "processed" in l and "insns" in l or "too large" in l or "failed to load" in l:
        print("RESULT", name, l.strip()[:150])
        if "too large" in l or "failed" in l:
            print("\n".join("RESULT   " + x[:150] for x in lines[max(0, i - 6):i]))
print("RESULT exit", r.returncode, len(lines))
