"""E49: programs that compile code while they run, or are said to. Runs in a sandbox,
and prints as JSON what each of them said. Before each, it makes a directory with its
name, so that the log shows which refusals belong to it."""
import json, os, subprocess

CTYPES = "import ctypes; print(ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_int)(lambda n: n * 6)(7))"
CFFI = "import cffi; print(cffi.FFI().callback('int(int)', lambda n: n * 6)(7))"
# So often that a compiler finds it worth its time.
LOOP = "let s = 0; for (let i = 0; i < 3e6; i++) s += i % 3; console.log(s > 0 ? 42 : 0)"
DIGITS = r"(?<=n = )\d+"
RUNS = {
    "node": ["node", "-e", LOOP],
    "node --jitless": ["node", "--jitless", "-e", LOOP],
    "java": ["java", "--list-modules"],
    "java -Xint": ["java", "-Xint", "--list-modules"],
    "grep -P": ["grep", "-ohP", DIGITS, "numbers"],
    "git grep -P": ["git", "grep", "--no-index", "-ohP", DIGITS, "numbers"],
    "rg -P": ["rg", "--no-config", "-oNIP", DIGITS, "numbers"],
    "grep -P, nothing found": ["grep", "-ohP", "(?<=n = )x", "numbers"],
    "git grep -P, nothing found": ["git", "grep", "--no-index", "-ohP", "(?<=n = )x", "numbers"],
    "rg -P, nothing found": ["rg", "--no-config", "-oNIP", "(?<=n = )x", "numbers"],
    "python3, ctypes callback": ["python3", "-I", "-c", CTYPES],
    "python3, cffi callback": ["python3", "-I", "-c", CFFI],
}
r = {}
with open("numbers", "w") as f:
    f.write("n = 42\n" * 1000)
for name, command in RUNS.items():
    os.mkdir(name)
    p = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    lines = p.stdout.decode(errors="replace").split("\n")
    worked = p.returncode == 0 and (lines[0] == "42" or any(l.startswith("java.base@") for l in lines))
    if name.endswith("nothing found"):
        worked = p.returncode == 1 and not p.stdout
    r[name] = {"worked": worked, "code": p.returncode, "said": p.stderr.decode(errors="replace")[:400]}
os.mkdir("end")
print(json.dumps(r))
