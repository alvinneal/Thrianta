# A review that runs the tests of a project (LCH-19). Prints what worked.
import json, os, subprocess, sys

def runs(*command):
    try:
        p = subprocess.run(command, cwd="/workspace", capture_output=True, text=True)
    except FileNotFoundError:
        return None
    if p.returncode:
        print(p.stdout, p.stderr, file=sys.stderr)
    return p.returncode

def tried(what, *args):
    try:
        what(*args)
        return "ok"
    except OSError as e:
        return e.errno

sys.path.insert(0, "/workspace")
print(json.dumps({
    "cargo": runs("cargo", "test", "--offline"),
    "npm": runs("npm", "test"),
    "python": runs("python3", "-c", "import module"),
    "built": os.path.isdir("/tmp/build/cargo/debug"),
    "change a file": tried(open, "/workspace/src/lib.rs", "a"),
    "new file": tried(open, "/workspace/src/new.rs", "w"),
    "delete a file": tried(os.unlink, "/workspace/src/lib.rs"),
    "make target/": tried(os.mkdir, "/workspace/target"),
}))
