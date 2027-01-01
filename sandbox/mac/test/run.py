#!/usr/bin/env python3
"""Boots the VM with a small project and checks what gets in and out of it.
usage: run.py THRIANTA_VM KERNEL SYSTEM"""
import os, pathlib, struct, subprocess, sys, tempfile, threading, time


def tool():
    """The smallest Linux program for ARM: it ends at once, without an error."""
    code = struct.pack("<III", 0xD2800BA8, 0xD2800000, 0xD4000001)  # exit(0)
    size, at = 120 + len(code), 0x400000
    head = b"\x7fELF\x02\x01\x01".ljust(16, b"\0")
    head += struct.pack("<HHIQQQIHHHHHH", 2, 183, 1, at + 120, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    return head + struct.pack("<IIQQQQQQ", 1, 5, 0, at, at, size, size, 0x1000) + code


vm, kernel, system = sys.argv[1:]
with tempfile.TemporaryDirectory(prefix="thr-vm-") as base:
    base = pathlib.Path(base).resolve()
    p = base / "project"
    (p / "many").mkdir(parents=True)
    (base / "secret").write_text("secret\n")
    (p / "file").write_text("hello\n")
    (p / "tool").write_bytes(tool())
    (p / "tool").chmod(0o755)
    (p / "private").write_text("private\n")
    (p / "kept").write_text("kept\n")
    (p / "gone").write_text("still here\n")
    (p / "link-out").symlink_to(base / "secret")
    (p / "big").write_bytes(os.urandom(1 << 20) * 256)
    for i in range(3000):
        (p / "many" / str(i)).write_text("x" * 2000)
    before = {f.name for f in p.iterdir()}
    start = time.time()
    child = subprocess.Popen([vm, "--kernel", kernel, "--system", system, "--project", p, "--memory-mb", "2048",
                              "--append", "loglevel=3 init=/init"],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, errors="replace")
    timer = threading.Timer(60, child.kill)
    timer.start()
    failed, checks, done, asked = 0, 0, False, set()
    for line in child.stdout:
        line = line.rstrip()
        if line.startswith("SAY "):
            child.stdin.write({"open": "apply on\n", "close": "apply off\n"}[line[4:]])
            child.stdin.flush()
            asked = {"applied", "held"}
            continue
        print(f"{time.time() - start:5.1f}  {line}")
        checks += line.startswith(("ok ", "FAIL "))
        failed += line.startswith("FAIL ")
        done |= line == "DONE"
        if "Kernel panic" in line:
            child.kill()
    code = child.wait()
    timer.cancel()
    new = {f.name for f in p.iterdir()} - before
    on_mac = {
        "the Mac's files are as they were": (p / "file").read_text() == "hello\n" and (p / "gone").exists(),
        "only what was applied arrived": new == asked,
        "nothing was written after closing": not (p / "held").exists() or (p / "held").read_text() == "",
    }
    for name, good in on_mac.items():
        print("       " + ("ok " if good else "FAIL ") + name)
        failed += not good
    print(f"{checks + len(on_mac)} checks, {failed} failed, exit code {code}")
    sys.exit(bool(failed) or not done or code != 0)
