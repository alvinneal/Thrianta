#!/usr/bin/env python3
"""Runs the kernel tests in two VMs at once, half of them in each.
usage: suite.py THRIANTA_VM KERNEL SYSTEM LOGS [PART ...]      PART: such as 1/2, or parts of names"""
import pathlib, subprocess, sys, tempfile

vm, kernel, system, logs, *parts = sys.argv[1:]
bad = 0
with tempfile.TemporaryDirectory(prefix="thr-vm-") as empty:
    running = []
    for n, part in enumerate(parts or ["1/2", "2/2"], 1):
        log = pathlib.Path(logs) / f"part-{n}.log"
        child = subprocess.Popen(
            [vm, "--kernel", kernel, "--system", system, "--project", empty, "--memory-mb", "2048", "--cpus", "2",
             "--append", f"loglevel=4 init=/init thrianta.vmtest=1 thrianta.part={part}"],
            stdin=subprocess.PIPE, stdout=log.open("wb"))
        running.append((part, log, child))
    for part, log, child in running:
        try:
            child.wait(timeout=600)
        except subprocess.TimeoutExpired:
            child.kill()
            print(f"{part}: the time was up")
        lines = log.read_text(errors="replace").replace("\r", "").splitlines()
        count = lambda word: sum(line.startswith(word + " ") for line in lines)
        print(f"{part}: {count('PASS')} passed, {count('FAIL')} failed, {count('SKIP')} skipped, see {log}")
        print("".join(f"  {line}\n" for line in lines if line.startswith(("FAIL ", "SKIP "))), end="")
        bad |= not any(line.startswith("suite exit 0") for line in lines)
sys.exit(bad)
