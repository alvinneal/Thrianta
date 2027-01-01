#!/usr/bin/env python3
"""Talks to the daemon in the VM as the app does: starts an agent there, and answers what it asks.
usage: channel.py THRIANTA_VM KERNEL SYSTEM"""
import json, pathlib, subprocess, sys, tempfile, threading, time

vm, kernel, system = sys.argv[1:]
failed = 0

AGENT = r"""
cd /workspace
for d in /dev/vport* /dev/virtio-ports /dev/hvc* /sys/class/virtio-ports; do [ -e $d ] && echo "FOUND $d"; done
perl -MSocket -e 'socket(S, 40, SOCK_STREAM, 0) and print "FOUND vsock\n"'
ls /run/thrianta; [ -e /run/thrianta/thriantad.sock ] && echo "FOUND the socket of the daemon"
i=0; until echo changed > kept || [ $i -ge 40 ]; do sleep 0.25; i=$((i+1)); done
cat kept; echo END
"""


def check(name, good, more=""):
    global failed
    failed += not good
    print(f"{time.time() - start:5.1f}  {'ok' if good else 'FAIL'} {name}{'' if good else ': ' + str(more)[:600]}", flush=True)


with tempfile.TemporaryDirectory(prefix="thr-vm-") as base:
    base = pathlib.Path(base).resolve()
    (base / "kept").write_text("kept\n")
    start = time.time()
    console = open(sys.argv[3] + ".log", "wb")
    child = subprocess.Popen([vm, "--kernel", kernel, "--system", system, "--project", base, "--memory-mb", "2048",
                              "--channel", "--append", "loglevel=3 init=/init"],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=console, text=True)
    timer = threading.Timer(60, child.kill)
    timer.start()
    replies, more, last = {}, threading.Condition(), 0

    def read():
        for line in child.stdout:
            r = json.loads(line)
            with more:
                replies[r["id"]] = r["is"]
                more.notify_all()

    threading.Thread(target=read, daemon=True).start()

    def send(what):
        global last
        last += 1
        child.stdin.write(json.dumps({"id": last, "what": what}) + "\n")
        child.stdin.flush()
        return last

    def wait(id, seconds=20):
        with more:
            more.wait_for(lambda: id in replies, seconds)
            return replies.get(id, {})

    ask = lambda type, **rest: wait(send({"ask": {"type": type, **rest}})).get("answer", {})
    check("the daemon answers", ask("Health").get("type") == "Healthy", replies)
    # The device in the VM has gaps, and nothing may be lost in them.
    many = [send({"ask": {"type": "Health"}}) for n in range(300)]
    big = send({"run": ["x" * 100_000]})
    check("300 questions at once, all are answered", all("answer" in wait(n) for n in many), replies.get(None))
    check("a line of 100 kB arrives", wait(big).get("ended", {}).get("code") == 2, replies.get(big))
    child.stdin.write("{broken\n")
    check("a broken line is refused, and the next one works", ask("Health").get("type") == "Healthy" and "error" in wait(None))

    agent = send({"run": ["run", "--kind", "change", "--grant", "/run/grant.toml", "--project", "/mnt/project",
                          "--", "/bin/bash", "-c", AGENT]})
    asks = []
    for _ in range(80):
        asks = ask("ListAsks").get("asks", [])
        if asks or agent in replies:
            break
        time.sleep(0.1)
    check("the question of the agent is on the Mac", len(asks) == 1 and "kept" in json.dumps(asks), (asks, replies.get(agent)))
    words = [q.get("wants") for q in wait(send("asks")).get("asks", [])]
    check("and in words", words == ["write to /workspace/kept"], words)
    if asks:
        t = time.time()
        said = ask("ResolveAsk", ask_id=asks[0]["ask_id"], approve=True, scope="once")
        check(f"and the answer is in the VM after {(time.time() - t) * 1000:.0f} ms", said.get("type") == "Done", said)
    end = wait(agent).get("ended", {})
    out = end.get("out", "")
    check("after a yes, the agent goes on and ends", end.get("code") == 0 and out.endswith("changed\nEND\n"), end)
    check("the agent finds no way to the line", "FOUND" not in out, out)
    check("the project is unchanged", (base / "kept").read_text() == "kept\n")
    diff = wait(send({"run": ["diff"]})).get("ended", {}).get("out", "")
    id = next((w for w in diff.split() if len(w) == 32), "")
    diff = wait(send({"run": ["diff", id]})).get("ended", {}).get("out", "")
    check("the Mac sees what the agent changed", "kept" in diff, diff)
    log = ask("VerifyLog", seen=None)
    check("the log is as it was written", log.get("broken", "") is None and log["good"] > 3 and "signed" in log, log)
    n, hash = log["good"], log["hash"]
    again = ask("VerifyLog", seen=n)
    check("and the Mac can look for a record that it knows", again.get("seen") == hash and ask("VerifyLog", seen=10**9)["seen"] is None, again)
    wait(send({"run": ["run", "--kind", "change", "--grant", "/run/grant.toml", "--project", "/mnt/project",
                       "--", "/bin/bash", "-c", "touch /workspace/cut-the-log; sleep 1"]}))
    cut = ask("VerifyLog", seen=n)
    # Within a second, the daemon sets it aside and starts a new one. Both are said.
    said = cut.get("broken") or ""
    check("the end of the log is cut off, and the daemon knows it", "at the end are missing" in said or "changed the audit log" in said, cut)
    time.sleep(2)
    new = ask("VerifyLog", seen=n)
    check("it still says so when there is a new log", "changed the audit log" in (new.get("broken") or "") and new["seen"] != hash, new)
    # If the app ends or crashes, nobody could answer any more.
    child.stdin.close()
    try:
        code = child.wait(10)
    except subprocess.TimeoutExpired:
        code = "still running"
    check("when the app is gone, the VM ends", code == 0, code)
    timer.cancel()
print(f"{failed} failed; the console of the VM is in {console.name}")
sys.exit(bool(failed))
