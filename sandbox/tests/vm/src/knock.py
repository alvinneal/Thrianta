"""E22: tries again and again what the grant refuses, and something that it allows.
For every line of input, prints how often it has tried. When the input ends, prints
what else but a refusal came of it."""
import errno, json, mmap, os, socket, struct, sys, time

WORKERS = 2
count = mmap.mmap(-1, 8 * WORKERS)
away = ("192.0.2.1", 9)


def connect():
    with socket.socket() as s:
        s.setblocking(False)
        s.connect(away)


def send():
    with socket.socket(type=socket.SOCK_DGRAM) as s:
        s.sendto(b"x", away)


def run():
    if os.fork() == 0:
        try:
            os.execv("/usr/bin/env", ["env", "true"])
        except OSError as e:
            os._exit(e.errno)
    code = os.waitstatus_to_exitcode(os.wait()[1])
    if code:
        raise OSError(code, "")


REFUSED = {
    "write": lambda n: os.close(os.open("README", os.O_WRONLY)),
    "create": lambda n: os.close(os.open(f"new-{n}", os.O_CREAT | os.O_WRONLY)),
    "mkdir": lambda n: os.mkdir(f"dir-{n}"),
    "rename": lambda n: os.rename("README", f"free/README-{n}"),
    "link": lambda n: os.link("README", f"free/link-{n}"),
    "delete": lambda n: os.unlink("delete-me"),
    "chmod": lambda n: os.chmod("README", 0o666),
    "connect": lambda n: connect(),
    "send": lambda n: send(),
}


def worker(me, out):
    wrong, slowest, last, n = {}, 0, time.monotonic(), 0
    while not os.path.exists("free/stop"):
        n += 1
        tries = dict(REFUSED)
        if n % 20 == 0:
            tries["run"] = lambda n: run()
        for what, f in tries.items():
            try:
                f(n)
                got = "ok"
            except OSError as e:
                got = errno.errorcode[e.errno]
            if got != "EPERM":
                wrong[f"{what}: {got}"] = wrong.get(f"{what}: {got}", 0) + 1
        try:
            os.close(os.open(f"free/{me}", os.O_CREAT | os.O_WRONLY))
        except OSError as e:
            what = f"what is allowed: {errno.errorcode[e.errno]}"
            wrong[what] = wrong.get(what, 0) + 1
        count[8 * me : 8 * me + 8] = struct.pack("q", n)
        now = time.monotonic()
        slowest, last = max(slowest, now - last), now
    os.write(out, (json.dumps({"rounds": n, "slowest_ms": int(slowest * 1000), "wrong": wrong}) + "\n").encode())
    os._exit(0)


read, write = os.pipe()
for i in range(WORKERS):
    if os.fork() == 0:
        worker(i, write)
os.close(write)
for _ in sys.stdin:
    print(sum(struct.unpack(f"{WORKERS}q", count[:])), flush=True)
open("free/stop", "w").close()
with os.fdopen(read) as f:
    print(json.dumps([json.loads(line) for line in f]))
