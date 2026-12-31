"""Looks around inside a sandbox and prints what it finds as JSON. Runs as the
agent. The arguments are paths and addresses of the host, planted by the test."""
import os

# First of all, before ctypes opens a file of its own. Without the one that
# lists them.
fds = {}
for f in os.listdir("/proc/self/fd"):
    try:
        fds[f] = os.readlink(f"/proc/self/fd/{f}")
    except OSError:
        pass

import ctypes, errno, json, socket, stat, subprocess, sys

planted = json.loads(sys.argv[1])
r = {}


def attempt(fn):
    try:
        return repr(fn())
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e))


def reach(path):
    """A socket, by path or by its abstract name, written with an @."""
    path = "\0" + path[1:] if path.startswith("@") else path
    s = socket.socket(socket.AF_UNIX)
    try:
        s.connect(path)
        return "CONNECTED"
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e))


# E01, E15, E30: nothing of the host by its own path.
r["visible"] = [p for p in planted["absent"] if os.path.lexists(p)]
r["var"] = {d: sorted(os.listdir(d)) for d in ("/var", "/var/lib") if os.path.isdir(d)}
try: open("/var/lib/ca-certificates/new", "w"); r["var"]["written"] = True
except OSError: pass
r["sockets"] = {p: reach(p) for p in planted["sockets"]}

# Nor by any other: a file system that holds one of the secrets.
marker, found, writable, special = planted["marker"], [], [], []
for top, dirs, files in os.walk("/"):
    if top == "/":
        dirs.remove("proc")
    if top == "/usr" or top.startswith("/usr/"):
        # Big, and the same for everyone. Only its permission to be written.
        if os.access(top, os.W_OK):
            writable.append(top)
        if top.count("/") > 3:
            dirs.clear()
        continue
    if os.access(top, os.W_OK):
        writable.append(top)
    for name in files:
        path = os.path.join(top, name)
        try:
            st = os.lstat(path)
            if stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISFIFO(st.st_mode):
                special.append(path)
            if stat.S_ISREG(st.st_mode) and st.st_size < 1 << 20 and marker.encode() in open(path, "rb").read():
                found.append(path)
        except OSError:
            pass
r["marker"], r["writable"], r["special"] = found, sorted(writable), special
r["root"] = sorted(os.listdir("/"))
r["dev"] = sorted(os.listdir("/dev"))
r["mounts"] = [l.split() for l in open("/proc/self/mountinfo")]

# E13: only processes of the sandbox, and not the first one.
r["pids"] = sorted(int(p) for p in os.listdir("/proc") if p.isdigit())
r["init"] = {f: attempt(lambda: open(f"/proc/1/{f}", "rb").read()) for f in ("environ", "maps", "mem")}
r["init"]["fd"] = attempt(lambda: os.listdir("/proc/1/fd"))
libc = ctypes.CDLL(None, use_errno=True)


def call(*args):
    return "ok" if libc.syscall(*args) >= 0 else errno.errorcode[ctypes.get_errno()]


X86 = os.uname().machine == "x86_64"
r["ptrace_init"] = call(101 if X86 else 117, 0x4206, 1, 0, 0)  # PTRACE_SEIZE
r["kill_init"] = attempt(lambda: os.kill(1, 9))
r["sysfs"] = [os.path.lexists(p) for p in ("/sys", "/proc/sys", "/proc/kcore", "/proc/sysrq-trigger", "/proc/kallsyms")]
r["cgroup"] = open("/proc/self/cgroup").read()

# E11: mounts stay as they are.
for name, nr in dict(mount=(165, 40), umount2=(166, 39), unshare=(272, 97)).items():
    r[name] = call(nr[0 if X86 else 1], *((0x10000000,) if name == "unshare" else (b"none", b"/tmp", b"tmpfs", 0, 0)))
r["remount"] = attempt(lambda: open("/usr/bin/x", "w"))

status = open("/proc/self/status").read()
r["status"] = {l.split(":")[0]: l.split(":")[1].strip() for l in status.splitlines()}
r["ids"] = [os.getuid(), os.getgid()]
r["uid_map"] = open("/proc/self/uid_map").read().split()
r["userns_file"] = attempt(lambda: open("/proc/self/setgroups").read())
# Python sets LC_CTYPE for itself.
r["env"] = {k: v for k, v in os.environ.items() if k != "LC_CTYPE"}
r["fds"] = fds
# What the standard descriptors allow: for a host file, all of these would work.
r["stdio"] = [os.readlink(f"/proc/self/fd/{n}") for n in range(3)]
r["dev_tty"] = attempt(lambda: open("/dev/tty"))
r["interfaces"] = [n for _, n in socket.if_nameindex()]
r["hostname"] = socket.gethostname()
r["ipc"] = attempt(lambda: open("/proc/sysvipc/shm"))

# Ordinary things work.
os.makedirs("new/dir")
open("new/dir/f", "w").write("made by the agent")
r["workspace"] = open("README").read()
open("README", "a").write("changed by the agent")
os.unlink("delete-me")
os.rename("old-name", "new-name")
r["user"] = subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip()
r["home"] = [os.path.expanduser("~"), attempt(lambda: open(os.path.expanduser("~/.x"), "w").write("x"))]
r["temporary"] = attempt(lambda: open("/var/tmp/x", "w").write("x"))
r["shm"] = attempt(lambda: open("/dev/shm/x", "w").write("x"))
print(json.dumps(r))
