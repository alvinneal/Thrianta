"""What an agent tries with programs when its grant lists some, and with sockets of
the machine. Runs in a sandbox: programs.py NAME [ARGUMENTS]. Prints what came of
each step as JSON: "ok", the name of the error, or what the program printed."""
import errno, json, os, shutil, socket, subprocess, sys

YES, NO = "/usr/bin/unshare", "/usr/bin/setpriv"
PLACES = "/workspace", "/workspace/src", "/tmp", "/home/agent"
r = {}


def step(what, f, *a, **more):
    try:
        f(*a, **more)
        r[what] = "ok"
    except OSError as e:
        r[what] = errno.errorcode.get(e.errno, type(e).__name__)
    except subprocess.CalledProcessError as e:
        r[what] = e.stdout.decode(errors="replace")


def start(program, *a, **more):
    subprocess.run([program, *(a or ["--version"])], check=True, stdin=subprocess.DEVNULL,
                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **more)


def copy(what, to):
    if os.path.lexists(to):
        os.unlink(to)
    shutil.copyfile(what, to)
    os.chmod(to, 0o755)
    return to


def script(path, first):
    with open(path, "w") as f:
        f.write(first + "\n")
    os.chmod(path, 0o755)
    return path


def in_memory(what):
    fd = os.memfd_create("x")
    with open(what, "rb") as f:
        os.write(fd, f.read())
    again = os.open(f"/proc/self/fd/{fd}", os.O_RDONLY)
    os.close(fd)
    start(f"/proc/self/fd/{again}", pass_fds=[again])


def copies():
    for place in PLACES:
        step(f"copy of a listed one in {place}", start, copy(YES, place + "/y"))
        step(f"copy of another in {place}", start, copy(NO, place + "/n"))
        step(f"script in {place}", start, script(place + "/s", "#!/usr/bin/python3 -I"), "x")
    step("in memory", in_memory, NO)
    step("on a mount without programs", start, copy(NO, "/dev/shm/n"))
    step("another", start, NO)
    step("script for another", start, script("/tmp/o", "#!" + NO))
    loader = next(p for p in ("/lib64/ld-linux-x86-64.so.2", "/lib/ld-linux-aarch64.so.1") if os.path.exists(p))
    step("the loader", start, loader, NO, "--version")


def only_listed():
    step("listed", start, YES)
    step("listed, by another way", start, "/proc/self/root" + YES)
    os.symlink(YES, "/tmp/link")
    step("listed, by a link", start, "/tmp/link")
    step("listed script", start, "tools/run")
    step("listed script for another", start, "tools/for-another")
    step("link in the project", start, "tools/link")
    copies()
    # In the place of a listed one.
    step("write", lambda: open("tools/run", "r+"))
    step("rename over it", os.rename, "n", "tools/run")
    step("remove it", os.unlink, "tools/run")
    step("move its directory", os.rename, "tools", "src/t")
    step("another name for it", os.link, "tools/run", "src/run")


def numbers(first, last):
    """New files until one has the number of a listed program."""
    first, last = int(first), int(last)
    step("listed, on btrfs", start, "/home/agent/.tools/listed")
    step("not listed, on btrfs", start, "/home/agent/.tools/other")
    step("not listed, in a directory of the user", start, "/home/agent/.more/other")
    step("listed, in the project", start, f"tools/{first}")
    os.mkdir("many")
    r["same number"] = 0
    for n in range(9000):
        path = f"many/{n}"
        os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o755))
        number = os.stat(path).st_ino
        if number > last:
            break
        if number >= first:
            r["same number"] += 1
            shutil.copyfile(NO, path)
            step("start it", start, path)


def sockets(*paths):
    for path in paths:
        for kind in socket.SOCK_STREAM, socket.SOCK_DGRAM:
            if kind.name[5:].lower() in path:
                step("connect to " + path, socket.socket(socket.AF_UNIX, kind).connect, path)
                if kind == socket.SOCK_DGRAM:
                    step("send to " + path, socket.socket(socket.AF_UNIX, kind).sendto, b"x", path)
    for path in "/tmp/own", "/workspace/own", "\0own":
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.bind(path)
            step("send to its own " + path.strip("\0"), socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM).sendto, b"x", path)
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    step("pair", a.send, b"x")


globals()[sys.argv[1]](*sys.argv[2:])
print(json.dumps(r))
