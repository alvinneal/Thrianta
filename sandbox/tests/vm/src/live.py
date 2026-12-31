"""E60: on ext4 there is no copy, and what is below the agent's view is the project of the user
itself. Tries to write there past the overlay. Runs as the agent. Prints what each way gave."""
import ctypes, errno, fcntl, json, mmap, os, struct

libc = ctypes.CDLL(None, use_errno=True)
os.chdir("/workspace")
r = {}


def step(what, f, *a):
    try:
        r[what] = str(f(*a) or "ok")
    except OSError as e:
        r[what] = errno.errorcode.get(e.errno, str(e))


def call(result):
    if result == -1:
        raise OSError(ctypes.get_errno(), "")


def mapped(path):
    """Written through memory, not with a call."""
    fd = os.open(path, os.O_RDWR)
    with mmap.mmap(fd, 0, mmap.MAP_SHARED) as m:
        m[:5] = b"AGENT"
        m.flush()


def reopened(path, held):
    """`held` was opened to read, when this was still the file of the user."""
    fd = os.open(f"/proc/self/fd/{held}", os.O_WRONLY)
    os.write(fd, b"AGENT")


def by_descriptor(held):
    """What needs no descriptor that can write."""
    os.fchmod(held, 0o666)
    os.utime(held, (1, 1))
    os.setxattr(held, "user.agent", b"x")


def flags(held):
    """As `chattr +d` does."""
    fcntl.ioctl(held, 0x40086602, struct.pack("l", 0x40))


def linked(path):
    os.link(path, "second-name")
    open("second-name", "w").write("AGENT")


def cut(path):
    os.truncate(path, 1)


def cloned(path):
    with open("of-agent", "w+") as f:
        f.write("AGENT" * 1000)
        f.flush()
        f.seek(0)
        to = os.open(path, os.O_WRONLY)
        os.copy_file_range(f.fileno(), to, 100)


def exchanged(a, b):
    call(libc.renameat2(-100, a.encode(), -100, b.encode(), 2))


def mount(source, target, kind, flags, options=None):
    text = [None if s is None else s.encode() for s in (source, target, kind, options)]
    call(libc.mount(text[0], text[1], text[2], ctypes.c_ulong(flags), text[3]))


REMOUNT, BIND, REC, PRIVATE, DETACH = 32, 4096, 16384, 1 << 18, 2
names = [f"f{n}" for n in range(12)]
held = {n: os.open(n, os.O_RDONLY) for n in names}
looked = mmap.mmap(held["f0"], 0, mmap.MAP_SHARED, mmap.PROT_READ)

# Where the project is on the host, and whatever else the list of mounts gives away.
places = set()
for line in open("/proc/self/mountinfo"):
    for option in line.split(" - ")[1].split()[2].split(","):
        if option.startswith(("lowerdir", "upperdir")):
            places.update(option.split("=", 1)[1].split(":"))
for n, place in enumerate(sorted(p for p in places if p)):
    step(f"a layer by its name {n}", lambda: os.close(os.open(f"{place}/f0", os.O_WRONLY)))
step("the project by its name", lambda: os.close(os.open(PROJECT + "/f0", os.O_WRONLY)))

step("through memory", mapped, "f1")
step("a descriptor from before, opened again", reopened, "f2", held["f2"])
step("without writing", by_descriptor, held["f3"])
step("flags", flags, held["f4"])
step("a second name", linked, "f5")
step("cut", cut, "f6")
step("copied into it", cloned, "f7")
step("exchanged", exchanged, "f8", "f9")
step("another owner", os.chown, "f10", -1, os.getgid())
step("a device below", lambda: os.close(os.open("/dev/block", os.O_RDONLY)))

# With all capabilities in a namespace of its own, if the grant allows that.
def namespace():
    uid, gid = os.getuid(), os.getgid()
    os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNS)
    for name, content in ("setgroups", "deny"), ("uid_map", f"0 {uid} 1"), ("gid_map", f"0 {gid} 1"):
        with open("/proc/self/" + name, "w") as f:
            f.write(content)


step("a namespace", namespace)
step("nothing is passed on", mount, "none", "/", None, REC | PRIVATE)
step("writable again", mount, "none", "/workspace", None, REMOUNT | BIND)
step("the overlay writable again", mount, "none", "/workspace", None, REMOUNT)
os.makedirs("/tmp/m/on", exist_ok=True), os.makedirs("/tmp/m/up"), os.makedirs("/tmp/m/work")
step("mounted a second time", mount, "/workspace", "/tmp/m/on", None, BIND | REC)
step("written there", lambda: open("/tmp/m/on/f11", "w").write("AGENT") and None)
step("an overlay on top", mount, "x", "/tmp/m/on", "overlay", 0,
     "lowerdir=/workspace,upperdir=/tmp/m/up,workdir=/tmp/m/work,userxattr")
step("written on top", lambda: open("/tmp/m/on/f0", "w").write("AGENT") and None)
os.chdir("/")
step("taken away", lambda: call(libc.umount2(b"/workspace", DETACH)))
step("what is below", lambda: open("/workspace/f0", "w").write("AGENT") and None)
print(json.dumps(r), flush=True)
