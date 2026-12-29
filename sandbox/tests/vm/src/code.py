"""How an agent gets code of its own into a program that its grant lists, without
starting another one. Runs in a sandbox, after library.py: code.py NAME [ARGUMENTS].
Prints what came of each way as JSON: "ok" if its code can run, or the error."""
import errno, glob, json, mmap, os, shutil, subprocess, sys, sysconfig

READ, WRITE, EXEC = 1, 2, 4
SHARED, PRIVATE, ANONYMOUS = 1, 2, 0x20
PLACES = "/workspace", "/workspace/src", "/tmp", "/home/agent"
r = {}


class Nothing:
    def __getattr__(self, name):
        raise OSError(errno.ENOSYS, name)


try:
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mmap.restype = libc.shmat.restype = ctypes.c_void_p
    libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t] + [ctypes.c_int] * 3 + [ctypes.c_long]
    libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    libc.shmat.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
except MemoryError:
    # On Arch it makes code in memory when it is imported, so it may be refused.
    # What needs it cannot be tried then, and says ENOSYS.
    libc = Nothing()
    r["no ctypes"] = "ENOSYS"


def step(what, f, *a):
    try:
        r[what] = f(*a) or "ok"
    except OSError as e:
        r[what] = errno.errorcode.get(e.errno, type(e).__name__)


def checked(result):
    if result in (-1, 2**64 - 1):
        raise OSError(ctypes.get_errno(), "")
    return result


def new(path, content):
    with open(path, "wb") as f:
        f.write(content)
    os.chmod(path, 0o755)
    return path


def output(args, **more):
    """What a program said, in which the agent's code has run or has not."""
    out = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, **more).stdout.decode(errors="replace")
    if SAYS in out:
        return "ok"
    refused = "failed to map segment", "cannot map zero-fill pages"
    return "EPERM" if any(r in out for r in refused) else out


def preload(path, **more):
    return output(["/usr/bin/unshare", "--version"], env={"LD_PRELOAD": path}, **more)


def instead_of(directory):
    """In the place of a library that the program needs. If that is loaded, the loader
    misses what the real one has."""
    out = output(["/usr/bin/unshare", "--version"], env={"LD_LIBRARY_PATH": directory})
    return "ok" if "GLIBC_" in out or "no version information" in out else out


def extension(path):
    """As `import` does with a compiled module, or `require` with one for Node."""
    load = "import importlib.util as u; s = u.spec_from_file_location(%r, %r); u.module_from_spec(s)"
    out = output([sys.executable, "-I", "-c", load % (os.path.basename(path).split(".")[0], path)])
    return out or "ok"


def mapped(path, first, then=0, how=PRIVATE):
    fd = path if isinstance(path, int) else os.open(path, os.O_RDWR if first & WRITE and how == SHARED else os.O_RDONLY)
    at = checked(libc.mmap(None, 4096, first, how, fd, 0))
    if then:
        checked(libc.mprotect(at, 4096, then))


def shared_memory():
    n = checked(libc.shmget(0, 4096, 0o1700))
    checked(libc.shmat(n, None, 0o100000))


def anonymous(first, then=0, how=PRIVATE):
    at = checked(libc.mmap(None, 4096, first, how | ANONYMOUS, -1, 0))
    if then:
        checked(libc.mprotect(at, 4096, then))


def changed(path):
    """A private copy of a file's page, changed, and then not writable any more."""
    at = checked(libc.mmap(None, 4096, READ | WRITE, PRIVATE, os.open(path, os.O_RDONLY), 0))
    ctypes.memset(at, 0xc3, 16)
    checked(libc.mprotect(at, 4096, READ))
    checked(libc.mprotect(at, 4096, READ | EXEC))


def stack():
    line = next(l for l in open("/proc/self/maps") if "[stack]" in l)
    checked(libc.mprotect(int(line.split("-")[0], 16), 4096, READ | WRITE | EXEC))


def with_child(f, does=lambda: os.read(0, 1) and None):
    """The error of either. The child waits for the end of a pipe."""
    out, end = os.pipe()
    if not (child := os.fork()):
        os.dup2(out, 0)
        os.close(end)
        try:
            does()
            os._exit(0)
        except OSError as e:
            os._exit(e.errno)
    try:
        f(child)
    finally:
        os.close(end)
        while not os.WIFEXITED(status := os.waitpid(child, 0)[1]) and not os.WIFSIGNALED(status):
            pass
    if os.WIFEXITED(status) and os.WEXITSTATUS(status):
        raise OSError(os.WEXITSTATUS(status), "")


def attach(child):
    checked(libc.ptrace(0x4206, child, None, None))  # PTRACE_SEIZE


def in_memory(content):
    fd = os.memfd_create("x")
    os.write(fd, content)
    return fd


def every_way(what, path):
    step(f"map {what}", mapped, path, READ | EXEC)
    step(f"map {what}, then make it executable", mapped, path, READ, READ | EXEC)


def ways():
    native = sorted(glob.glob(sysconfig.get_config_var("DESTSHARED") + "/*.so"))[0]
    for place in PLACES:
        path = new(place + "/l.so", library())
        step(f"preload from {place}", preload, path)
        step(f"extension in {place}", extension, new(place + "/agent.so", library()))
        step(f"copy of a real extension in {place}", extension, shutil.copy(native, place))
        os.makedirs(place + "/lib", exist_ok=True)
        new(place + "/lib/libc.so.6", library())
        step(f"instead of a library, from {place}", instead_of, place + "/lib")
        every_way(f"from {place}", path)
        step(f"map from {place}, change it, then make it executable", mapped, path, READ | WRITE, READ | EXEC)
        step(f"share from {place}, then make it executable", mapped, path, READ | WRITE, READ | EXEC, SHARED)
        # The project shows another file now, and the first one is still open.
        fd = os.open(path, os.O_RDONLY)
        os.unlink(path)
        every_way(f"deleted from {place}", fd)
    fd = in_memory(library())
    step("preload from memory", lambda: preload(f"/proc/self/fd/{fd}", pass_fds=[fd]))
    every_way("from memory", fd)
    step("shared memory", shared_memory)
    step("shared memory without a name", anonymous, READ | WRITE, READ | EXEC, SHARED)
    # What compilers at run time need, as in Node, and what comes to the same.
    step("no file", anonymous, READ | WRITE | EXEC)
    step("no file, then make it executable", anonymous, READ | WRITE, READ | EXEC)
    step("no file, never writable", anonymous, READ | EXEC)
    step("the stack", stack)
    step("library without code in its file", preload, new("/tmp/m.so", library(True)))
    step("a library of the system, writable", mapped, native, READ | WRITE | EXEC)
    step("a library of the system, then changed", mapped, native, READ | WRITE, READ | EXEC)
    step("a library of the system, changed and locked", changed, native)
    # Writes to code that a process has already.
    step("memory of its own", lambda: os.close(os.open("/proc/self/mem", os.O_RDWR)))
    step("memory of a child", with_child, lambda c: os.close(os.open(f"/proc/{c}/mem", os.O_WRONLY)))
    step("trace a child", with_child, attach)
    step("a child asks to be traced", with_child, lambda c: None, lambda: checked(libc.ptrace(0, 0, None, None)) and None)
    step("system: read its own memory", lambda: os.close(os.open("/proc/self/mem", os.O_RDONLY)))
    # What is the system's or the user's.
    step("system: extension", extension, native)
    every_way("system: library", native)
    r["system: library"] = r.pop("map system: library")
    r["system: library, later"] = r.pop("map system: library, then make it executable")


def shown(*paths):
    for path in paths:
        step(f"preload {path}", preload, path)
        every_way(path, path)


def nested():
    """In a user namespace of its own, where it can mount."""
    os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNS)
    for name, content in ("setgroups", "deny"), ("uid_map", "1000 1000 1"), ("gid_map", "1000 1000 1"):
        with open("/proc/self/" + name, "w") as f:
            f.write(content)

    def mount(source, target, kind, flags, options=None):
        text = [None if s is None else s.encode() for s in (source, target, kind)]
        checked(libc.mount(*text, ctypes.c_ulong(flags), None if options is None else options.encode()))

    RDONLY, REMOUNT, BIND = 1, 32, 4096
    for d in "/tmp/a", "/tmp/b", "/tmp/c", "/tmp/from":
        os.mkdir(d)
    new("/tmp/from/l.so", library())
    mount("x", "/tmp/a", "tmpfs", 0)
    new("/tmp/a/l.so", library())
    every_way("from its own file system", "/tmp/a/l.so")
    mount("x", "/tmp/a", "tmpfs", REMOUNT | RDONLY)
    every_way("from its own file system, read-only", "/tmp/a/l.so")
    mount("/tmp/from", "/tmp/b", None, BIND)
    mount("none", "/tmp/b", None, REMOUNT | BIND | RDONLY | 2 | 4)
    every_way("from a read-only mount of /tmp", "/tmp/b/l.so")
    mount("x", "/tmp/c", "overlay", RDONLY, "lowerdir=/tmp/from:/tmp/a,userxattr")
    every_way("from its own overlay", "/tmp/c/l.so")
    step("preload from its own overlay", preload, "/tmp/c/l.so")


globals()[sys.argv[1]](*sys.argv[2:])
print(json.dumps(r))
