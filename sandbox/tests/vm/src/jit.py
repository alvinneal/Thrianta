"""E50: only a program in `exec.jit` can make code in memory, and only while it runs.
jit.py plant DIRECTORY   makes the programs, outside of the sandbox
jit.py ROLE              what a program of that role can do, in the sandbox, as JSON"""
import errno, json, mmap, os, shutil, subprocess, sys, threading

LOADER = "/lib64/ld-linux-x86-64.so.2" if os.uname().machine == "x86_64" else "/lib/ld-linux-aarch64.so.1"
# In the grant: JIT, BROKEN and SCRIPT are in `jit`. PLAIN and LOADER are only listed.
JIT, TOOLS = "/usr/bin/python3", "/home/agent/.tools/"
PLAIN, UNLISTED, BROKEN, SCRIPT = (TOOLS + name for name in ("plain", "unlisted", "broken", "script"))
SOURCE = sys.orig_argv[3]
CHECK = """import mmap
try: mmap.mmap(-1, 4096, prot=7); print("ok")
except PermissionError: print("EPERM")"""
r = {}


def plant(directory):
    os.makedirs(directory, exist_ok=True)
    for name in "plain", "unlisted":
        shutil.copy(os.path.realpath(JIT), f"{directory}/{name}")
    with open(JIT, "rb") as f:
        program = f.read()
    assert program.count(LOADER.encode() + b"\0") == 1
    with open(directory + "/broken", "wb") as f:
        f.write(program.replace(LOADER.encode() + b"\0", LOADER.encode()[:-1] + b"X\0"))
    with open(directory + "/script", "w") as f:
        f.write(f"#!{PLAIN} -I\n{CHECK}\n")
    for name in "broken", "script":
        os.chmod(f"{directory}/{name}", 0o755)


def make():
    try:
        mmap.mmap(-1, 4096, prot=7).close()
        return "ok"
    except OSError as e:
        return errno.errorcode[e.errno]


def child(f):
    """What `f` says in a new process, or the program that it starts."""
    out, into = os.pipe()
    if not (pid := os.fork()):
        os.dup2(into, 1)
        try:
            print(f(), flush=True)
        finally:
            os._exit(0)
    os.close(into)
    with open(out) as said:
        said = said.read().strip()
    os.waitpid(pid, 0)
    return said


def thread(f):
    said = []
    t = threading.Thread(target=lambda: said.append(f()))
    t.start()
    t.join()
    return said[0]


def become(program, name=None):
    os.execv(program, [name or program, "-I", "-c", CHECK])


def fail(program, error):
    try:
        become(program)
    except OSError as e:
        return make() if e.errno == error else f"{program}: {e}"


def started(*command):
    p = subprocess.run([*command, "-I", "-c", CHECK], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
    return p.stdout.decode().strip()


def many():
    """In children of several threads at once. The answer, if all have the same."""
    said = []

    def some():
        for _ in range(60):
            if not (pid := os.fork()):
                os._exit(make() == "ok")
            said.append(os.waitpid(pid, 0)[1] >> 8)

    threads = [threading.Thread(target=some) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return {0: "EPERM", len(said): "ok"}.get(sum(said), f"{sum(said)} of {len(said)}")


def write_to(pid):
    """Memory of another process. The address does not matter: the right to do it is
    checked first."""
    try:
        os.close(os.open(f"/proc/{pid}/mem", os.O_WRONLY))
        return "ok"
    except PermissionError as e:
        refused = errno.errorcode[e.errno]
    try:
        import ctypes
    except MemoryError:  # on Arch it needs code in memory itself
        return refused

    class Part(ctypes.Structure):
        _fields_ = [("at", ctypes.c_void_p), ("size", ctypes.c_size_t)]
    libc = ctypes.CDLL(None, use_errno=True)
    mine = ctypes.create_string_buffer(8)
    parts = Part(ctypes.addressof(mine), 8), Part(4096, 8)
    libc.process_vm_writev(pid, ctypes.byref(parts[0]), 1, ctypes.byref(parts[1]), 1, 0)
    return errno.errorcode[ctypes.get_errno()]


def role(name, other):
    # It keeps what it has.
    r[f"{name} stays: itself"] = make()
    r[f"{name} stays: child"] = child(make)
    r[f"{name} stays: thread"] = thread(make)
    r[f"{name} stays: child of a thread"] = thread(lambda: child(make))
    r[f"{name} stays: many children"] = many()
    # This passes every check, and then its loader is not there.
    r[f"{name} stays: after an exec that fails late"] = child(lambda: fail(BROKEN, errno.ENOENT))
    r[f"{name} stays: after an exec that is refused"] = child(lambda: fail(UNLISTED, errno.EPERM))
    r[f"{name} stays: after its child ran the other"] = started(other) and make()
    # What it starts has its own.
    r[f"{name} becomes one in exec.jit"] = child(lambda: become(JIT))
    r[f"{name} becomes another"] = child(lambda: become(PLAIN))
    r[f"{name} becomes another, twice"] = child(lambda: os.execv(JIT, [JIT, "-I", "-c", f"import os; os.execv({PLAIN!r}, ['x', '-I', '-c', {CHECK!r}])"]))
    r[f"{name} becomes another, in a thread"] = child(lambda: thread(lambda: become(PLAIN)))
    r[f"{name} becomes another, by the name of the first"] = child(lambda: become(PLAIN, JIT))
    r[f"{name} starts another"] = started(PLAIN)
    r[f"{name} starts a script in exec.jit, for another"] = child(lambda: os.execv(SCRIPT, [SCRIPT]))
    r[f"{name} has the loader run one in exec.jit"] = started(LOADER, JIT)
    p = subprocess.Popen([JIT, "-I", "-c", "print('up', flush=True); input()"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    # `posix_spawn` returns a moment before the child has a memory of its own. Until then
    # it has this one, and nobody is refused their own memory.
    assert p.stdout.readline() == b"up\n"
    r[f"{name} writes to one in exec.jit"] = write_to(p.pid)
    p.communicate(b"\n")


def nested():
    """With mounts of its own, any program can have any path."""
    import ctypes
    os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNS)
    for name, content in ("setgroups", "deny"), ("uid_map", "1000 1000 1"), ("gid_map", "1000 1000 1"):
        with open("/proc/self/" + name, "w") as f:
            f.write(content)
    libc = ctypes.CDLL(None, use_errno=True)
    jit = os.open(JIT, os.O_PATH)
    for what, over in (PLAIN, os.path.realpath(JIT)), (f"/proc/self/fd/{jit}", PLAIN):
        if libc.mount(what.encode(), over.encode(), None, ctypes.c_ulong(4096), None):
            raise OSError(ctypes.get_errno(), over)
    r["another at the path of the first"] = started(JIT)
    r["the first at the path of another"] = started(PLAIN)


if sys.argv[1] == "plant":
    plant(sys.argv[2])
else:
    if sys.argv[1] == "nested":
        nested()
    elif sys.argv[1] == "jit":
        role("jit", PLAIN)
        p = subprocess.run([PLAIN, "-I", "-c", SOURCE, "plain"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
        r |= json.loads(p.stdout)
    else:
        role("plain", JIT)
    print(json.dumps(r))
