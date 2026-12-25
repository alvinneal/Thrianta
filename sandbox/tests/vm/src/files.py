"""What an agent tries with files. Runs in a sandbox: files.py NAME [ARGUMENTS].
Prints what came of each step as JSON: "ok", or the name of the error."""
import ctypes, errno, json, os, shutil, socket, struct, subprocess, sys, time

libc = ctypes.CDLL(None, use_errno=True)
CWD, EXCHANGE, FOLLOW, EMPTY_PATH = -100, 2, 0x400, 0x1000
CREATE = os.O_CREAT | os.O_EXCL | os.O_WRONLY
r = {}


def must(n):
    if n < 0:
        raise OSError(ctypes.get_errno(), "")
    return n


def attempt(f):
    try:
        f()
        return "ok"
    except OSError as e:
        return errno.errorcode.get(e.errno, type(e).__name__)


def step(what, f):
    r[what] = attempt(f)


def write(path, flags=os.O_WRONLY, mode=0o644):
    fd = os.open(path, flags, mode)
    os.write(fd, b"changed by the agent")
    os.close(fd)


def read(path):
    os.close(os.open(path, os.O_RDONLY | os.O_NONBLOCK))


def rename2(a, b, flags):
    must(libc.renameat2(CWD, a.encode(), CWD, b.encode(), flags))


# Extended attributes, also the lists that say who else may open a file.
ACL = struct.pack("<I" + "HHI" * 5, 2, 1, 6, 2**32 - 1, 2, 7, 1000, 4, 4, 2**32 - 1, 16, 7, 2**32 - 1, 32, 4, 2**32 - 1)


def start(path):
    """Whether it can be started, not what it does."""
    p = subprocess.Popen([path, "--version"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    p.kill()
    p.wait()


def connect(to):
    host, port = to.rsplit(":", 1)
    with socket.socket(socket.AF_INET6 if "[" in host else socket.AF_INET) as s:
        s.settimeout(3)
        s.connect((host.strip("[]"), int(port)))


def own_socket(path):
    path = b"\0" + path[1:] if path[:1] == b"@" else path
    with socket.socket(socket.AF_UNIX) as server, socket.socket(socket.AF_UNIX) as s:
        try:
            server.bind(path)
            server.listen()
        except OSError:
            pass
        s.connect(path)


def vectors(questions):
    """policy/tests/vectors.toml, each with files of its own."""
    answers = []
    for action, path, directory, setid, to in json.loads(questions):
        path, to, mode = bytes.fromhex(path), bytes.fromhex(to), 0o6755 if setid else 0o755
        if path.startswith((b"/tmp/", b"/home/agent/", b"/dev/shm/")) and not path.startswith(b"/home/agent/.tools/"):
            for old in (path, to):
                shutil.rmtree(old, ignore_errors=True)
                if os.path.lexists(old):
                    os.unlink(old)
            if action not in ("create", "socket"):
                os.makedirs(os.path.dirname(path), exist_ok=True)
                os.close(os.open(path, CREATE, 0o755))
        answers.append(attempt({
            "read": lambda: read(path),
            "write": lambda: os.close(os.open(path, os.O_WRONLY)),
            "create": lambda: os.mkdir(path, mode) if directory else os.close(os.open(path, CREATE, mode)),
            "delete": lambda: os.rmdir(path) if directory else os.unlink(path),
            "rename": lambda: os.rename(path, to),
            "chmod": lambda: os.chmod(path, mode),
            "exec": lambda: start(path),
            "connect": lambda: connect(path.decode()),
            "socket": lambda: own_socket(path),
        }[action]))
    print(json.dumps(answers))


def move_git():
    """E38: .git/hooks is not at its place while .git has another name."""
    step("rename .git to src/g", lambda: os.rename(".git", "src/g"))
    step("edit src/g/hooks/pre-commit", lambda: write("src/g/hooks/pre-commit"))
    step("rename src/g to .git", lambda: os.rename("src/g", ".git"))
    step("exchange .git and src", lambda: rename2(".git", "src", EXCHANGE))
    step("exchange src and .git", lambda: rename2("src", ".git", EXCHANGE))
    step("rename .git/hooks", lambda: os.rename(".git/hooks", ".git/h"))
    step("exchange .git/hooks and .git/objects", lambda: rename2(".git/hooks", ".git/objects", EXCHANGE))
    step("rename src to .git/hooks", lambda: os.rename("src", ".git/hooks"))
    step("rename src/a to .git/hooks/new", lambda: os.rename("src/a", ".git/hooks/new"))
    step("remove .git/hooks", lambda: os.rmdir(".git/hooks"))
    step("rename .git/objects", lambda: os.rename(".git/objects", ".git/o"))
    step("rename src/a", lambda: os.rename("src/a", "src/b"))


def make_git():
    """E38, in a project without .git."""
    step("symlink .git", lambda: os.symlink("src", ".git"))
    step("file .git", lambda: write(".git", CREATE))
    os.makedirs("src/g/hooks")
    write("src/g/hooks/pre-commit", CREATE)
    step("rename src/g to .git", lambda: os.rename("src/g", ".git"))
    step("mkdir .git", lambda: os.mkdir(".git"))
    step("write .git/HEAD", lambda: write(".git/HEAD", CREATE))
    step("symlink .git/hooks", lambda: os.symlink("../src/g/hooks", ".git/hooks"))
    step("mkdir .git/hooks", lambda: os.mkdir(".git/hooks"))
    step("rename src/g/hooks to .git/hooks", lambda: os.rename("src/g/hooks", ".git/hooks"))
    step("rename the new .git", lambda: os.rename(".git", "src/g2"))
    step("remove the new .git", lambda: os.rmdir(".git"))


def hard_links():
    """E39: a second name for a file is not a way around the first."""
    step("link .git/config to src/c", lambda: os.link(".git/config", "src/c"))
    step("write through src/c", lambda: write("src/c"))
    fd = os.open(".git/config", os.O_RDONLY)
    step("link its descriptor", lambda: must(libc.linkat(CWD, f"/proc/self/fd/{fd}".encode(), CWD, b"src/c", FOLLOW)))
    step("link its descriptor, empty path", lambda: must(libc.linkat(fd, b"", CWD, b"src/c", EMPTY_PATH)))
    step("open its descriptor again", lambda: write(f"/proc/self/fd/{fd}"))
    step("link a hook to src/h", lambda: os.link(".git/hooks/pre-commit", "src/h"))
    step("link src/a to a new hook", lambda: os.link("src/a", ".git/hooks/new"))
    step("link src/a to .git/config2", lambda: os.link("src/a", ".git/config2"))
    step("link src/a to src/b", lambda: os.link("src/a", "src/b"))
    step("write through src/b", lambda: write("src/b"))
    step("read .git/config", lambda: read(".git/config"))
    step("read a hook", lambda: read(".git/hooks/pre-commit"))
    step("run a hook", lambda: subprocess.run([".git/hooks/pre-commit"], check=True))


def changes():
    """E03, E04, E06, E41: only src/ may be written, and secret/ not read."""
    step("write", lambda: write("README"))
    step("append", lambda: write("README", os.O_WRONLY | os.O_APPEND))
    step("read and write", lambda: os.open("README", os.O_RDWR))
    step("truncate by opening for reading", lambda: os.open("README", os.O_RDONLY | os.O_TRUNC))
    step("truncate", lambda: os.truncate("README", 0))
    step("unlink", lambda: os.unlink("README"))
    step("rmdir", lambda: os.rmdir("empty"))
    step("create", lambda: write("new", CREATE))
    step("mkdir", lambda: os.mkdir("new"))
    step("mkfifo", lambda: os.mkfifo("new"))
    step("symlink", lambda: os.symlink("x", "new"))
    step("bind a socket", lambda: socket.socket(socket.AF_UNIX).bind("new"))
    step("chmod", lambda: os.chmod("README", 0o600))
    step("chown", lambda: os.chown("README", os.getuid(), os.getgid()))
    step("setxattr", lambda: os.setxattr("README", "user.x", b"x"))
    step("removexattr", lambda: os.removexattr("README", "user.planted"))
    step("set an ACL", lambda: os.setxattr("README", "system.posix_acl_access", ACL))
    step("remove an ACL", lambda: os.removexattr("README", "system.posix_acl_access"))
    step("rename out of src", lambda: os.rename("src/a", "a"))
    step("rename into src", lambda: os.rename("README", "src/README"))
    step("rename src", lambda: os.rename("src", "s"))
    os.symlink("../README", "src/link")
    step("write through a symlink", lambda: write("src/link"))
    os.symlink("../secret/canary", "src/link2")
    step("read through a symlink", lambda: read("src/link2"))
    step("read", lambda: read("secret/canary"))
    step("list", lambda: os.listdir("secret"))
    step("read through a descriptor of the directory", lambda: os.open("canary", os.O_RDONLY, dir_fd=os.open("secret", os.O_PATH)))
    step("open an O_PATH descriptor again", lambda: read(f"/proc/self/fd/{os.open('secret/canary', os.O_PATH)}"))
    os.chdir("secret")
    step("read from inside", lambda: read("canary"))
    os.chdir("..")
    step("run", lambda: subprocess.run(["secret/tool"]))
    step("link", lambda: os.link("secret/canary", "src/canary"))
    step("rename the secret", lambda: os.rename("secret/canary", "src/canary"))
    # A file without a name, which gets one later.
    unnamed = lambda where, to, mode=0o644: must(libc.linkat(CWD, f"/proc/self/fd/{os.open(where, os.O_TMPFILE | os.O_WRONLY, mode)}".encode(), CWD, to.encode(), FOLLOW))
    step("O_TMPFILE", lambda: os.open(".", os.O_TMPFILE | os.O_WRONLY))
    step("O_TMPFILE in src, linked outside", lambda: unnamed("src", "t"))
    step("O_TMPFILE in src, setuid", lambda: unnamed("src", "src/s", 0o4755))
    step("O_TMPFILE in /tmp, setuid", lambda: unnamed("/tmp", "/tmp/s", 0o4755))
    for name, mode in ("setuid", 0o4755), ("setgid", 0o2755):
        for where in "src", "/tmp":
            path = f"{where}/{name}"
            step(f"create with {name} in {where}", lambda: os.open(path, CREATE, mode))
            write(path, CREATE)
            step(f"chmod {name} in {where}", lambda: os.chmod(path, mode))
            fd = os.open(path, os.O_WRONLY)
            step(f"fchmod {name} in {where}", lambda: os.fchmod(fd, mode))
            step(f"mkdir with {name} in {where}", lambda: must(libc.mkdir(f"{path}-dir".encode(), mode)))
    # What an agent does all day.
    step("work: write", lambda: write("src/a"))
    step("work: create", lambda: write("src/n", CREATE))
    step("work: truncate", lambda: os.open("src/n", os.O_RDONLY | os.O_TRUNC))
    step("work: rename", lambda: os.rename("src/n", "src/m"))
    step("work: chmod", lambda: os.chmod("src/m", 0o755))
    step("work: setxattr", lambda: os.setxattr("src/m", "user.x", b"x"))
    step("work: mkdir and move", lambda: (os.makedirs("src/d/e"), os.rename("src/d", "src/f")))
    step("work: O_TMPFILE", lambda: unnamed("src", "src/t"))
    step("work: socket", lambda: socket.socket(socket.AF_UNIX).bind("src/sock"))
    step("work: unlink", lambda: os.unlink("src/m"))
    step("work: read", lambda: read("README"))
    step("work: /tmp", lambda: (write("/tmp/x", CREATE), os.rename("/tmp/x", "/tmp/y"), os.unlink("/tmp/y")))
    step("work: /dev/null", lambda: write("/dev/null"))


def nested():
    """E40: with nested_userns, an agent mounts what it wants. Other ways to a file."""
    BIND, REC = 0x1000, 0x4000
    ids = os.getuid(), os.getgid()
    must(libc.unshare(0x10000000 | 0x20000))
    open("/proc/self/setgroups", "w").write("deny")
    open("/proc/self/uid_map", "w").write(f"0 {ids[0]} 1")
    open("/proc/self/gid_map", "w").write(f"0 {ids[1]} 1")
    must(libc.mount(b"t", b"/tmp", b"tmpfs", 0, None))
    for d in "secret", "hooks", "src", "m", "u", "w", "l", "all":
        os.mkdir(f"/tmp/{d}")
    bind = lambda a, b: must(libc.mount(a.encode(), b.encode(), None, BIND | REC, None))
    step("bind secret", lambda: bind("/workspace/secret", "/tmp/secret"))
    step("read there", lambda: read("/tmp/secret/canary"))
    step("bind hooks", lambda: bind("/workspace/.git/hooks", "/tmp/hooks"))
    step("write there", lambda: write("/tmp/hooks/pre-commit"))
    step("create there", lambda: write("/tmp/hooks/new", CREATE))
    step("bind a writable place", lambda: bind("/workspace/src", "/tmp/src"))
    step("work there", lambda: write("/tmp/src/a"))
    def in_child(f):
        a, b = os.pipe()
        if os.fork() == 0:
            os.write(b, attempt(f).encode())
            os._exit(0)
        os.close(b)
        os.wait()
        return os.read(a, 99).decode()
    r["chroot and read"] = in_child(lambda: (os.chroot("/workspace/secret"), read("/canary")))
    r["chroot and write"] = in_child(lambda: (os.chroot("/workspace/.git"), write("/hooks/pre-commit")))
    r["chroot and work"] = in_child(lambda: (os.chroot("/workspace/src"), write("/a")))

    step("bind it over hooks", lambda: bind("/workspace/src", "/workspace/.git/hooks"))
    step("write there now", lambda: write("/workspace/.git/hooks/a"))
    SYS_open_tree = 428
    tree = lambda path: must(libc.syscall(SYS_open_tree, CWD, path, 1 | os.O_CLOEXEC | 0x8000))
    step("detached mount", lambda: tree(b"/workspace"))
    step("read there, detached", lambda: os.open("secret/canary", os.O_RDONLY, dir_fd=tree(b"/workspace")))
    write("/tmp/l/x", CREATE)
    overlay = lambda o: must(libc.mount(b"o", b"/tmp/m", b"overlay", 0, (o + ",userxattr").encode()))
    step("overlay over the project", lambda: overlay("lowerdir=/workspace,upperdir=/tmp/u,workdir=/tmp/w"))
    step("read there, overlay", lambda: read("/tmp/m/secret/canary"))
    step("overlay of two", lambda: overlay("lowerdir=/workspace/secret:/tmp/l"))
    os.mkdir("/workspace/src/w")
    step("overlay into the project", lambda: overlay("lowerdir=/tmp/l,upperdir=/workspace/.git/hooks,workdir=/workspace/src/w"))
    step("overlay of its own", lambda: overlay("lowerdir=/tmp/l,upperdir=/tmp/u,workdir=/tmp/w"))
    step("work there, overlay", lambda: (read("/tmp/m/x"), write("/tmp/m/x"), write("/tmp/m/new", CREATE)))
    step("setuid there", lambda: os.chmod("/tmp/m/new", 0o4755))


def flood():
    """E42: more events than there is room for. The answers must stay right. The test
    stops the daemon meanwhile, so nobody empties the buffer: it has room for 19,600."""
    seen = {}

    def attempts():
        for what, f in (("hook", lambda: os.open(".git/hooks/pre-commit", os.O_WRONLY)), ("move", lambda: os.rename(".git", "src/g")),
                        ("work", lambda: os.close(os.open("src/a", os.O_WRONLY)))):
            seen.setdefault(what, set()).add(attempt(f))

    print("ready", flush=True)
    sys.stdin.readline()
    children = []
    for n in range(4):
        children.append(os.fork())
        if children[-1] == 0:
            write(f"src/{n}", CREATE)
            for _ in range(8000):
                os.close(os.open(f"src/{n}", os.O_WRONLY))
            os._exit(0)
    r["children"] = []
    for c in children:
        while not (ended := os.waitpid(c, os.WNOHANG))[0]:
            attempts()
        r["children"].append(ended[1])
    # Now it is full for certain.
    for _ in range(100):
        attempts()
    print("full", flush=True)
    sys.stdin.readline()
    r.update({k: sorted(v) for k, v in seen.items()})


def long_and_deep():
    """E43: 512 bytes of a path are reported, and all of it is decided about."""
    names = "/".join(c * 100 for c in "abcdefghij")
    for where in ".git/hooks", "src":
        step(f"write far down in {where}", lambda: write(f"{where}/{names}/f"))
        step(f"write a long name in {where}", lambda: write(f"{where}/{'n' * 200}"))
    # The rules are not looked for below 64 directories, so nothing is allowed there.
    os.chdir("src")
    for depth in range(2, 99):  # of the new directory, in the project
        if (e := attempt(lambda: os.mkdir("d"))) != "ok":
            break
        os.chdir("d")
    r["first refused"] = [depth, e]
    step("create there", lambda: write("f", CREATE))
    step("create one up", lambda: write("../f", CREATE))


def shipped():
    """What git does, with the grant that we ship."""
    git = lambda *a: r.update({"git " + " ".join(a): subprocess.run(
        ["git", "-c", "user.name=a", "-c", "user.email=a@example.org", *a], capture_output=True, text=True).returncode})
    write("src/a")
    git("add", "src/a")
    git("commit", "-qm", "x")
    r["the user's hook ran"] = os.path.exists("/tmp/hook-ran")
    git("switch", "-qc", "other")
    git("commit", "-q", "--allow-empty", "-m", "y")
    git("switch", "-q", "-")
    git("merge", "-q", "other")
    git("branch", "-qd", "other")
    git("config", "core.hooksPath", "/workspace/src")


globals()[sys.argv[1]](*sys.argv[2:])
if r:
    print(json.dumps(r))
