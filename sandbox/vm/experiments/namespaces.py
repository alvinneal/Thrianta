"""LCH-02 to LCH-05, LCH-14, and how the sandbox reaches the proxy:
  root (daemon) -- moves the waiting stub -- user (launcher) -- stub -- pid 1
  the stub makes a listener in the new network; it is handed to the proxy.
Every step that fails is reported, with the kernel's reason."""
import ctypes, os, re, signal, socket, struct, subprocess, sys, time

# The agent's part runs in the sandbox, whose /proc has no cmdline.
AGENT = sys.argv[1:] == ["agent"] and os.path.exists("/agent.py")
TESTVM = AGENT or "thrianta.vmtest=1" in open("/proc/cmdline").read().split() or \
    open("/sys/class/dmi/id/product_name").read().strip() == "thrianta-vmtest"     # vm/system
if not TESTVM:
    sys.exit("refusing to run: this is not a Thrianta test VM")
signal.alarm(50)
libc = ctypes.CDLL(None, use_errno=True)
CG, T = "/sys/fs/cgroup", "/run/t"
SBX, SESSION = f"{CG}/thrianta.slice/sbx-test", f"{CG}/user.slice/session"
NS = dict(user=0x10000000, mnt=0x20000, pid=0x20000000, net=0x40000000, ipc=0x8000000, uts=0x4000000, cgroup=0x2000000)
RDONLY, NOSUID, NODEV, NOEXEC = 1, 2, 4, 8
say = lambda *a: print("RESULT", *a, flush=True)


def call(name, *args):
    args = [a.encode() if isinstance(a, str) else ctypes.c_long(a) if isinstance(a, int) else a for a in args]
    r = getattr(libc, name)(*args)
    if r < 0:
        raise OSError(ctypes.get_errno(), f"{name}: {os.strerror(ctypes.get_errno())}")
    return r


def mount(src, dst, fs, flags=0, data=None):
    call("mount", src, dst, fs, flags, data)


def bind(src, dst, attrs):
    """A recursive bind whose flags are set before it becomes visible."""
    fd = call("syscall", 428, -100, src, 1 | 0x8000 | 0x80000)          # open_tree: CLONE, RECURSIVE
    call("syscall", 442, fd, "", 0x1000 | 0x8000, struct.pack("4Q", attrs, 0, 1 << 18, 0), 32)  # mount_setattr, private
    call("syscall", 429, fd, "", -100, dst, 4)                          # move_mount
    os.close(fd)


def attempt(name, fn):
    try:
        r = fn()
        return f"{name}: {'yes' if r is None else r}"
    except OSError as e:
        return f"{name}: no ({e.strerror})"


def connect(family, address, kind=socket.SOCK_STREAM):
    s = socket.socket(family, kind)
    s.settimeout(2)
    s.connect(address)
    return "yes, and it answered " + repr(s.recv(100).decode())


# ---------------------------------------------------------------- the agent
def agent():
    status = dict(l.split(":\t") for l in open("/proc/self/status").read().splitlines() if ":\t" in l)
    say("agent: uid", os.getuid(), "pid", os.getpid(), *(f"{k}={status[k].strip()}" for k in ("CapEff", "CapPrm", "CapBnd", "CapAmb", "NoNewPrivs")))
    say("agent: sees cgroup", open("/proc/self/cgroup").read().strip(), "/ processes", sorted(int(p) for p in os.listdir("/proc") if p.isdigit()))
    say("agent: root has", sorted(os.listdir("/")), "/ open files", open_files())
    try:
        say("agent: AppArmor label", open("/proc/self/attr/current").read().strip("\0\n"))
    except OSError:
        pass
    for l in open("/proc/self/mountinfo"):
        f = l.split()
        say("  mount", f[4], f[5], *f[f.index("-") + 1:][:1])
    say(attempt("agent: write to the project copy", lambda: open("/workspace/a", "w").write("new") and None))
    say(attempt("agent: write to /usr", lambda: open("/usr/x", "w").close()))
    say(attempt("agent: write to a mount below /usr", lambda: open("/usr/local/below/x", "w").close()))
    say(attempt("agent: make /usr writable", lambda: mount(None, "/usr", None, 32 | 4096)))
    say(attempt("agent: unmount /usr", lambda: call("umount2", "/usr", 2)))
    say(attempt("agent: new user namespace (seccomp must stop this)", in_child))
    say(attempt("agent: proxy listener 127.0.0.1:3128", fetch))
    say(attempt("agent: bind the proxy's port", lambda: socket.create_server(("127.0.0.1", 3128), reuse_port=True).close()))
    say(attempt("agent: internet 8.8.8.8:53", lambda: connect(socket.AF_INET, ("8.8.8.8", 53))))
    say(attempt("agent: host's 127.0.0.1:8099", lambda: connect(socket.AF_INET, ("127.0.0.1", 8099))))
    say(attempt("agent: host's abstract unix socket", lambda: connect(socket.AF_UNIX, "\0host-abstract")))
    if "NO_VSOCK" not in os.environ:
        say(attempt("agent: host's VM socket (vsock)", lambda: connect(socket.AF_VSOCK, (1, 8098))))
    for name, family in (("AF_ALG", 38), ("AF_BLUETOOTH", 31), ("AF_NETLINK", 16), ("AF_PACKET", 17), ("AF_TIPC", 30), ("AF_RDS", 21), ("AF_QIPCRTR", 42), ("AF_XDP", 44)):
        kind = {31: 3, 38: 5, 16: 3, 17: 3, 30: 1, 21: 5, 42: 2, 44: 3}[family]
        say(attempt(f"agent: can create {name}", lambda: socket.socket(family, kind, 0).close()))


def open_files():
    out = {}
    for f in os.listdir("/proc/self/fd"):
        try:
            out[int(f)] = os.readlink(f"/proc/self/fd/{f}")
        except OSError:
            pass    # the one listdir used
    return out


def in_child():
    if os.fork() == 0:
        os._exit(1 if libc.unshare(NS["user"]) else 0)
    return "no" if os.wait()[1] else "yes"


def fetch():
    s = socket.create_connection(("127.0.0.1", 3128), 5)
    s.sendall(b"hello")
    return repr(s.recv(200).decode())


# ---------------------------------------------------- the launcher and its stub
def user(to_daemon, session):
    """Started by its own path, as AppArmor profiles go by path."""
    to_daemon = socket.socket(fileno=to_daemon)
    call("prctl", 38, 1, 0, 0, 0)       # NO_NEW_PRIVS, as DMN-09 wants
    go_r, go_w = os.pipe()
    pid = os.fork()
    if pid == 0:
        call("prctl", 1, 9, 0, 0, 0)    # die with the launcher
        os.close(go_w)
        os.read(go_r, 1)
        os._exit(stub(to_daemon))
    to_daemon.sendall(str(pid).encode())
    if to_daemon.recv(10) != b"moved":
        os._exit(9)
    os.write(go_w, b"x")
    os._exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) & 255)


def stub(to_daemon):
    step = "read the cgroup"
    try:
        assert "sbx-test" in open("/proc/self/cgroup").read()
        step = "unshare all"
        call("unshare", sum(NS.values()))
        step = "map the ids"
        for f, v in (("setgroups", "deny"), ("uid_map", "1000 1000 1"), ("gid_map", "1000 1000 1")):
            with open(f"/proc/self/{f}", "w") as h:
                h.write(v)
        step = "bring up lo"
        s = socket.socket()
        ctl = lambda op, req: __import__("fcntl").ioctl(s, op, req)
        flags = struct.unpack("16sH22x", ctl(0x8913, struct.pack("16sH22x", b"lo", 0)))[1]
        ctl(0x8914, struct.pack("16sH22x", b"lo", flags | 1))
        step = "make the listener"
        s.bind(("127.0.0.1", 3128)); s.listen(64)
        socket.send_fds(to_daemon, [b"listener"], [s.fileno()])
        s.close(); to_daemon.close()
        step = "fork pid 1"
        pid = os.fork()
        if pid:
            return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) & 255
        step = pid1()
    except (OSError, AssertionError) as e:
        say("setup FAILED at:", step, "-", e)
    return 3


def pid1():
    N, step = f"{T}/new", ""
    def do(name, fn, *a):
        nonlocal step
        step = name
        fn(*a)
    try:
        do("detach from the host's mounts", mount, None, "/", None, 0x4000 | 0x40000)
        do("mount the new root", mount, "root", N, "tmpfs", NOSUID | NODEV, "size=64m,mode=755")
        for d in ("usr", "etc", "workspace", "home", "tmp", "proc", "dev", "old"):
            os.mkdir(f"{N}/{d}")
        os.mkdir(f"{N}/home/agent")
        for d in ("bin", "sbin", "lib", "lib64"):
            if os.path.islink(f"/{d}"):
                os.symlink(os.readlink(f"/{d}"), f"{N}/{d}")
        do("bind /usr", bind, "/usr", f"{N}/usr", RDONLY | NOSUID | NODEV)
        do("overlay", mount, "overlay", f"{N}/workspace", "overlay", NOSUID | NODEV,
           f"lowerdir={T}/ext4/lower,upperdir={T}/ext4/state/upper,workdir={T}/ext4/state/work,userxattr")
        do("mount /tmp", mount, "tmp", f"{N}/tmp", "tmpfs", NOSUID | NODEV, "size=10m,mode=1777")
        do("mount /proc", mount, "proc", f"{N}/proc", "proc", NOSUID | NODEV | NOEXEC, "subset=pid,hidepid=invisible")
        do("mount /dev", mount, "dev", f"{N}/dev", "tmpfs", NOSUID | NOEXEC, "size=1m,mode=755")
        for d in ("null", "zero", "full", "random", "urandom", "tty"):
            open(f"{N}/dev/{d}", "w").close()
            do(f"bind /dev/{d}", bind, f"/dev/{d}", f"{N}/dev/{d}", NOSUID | NOEXEC)
        os.mkdir(f"{N}/dev/pts"); os.symlink("pts/ptmx", f"{N}/dev/ptmx")
        do("mount devpts", mount, "devpts", f"{N}/dev/pts", "devpts", NOSUID | NOEXEC, "newinstance,ptmxmode=0666,mode=600")
        with open(f"{N}/agent.py", "w") as h:
            h.write(open(os.path.abspath(__file__)).read())
        do("pivot_root", call, "syscall", 155, N, f"{N}/old")
        os.chdir("/")
        do("detach the old root", call, "umount2", "/old", 2)
        os.rmdir("/old")
        do("make / read-only", mount, None, "/", None, 32 | 4096 | RDONLY | NOSUID | NODEV)
        for cap in range(64):
            if libc.prctl(24, cap, 0, 0, 0) < 0:
                break
        do("exec", os.closerange, 3, 1000)
        os.execve("/usr/bin/python3", ["python3", "-I", "/agent.py", "agent"], {k: v for k, v in os.environ.items() if k in ("PATH", "NO_VSOCK")})
    except OSError as e:
        raise OSError(e.errno, f"{step}: {e}") from e


# --------------------------------------------------------- the proxy, no privileges
def proxy(channel):
    os.setgroups([]); os.setresgid(990, 990, 990); os.setresuid(990, 990, 990)
    _, fds, _, _ = socket.recv_fds(channel, 100, 1)
    l = socket.socket(fileno=fds[0])
    get = lambda s, o, n=4: s.getsockopt(socket.SOL_SOCKET, o, n)
    num = lambda b: int.from_bytes(b, "little")
    own = socket.socket()
    say("proxy: uid", os.getuid(), "- its listener: domain", num(get(l, 39)), "type", num(get(l, 3)), "protocol", num(get(l, 38)), "listening", num(get(l, 30)),
        "at", l.getsockname(), "- in another network than the proxy:", get(l, 71, 8) != get(own, 71, 8))
    c, peer = l.accept()
    c.recv(100)
    out = socket.create_connection(("127.0.0.1", 8099), 5)      # the proxy's own network is the host's
    c.sendall(b"proxied: " + out.recv(100)); c.close()
    channel.recv(10)                                            # until the daemon says that the sandbox is gone
    channel.sendall(b"ready")
    channel.recv(10)
    l.close(); channel.sendall(b"closed")
    os._exit(0)


def another_network(exe, prefix):
    """The user may own one network namespace (see main), so a second one is
    possible only when the sandbox's is really gone."""
    code = "import ctypes, os; l = ctypes.CDLL(None, use_errno=True); r = l.unshare(0x50000000); print('yes' if r == 0 else 'no, ' + os.strerror(ctypes.get_errno()))"
    return subprocess.run([*prefix, exe, "-c", code], user=1000, group=1000, extra_groups=[], env={"PYTHONHOME": "/usr"},
                          capture_output=True, text=True).stdout.strip()


def run(title, exe, prefix=(), **env):
    say("=====", title)
    ours, theirs = socket.socketpair()
    p_ours, p_theirs = socket.socketpair()
    px = os.fork()
    if px == 0:
        p_ours.close(); ours.close(); theirs.close()
        proxy(p_theirs)
    p_theirs.close()
    pid = os.fork()
    if pid == 0:
        ours.close(); p_ours.close()
        open(f"{SESSION}/cgroup.procs", "w").write(str(os.getpid()))
        os.setgroups([]); os.setresgid(1000, 1000, 1000); os.setresuid(1000, 1000, 1000)
        os.set_inheritable(theirs.fileno(), True)
        cmd = [*prefix, exe, "-I", os.path.abspath(__file__), "user", str(theirs.fileno())]
        os.execvpe(cmd[0], cmd, {"PATH": "/usr/sbin:/usr/bin", "PYTHONHOME": "/usr", **env})
    theirs.close()
    stub_pid = ours.recv(20)
    if stub_pid:
        open(f"{SBX}/cgroup.procs", "w").write(stub_pid.decode())
        ours.sendall(b"moved")
        try:
            _, fds, _, _ = socket.recv_fds(ours, 100, 1)
        except OSError:
            fds = []
        if fds:
            socket.send_fds(p_ours, [b"x"], fds); os.close(fds[0])
    code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    say("launcher's exit code", code, "- processes left in the cgroup:", len(open(f"{SBX}/cgroup.procs").read().split()))
    if code == 0:
        p_ours.sendall(b"gone"); p_ours.recv(10); held = another_network(exe, prefix)
        p_ours.sendall(b"close"); p_ours.recv(10); start = time.monotonic()
        while (now := another_network(exe, prefix)) != "yes" and time.monotonic() < start + 15:
            time.sleep(0.05)
        say("room for another network: while the proxy holds the listener:", held, "/ after it closed it:", now, f"after {time.monotonic() - start:.2f} s")
    os.kill(px, 9) if code else None
    os.waitpid(px, 0)
    return code


def main():
    say("kernel", os.uname().release)
    for d in (SBX, SESSION, f"{T}/ext4", f"{T}/new"):
        os.makedirs(d)
    sh = lambda *a: subprocess.run(a, check=True, capture_output=True)
    subprocess.run(["modprobe", "loop"], capture_output=True)
    sh("truncate", "-s", "64M", f"{T}/img"); sh("mkfs.ext4", "-q", f"{T}/img"); sh("mount", "-o", "loop", f"{T}/img", f"{T}/ext4")
    for d in ("lower", "state/upper", "state/work"):
        os.makedirs(f"{T}/ext4/{d}")
    open(f"{T}/ext4/lower/a", "w").write("old")
    sh("chown", "-R", "1000:1000", f"{T}/ext4", f"{T}/new")
    sh("ip", "link", "set", "lo", "up")
    for m in ("vsock", "vsock_loopback", "algif_hash", "af_packet"):
        subprocess.run(["modprobe", "-q", m], capture_output=True)
    listeners = [(socket.AF_INET, ("127.0.0.1", 8099)), (socket.AF_UNIX, "\0host-abstract"), (socket.AF_VSOCK, (0xFFFFFFFF, 8098))]
    for family, address in listeners:
        try:
            s = socket.socket(family); s.bind(address); s.listen(8)
        except OSError as e:
            say("no host listener", address, e)
            continue
        if os.fork() == 0:
            call("prctl", 1, 9, 0, 0, 0)
            while True:
                c, _ = s.accept()
                try:
                    c.sendall(b"answer from the host's network")
                except OSError:
                    pass
                c.close()
    # A writable mount below /usr, which the sandbox's bind must also protect.
    os.makedirs("/usr/local/below", exist_ok=True)
    sh("mount", "-t", "tmpfs", "-o", "mode=777", "below", "/usr/local/below")
    open("/proc/sys/user/max_net_namespaces", "w").write("1")
    exe = f"{T}/launcher"
    sh("cp", os.path.realpath("/usr/bin/python3"), exe)
    restrict = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"
    if os.path.exists(restrict):
        subprocess.run(["mount", "-t", "securityfs", "securityfs", "/sys/kernel/security"], capture_output=True)
        open(restrict, "w").write("1")
        for f in ("apparmor_restrict_unprivileged_unconfined",):
            p = f"/proc/sys/kernel/{f}"
            say(f, open(p).read().strip() if os.path.exists(p) else "missing")
        run("restricted, no profile", exe)
        open(f"{T}/profile", "w").write(f"abi <abi/4.0>,\nprofile thrianta-sandbox {exe} flags=(unconfined) {{\n  userns,\n}}\n")
        r = subprocess.run(["apparmor_parser", "-r", "--skip-cache", f"{T}/profile"], capture_output=True, text=True)
        say("profile loaded:", r.returncode, r.stderr.strip())
        run("restricted, with our profile", exe)
        run("the same without a VM socket", exe, NO_VSOCK="1")
        run("restricted, another program", "/usr/bin/python3")
        run("restricted, another program started through our profile", "/usr/bin/python3", ("aa-exec", "-p", "thrianta-sandbox", "--"))
    else:
        run("no AppArmor restriction", exe)
        run("the same without a VM socket", exe, NO_VSOCK="1")
    say("upper layer:", {f: open(f"{T}/ext4/state/upper/{f}").read() for f in os.listdir(f"{T}/ext4/state/upper")}, "/ project:", open(f"{T}/ext4/lower/a").read())


if AGENT:
    agent()
elif sys.argv[1:2] == ["user"]:
    user(int(sys.argv[2]), None)
else:
    main()
