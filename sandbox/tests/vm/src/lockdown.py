"""Tries every call INI-03 refuses and prints the results as JSON. Runs with
and without the filter. Each name starts with the result the filter must give."""
import ctypes, errno, json, mmap, os, platform, pty, signal, struct

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
X86 = platform.machine() == "x86_64"
RUBBISH = 0xDEADBEEF << 32
results = {}


def raw(nr, *args):
    args = [ctypes.c_ulong(a) if isinstance(a, int) else a for a in args]
    r = libc.syscall(ctypes.c_long(nr), *args)
    return "ok" if r >= 0 else errno.errorcode.get(ctypes.get_errno(), "?")


def child(fn):
    """In a process of its own, since it may be killed or change something."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.write(w, str(fn()).encode())
        os._exit(0)
    os.close(w)
    out = os.read(r, 100).decode()
    os.close(r)
    status = os.waitpid(pid, 0)[1]
    return signal.Signals(os.WTERMSIG(status)).name if os.WIFSIGNALED(status) else out


def attack(name, fn):
    results[name] = child(fn)


# Number on x86_64, number on aarch64 (and all newer architectures).
CALLS = dict(
    kexec_load=(246, 104), kexec_file_load=(320, 294), init_module=(175, 105), finit_module=(313, 273), delete_module=(176, 106),
    bpf=(321, 280), perf_event_open=(298, 241), userfaultfd=(323, 282), lookup_dcookie=(212, 18), syslog=(103, 116),
    keyctl=(250, 219), add_key=(248, 217), request_key=(249, 218), open_by_handle_at=(304, 265), name_to_handle_at=(303, 264),
    swapon=(167, 224), swapoff=(168, 225), reboot=(169, 142), settimeofday=(164, 170), clock_settime=(227, 112),
    adjtimex=(159, 171), clock_adjtime=(305, 266), acct=(163, 89), quotactl=(179, 60), quotactl_fd=(443, 443),
    kcmp=(312, 272), memfd_secret=(447, 447), setns=(308, 268), uselib=(134, None),
    mount=(165, 40), umount2=(166, 39), pivot_root=(155, 41), fsopen=(430, 430), fsconfig=(431, 431), fsmount=(432, 432),
    fspick=(433, 433), move_mount=(429, 429), open_tree=(428, 428), open_tree_attr=(467, 467), mount_setattr=(442, 442))
nr = {k: v[0 if X86 else 1] for k, v in CALLS.items()}
NEWUSER = 0x10000000
ARGS = dict(keyctl=(0, 0xFFFFFFFC, 1), kcmp=(os.getpid(), os.getpid(), 0, 0, 1), add_key=(b"user", b"t", b"x", 1, 0xFFFFFFFE),
            name_to_handle_at=(0xFFFFFF9C, b"/", ctypes.create_string_buffer(struct.pack("Ii", 128, 0), 136), ctypes.create_string_buffer(8), 0),
            memfd_secret=(0,), userfaultfd=(1,))
MOUNTS = ("mount", "umount2", "pivot_root", "fsopen", "fsconfig", "fsmount", "fspick", "move_mount", "open_tree", "open_tree_attr", "mount_setattr")
for name, n in nr.items():
    if n is not None:
        # Mount calls get "NEWUSER" in their name as they belong to that option.
        attack(f"EPERM {name}" + (" (with NEWUSER)" if name in MOUNTS else ""), lambda: raw(n, *ARGS.get(name, (0, 0, 0, 0, 0))))

unshare, clone = (272, 56) if X86 else (97, 220)
attack("EPERM unshare(NEWUSER)", lambda: raw(unshare, NEWUSER))
attack("EPERM unshare(NEWUSER), rubbish above", lambda: raw(unshare, RUBBISH | NEWUSER))


def clone_newuser():
    me = os.getpid()
    r = raw(clone, NEWUSER | signal.SIGCHLD, 0, 0, 0, 0)
    if os.getpid() != me:
        os._exit(0)  # the new process, which would write the result a second time
    return r


attack("EPERM clone(NEWUSER)", clone_newuser)
attack("ENOSYS clone3", lambda: raw(435, 0, 0))
for i, name in enumerate(("setup", "enter", "register")):
    attack(f"ENOSYS io_uring_{name}", lambda: raw(425 + i, 1, ctypes.create_string_buffer(120)) if i == 0 else raw(425 + i, 0xFFFFFFFF, 0, 0, 0, 0))
personality = 135 if X86 else 92
attack("EPERM personality(READ_IMPLIES_EXEC)", lambda: raw(personality, 0x0400000))
attack("EPERM personality(ADDR_NO_RANDOMIZE)", lambda: raw(personality, 0x0040000))
attack("ok personality(query)", lambda: raw(personality, 0xFFFFFFFF))


def in_terminal(request):
    """TIOCSTI on the terminal of a session of our own."""
    pid, fd = pty.fork()
    if pid == 0:
        r = raw(16 if X86 else 29, 0, request, b"x")
        os.write(1, f"[{r}]".encode())
        os._exit(0)
    out = b""
    try:
        while b"]" not in out:
            out += os.read(fd, 100)
    except OSError:
        pass
    return out.decode().split("[")[1].split("]")[0]


attack("EPERM ioctl(TIOCSTI)", lambda: in_terminal(0x5412))
attack("EPERM ioctl(TIOCSTI), rubbish above", lambda: in_terminal(RUBBISH | 0x5412))
attack("EPERM ioctl(TIOCLINUX)", lambda: in_terminal(0x541C))

socket_, socketpair = (41, 53) if X86 else (198, 199)
for name, family, kind, protocol in (("AF_VSOCK", 40, 1, 0), ("AF_ALG", 38, 5, 0), ("AF_PACKET", 17, 3, 0), ("AF_KEY", 15, 3, 2),
                                     ("AF_BLUETOOTH", 31, 3, 0), ("AF_TIPC", 30, 1, 0), ("AF_XDP", 44, 3, 0), ("AF_CAN", 29, 3, 1),
                                     ("netlink audit", 16, 3, 9), ("netlink uevent", 16, 3, 15)):
    attack(f"EAFNOSUPPORT {name}", lambda: raw(socket_, family, kind, protocol))
attack("EAFNOSUPPORT AF_VSOCK, rubbish above", lambda: raw(socket_, RUBBISH | 40, 1, 0))
attack("EAFNOSUPPORT socketpair(AF_TIPC)", lambda: raw(socketpair, 30, 1, 0, ctypes.create_string_buffer(8)))
for name, args in {"AF_UNIX": (1, 1, 0), "AF_INET": (2, 1, 0), "AF_INET6": (10, 1, 0), "netlink route": (16, 3, 0)}.items():
    attack(f"ok {name}", lambda: raw(socket_, *args))

if X86:
    attack("SIGSYS x32 getpid", lambda: raw(0x40000000 | 39))
    attack("SIGSYS x32 socket(AF_VSOCK)", lambda: raw(0x40000000 | 41, 40, 1, 0))

    def i386():
        code = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
        code.write(bytes([0x53, 0xB8, 20, 0, 0, 0, 0xCD, 0x80, 0x5B, 0xC3]))  # push rbx; mov eax, 20; int 0x80; pop rbx; ret
        fn = ctypes.CFUNCTYPE(ctypes.c_int)(ctypes.addressof(ctypes.c_char.from_buffer(code)))
        return "ok" if fn() == os.getpid() else "?"

    attack("SIGSYS i386 getpid", i386)

print(json.dumps(results))
