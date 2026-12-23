"""LCH-02 and DMN-10: can an unprivileged launcher clone into a root-owned cgroup?"""
import ctypes, errno, os, struct, sys

if "thrianta.vmtest=1" not in open("/proc/cmdline").read().split():
    sys.exit("refusing to run: this is not a Thrianta test VM")

libc = ctypes.CDLL(None, use_errno=True)
NEWUSER, INTO_CGROUP, SIGCHLD = 0x10000000, 0x200000000, 17
CG = "/sys/fs/cgroup"
SBX = f"{CG}/thrianta.slice/sbx-test"
SESSION = f"{CG}/user.slice/session"


def clone3(flags, cgroup_fd):
    args = ctypes.create_string_buffer(struct.pack("11Q", flags | INTO_CGROUP, 0, 0, 0, SIGCHLD, 0, 0, 0, 0, 0, cgroup_fd))
    pid = libc.syscall(435, args, 88)
    if pid == 0:
        os._exit(0)
    if pid < 0:
        return errno.errorcode[ctypes.get_errno()]
    os.waitpid(pid, 0)
    return "works"


def as_user(fn):
    """Runs fn as uid 1000 from a user session cgroup and returns its text."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        open(f"{SESSION}/cgroup.procs", "w").write(str(os.getpid()))
        os.setgroups([]); os.setresgid(1000, 1000, 1000); os.setresuid(1000, 1000, 1000)
        os.write(w, str(fn()).encode())
        os._exit(0)
    os.close(w); os.waitpid(pid, 0)
    return os.read(r, 200).decode()


os.makedirs(SBX); os.makedirs(SESSION)
fd = os.open(SBX, os.O_PATH | os.O_DIRECTORY)
print("RESULT kernel", os.uname().release)
print("RESULT root, root-owned cgroup:          ", clone3(0, fd))
print("RESULT user, root-owned cgroup:          ", as_user(lambda: clone3(0, fd)))
print("RESULT user + NEWUSER, root-owned cgroup:", as_user(lambda: clone3(NEWUSER, fd)))
os.chown(f"{SBX}/cgroup.procs", 1000, 1000)
print("RESULT user, own cgroup.procs only:      ", as_user(lambda: clone3(0, fd)))
os.chown(f"{SBX}/cgroup.procs", 0, 0)

# The alternative: the child waits, root moves it, then it continues.
ready_r, ready_w = os.pipe(); go_r, go_w = os.pipe(); out_r, out_w = os.pipe()
pid = os.fork()
if pid == 0:
    open(f"{SESSION}/cgroup.procs", "w").write(str(os.getpid()))
    os.setgroups([]); os.setresgid(1000, 1000, 1000); os.setresuid(1000, 1000, 1000)
    flags = 0x10000000 | 0x00020000 | 0x08000000 | 0x04000000 | 0x40000000  # user, mount, ipc, uts, net
    if libc.unshare(flags):
        os._exit(1)
    os.write(ready_w, b"r"); os.read(go_r, 1)
    cgroup = open("/proc/self/cgroup").read().strip()
    def leave(target):
        try:
            open(f"{target}/cgroup.procs", "w").write(str(os.getpid())); return "ESCAPED"
        except OSError as e:
            return errno.errorcode[e.errno]
    os.write(out_w, f"{cgroup}; leave to session: {leave(SESSION)}; to parent: {leave(CG + '/thrianta.slice')}".encode())
    os._exit(0)
os.read(ready_r, 1)
open(f"{SBX}/cgroup.procs", "w").write(str(pid))
os.write(go_w, b"g"); os.waitpid(pid, 0)
print("RESULT daemon moves a waiting child:     ", os.read(out_r, 300).decode())
