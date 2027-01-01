"""BPF-05: which file_open calls does the kernel make for itself on an overlay,
and what tells them apart from opens a process asked for?

For every call: does the file's inode belong to its path (own), is the mount
internal to the kernel (internal), is the file system kernel-only (kernmount)?"""
import ctypes, os, subprocess, sys

if "thrianta.vmtest=1" not in open("/proc/cmdline").read().split():
    sys.exit("refusing to run: this is not a Thrianta test VM")
O = "/run/o"

if len(sys.argv) > 1:  # the traced process
    os.chdir(f"{O}/merged")
    def step(name, fn):
        os.access(name, os.F_OK)
        try:
            fn()
        except OSError as e:
            os.access(f"  failed: {e.strerror}", os.F_OK)
    rd = lambda p: os.close(os.open(p, os.O_RDONLY))
    step("create", lambda: os.close(os.open("new", os.O_CREAT | os.O_RDWR)))
    step("copy up", lambda: os.close(os.open("low", os.O_WRONLY)))
    step("read lower", lambda: rd("low2"))
    step("read directory", lambda: os.listdir("."))
    fd = os.open("low2", os.O_RDONLY)
    step("reopen by /proc/self/fd", lambda: rd(f"/proc/self/fd/{fd}"))
    m = os.memfd_create("m")
    step("reopen a memfd", lambda: os.close(os.open(f"/proc/self/fd/{m}", os.O_RDWR)))
    try:
        t = os.open(".", os.O_TMPFILE | os.O_RDWR)
        step("reopen an O_TMPFILE", lambda: rd(f"/proc/self/fd/{t}"))
    except OSError:
        step("(no O_TMPFILE on this overlay)", lambda: None)
    g = os.open("new", os.O_RDONLY); os.unlink("new")
    step("reopen a deleted file", lambda: rd(f"/proc/self/fd/{g}"))
    libc = ctypes.CDLL(None, use_errno=True)
    tree = libc.syscall(428, -100, f"{O}/merged".encode(), 1)  # open_tree, OPEN_TREE_CLONE
    if tree >= 0:
        step("open below a detached mount", lambda: os.close(os.open("low2", os.O_RDONLY, dir_fd=tree)))
    step("end", lambda: None)
    sys.exit()

os.makedirs(O)
subprocess.run(["mount", "-t", "tmpfs", "o", O], check=True)
for d in ("lower", "upper", "work", "merged"):
    os.mkdir(f"{O}/{d}")
for f in ("low", "low2"):
    with open(f"{O}/lower/{f}", "w") as h:
        h.write("data")
subprocess.run(["mount", "-t", "overlay", "overlay", "-o",
    f"lowerdir={O}/lower,upperdir={O}/upper,workdir={O}/work,userxattr", f"{O}/merged"], check=True)
prog = r'''
tracepoint:syscalls:sys_enter_access /pid == cpid && str(args.filename) != "/etc/ld.so.preload"/ { @on = 1; printf("RESULT -- %s\n", str(args.filename)); }
fentry:security_file_open /pid == cpid && @on/ {
  $f = args.file; $sb = $f->f_path.dentry->d_sb;
  $m = (struct mount *)((uint64)$f->f_path.mnt - offsetof(struct mount, mnt));
  printf("RESULT    fs=%-8s own=%d internal=%d kernmount=%d mode=0x%x\n", str($f->f_inode->i_sb->s_type->name),
    $f->f_inode == $f->f_path.dentry->d_inode, (int64)$m->mnt_ns == -22, ($sb->s_flags >> 22) & 1, $f->f_mode);
}'''
print("RESULT kernel", os.uname().release, flush=True)
subprocess.run(["bpftrace", "-e", prog, "-c", f"/usr/bin/python3 {os.path.abspath(__file__)} child"])
