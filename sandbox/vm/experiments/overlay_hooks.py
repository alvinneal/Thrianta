"""BPF-05 to BPF-08: which hooks fire, on which file system, for one file
operation on an overlay mount? Lower and upper are on tmpfs."""
import os, subprocess, sys

if "thrianta.vmtest=1" not in open("/proc/cmdline").read().split():
    sys.exit("refusing to run: this is not a Thrianta test VM")

O = "/run/o"

if len(sys.argv) > 1:  # the traced process
    os.chdir(f"{O}/merged")
    def step(name):
        os.access(name, os.F_OK)
    step("create"); fd = os.open("new", os.O_CREAT | os.O_WRONLY); os.write(fd, b"x"); os.close(fd)
    step("write to a lower file"); fd = os.open("low", os.O_WRONLY); os.close(fd)
    step("read"); fd = os.open("low2", os.O_RDONLY); os.close(fd)
    step("mkdir"); os.mkdir("d")
    step("rename"); os.rename("new", "d/new")
    step("unlink lower file"); os.unlink("low2")
    step("truncate by path"); os.truncate("low", 0)
    step("end")
    sys.exit()

def probe(kind, func, sb, extra="", args=""):
    fmt = f'printf("RESULT    {func:<24} fs=%-8s{extra}\\n", str({sb}->s_type->name){args});'
    return f"{kind}:{func} /pid == cpid && @on/ {{ {fmt} }}\n"

MARK = 'tracepoint:syscalls:sys_enter_access /pid == cpid && str(args.filename) != "/etc/ld.so.preload"/ { @on = 1; printf("RESULT -- %s\\n", str(args.filename)); }\n'
# bpftrace refuses to load all of these at once, so each group gets a run.
GROUPS = [
    probe("fentry", "security_file_open", "args.file->f_inode->i_sb", " mode=0x%x path=%s", ", args.file->f_mode, path(args.file->f_path)"),
    probe("fentry", "security_inode_create", "args.dir->i_sb")
    + probe("fentry", "security_inode_mkdir", "args.dir->i_sb")
    + probe("fentry", "security_inode_unlink", "args.dir->i_sb")
    + probe("fentry", "security_inode_rename", "args.old_dir->i_sb")
    + probe("fentry", "security_inode_mknod", "args.dir->i_sb")
    + probe("fentry", "security_inode_link", "args.dir->i_sb"),
    probe("fentry", "security_path_mknod", "args.dir->dentry->d_sb")
    + probe("fentry", "security_path_mkdir", "args.dir->dentry->d_sb")
    + probe("fentry", "security_path_unlink", "args.dir->dentry->d_sb")
    + probe("fentry", "security_path_rename", "args.old_dir->dentry->d_sb"),
    probe("kprobe", "security_path_truncate", "((struct path *)arg0)->dentry->d_sb")
    + probe("kprobe", "security_inode_setattr", "((struct dentry *)arg1)->d_sb"),
]

print("RESULT kernel", os.uname().release, flush=True)
os.makedirs(O)
for n, group in enumerate(GROUPS):
    subprocess.run(["mount", "-t", "tmpfs", "o", O], check=True)
    for d in ("lower", "upper", "work", "merged"):
        os.mkdir(f"{O}/{d}")
    for f in ("low", "low2"):
        with open(f"{O}/lower/{f}", "w") as h:
            h.write("data")
    subprocess.run(["mount", "-t", "overlay", "overlay", "-o",
        f"lowerdir={O}/lower,upperdir={O}/upper,workdir={O}/work,userxattr", f"{O}/merged"], check=True)
    print(f"RESULT == group {n}", flush=True)
    subprocess.run(["bpftrace", "-e", MARK + group, "-c", f"/usr/bin/python3 {os.path.abspath(__file__)} child"])
    subprocess.run(["umount", f"{O}/merged"], check=True)
    subprocess.run(["umount", O], check=True)
