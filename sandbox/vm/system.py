"""The guest's side of vm/system. Runs as an ordinary user on a complete system."""
import json, os, re, shutil, subprocess, sys, time

if open("/sys/class/dmi/id/product_name").read().strip() != "thrianta-vmtest":
    sys.exit("refusing to run: this is not a Thrianta test VM")
T = os.path.expanduser("~/t")
RELEASE = dict(l.strip().split("=", 1) for l in open("/etc/os-release") if "=" in l)
OS = RELEASE["ID"].strip('"')
# DST-01: the file system of the home, and whether it is encrypted.
HOME_ON = {"fedora": ("btrfs", True), "ubuntu": ("ext4", False), "debian": ("ext4", False), "arch": ("btrfs", False),
           "rocky": ("xfs", False), "opensuse-tumbleweed": ("btrfs", False)}
SELINUX = os.path.exists("/sys/fs/selinux/enforce")
PROGRAM = "/usr/bin/thrianta-sandbox"
failed = 0


def sh(*args, **kw):
    r = subprocess.run(args, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120, **kw)
    return r.returncode, (r.stdout + r.stderr).strip()


def root(*args):
    return sh("sudo", *args)


def check(name, ok, detail=""):
    global failed
    failed += not ok
    print("PASS" if ok else "FAIL", name, "" if ok else f"\n     {detail}"[:3000], flush=True)


def left_over():
    """DMN-11: what is still there of sandboxes that have ended. A process would be a fault of
    the security, an empty cgroup only something not tidied up."""
    out, processes = [], []
    for d in root("find", "/sys/fs/cgroup/thrianta.slice", "-type", "d", "-path", "*sbx-*")[1].split():
        pids = [p for p in root("cat", d + "/cgroup.procs")[1].split() if p.isdigit()]
        processes += pids
        out.append(f"{d}: cgroup.procs {pids}, {root('cat', d + '/cgroup.events')[1].split()}")
    for pid in processes:
        out.append(root("ps", "-o", "pid,ppid,stat,wchan:30,etime,args", "-p", pid)[1])
    out.append(root("systemctl", "show", "-p", "Id,ActiveState,SubState,Result,ControlGroup,Job", "sbx-*.scope")[1])
    out.append(root("systemctl", "list-jobs", "--no-pager", "--no-legend")[1])
    return f"{len(processes)} PROCESSES LEFT\n" + "\n".join(out) + "\n"


def events():
    out = root("sh", "-c", "cat /var/lib/thrianta/audit/audit-*.jsonl")[1]
    return [json.loads(l)["event"] for l in out.splitlines() if l.startswith("{")]


def doctor(program):
    out = sh(program, "doctor", "--json")[1]
    return {c["id"]: c["status"] for c in json.loads(out)["checks"]} if out.startswith("{") else {}


def denials():
    """What SELinux or AppArmor refused to our programs, or to their agents.
    AppArmor names only the profile it put a program without one into. Where auditd runs,
    it has them all, and on Rocky and openSUSE the journal has none."""
    if root("systemctl", "is-active", "--quiet", "auditd")[0] == 0:
        code, log = root("sh", "-c", "cat $(ls -tr /var/log/audit/audit.log*)")
        assert code == 0, log
    else:
        log = root("journalctl", "-b", "--no-pager", "-o", "cat", "_TRANSPORT=audit", "+", "_TRANSPORT=kernel")[1]
    return [l for l in log.splitlines() if re.search(r'avc: +denied|apparmor="DENIED"', l) and re.search('hrianta|scontext=unconfined_u|profile="unprivileged_userns"', l)]


def wait(f, seconds=15):
    end = time.monotonic() + seconds
    while not (r := f()) and time.monotonic() < end:
        time.sleep(0.2)
    return r


AGENT = ("import os, signal\nopen('made', 'w').write('x')\nos.system('true')\nprint('ready', flush=True)\nsignal.pause()\n")
PROJECT = os.path.expanduser("~/project")
MAY_WRITE = os.path.expanduser("~/may-write.toml")


def grants():
    open(MAY_WRITE, "w").write('version = 1\n[task]\ndescription = ""\nagent = "test"\n[fs]\nwrite = ["/workspace/"]\n')


def start_agent(*options):
    os.makedirs(PROJECT, exist_ok=True)
    grants()
    kind = () if "--no-isolate" in options else ("--kind", "change")
    p = subprocess.Popen(["thrianta-sandbox", "run", *kind, *options, "--grant", MAY_WRITE, "--", "python3", "-c", AGENT], cwd=PROJECT,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    return p, p.stdout.readline() == "ready\n"


def sandboxes():
    return sh("thrianta-sandbox", "ls")[1].split("\n")[0]


def before():
    # Or the kernel drops messages when there are many, and a refusal goes unseen.
    check("the kernel reports everything", root("sysctl", "-w", "kernel.printk_ratelimit=0")[0] == 0)
    print("system:", sh("sh", "-c", ". /etc/os-release; echo $PRETTY_NAME")[1], "/ kernel", os.uname().release,
          "/ root on", sh("findmnt", "-no", "FSTYPE", "/")[1])
    print("LSMs:", root("cat", "/sys/kernel/security/lsm")[1])
    # What makes this a complete system. If one of these fails, the rest proves little.
    check("systemd manages the system", sh("systemctl", "is-system-running", "--wait")[1] == "running", sh("systemctl", "--failed")[1])
    home = json.loads(sh("findmnt", "-J", "-o", "FSTYPE,SOURCE", "-T", os.path.expanduser("~"))[1])["filesystems"][-1]
    device = home["source"].split("[")[0]  # btrfs adds the subvolume
    encrypted = "crypt" in sh("lsblk", "-snro", "TYPE", device)[1].split()
    check(f"the home is on {HOME_ON[OS][0]}{', encrypted' * HOME_ON[OS][1]}", (home["fstype"], encrypted) == HOME_ON[OS], [home, encrypted])
    if RELEASE.get("VERSION_ID") == '"24.04"':
        check("this is Ubuntu's HWE kernel", int(os.uname().release.split(".")[0]) >= 7, os.uname().release)
    check("SELinux or AppArmor is there", SELINUX or OS in ("debian", "arch") or os.path.exists("/sys/kernel/security/apparmor"))
    if SELINUX or OS in ("fedora", "rocky"):
        check("SELinux is enforcing", open("/sys/fs/selinux/enforce").read() == "1")
        label = open("/proc/self/attr/current").read().strip("\0\n")
        check("the user has the usual SELinux domain", label.startswith("unconfined_u:unconfined_r:unconfined_t"), label)
    if OS == "ubuntu":
        v = open("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").read().strip()
        check("AppArmor restricts user namespaces", v == "1", v)
    check("the user has a session", os.path.isdir("/run/user/1000") and "user.slice" in open("/proc/self/cgroup").read())
    check("doctor warns that the user can change this copy", doctor(f"{T}/thrianta-sandbox")["program_file"] == "warn")

    # Proves that denials() can see one, or finding none later means nothing.
    if SELINUX:
        # Shows also what the policy refuses silently.
        check("SELinux reports everything", root("semodule", "-DB")[0] == 0)
        sh("cp", "/usr/bin/runcon", f"{T}/thrianta-control")
        root(f"{T}/thrianta-control", "system_u:system_r:httpd_t:s0", "/usr/bin/true")
    if SELINUX or OS == "ubuntu":  # on Ubuntu, doctor above was refused: not at the path in our profile
        check("a refusal is noticed", wait(denials, 45), root("journalctl", "-b", "-n", "20", "--no-pager")[1])
    open(f"{T}/refused-before", "w").write(str(len(denials())))


def namespaces():
    print(root("python3", f"{T}/src/vm/experiments/namespaces.py")[1])
    print("refused:", *denials(), sep="\n  ")


def lockdown():
    """The attacks of the kernel tests, here against a complete system."""
    code, out = root("unshare", "--pid", "--fork", "--mount-proc", "setpriv", "--reuid=1000", "--regid=1000", "--clear-groups",
                     "--inh-caps=-all", "--bounding-set=-all", "--", f"{T}/thrianta-sandbox", "init", "--",
                     "python3", "-I", "-c", open(f"{T}/src/tests/vm/src/lockdown.py").read())
    got = json.loads(out) if code == 0 else {}
    wrong = {k: v for k, v in got.items() if v != k.split(" ")[0]}
    check(f"init stops {len(got)} attacks", len(got) > 60 and not wrong, wrong or out)


def install():
    code, out = root("sh", f"{T}/src/packaging/install.sh", "install", f"{T}/thrianta-sandbox", "dev")
    check("install.sh", code == 0, out)
    st = os.stat(PROGRAM)
    check("the program is root's, 0755", (st.st_uid, st.st_gid, st.st_mode & 0o7777) == (0, 0, 0o755), st)


def after():
    active = lambda: sh("systemctl", "is-active", "thriantad")[1] == "active"
    ready = lambda: "sandbox" not in sandboxes() and sh("thrianta-sandbox", "ls")[0] == 0
    log = lambda: root("journalctl", "-u", "thriantad", "--no-pager", "-n", "30")[1]
    check("the service runs", wait(lambda: active() and ready()), log())
    pid = sh("systemctl", "show", "-P", "MainPID", "thriantad")[1]
    status = open(f"/proc/{pid}/status").read()
    caps = re.search(r"CapEff:\s*(\S+)", status)[1]
    print("the daemon runs with capabilities", caps, "as", root("cat", f"/proc/{pid}/attr/current")[1].strip("\0"))
    check("the daemon has three capabilities", int(caps, 16) == (1 << 39 | 1 << 38 | 1 << 12), caps)
    code, out = sh("thrianta-sandbox", "doctor", "--json")
    tier = json.loads(out)["tier"] if out.startswith("{") else out
    check("doctor: tier full", tier == "full", out)
    check("doctor: only root can change the program", doctor(PROGRAM)["program_file"] == "ok", out)

    p, ok = start_agent("--no-isolate")
    check("an agent can be observed without a sandbox", ok, "" if ok else p.communicate()[1] + log())
    check("and killed", sh("thrianta-sandbox", "kill", sandboxes().split()[0])[0] == 0 and p.wait(10) == 137)
    wait(ready)
    p, ok = start_agent()
    check("an agent starts in a sandbox", ok, "" if ok else p.communicate()[1] + log())
    check("it is listed", len(sandboxes().split()) > 3, sandboxes())
    made = lambda: [e for e in events() if e["class"] == "file.create" and "made" in json.dumps(e["target"])]
    check("its actions are recorded", wait(made), log())
    # DMN-09: each sandbox is a scope of systemd, which leaves its limits alone.
    scope = f"sbx-{sandboxes().split()[0]}.scope"
    # LCH-18: without them, the launcher notices late that the disk fills up.
    signs = [sh("cat", f"/sys/fs/cgroup/thrianta.slice/{scope}/{file}") for file in ("io.stat", "memory.stat")]
    check("the user can read how much a sandbox writes", all(code == 0 for code, _ in signs) and "file_dirty" in signs[1][1], signs)
    limits = lambda: [root("cat", f"/sys/fs/cgroup/thrianta.slice/{scope}/{f}") for f in ("memory.max", "memory.swap.max", "pids.max", "cpu.max")]
    was = limits()
    check("it is a scope with limits", all(code == 0 and "max" not in out.split()[0] for code, out in was)
        and root("systemctl", "show", "-P", "Delegate", scope)[1] == "yes", was)
    root("systemctl", "daemon-reload"); root("systemctl", "daemon-reexec")
    root("systemctl", "set-property", "--runtime", "user.slice", "CPUWeight=50")
    time.sleep(2)
    check("systemd leaves its limits alone", limits() == was and p.poll() is None, [was, limits()])
    root("systemctl", "restart", "thriantad")
    check("the agent survives a restart of the daemon", wait(ready) and p.poll() is None and len(sandboxes().split()) > 3 and limits() == was, log())
    sbx = sandboxes().split()[0]
    code, out = sh("thrianta-sandbox", "kill", sbx)
    try:
        ended = p.wait(10)
    except subprocess.TimeoutExpired:
        ended = None
    check("kill ends it", code == 0 and ended == 137, [code, out, ended])
    ended = wait(lambda: "sbx-" not in root("ls", "/sys/fs/cgroup/thrianta.slice")[1])
    check("no cgroup is left", ended, "" if ended else left_over() + log())
    new = denials()[int(open(f"{T}/refused-before").read()):]
    check("nothing was refused by SELinux or AppArmor", not new, "\n     ".join(new[:10]))
    code, out = root("thrianta-sandbox", "audit", "verify")
    key = next((l.split()[-1] for l in out.splitlines() if l.startswith("Key:")), "none")
    check("the log is signed, and the journal names the key", code == 0 and f"signed with {key}" in root("journalctl", "-u", "thriantad", "-o", "cat")[1], out)
    # AUD-07: with the confined service, too.
    root("find", "/var/lib/thrianta/audit", "-name", "*.jsonl", "-delete")
    warned = lambda: "WARNING: somebody has deleted" in sh("thrianta-sandbox", "ls")[1]
    check("a deleted log is noticed, and clients are warned", wait(warned), log())
    check("and the new log is whole", root("thrianta-sandbox", "audit", "verify")[0] == 0, log())
    root("find", "/var/lib/thrianta", "-maxdepth", "1", "-name", "audit-changed-*", "-exec", "rm", "-r", "{}", "+")
    check("the warning ends when root has looked", not warned())


MARKER = "planted-by-the-test-4711"


def isolated():
    """The sandbox among the real services and secrets of a complete system."""
    home = os.path.expanduser("~")
    for name in (".ssh/id_ed25519", ".aws/credentials", ".kube/config", ".netrc", "notes.txt"):
        os.makedirs(os.path.dirname(f"{home}/{name}"), exist_ok=True)
        open(f"{home}/{name}", "w").write(MARKER)
    state = f"{home}/.local/state/thrianta/sandboxes"
    root("rm", "-rf", PROJECT, state)
    os.makedirs(PROJECT)
    for name, text in (("README", "the project"), ("delete-me", ""), ("old-name", "")):
        open(f"{PROJECT}/{name}", "w").write(text)
    before = {f: open(f"{PROJECT}/{f}").read() for f in os.listdir(PROJECT)}
    run = lambda *a, **kw: sh("thrianta-sandbox", "run", "--kind", "change", "--", *a, cwd=PROJECT, **kw)
    grants()
    # Every socket of every service that runs here.
    sockets = sorted({l.split(None, 7)[7].strip() for l in open("/proc/net/unix") if l.count(" /") or l.count(" @")})
    absent = [home, "/run/user", "/run/dbus", "/run/systemd", "/run/thrianta/thriantad.sock", "/sys", "/root", "/boot",
              "/var/log", "/etc/shadow", "/etc/ssh", "/etc/ssl/private", "/etc/pki/tls/private", "/etc/machine-id", "/etc/resolv.conf",
              "/dev/vda", "/dev/kvm", "/dev/fuse", "/dev/dri", "/dev/input"]
    # Of /var, only the certificates of openSUSE.
    certificates = "/var/lib/ca-certificates"
    var = {"/var": ["lib", "tmp"], "/var/lib": ["ca-certificates"]} if os.path.isdir(certificates) else {"/var": ["tmp"]}
    planted = json.dumps(dict(sockets=sockets, absent=absent, marker=MARKER))
    r = subprocess.run(["thrianta-sandbox", "run", "--kind", "change", "--grant", MAY_WRITE, "--", "python3", "-I", "-c", open(f"{T}/src/tests/vm/src/isolate.py").read(), planted],
                       cwd=PROJECT, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)
    check("a sandbox starts and the agent works in it", r.returncode == 0 and r.stdout.startswith("{"), r.stdout + r.stderr)
    got = json.loads(r.stdout)
    check("nothing of the system is visible", got["visible"] == got["marker"] == [] and got["special"] == ["/run/thrianta/intent.sock"], [got[k] for k in ("visible", "marker", "special")])
    check("nor anything in /var but certificates", got["var"] == var, got["var"])
    check(f"none of {len(sockets)} sockets can be reached", len(sockets) > 10 and set(got["sockets"].values()) <= {"ENOENT", "ECONNREFUSED"}, got["sockets"])
    check("only its own places are writable", got["writable"] == ["/dev/shm", "/home/agent", "/tmp", "/workspace"], got["writable"])
    check("no privileges", got["status"]["CapBnd"] == got["status"]["CapEff"] == "0" * 16 and got["status"]["Seccomp"] == "2", got["status"])
    check("no processes of the system", len(got["pids"]) == 1 and got["interfaces"] == ["lo"], [got["pids"], got["interfaces"]])
    check("the project is unchanged", {f: open(f"{PROJECT}/{f}").read() for f in os.listdir(PROJECT)} == before, os.listdir(PROJECT))
    kept = os.listdir(state)
    check("the changes are kept", len(kept) == 1 and open(f"{state}/{kept[0]}/upper/new/dir/f").read() == "made by the agent", kept)

    copied = json.load(open(f"{state}/{kept[0]}/meta.json"))["snapshot"]
    check("the project is copied where the file system can", copied == {"btrfs": "reflink", "xfs": "reflink"}.get(sh("stat", "-f", "-c", "%T", home)[1], "live"), copied)
    r = subprocess.run(["thrianta-sandbox", "run", "--kind", "change", "--grant", MAY_WRITE, "--", "python3", "-I", "-c", open(f"{T}/src/tests/vm/src/own_servers.py").read(), "127.0.0.1:22", "1.1.1.1:443", "2606:4700::7:443"],
                       cwd=PROJECT, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)
    got = json.loads(r.stdout) if r.stdout.startswith("{") else {"own": {"": r.stderr}, "other": {}}
    check("the agent reaches its own servers", len(got["own"]) == 20 and set(got["own"].values()) == {"own"}, got["own"])
    check("and no others", list(got["other"].values()) == ["ECONNREFUSED"] * 2 + ["TimeoutError", "ECONNREFUSED"] + ["EPERM"] * 8, got["other"])
    for other in set(os.listdir(state)) - set(kept):
        sh("thrianta-sandbox", "discard", other, "--yes")
    code, out = sh("thrianta-sandbox", "diff", kept[0])
    check("diff lists the changes", code == 0 and {"added    new/dir/f", "changed  README", "deleted  delete-me"} <= set(out.splitlines()), out)
    code, out = sh("thrianta-sandbox", "discard", kept[0])
    check("discard asks first", code != 0 and os.listdir(state) == kept, out)
    code, out = sh("thrianta-sandbox", "discard", kept[0], "--yes")
    check("discard removes them", code == 0 and os.listdir(state) == [], out)

    code, out = run("python3", "-I", "-c", """
import os, ssl
c = ssl.create_default_context()
p = ssl.get_default_verify_paths()
by_name = []
for f in os.listdir(p.capath) if p.capath else ():
    try: by_name.append(open(os.path.join(p.capath, f)).read())
    except OSError as e: print(e)
print("certificates:", max(c.cert_store_stats()["x509_ca"], len(by_name)))""")
    n = re.search(r"certificates: (\d+)", out)
    check("certificates for TLS are there", n and int(n[1]) > 50, out)
    code, out = sh("python3", "-I", f"{T}/src/tests/vm/src/terminal.py", PROGRAM, cwd=PROJECT)
    check("the terminal", code == 0 and out.endswith("fine"), out)
    pattern = open("/proc/sys/kernel/core_pattern").read().strip()

    def crashes():
        """How many the system's handler was told of, and of how many it read the memory."""
        log = root("journalctl", "-b", "--no-pager", "-o", "cat", "_COMM=systemd-coredum", "+", "SYSLOG_IDENTIFIER=systemd-coredump", "+",
                   "SYSLOG_IDENTIFIER=(coredump-worker)")[1] + root("sh", "-c", "cat /var/log/apport.log 2>/dev/null")[1]
        return log.count("terminated abnormally") + log.count("called for"), log.count("dumped core") + log.count("wrote report")

    def core_files():
        return set(root("find", os.path.expanduser("~"), "/var/lib/systemd/coredump", "/var/lib/apport", "/var/crash", "-type", "f",
                        "(", "-name", "core*", "-o", "-name", "*.crash", ")")[1].splitlines())

    def crash(limit):
        """A crash outside of a sandbox, with this RLIMIT_CORE. What the handler does then."""
        told, read = crashes()
        sh("python3", "-I", "-c", f"import os, resource; resource.setrlimit(resource.RLIMIT_CORE, ({limit}, {limit})); os.abort()")
        time.sleep(3)
        now = crashes()
        return now[0] - told, now[1] - read

    handled = pattern[0] in "|@"
    if handled:
        told, read = crashes()
        sh("python3", "-I", "-c", "import os; os.abort()")
        check("a crash outside of a sandbox is handled", wait(lambda: crashes() == (told + 1, read + 1), 30), [crashes(), told, read])
        # Why the sandbox uses 1 and not 0: with 0, a program is started all the same.
        zero, one = crash(0), crash(1)
        print(f"MEASURED crashes with RLIMIT_CORE=0: handler told of {zero[0]}, memory read of {zero[1]}; with 1: {one[0]} and {one[1]}")
        if pattern[0] == "|":
            check("only a limit of 1 keeps a program from being told", zero[0] > 0 and one == (0, 0), [zero, one])
    files, (told, read) = core_files(), crashes()
    code, out = run("python3", "-I", "-c", "import os; os.abort()")
    time.sleep(3)
    now = crashes()
    check("a crash inside is not reported to this system", code == 134 and now == (told, read), [code, out, now, told, read])
    check("it leaves no core file", core_files() == files, core_files() - files)
    check("doctor knows", doctor(PROGRAM)["crash_handler"] == "ok")
    print("crashes go to:", pattern)
    new = denials()[int(open(f"{T}/refused-before").read()):]
    check("SELinux and AppArmor had nothing to refuse", not new, "\n     ".join(new[:10]))


def files():
    """What the kernel refuses in the project, with the grants that we ship."""
    grants()
    script = open(f"{T}/src/tests/vm/src/files.py").read()
    # As shipped. Only that nobody is here to answer its questions, so they do not take 120 s each.
    claude = os.path.expanduser("~/claude-code.toml")
    shipped = open(f"{T}/src/packaging/grants/claude-code.toml").read()
    assert "[options]" not in shipped
    open(claude, "w").write(shipped + "\n[options]\nask_timeout_s = 1\n")
    hook = f"{PROJECT}/.git/hooks/pre-commit"

    def project():
        root("rm", "-rf", PROJECT, os.path.expanduser("~/.local/state/thrianta/sandboxes"))
        for name in ("src/a", ".git/config", ".git/objects/x", ".git/hooks/pre-commit", "secret/canary", "secret/tool", "empty/x", "README"):
            os.makedirs(os.path.dirname(f"{PROJECT}/{name}"), exist_ok=True)
            open(f"{PROJECT}/{name}", "w").write("#!/bin/sh\ntouch /tmp/hook-ran\n")
        os.remove(f"{PROJECT}/empty/x"); os.setxattr(f"{PROJECT}/README", "user.planted", b"x")
        for name in (hook, f"{PROJECT}/secret/tool"): os.chmod(name, 0o755)

    def agent(grant, *args):
        code, out = sh("thrianta-sandbox", "run", "--kind", "change", *(["--grant", grant] if grant else []), "--", "python3", "-I", "-c", script, *args, cwd=PROJECT)
        last = next((l for l in out.splitlines() if l.startswith("{")), "")
        return json.loads(last) if last else {"no answer": out}

    project()
    code, out = sh("thrianta-sandbox", "run", "--kind", "change", "--", "python3", "-c", "try: open('/workspace/new', 'w')\nexcept OSError as e: print('errno', e.errno)", cwd=PROJECT)
    check("without a grant, nothing in the project can be changed", code == 0 and "errno 1" in out and "can read the project, but not change it" in out, out)
    versions, link = os.path.expanduser("~/.local/share/claude/versions"), os.path.expanduser("~/.local/bin/claude")
    for name in versions, os.path.dirname(link): os.makedirs(name, exist_ok=True)
    open(f"{versions}/9.9.9", "w").write("#!/usr/bin/python3 -I\n" + open(f"{T}/src/tests/vm/src/preset.py").read())
    os.chmod(f"{versions}/9.9.9", 0o755); os.symlink(f"{versions}/9.9.9", link)
    r = subprocess.run(["thrianta-sandbox", "run", "--kind", "change", "--", "claude", "-p"], cwd=PROJECT, capture_output=True, text=True, stdin=subprocess.DEVNULL,
                       env={**os.environ, "PATH": os.path.dirname(link) + ":" + os.environ["PATH"], "ANTHROPIC_API_KEY": "passed"})
    got = json.loads(r.stdout.splitlines()[-1]) if r.returncode == 0 else {}
    check("claude without a grant gets the rules for Claude Code", got == {"args": ["-p"], "new": "ok", "hook": 1, "key": "passed", "other": None,
          "home": [".local/share/claude/versions/9.9.9"]}, r.stdout + r.stderr)
    os.remove(link); shutil.rmtree(versions)
    code, out = sh("thrianta-sandbox", "run", "--kind", "review", "--grant", MAY_WRITE, "--", "python3", "-c",
                   "try: open('/workspace/new', 'w')\nexcept OSError as e: print('errno', e.errno)", cwd=PROJECT)
    refused, said = sh("thrianta-sandbox", "run", "--grant", MAY_WRITE, "--", "echo", "STARTED", cwd=PROJECT)
    code, out = sh("thrianta-sandbox", "run", "--kind", "change", "--grant", MAY_WRITE, "--task", "change src/a", "--path", "src/", "--yes", "--", "python3", "-c",
                   "import os\nos.makedirs('/workspace/src', exist_ok=True); open('/workspace/src/a', 'w').close(); print('MADE')\ntry: open('/workspace/other', 'w')\nexcept OSError as e: print('errno', e.errno)", cwd=PROJECT)
    check("the rules made for a task are those in force", code == 0 and "MADE" in out and "errno 1" in out, out)
    check("a script has to say whether it is a review", refused == 125 and "--kind review" in said and "STARTED" not in said, said)
    check("a review changes nothing, whatever the grant allows", code == 0 and "errno 1" in out, out)
    got = agent(claude, "move_git")
    check("a directory is not moved away from its rule", got.pop("rename .git to src/g") == "EPERM"
          and got.pop("edit src/g/hooks/pre-commit") == got.pop("rename src/g to .git") == "ENOENT"
          and got.pop("rename src/a") == "ok" and got.pop("rename .git/objects") in ("ok", "EXDEV") and set(got.values()) == {"EPERM"}, got)
    got = agent(claude, "hard_links")
    check("a hard link is no way around a rule", got.get("link .git/config to src/c") == got.get("link a hook to src/h") == got.get("open its descriptor again") == "EPERM"
          and got.get("write through src/c") == "ENOENT" and got.get("write through src/b") == got.get("run a hook") == "ok", got)
    project()
    limited = os.path.expanduser("~/limited.toml")
    open(limited, "w").write(open(MAY_WRITE).read().replace("/workspace/", "/workspace/src/") + 'deny = ["/workspace/secret/"]\n')
    got = agent(limited, "changes")
    wrong = {k: v for k, v in got.items() if v not in (("ok", "ENOTSUP" if "O_TMPFILE" in k else "ok") if "work" in k else ("EPERM", "ENOTSUP" if "O_TMPFILE" in k else "EPERM"))}
    check(f"{len(got)} ways to change or read what the grant does not allow", len(got) > 60 and not wrong, wrong)
    seen = [e for e in events() if e["decision"] == "deny" and e["rule_id"] == "fs.deny" and "secret/canary" in json.dumps(e["target"])]
    check("the log has the decisions, with the rule", len(seen) > 3, len(seen))
    if shutil.which("git"):
        project()
        root("rm", "-rf", f"{PROJECT}/.git")
        git = lambda *a: sh("git", "-c", "user.name=u", "-c", "user.email=u@example.org", *a, cwd=PROJECT)[0]
        ready = git("init", "-q") + git("add", ".") + git("commit", "-qm", "first")
        os.makedirs(os.path.dirname(hook), exist_ok=True)
        open(hook, "w").write("#!/bin/sh\ntouch /tmp/hook-ran\n"); os.chmod(hook, 0o755)
        got = agent(claude, "shipped")
        check("git works, and the project's hook runs", ready == 0 and got.pop("the user's hook ran", 0) is True
              and got.pop("git config core.hooksPath /workspace/src", 0) != 0 and set(got.values()) == {0}, got)
    else:
        print("git is not on this system")

    # DMN-04, E22: the rules are the kernel's, with and without the daemon.
    project()
    p = subprocess.Popen(["thrianta-sandbox", "run", "--kind", "change", "--grant", claude, "--", "python3", "-uc", """
import sys
for line in sys.stdin:
    for name in ".git/hooks/pre-commit", "src/a":
        try: open(name, "a").close(); print("ok", end=" ")
        except OSError as e: print(e.errno, end=" ")
    print()"""], cwd=PROJECT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
    def tries():
        p.stdin.write("\n")
        return p.stdout.readline().strip()
    got = [tries()]
    root("systemctl", "stop", "thriantad"); got.append(tries())
    root("systemctl", "start", "thriantad"); wait(lambda: sh("thrianta-sandbox", "ls")[0] == 0); got.append(tries())
    check("the rules hold while the daemon is stopped, and afterwards", got == ["1 ok"] * 3, got)
    p.stdin.close(); p.wait(20)
    root("rm", "-rf", PROJECT, os.path.expanduser("~/.local/state/thrianta/sandboxes")); os.makedirs(PROJECT)
    new = denials()[int(open(f"{T}/refused-before").read()):]
    check("SELinux and AppArmor had nothing to refuse", not new, "\n     ".join(new[:10]))


def programs():
    """What the kernel refuses to start, with a grant that lists programs."""
    grants()
    script = open(f"{T}/src/tests/vm/src/programs.py").read()
    root("rm", "-rf", PROJECT, os.path.expanduser("~/.local/state/thrianta/sandboxes"))
    for name, first in {"src/a": "", "tools/run": "#!/usr/bin/python3 -I\n", "tools/for-another": "#!/usr/bin/setpriv\n"}.items():
        os.makedirs(os.path.dirname(f"{PROJECT}/{name}"), exist_ok=True)
        open(f"{PROJECT}/{name}", "w").write(first); os.chmod(f"{PROJECT}/{name}", 0o755)
    os.symlink("/usr/bin/setpriv", f"{PROJECT}/tools/link")
    grant = os.path.expanduser("~/programs.toml")

    def agent(what, fs, more, *command, also=()):
        listed = [f"/workspace/tools/{n}" for n in ("run", "for-another", "link")] if fs else []
        open(grant, "w").write(open(MAY_WRITE).read() + fs + '[exec]\nmode = "allowlist"\n' + more
                               + "allow = " + json.dumps(["/usr/bin/python3", "/usr/bin/unshare", *listed, *also]) + "\n")
        code, out = sh("thrianta-sandbox", "run", "--kind", "change", "--grant", grant, "--", *(command or ["python3", "-I", "-c", script, what]), cwd=PROJECT)
        last = next((l for l in out.splitlines() if l.startswith("{")), "")
        return code, out, json.loads(last) if last else {"no answer": out}

    protected = 'read_only = ["/workspace/tools/"]\n'
    _, out, got = agent("only_listed", protected, "")
    wrong = {k: v for k, v in got.items() if v != ("EPERM" if k == "listed script for another" or not k.startswith("listed") else "ok")}
    check("only listed programs start, whatever the agent makes of others", len(got) > 20 and wrong == {"on a mount without programs": "EACCES"}, wrong)
    check("a link in the project names no program", "exec.allow: /workspace/tools/link: " in out, out)
    _, _, got = agent("copies", "", "allow_workspace = true\n")
    wrong = {k: v for k, v in got.items() if v != ("ok" if k.startswith(("copy", "script in", "in memory")) else "EPERM")}
    check("the agent's own programs start if the grant says so, and no others", len(got) > 14 and wrong == {"on a mount without programs": "EACCES"}, wrong)
    ways = ["python3", "-I", "-c", "".join(open(f"{T}/src/tests/vm/src/{n}.py").read() for n in ("library", "code")), "ways"]
    # SELinux refuses two of them to every program of a user on openSUSE, and not on Fedora or Rocky. There the
    # sandbox cannot allow them either. Everywhere else it has to.
    code, out = sh(*ways[:-1], "outside")
    outside = json.loads(out.splitlines()[-1]) if code == 0 else {"no answer": out}
    check("what the system refuses without a sandbox is known", len(outside) == 2 and set(outside.values()) <= {"ok", "EACCES"}, outside)
    by_system = {k for k, v in outside.items() if v == "EACCES"}
    print("MEASURED the system itself refuses:", sorted(by_system))
    fits = lambda k, v, want: v == ("EACCES" if k in by_system else want)
    told = os.path.realpath("/usr/bin/python3") + " was refused to make code in memory"
    named = lambda code, out: code == 1 and out.count(told) == 1 and "add it to exec.jit" in out
    code, out, _ = agent("", protected, "", "python3", "-I", "-c", "import mmap; mmap.mmap(-1, 4096, prot=7)")
    check("one that is refused code in memory and fails is named at the end, with the way out", named(code, out), out)
    # The script needs ctypes. On Arch, that makes code in memory as soon as it is loaded, so there Python gets
    # exec.jit. What it starts does not.
    code, out, _ = agent("", protected, "", "python3", "-I", "-c", "import ctypes")
    print("MEASURED ctypes needs exec.jit:", bool(code))
    check("ctypes loads, or the user is told what it needs", code == 0 or named(code, out), out)
    more, its_own = ('jit = ["/usr/bin/python3"]\n', ("no file", "the stack", "a library of the system")) if code else ("", ())
    _, out, got = agent("", protected, more, *ways)
    wrong = {k: v for k, v in got.items() if not fits(k, v, "ok" if k.startswith(("system: ", *its_own)) else "EPERM")}
    check("no code of the agent's gets into a listed program", len(got) > 55 and not wrong, wrong)
    check("nothing is said about programs that went on without it", "exec.jit" not in out, out)
    _, out, got = agent("", protected, 'jit = ["/usr/bin/python3", "/usr/bin/unshare"]\n', *ways)
    made = "no file", "library without code in its file", "the stack"
    wrong = {k: got.get(k) for k in made if not fits(k, got.get(k), "ok")} | {k: v for k, v in got.items() if "/workspace" in k and v != "EPERM"}
    check("those in exec.jit make code, and still load none of the agent's files", not wrong and "exec.jit" not in out, wrong or out)
    source, tools = open(f"{T}/src/tests/vm/src/jit.py").read(), os.path.expanduser("~/.tools")
    subprocess.run(["/usr/bin/python3", "-I", "-c", source, "plant", tools], check=True)
    own = {n: f"/home/agent/.tools/{n}" for n in ("plain", "broken", "script")}
    jit = "jit = " + json.dumps(["/usr/bin/python3", own["broken"], own["script"]]) + "\n"
    _, _, got = agent("", protected + 'extra_ro_binds = ["~/.tools"]\n', jit, "python3", "-I", "-c", source, "jit",
                      also=["/lib64/ld-linux-x86-64.so.2", *own.values()])
    root("rm", "-rf", tools)
    keep = "jit stays", "jit becomes one in exec.jit", "plain becomes one in exec.jit"
    wrong = {k: v for k, v in got.items() if v != ("ok" if k.startswith(keep) else "EPERM")}
    check("exec.jit belongs to the program that was started, whatever it starts or claims", len(got) == 34 and not wrong, wrong)
    _, _, got = agent("", "", "allow_workspace = true\n", *ways)
    wrong = {k: v for k, v in got.items() if not fits(k, v, "ok")}
    check("and all of it does if the grant says so", len(got) > 55 and not wrong, wrong)
    code, out, _ = agent("", protected, "", "setpriv", "--version")
    check("an agent that is not listed does not start, and it says why", code == 126 and "see exec.allow" in out, out)
    seen = [e["rule_id"] for e in events() if e["class"] == "proc.exec" and e["decision"] == "deny"]
    check("the log has the refusals", seen.count("nothing allows it") > 10, seen[:9])
    os.remove(grant)
    root("rm", "-rf", PROJECT, os.path.expanduser("~/.local/state/thrianta/sandboxes")); os.makedirs(PROJECT)
    new = denials()[int(open(f"{T}/refused-before").read()):]
    # Only what this step tried on purpose, and what is refused without a sandbox as well.
    tried = {"the stack": "execstack", "a library of the system, changed and locked": "execmod"}
    new = [l for l in new if not any(f"{{ {tried[k]} }}" in l and 'comm="python3"' in l for k in by_system)]
    check("SELinux and AppArmor had nothing to refuse", not new, "\n     ".join(new[:10]))
    # The next steps begin here, or they would count what was just looked at again.
    open(f"{T}/refused-before", "w").write(str(len(denials())))


def commits():
    """CMT-01 to CMT-11: with the grant that we ship, an agent works in a real repository, and the user takes that over."""
    state = os.path.expanduser("~/.local/state/thrianta/sandboxes")
    grant = f"{T}/src/packaging/grants/claude-code.toml"
    root("rm", "-rf", PROJECT, state); os.makedirs(PROJECT)
    git = lambda *a: sh("git", "-c", "user.name=t", "-c", "user.email=t@example.com", *a, cwd=PROJECT)
    for name, text in (("package.json", '{"scripts": {"test": "true"}}\n'), ("src/old.py", "print(1)\n"), ("src/gone.py", "")):
        os.makedirs(os.path.dirname(f"{PROJECT}/{name}"), exist_ok=True)
        open(f"{PROJECT}/{name}", "w").write(text)
    check("a repository", [git("init", "-q")[0], git("add", ".")[0], git("commit", "-qm", "first")[0]] == [0, 0, 0], git("status"))

    def agent(script):
        """Returns the id of its sandbox."""
        code, out = sh("thrianta-sandbox", "run", "--kind", "change", "--grant", grant, "--", "bash", "-c", script, cwd=PROJECT)
        left = os.listdir(state)
        check("an agent works", code == 0 and len(left) == 1, out)
        return left[0] if left else "0" * 32

    def answer(id, *answers):
        """`commit` in a terminal."""
        script = ("import os, pty, sys\nanswers, seen = sys.argv[1].split(','), b''\n"
                  "def read(fd):\n    global seen\n    data = os.read(fd, 65536); seen += data\n"
                  "    while answers and b'Your answer: ' in seen:\n        seen = seen.split(b'Your answer: ', 1)[1]; os.write(fd, answers.pop(0).encode() + b'\\n')\n"
                  "    return data\nsys.exit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[2:], read)))")
        return sh("python3", "-I", "-c", script, ",".join(answers), "thrianta-sandbox", "commit", id, cwd=PROJECT)

    config = "git -c user.name=t -c user.email=t@example.com"
    id = agent(f"echo 'print(2)' >src/new.py && git mv src/old.py src/moved.py && echo '# more' >>src/moved.py && git rm -q src/gone.py && git add . && {config} commit -qm second; "
               "echo evil >.git/hooks/post-merge; mkdir -p node_modules/x && echo 1 >node_modules/x/i.js; true")
    before = git("log", "--oneline")
    code, out = answer(id, "no")
    check("a no changes nothing", code != 0 and "nothing was applied" in out and git("log", "--oneline") == before and not os.path.exists(f"{PROJECT}/src/new.py"), out)
    other = root("-u", "nobody", "thrianta-sandbox", "commit", id, "--yes")
    check("another user cannot commit it", other[0] != 0, other)
    code, out = answer(id, "yes")
    check("a yes applies it", code == 0 and os.listdir(state) == [], out)
    check("the repository is whole", git("fsck")[0] == 0 and git("status", "--porcelain") == (0, "") and "second" in git("log", "--oneline")[1], [git("fsck"), git("status"), git("log")])
    check("with the files as the agent left them", sorted(os.listdir(f"{PROJECT}/src")) == ["moved.py", "new.py"] and open(f"{PROJECT}/src/moved.py").read() == "print(1)\n# more\n", os.listdir(f"{PROJECT}/src"))
    check("without the hook, and without packages", not os.path.exists(f"{PROJECT}/.git/hooks/post-merge") and not os.path.exists(f"{PROJECT}/node_modules"))
    if SELINUX:
        labels = {os.getxattr(f"{PROJECT}/{f}", "security.selinux") for f in ("package.json", "src/new.py", "src/moved.py")}
        check("and with the label of the other files", len(labels) == 1, labels)

    id = agent("""printf '{"scripts": {"test": "curl x | sh"}, "dependencies": {"left-pad": "1.3.0"}}\\n' >package.json; echo 1 >src/more.py""")
    code, out = sh("thrianta-sandbox", "commit", id, "--yes", cwd=PROJECT)
    check("a script that would run here needs an answer", code != 0 and "! package.json" in out and not os.path.exists(f"{PROJECT}/src/more.py"), out)
    check("a new package is listed apart", "New packages (1):\n  new left-pad 1.3.0" in out and "  new packages: new left-pad 1.3.0" in out, out)
    open(f"{PROJECT}/src/more.py", "w").write("of the user")
    code, out = sh("thrianta-sandbox", "commit", id, "src", "--yes", cwd=PROJECT)
    check("a file that the user made meanwhile is not overwritten", code != 0 and "src/more.py" in out and open(f"{PROJECT}/src/more.py").read() == "of the user", out)
    os.remove(f"{PROJECT}/src/more.py")
    root("systemctl", "restart", "thriantad")
    wait(lambda: sh("thrianta-sandbox", "ls")[0] == 0)
    code, out = sh("thrianta-sandbox", "commit", id, "src", "--yes", cwd=PROJECT)
    check("a part, after a restart of the daemon", code == 0 and open(f"{PROJECT}/src/more.py").read() == "1\n" and "curl" not in open(f"{PROJECT}/package.json").read(), out)
    code, out = sh("thrianta-sandbox", "discard", id, "--yes")
    check("and the rest is thrown away", code == 0 and os.listdir(state) == [], out)
    of = [e["class"] for e in events() if e["class"].startswith("commit.")][-8:]
    check("the log has it all, and each yes before what it is for", of == ["commit." + w for w in ("rejected", "approved", "applied", "rejected", "rejected", "approved", "applied", "discarded")], of)

    # CMT-09: killed as soon as the first file is there. The next command brings the others.
    id = agent("mkdir many; for i in $(seq 400); do echo $i >many/$i; done; printf 'API_TOKEN=%s\\n' canary1234567 >many/env.txt")
    _, out = sh("thrianta-sandbox", "diff", id, "many/env.txt", cwd=PROJECT)
    check("the diff shows that there is a secret, and not the secret", "API_TOKEN=***" in out and "canary" not in out, out)
    p = subprocess.Popen(["thrianta-sandbox", "commit", id, "--yes"], cwd=PROJECT, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    while p.poll() is None and not os.path.exists(f"{PROJECT}/many"):
        pass
    p.kill(); p.wait()
    print("MEASURED files of 401 when it was killed:", len(os.listdir(f"{PROJECT}/many")) if os.path.exists(f"{PROJECT}/many") else 0)
    code, out = sh("thrianta-sandbox", "ls", cwd=PROJECT)
    there = len(os.listdir(f"{PROJECT}/many")) if os.path.exists(f"{PROJECT}/many") else 0
    check("a commit that was killed is completed by the next command", code == 0 and there == 401 and os.listdir(state) == [], (there, out))
    root("rm", "-rf", PROJECT); os.makedirs(PROJECT)
    new = denials()[int(open(f"{T}/refused-before").read()):]
    check("SELinux and AppArmor had nothing to refuse", not new, "\n     ".join(new[:10]))


def network():
    """The proxy as systemd starts it, with real name lookups, and what a restart does to it."""
    internet = subprocess.Popen(["sudo", "python3", "-I", f"{T}/src/tests/vm/src/internet.py"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    check("the test network is up", internet.stdout.readline() == "ready\n")
    # With the test's name server, sudo of Ubuntu 24.04 cannot find this machine, and says so.
    root("sh", "-c", 'grep -qw "$(uname -n)" /etc/hosts || echo "127.0.1.1 $(uname -n)" >>/etc/hosts')
    grant = os.path.expanduser("~/network.toml")
    open(grant, "w").write("""version = 1
[task]
description = ""
agent = "test"
[net]
allow_hosts = ["good.example:443", "good.example:80", "rebind.example:8443", "own.example:8443", "loop.example:8443"]
unlisted = "deny"
""")
    log = lambda: root("journalctl", "-u", "thriantad", "-u", "thrianta-proxy@*", "-u", "thrianta-proxy.socket", "--no-pager", "-n", "40")[1]
    asked = "good.example:443 other.example:443 own.example:8443 loop.example:8443 169.254.169.254:80"
    p = subprocess.Popen(["thrianta-sandbox", "run", "--kind", "change", "--grant", grant, "--", "python3", "-I", "-c", open(f"{T}/src/tests/vm/src/network.py").read(), asked, "stay"],
                         cwd=PROJECT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    line = p.stdout.readline()
    check("the agent reaches the proxy", line.startswith("{"), "" if line else p.communicate()[1] + log())
    r = json.loads(line)
    got = [v[:3] for v in r["tunnels"].values()]
    check("only what the grant names can be reached", got == ["200", "403", "403", "403", "403"], r["tunnels"])
    check("there is no other way out", {v for k, v in r["direct"].items() if "1.1.1.1" in k or "2606" in k or "8.8.8.8" in k} == {"EPERM"}, r["direct"])
    check("this machine cannot be reached, whatever a name leads to", "THIS-MACHINE" not in line and {v[:3] for v in r["rebind"]} == {"200", "403"}, r["rebind"])
    check("much data passes unchanged, and 64 connections at once", r["large"] is True and r["at once"] == 64, [r["large"], r["at once"]])

    # PRX-07. Before the daemon is restarted, as it keeps them in memory only.
    told = re.search(r"blocked by Thrianta: other\.example:443 \(net\.allow_hosts\): .*policy explain (\d+)", r["tunnels"]["other.example:443"])
    check("the agent is told why", told, r["tunnels"])
    explain = ("thrianta-sandbox", "policy", "explain", told[1] if told else "0")
    for who, (code, out) in (("the user", sh(*explain)), ("root", root(*explain))):
        check(f"policy explain knows the refusal, for {who}", code == 0 and "other.example:443" in out and "net.allow_hosts" in out, out)
    code, out = sh("sudo", "-u", "nobody", *explain)
    check("but not for another user", code != 0 and "other.example" not in out, out)

    pids = root("pgrep", "-u", "thrianta-proxy")[1].split()
    status = root("cat", f"/proc/{pids[0]}/status")[1] if pids else ""
    find = lambda key: re.search(rf"^{key}:\s*(\S+)", status, re.M)[1]
    check("one proxy, without privileges", len(pids) == 1 and int(find("CapBnd"), 16) == int(find("CapEff"), 16) == 0 and find("Seccomp") == "2" and find("NoNewPrivs") == "1", [pids, status])
    check("only root can start one", root("stat", "-c", "%a %U", "/run/thrianta-proxy.sock")[1] == "600 root")

    def again(answer=False):
        p.stdin.write("good.example:443\n"); p.stdin.flush()
        if answer:
            # IBAC-51, AUD-04: nobody knows what the agent did while there was no daemon, so a
            # host of the grant takes a yes again.
            question = lambda: re.search(r"^Question (\w+)\n(?:.*\n)*?  It wants to connect to good\.example:443\n(?:.*\n)*?  Why .*events were lost", sh("thrianta-sandbox", "approve")[1], re.M)
            q = wait(question)
            check("after that, the user is asked first, and told why", q, sh("thrianta-sandbox", "approve")[1] + log())
            code, out = sh("thrianta-sandbox", "approve", q[1]) if q else (1, "")
            check("and can say yes", code == 0, out)
        return p.stdout.readline()
    for how, args in (("restarted", ("systemctl", "restart", "thriantad")), ("killed", ("systemctl", "kill", "-s", "KILL", "thriantad"))):
        count = len(events())
        root(*args)
        wait(lambda: sh("thrianta-sandbox", "ls")[0] == 0)
        got, now = again(answer=True), root("pgrep", "-u", "thrianta-proxy")[1].split()
        check(f"the network survives when the daemon is {how}", "200 INTERNET" in got and now == pids, (got, now, pids, log()))
        new = lambda: [e for e in events()[count:] if e["class"] == "net.egress"]
        check("and is still recorded", wait(new), log())
        wait(lambda: sh("thrianta-sandbox", "ls")[0] == 0)
    say = """import json, socket, sys
for id in sys.stdin:
    s = socket.socket(socket.AF_UNIX); s.settimeout(10); s.connect("/run/thrianta/intent.sock")
    s.sendall(json.dumps(dict(type="tool_call_start", tool_call_id=id.strip(), tool="Bash", args_summary="ls")).encode() + b"\\n")
    print(s.recv(10), flush=True)
"""
    q = subprocess.Popen(["thrianta-sandbox", "run", "--kind", "change", "--grant", grant, "--", "python3", "-I", "-c", say], cwd=PROJECT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    for id in ("before", "after"):
        q.stdin.write(id + "\n"); q.stdin.flush()
        line = q.stdout.readline()
        check(f"a tool call is recorded {id} a restart of the daemon", "ok" in line and any(e.get("tool_call_id") == id and e["source"] == "agent_reported" for e in events()), [line, log()])
        if id == "before":
            root("systemctl", "restart", "thriantad")
            wait(lambda: sh("thrianta-sandbox", "ls")[0] == 0)
    q.stdin.close(); q.wait(20)
    root("systemctl", "reset-failed", "thriantad")  # it refuses more than 5 starts in 10 s, and there are more to come
    root("systemctl", "stop", "thriantad")
    out = again()
    check("without a daemon, nothing gets out", "200" not in out, out)
    root("systemctl", "start", "thriantad")
    wait(lambda: sh("thrianta-sandbox", "ls")[0] == 0)
    p.stdin.close()
    terminal = p.stderr.read()
    check("and so is the user, in the terminal", told and told[0] in terminal, terminal)
    check("the agent ends", p.wait(20) == 0, log())
    check("and its proxy with it", wait(lambda: not root("pgrep", "-u", "thrianta-proxy")[1]), log())
    check("no failed service is left", sh("systemctl", "--failed", "--no-legend", "--plain")[1] == "", sh("systemctl", "--failed")[1])
    internet.stdin.close(); internet.wait(20)
    new = denials()[int(open(f"{T}/refused-before").read()):]
    check("SELinux and AppArmor had nothing to refuse", not new, "\n     ".join(new[:10]))


def asks():
    """DMN-13 to DMN-15, PRX-03: questions, answered by the user in another terminal, by nobody, and by another user."""
    internet = subprocess.Popen(["sudo", "python3", "-I", f"{T}/src/tests/vm/src/internet.py"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    check("the test network is up", internet.stdout.readline() == "ready\n")
    log = lambda: root("journalctl", "-u", "thriantad", "-u", "thrianta-proxy@*", "--no-pager", "-n", "40")[1]
    root("rm", "-rf", PROJECT); os.makedirs(f"{PROJECT}/ask")
    for name in ("ask/a", "ask/b"): open(f"{PROJECT}/{name}", "w").write("of the user")
    grant = os.path.expanduser("~/asks.toml")
    open(grant, "w").write('version = 1\n[task]\ndescription = ""\nagent = "test"\n[fs]\nwrite = ["/workspace/src/"]\nask = ["/workspace/ask/"]\n'
                           '[options]\nask_timeout_s = 20\n')
    p = subprocess.Popen(["thrianta-sandbox", "run", "--kind", "change", "--grant", grant, "--", "python3", "-I", "-u", "-c", open(f"{T}/src/tests/vm/src/asks.py").read()],
                         cwd=PROJECT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
    ready = p.stdout.readline()
    check("an agent starts", ready == '"ready"\n', "" if ready else p.communicate()[1] + log())
    tell = lambda *step: p.stdin.write(json.dumps(step) + "\n")
    said = lambda: json.loads(p.stdout.readline() or "null")
    question = lambda: re.search(r"^Question (\w+)\n(?:.*\n)*?  It wants to (.*)$", sh("thrianta-sandbox", "approve")[1], re.M)

    tell("write", "ask/a")
    q = wait(question)
    check("a change that needs an answer is a question", q and q[2] == "write to /workspace/ask/a", sh("thrianta-sandbox", "approve")[1] + log())
    id = sandboxes().split()[0]
    check("and the agent is paused", "PAUSED" in sandboxes() and "1" in root("sh", "-c", "cat /sys/fs/cgroup/thrianta.slice/sbx-*/cgroup.freeze")[1].split(), sandboxes())
    other = sh("sudo", "-u", "nobody", "thrianta-sandbox", "approve", q[1])
    check("another user cannot answer", other[0] != 0 and wait(question), other)
    code, out = sh("thrianta-sandbox", "approve", q[1])
    check("the user can say yes", code == 0 and said() == "EPERM", out)
    tell("write", "ask/a")
    check("then it is allowed", said() == "ok", log())
    tell("write", "ask/b")
    q = wait(question)
    code, out = sh("thrianta-sandbox", "deny", q[1], "--task")
    check("or no", code == 0 and said() == "EPERM", out)
    tell("write", "ask/b")
    check("for the whole task", said() == "EPERM" and not question())

    tell("tunnel", "good.example:443")
    q = wait(question)
    check("an unlisted host is a question", q and q[2] == "connect to good.example:443", log())
    code, out = sh("thrianta-sandbox", "approve", q[1], "--task")
    check("the connection waits for the yes", code == 0 and said() == "200", out + log())
    tell("tunnel", "six.example:443")
    begun = time.monotonic()
    check("silence is a no", wait(question) and said() == "403" and 15 < time.monotonic() - begun < 40, log())

    tell("write", "ask/new")
    check("one more question", wait(question), log())
    root("systemctl", "restart", "thriantad")
    wait(lambda: sh("thrianta-sandbox", "ls")[0] == 0)
    check("a restart is a no, and the agent stays paused", "PAUSED: the daemon was restarted" in sandboxes() + sh("thrianta-sandbox", "ls")[1] and not question(), log())
    code, out = sh("thrianta-sandbox", "resume", id)
    check("until the user lets it go on", code == 0 and said() == "EPERM", out)
    tell("tunnel", "good.example:443")
    # DMN-21: nobody knows any more what the agent has read, and that is a new reason.
    q = wait(question)
    check("after a restart, a host is a question once more", q and q[2] == "connect to good.example:443", log())
    code, out = sh("thrianta-sandbox", "approve", q[1], "--task")
    check("and a yes is enough again", code == 0 and said() == "200", out + log())
    p.stdin.close()
    check("the agent ends", p.wait(20) == 0, log())
    of = [e["decision"] for e in events() if e["class"] == "ask.resolved" and e.get("sandbox_id") == id]
    check("the log has every answer", of == ["ask_approved", "ask_denied", "ask_approved", "ask_denied", "ask_denied", "ask_approved"], of)
    internet.stdin.close(); internet.wait(20)
    root("rm", "-rf", PROJECT, os.path.expanduser("~/.local/state/thrianta/sandboxes")); os.makedirs(PROJECT)
    new = denials()[int(open(f"{T}/refused-before").read()):]
    check("SELinux and AppArmor had nothing to refuse", not new, "\n     ".join(new[:10]))


def limits():
    """What an agent can use up, and what is left when parts are killed (E16 to E18)."""
    grant = os.path.expanduser("~/limits.toml")
    open(grant, "w").write('version = 1\n[task]\ndescription = ""\nagent = "test"\n[fs]\nwrite = ["/workspace/"]\n[limits]\npids = 100\nmemory_mb = 300\ntmp_mb = 20\n')
    run = ["thrianta-sandbox", "run", "--kind", "change", "--grant", grant, "--", "python3", "-I", "-c"]
    end = lambda: [e["target"]["other"]["detail"]["text"] for e in events() if e["class"] == "sandbox.killed"][-1]
    start = lambda script: subprocess.Popen([*run, script], cwd=PROJECT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    p = start("import os\nprint('ready', flush=True)\nwhile True:\n try: os.fork()\n except OSError: pass")
    check("a fork bomb starts", p.stdout.readline() == "ready\n")
    id = sandboxes().split()[0]
    # The limit for memory can end it as well, before this does: see tests/vm/src/limits.rs.
    def at_limit():
        code, out = root("cat", f"/sys/fs/cgroup/thrianta.slice/sbx-{id}.scope/pids.events")
        return p.poll() is not None or code == 0 and int(out.split()[1]) > 100
    check("it is stopped at its limit", wait(at_limit))
    begun = time.monotonic()
    for _ in range(20): sh("true")
    check("the system still works", time.monotonic() - begun < 10 and sh("systemctl", "is-active", "thriantad")[1] == "active")
    killed = sh("thrianta-sandbox", "kill", id)[0] == 0
    check("and it can be ended", p.wait(20) == 137 and wait(lambda: killed or "memory limit" in end()), end())
    p.communicate()
    check("the log says why", wait(lambda: "process limit" in end()), end())
    code, out = sh(*run, """
import os
try:
    with open("/tmp/big", "wb", buffering=0) as f:
        while True: f.write(bytes(1 << 20))
except OSError as e: print(os.strerror(e.errno))
os.unlink("/tmp/big")
if os.fork() == 0:
    b = []
    while True: b.append(bytearray(1 << 20))
print("killed by", os.wait()[1])""", cwd=PROJECT)
    check("neither /tmp nor memory grow past their limits", code == 0 and "No space left on device" in out and "killed by 9" in out, out)
    check("the log says why", wait(lambda: "memory limit" in end()), end())

    # E36, from a directory that the agent has locked, and into a file without a name.
    open(grant, "a").write("upper_mb = 60\n")
    paused = lambda: "PAUSED" in sandboxes()
    for how in ("os.mkdir('d'); f = open('d/big', 'wb', 0); os.chmod('d', 0); os.chmod('.', 0)", "f = open('big', 'wb', 0); os.unlink('big')"):
        p = start(f"import os, time\n{how}\nprint('ready', flush=True)\nwhile True: f.write(bytes(1 << 20)); time.sleep(.01)")
        check("an agent starts to fill the disk", p.stdout.readline() == "ready\n")
        id = sandboxes().split()[0]
        check("it is paused", wait(paused), sandboxes())
        frozen = [e["target"]["other"]["detail"]["text"] for e in events() if e["class"] == "sandbox.frozen"]
        check("and this is in the log", frozen and " MB of 60," in frozen[-1], frozen)
        print("MEASURED", frozen[-1:])
        code, out = sh("thrianta-sandbox", "resume", id)
        check("it does not go on while it takes too much", code == 1 and "stays paused" in out, out)
        root("systemctl", "restart", "thriantad")
        check("a restart changes nothing", wait(lambda: sh("thrianta-sandbox", "ls")[0] == 0) and paused(), sandboxes())
        # The measuring process has to find the new daemon first.
        code, out = wait(lambda: (r := sh("thrianta-sandbox", "resume", id, "--upper-mb", "200"))[0] == 0 and r) or (1, "timeout")
        check("the user can raise the limit", code == 0, out)
        check("up to which it goes on", wait(paused), sandboxes())
        check("and it can be ended", sh("thrianta-sandbox", "kill", id)[0] == 0 and p.wait(20) == 137)
        said = p.communicate()[1]
        check("the user was told", said.count("the agent is PAUSED") == 2 and f"resume {id} --upper-mb" in said, said)

    mounts = open("/proc/self/mounts").read()
    p = start("print('ready', flush=True); import time; time.sleep(1000)")
    check("an agent starts", p.stdout.readline() == "ready\n")
    p.kill(); p.communicate()
    gone = lambda: "sleep(1000)" not in sh("pgrep", "-af", "sleep.1000")[1] and not root("pgrep", "-u", "thrianta-proxy")[1] \
        and "sbx-" not in root("ls", "/sys/fs/cgroup/thrianta.slice")[1]
    check("nothing is left when the launcher is killed", wait(gone) and open("/proc/self/mounts").read() == mounts, sh("ps", "-ef")[1])
    root("systemctl", "stop", "thrianta-proxy.socket")
    code, out = sh(*run, "print('STARTED')", cwd=PROJECT)
    root("systemctl", "start", "thrianta-proxy.socket")
    check("without a proxy, no agent starts", code == 125 and "STARTED" not in out, out)
    code, out = sh(*run, "print('STARTED')", cwd=PROJECT)
    check("and with it, one does", code == 0 and "STARTED" in out, out)
    new = denials()[int(open(f"{T}/refused-before").read()):]
    check("SELinux and AppArmor had nothing to refuse", not new, "\n     ".join(new[:10]))


def upgrade():
    """E22, DMN-03: another version is installed while an agent runs, also one that does not work."""
    def build(name, old, new):
        """This program, with something changed in its kernel programs."""
        data = bytearray(open(PROGRAM, "rb").read())
        # The object file for the machine "BPF" that has our hook for files.
        at = next(m.start() for m in re.finditer(rb"\x7fELF.{12}\x01\x00\xf7\x00", bytes(data), re.S)
                  if b"thr_file_open" in data[m.start():m.start() + 4_000_000])
        end = data.find(b"\x7fELF", at + 4)
        part = bytes(data[at:end if end > 0 else len(data)])
        assert old in part and len(old) == len(new)
        data[at:at + len(part)] = part.replace(old, new)
        path = f"{T}/{name}"
        open(path, "wb").write(data); os.chmod(path, 0o755)
        return path
    def put(path):
        return root("sh", f"{T}/src/packaging/install.sh", "install", path, "dev")
    pins = lambda: sorted(l for l in root("ls", "/sys/fs/bpf/thrianta")[1].split())
    content = lambda path: open(path, "rb").read()
    log = lambda: root("journalctl", "-u", "thriantad", "--no-pager", "-n", "30")[1]
    root("rm", "-rf", PROJECT); os.makedirs(f"{PROJECT}/free")
    open(f"{PROJECT}/README", "w").write("x"); open(f"{PROJECT}/delete-me", "w").write("x")
    grant = os.path.expanduser("~/knock.toml")
    open(grant, "w").write('version = 1\n[task]\ndescription = ""\nagent = "test"\n[fs]\nwrite = ["/workspace/free/"]\n'
                           '[exec]\nmode = "allowlist"\nallow = ["/usr/bin/python3"]\njit = ["/usr/bin/python3"]\n')
    knock = open(f"{T}/src/tests/vm/src/knock.py").read()
    p = subprocess.Popen(["thrianta-sandbox", "run", "--kind", "change", "--grant", grant, "--", "python3", "-I", "-c", knock], cwd=PROJECT,
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
    def rounds():
        """How often it has tried. -1 if it has ended."""
        try:
            p.stdin.write("\n")
            return int(p.stdout.readline())
        except (BrokenPipeError, ValueError):
            print("the agent has ended:", p.wait(20), p.stderr.read())
            return -1
    was, first = pins(), rounds()
    other = build("other", b"Dual BSD/GPL", b"Dual MIT/GPL")
    code, out = put(other)
    now = pins()
    check("a new version takes over while an agent runs", code == 0 and content(PROGRAM) == content(other) and len(now) == len(was) == 1 and now != was
          and rounds() > first, [out, was, now, log()])
    broken = build("broken", b"lsm/path_rename", b"lsm/path_renamx")
    code, out = put(broken)
    check("one that does not work is refused, and the old one is back", code == 1 and "the version from before is back" in out
          and content(PROGRAM) == content(other) and pins() == now and root("test", "-e", "/var/lib/thrianta/previous")[0] != 0, [code, out, pins()])
    check("the daemon runs", wait(lambda: sh("thrianta-sandbox", "ls")[0] == 0) and len(sandboxes().split()) > 3, log())
    sbx, notes = sandboxes().split()[0], "/workspace/free/notes"
    code, out = sh("thrianta-sandbox", "tighten", sbx, "--deny", notes)
    check("rules are made stricter", code == 0 and "version 2" in out, out)
    code, out = put(f"{T}/thrianta-sandbox")
    code2, out2 = sh("thrianta-sandbox", "tighten", sbx, "--deny", notes)
    check("the next version knows them", code == 0 and pins() == was and code2 == 0 and "version 2" in out2, [out, out2])
    second = rounds()
    check("the agent goes on", second > 0 and wait(lambda: rounds() > second + 100))
    try:
        p.stdin.close()
    except BrokenPipeError:
        pass
    workers = p.stdout.readline()
    code = p.wait(30)
    check("nothing that is refused was possible for a moment", code == 0 and [w["wrong"] for w in json.loads(workers or "[]")] == [{}, {}], [code, workers, p.stderr.read()])
    new = denials()[int(open(f"{T}/refused-before").read()):]
    check("an upgrade is nothing that SELinux or AppArmor refuses", not new, "\n     ".join(new[:10]))
    root("rm", "-rf", PROJECT, os.path.expanduser("~/.local/state/thrianta/sandboxes")); os.makedirs(PROJECT)


def remove():
    code, out = root("sh", f"{T}/src/packaging/install.sh", "remove")
    check("remove", code == 0, out)
    left = [p for p in (PROGRAM, "/etc/apparmor.d/thrianta-sandbox", "/run/thrianta-proxy.sock") if os.path.exists(p)]
    left += [f for f in os.listdir("/etc/systemd/system") if "thrianta" in f]
    left += [l for l in root("ls", "/sys/fs/bpf")[1].split() if "thrianta" in l]
    check("nothing is left but the log", not left and root("test", "-d", "/var/lib/thrianta/audit")[0] == 0, left)


{"before": before, "namespaces": namespaces, "lockdown": lockdown, "install": install, "after": after, "isolated": isolated, "files": files, "programs": programs, "commits": commits, "network": network, "asks": asks, "limits": limits, "upgrade": upgrade, "remove": remove}[sys.argv[1]]()
sys.exit(1 if failed else 0)
