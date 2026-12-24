"""The guest's side of vm/system. Runs as an ordinary user on a complete system."""
import json, os, re, subprocess, sys, time

if open("/sys/class/dmi/id/product_name").read().strip() != "thrianta-vmtest":
    sys.exit("refusing to run: this is not a Thrianta test VM")
T = os.path.expanduser("~/t")
OS = next(l.strip().split("=")[1].strip('"') for l in open("/etc/os-release") if l.startswith("ID="))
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


def events():
    out = root("sh", "-c", "cat /var/lib/thrianta/audit/audit-*.jsonl")[1]
    return [json.loads(l)["event"] for l in out.splitlines() if l.startswith("{")]


def doctor(program):
    out = sh(program, "doctor", "--json")[1]
    return {c["id"]: c["status"] for c in json.loads(out)["checks"]} if out.startswith("{") else {}


def denials():
    """What SELinux or AppArmor refused to our programs, or to their agents.
    AppArmor names only the profile it put a program without one into."""
    log = root("journalctl", "-b", "--no-pager", "-o", "cat", "_TRANSPORT=audit", "+", "_TRANSPORT=kernel")[1]
    return [l for l in log.splitlines() if re.search(r'avc: +denied|apparmor="DENIED"', l) and re.search('hrianta|scontext=unconfined_u|profile="unprivileged_userns"', l)]


def wait(f, seconds=15):
    end = time.monotonic() + seconds
    while not (r := f()) and time.monotonic() < end:
        time.sleep(0.2)
    return r


AGENT = ("import os, signal\nopen('made', 'w').write('x')\nos.system('true')\nprint('ready', flush=True)\nsignal.pause()\n")
RUN = ["thrianta-sandbox", "run", "--no-isolate", "--", "python3", "-c"]


def start_agent():
    p = subprocess.Popen([*RUN, AGENT], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    return p, p.stdout.readline() == "ready\n"


def sandboxes():
    return sh("thrianta-sandbox", "ls")[1].split("\n")[0]


def before():
    print("system:", sh("sh", "-c", ". /etc/os-release; echo $PRETTY_NAME")[1], "/ kernel", os.uname().release,
          "/ root on", sh("findmnt", "-no", "FSTYPE", "/")[1])
    print("LSMs:", root("cat", "/sys/kernel/security/lsm")[1])
    # What makes this a complete system. If one of these fails, the rest proves little.
    check("systemd manages the system", sh("systemctl", "is-system-running", "--wait")[1] == "running", sh("systemctl", "--failed")[1])
    if OS == "fedora":
        check("SELinux is enforcing", open("/sys/fs/selinux/enforce").read() == "1")
        label = open("/proc/self/attr/current").read().strip("\0\n")
        check("the user has the usual SELinux domain", label.startswith("unconfined_u:unconfined_r:unconfined_t"), label)
    if OS == "ubuntu":
        v = open("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").read().strip()
        check("AppArmor restricts user namespaces", v == "1", v)
    check("the user has a session", os.path.isdir("/run/user/1000") and "user.slice" in open("/proc/self/cgroup").read())
    check("doctor warns that the user can change this copy", doctor(f"{T}/thrianta-sandbox")["program_file"] == "warn")

    # Proves that denials() can see one, or finding none later means nothing.
    if OS == "fedora":
        # Shows also what the policy refuses silently.
        check("SELinux reports everything", root("semodule", "-DB")[0] == 0)
        sh("cp", "/usr/bin/runcon", f"{T}/thrianta-control")
        root(f"{T}/thrianta-control", "system_u:system_r:httpd_t:s0", "/usr/bin/true")
    if OS in ("fedora", "ubuntu"):  # on Ubuntu, doctor above was refused: not at the path in our profile
        check("a refusal is noticed", wait(denials), root("journalctl", "-b", "-n", "20", "--no-pager")[1])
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

    p, ok = start_agent()
    check("an agent starts", ok, "" if ok else p.communicate()[1] + log())
    check("it is listed", len(sandboxes().split()) > 3, sandboxes())
    made = lambda: [e for e in events() if e["class"] == "file.create" and "made" in json.dumps(e["target"])]
    check("its actions are recorded", wait(made), log())
    # Q10: does systemd touch cgroups it did not create?
    slice_ = lambda: {f: root("cat", f"/sys/fs/cgroup/thrianta.slice/{f}")[1] for f in ("cgroup.controllers", "cgroup.subtree_control")}
    was = slice_()
    root("systemctl", "daemon-reload"); root("systemctl", "daemon-reexec")
    root("systemctl", "set-property", "--runtime", "user.slice", "CPUWeight=50")
    time.sleep(2)
    check("systemd leaves the sandbox cgroups alone", slice_() == was and p.poll() is None, [was, slice_()])
    root("systemctl", "restart", "thriantad")
    check("the agent survives a restart of the daemon", wait(ready) and p.poll() is None and len(sandboxes().split()) > 3, log())
    sbx = sandboxes().split()[0]
    code, out = sh("thrianta-sandbox", "kill", sbx)
    try:
        ended = p.wait(10)
    except subprocess.TimeoutExpired:
        ended = None
    check("kill ends it", code == 0 and ended == 137, [code, out, ended])
    check("no cgroup is left", wait(lambda: "sbx-" not in root("ls", "/sys/fs/cgroup/thrianta.slice")[1]))
    new = denials()[int(open(f"{T}/refused-before").read()):]
    check("nothing was refused by SELinux or AppArmor", not new, "\n     ".join(new[:10]))


def remove():
    code, out = root("sh", f"{T}/src/packaging/install.sh", "remove")
    check("remove", code == 0, out)
    left = [p for p in (PROGRAM, "/etc/systemd/system/thriantad.service",
                        "/etc/apparmor.d/thrianta-sandbox") if os.path.exists(p)]
    left += [l for l in root("ls", "/sys/fs/bpf")[1].split() if "thrianta" in l]
    check("nothing is left but the log", not left and root("test", "-d", "/var/lib/thrianta/audit")[0] == 0, left)


{"before": before, "namespaces": namespaces, "lockdown": lockdown, "install": install, "after": after, "remove": remove}[sys.argv[1]]()
sys.exit(1 if failed else 0)
