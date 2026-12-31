"""The guest's side of tests/install/vm. Runs as an ordinary user on a complete system."""
import filecmp, glob, os, re, subprocess, sys, time

if open("/sys/class/dmi/id/product_name").read().strip() != "thrianta-vmtest":
    sys.exit("refusing to run: this is not a Thrianta test VM")
step, OLD, NEW = sys.argv[1:]
T = os.path.expanduser("~/t")
OS = re.search(r'^ID="?(\w+)', open("/etc/os-release").read(), re.M)[1]
PROGRAM = "/usr/bin/thrianta-sandbox"
PROJECT, GRANT = os.path.expanduser("~/project"), os.path.expanduser("~/.config/thrianta/test.toml")
CHANGES = os.path.expanduser("~/.local/state/thrianta/sandboxes")
failed = 0


def sh(*args, **kw):
    r = subprocess.run(args, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=150, **kw)
    return r.returncode, (r.stdout + r.stderr).strip()


def check(name, ok, detail=""):
    global failed
    failed += not ok
    print("PASS" if ok else "FAIL", f"{step}: {name}", "" if ok else f"\n     {detail}"[:4000], flush=True)


def must(name, *args):
    code, out = sh(*args)
    check(name, code == 0, out)
    if code:
        sys.exit(1)
    return out


def wait(f, seconds=20):
    end = time.monotonic() + seconds
    while not (r := f()) and time.monotonic() < end:
        time.sleep(0.2)
    return r


def installer(version, *args, root=True):
    return sh(*["sudo"] * root, "sh", f"{T}/install-{version}.sh", *args)


def modules():
    return open("/sys/kernel/security/lsm").read().strip()


def program(version):
    return f"{T}/unpacked/thrianta-sandbox-{version}/thrianta-sandbox"


def serve():
    """The releases, at an address with a certificate that this system trusts."""
    if sh("systemctl", "is-active", "test-web")[0] == 0:
        return
    server = ("import functools, http.server, ssl, sys; web, more = sys.argv[1:]\n"
              "s = http.server.ThreadingHTTPServer(('127.0.0.1', 8443), functools.partial(http.server.SimpleHTTPRequestHandler, directory=web))\n"
              "c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(more + '/server.crt', more + '/server.pem')\n"
              "s.socket = c.wrap_socket(s.socket, server_side=True); s.serve_forever()\n")
    must("a server for the releases", "sudo", "systemd-run", "--unit=test-web", "python3", "-I", "-c", server, f"{T}/web", f"{T}/more")
    up = lambda: sh("curl", "-fsS", "-o", "/dev/null", "https://localhost:8443/")[0] == 0
    check("it answers", wait(up), sh("journalctl", "-u", "test-web", "--no-pager")[1])


def commands():
    """What `check` says to do about BPF LSM: every line that is a command."""
    code, out = installer(OLD, "check", root=False)
    part = re.search(r"^  FAIL  BPF LSM is off\n((?: {10}.*\n)*)", out + "\n", re.M)
    check("it says that BPF LSM is off", code == 1 and part, out)
    return [l.strip() for l in part[1].split("\n") if re.match(r" {10}(sudo|echo) ", l)] if part else []


def prepare():
    print("system:", sh("sh", "-c", ". /etc/os-release; echo $PRETTY_NAME")[1], "/ kernel", os.uname().release, flush=True)
    print("LSMs as it comes:", modules(), flush=True)
    sh("cloud-init", "status", "--wait")
    os.mkdir(f"{T}/unpacked")
    for v in (OLD, NEW):
        text = open(f"{T}/web/sandbox-v{v}/install.sh").read()
        # Only the address is another one.
        text, n = re.subn(r"^releases=.*$", "releases=https://localhost:8443", text, flags=re.M)
        check(f"the installer of {v}", n == 1 and f"\nversion={v}\n" in text)
        open(f"{T}/install-{v}.sh", "w").write(text)
        must(f"the release {v}", "tar", "-xzf", f"{T}/web/sandbox-v{v}/thrianta-sandbox-{v}-linux-x86_64.tar.gz", "-C", f"{T}/unpacked")
    check("the two versions have different programs", not filecmp.cmp(program(OLD), program(NEW), shallow=False))
    out = installer(OLD, "check", root=False)[1]
    check("it says that minisign is missing", "minisign" in out.split("not installed:")[-1].split("\n")[0], out)
    files = glob.glob(f"{T}/minisign/{OS}/*")
    if OS == "fedora":
        keys = glob.glob("/usr/share/pki/rpm-gpg/RPM-GPG-KEY-fedora-45-x86_64") + glob.glob("/etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-45-x86_64")
        must("the keys of Fedora", "sudo", "rpm", "--import", *keys[:1])
        must("minisign", "sudo", "rpm", "-U", "--replacepkgs", *files)
        must("the certificate", "sudo", "sh", "-c", f"cp {T}/more/server.crt /etc/pki/ca-trust/source/anchors/test.crt && update-ca-trust")
    else:
        must("minisign", "sudo", "dpkg", "-i", *files)
        must("the certificate", "sudo", "sh", "-c", f"cp {T}/more/server.crt /usr/local/share/ca-certificates/test.crt && update-ca-certificates")
    out = installer(OLD, "check", root=False)[1]
    check("minisign is there", "ok    programs for the installation" in out, out)


def turn_off():
    """The way an administrator would have: with a list that does not name it."""
    option = "lsm=" + ",".join(m for m in modules().split(",") if m != "bpf")
    if OS == "fedora":
        must("without BPF LSM from the next start on", "sudo", "grubby", "--update-kernel=ALL", f"--args={option}")
    else:
        # Before the file that the installer names.
        line = f'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX {option}"'
        must("without BPF LSM from the next start on", "sudo", "sh", "-c", f"echo '{line}' >/etc/default/grub.d/90-test-off.cfg && update-grub")


def turn_on():
    check("BPF LSM is off", "bpf" not in modules().split(","), modules())
    was = modules()
    code, out = installer(OLD)
    check("then nothing is installed", code == 1 and "Nothing was changed" in out and not os.path.exists(PROGRAM), out)
    todo = commands()
    check("it says how to turn it on", todo and f"lsm={was},bpf" in todo[0], todo)
    for c in todo:
        print("     $", c, flush=True)
        must("the command works", "sh", "-c", c)
    open(f"{T}/was", "w").write(was)


def install():
    now, was = modules().split(","), open(f"{T}/was").read().split(",")
    check("BPF LSM is on after these commands and a restart", "bpf" in now, now)
    check("and all the others still are", set(now) == {*was, "bpf"}, [was, now])
    check("the system runs", sh("systemctl", "is-system-running", "--wait")[1] == "running", sh("systemctl", "--failed")[1])
    code, out = installer(OLD, "check", root=False)
    check("check says yes", code == 0 and "FAIL" not in out, out)
    serve()
    code, out = installer(OLD)
    print("    ", out.replace("\n", "\n     "), flush=True)
    check("installation", code == 0 and f"Version {OLD} is installed, and this machine can enforce everything" in out, "see above")
    check("it is the program of the release", filecmp.cmp(PROGRAM, program(OLD), shallow=False))
    check("it says which version it is", sh(PROGRAM, "--version") == (0, f"thrianta-sandbox {OLD}"), sh(PROGRAM, "--version"))
    check("the services run", sh("systemctl", "is-active", "thriantad", "thrianta-proxy.socket")[1].split() == ["active"] * 2)


def run(code, **kw):
    return subprocess.Popen(["thrianta-sandbox", "run", "--kind", "change", "--grant", GRANT, "--", "python3", "-I", "-c", code], cwd=PROJECT, text=True,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **kw)


def task():
    code, out = sh("thrianta-sandbox", "doctor")
    check("doctor finds nothing", code == 0, out)
    os.makedirs(PROJECT); os.makedirs(os.path.dirname(GRANT))
    open(f"{PROJECT}/README", "w").write("before\n")
    open(os.path.expanduser("~/secret"), "w").write("not for agents\n")
    open(GRANT, "w").write('version = 1\n[task]\ndescription = ""\nagent = "test"\n[fs]\nwrite = ["/workspace/"]\n')
    p = run(f"""
open('README', 'w').write('after')
try: print(open({os.path.expanduser('~/secret')!r}).read())
except OSError as e: print('refused:', type(e).__name__)
print('done')""")
    out = p.communicate(timeout=60)[0]
    check("a task runs, and does not see the rest of the home", p.returncode == 0 and "refused:" in out and "done" in out and "not for" not in out, [p.returncode, out])
    check("the project is as before", open(f"{PROJECT}/README").read() == "before\n")
    made = glob.glob(f"{CHANGES}/*/upper/README")
    check("its change is kept", len(made) == 1 and open(made[0]).read() == "after", made)


def until(p, is_it):
    """All lines up to the one that is meant. Others can come first: ext4 has no instant copy, and the user is told so."""
    lines = []
    for line in p.stdout:
        lines.append(line)
        if is_it(line):
            return True, lines
    return False, lines


def update():
    serve()
    p = run("import time\nprint('ready', flush=True)\ntime.sleep(20)\nprint('still here', flush=True)")
    named, lines = until(p, lambda line: "sandbox " in line)
    code, out = installer(OLD, "uninstall")
    check("no removal while an agent starts", named and code == 1 and "still run" in out and os.path.exists(PROGRAM), [lines, out])
    ready, lines = until(p, lambda line: line == "ready\n")
    check("an agent runs", ready, lines)
    code, out = installer(OLD, "uninstall")
    check("no removal while it does", code == 1 and "still run" in out and os.path.exists(PROGRAM), out)
    code, out = installer(NEW)
    check("update", code == 0 and f"Version {NEW} is installed" in out, out)
    check("it is the new program", filecmp.cmp(PROGRAM, program(NEW), shallow=False))
    check("it says so", sh(PROGRAM, "--version")[1] == f"thrianta-sandbox {NEW}")
    check("the service runs", sh("systemctl", "is-active", "thriantad")[1] == "active" and sh("thrianta-sandbox", "ls")[0] == 0)
    out = p.communicate(timeout=60)[0]
    check("the agent went on", p.returncode == 0 and "still here" in out, [p.returncode, out])
    code, out = installer(OLD)
    check("no way back by accident", code == 1 and "--downgrade" in out, out)


def left():
    # The cgroup of a service can go a little later. The slice is gone when "systemctl stop" is done.
    out = sh("sudo", "find", "/usr", "/etc", "/var/lib", "/run", "/sys/fs/bpf", "-name", "*thrianta*", "-not", "-path", "/run/systemd/*")[1].split("\n")
    return [l for l in out if l] + glob.glob("/sys/fs/cgroup/thrianta.slice")


def uninstall():
    code, out = installer(NEW, "uninstall")
    check("removal", code == 0 and "Still there: the log" in out, out)
    check("only the log is left", left() == ["/var/lib/thrianta"], left())
    check("no service", "thrianta" not in sh("systemctl", "list-units", "--all", "--plain", "--no-legend", "thrianta*")[1])
    check("no failed service", sh("systemctl", "is-system-running")[1] == "running", sh("systemctl", "--failed")[1])
    check("the changes of the agent and the user's settings stay", glob.glob(f"{CHANGES}/*/upper/README") and os.path.exists(GRANT))


def purge():
    code, out = installer(NEW, "uninstall", "--purge")
    check("removal with --purge", code == 0, out)
    check("nothing is left", not left(), left())
    check("no user and no group", sh("getent", "passwd", "thrianta-proxy")[0] == 2 and sh("getent", "group", "thrianta")[0] == 2)
    check("what is the user's stays", glob.glob(f"{CHANGES}/*/upper/README") and os.path.exists(GRANT))


{"prepare": prepare, "turn-off": turn_off, "turn-on": turn_on, "install": install, "task": task, "update": update,
 "uninstall": uninstall, "purge": purge}[step]()
sys.exit(1 if failed else 0)
