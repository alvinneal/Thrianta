"""An internet for the tests, as root in a VM: other hosts in a network of their
own, a DNS server that lies when asked to, and services of this machine that no
sandbox may reach. Prints "ready", and "asked NAME" for every lookup.

    good.example      93.184.215.14, which answers on ports 80 and 443
    six.example       only an IPv6 address
    mixed.example     a private address and a public one
    rebind.example    alternates between a public address and this machine
    own.example       a public address of this machine
    NAME.example      for NAME in LOCAL below: an address that is not public
    registry.npmjs.org  as good.example. With the argument "registry", nobody is on port 443:
                      that is for registry.py
    slow.example      gets no answer, and any other name does not exist
"""
import ipaddress, os, socket, struct, subprocess, sys, threading

PUBLIC, SIX, OWN, REGISTRY = "93.184.215.14", "2606:4700::7", "45.33.32.156", "104.16.0.35"
LOCAL = dict(loop="127.0.0.1", private="10.77.0.2", metadata="169.254.169.254", zero="0.0.0.0", mapped="::ffff:127.0.0.1",
             loop6="::1", ula="fd00:77::2", nat64="64:ff9b::7f00:1", cgnat="100.64.0.1")
NAMES = {"good": [PUBLIC], "six": [SIX], "mixed": ["10.77.0.2", PUBLIC], "own": [OWN], "registry.npmjs.org": [REGISTRY], **{k: [v] for k, v in LOCAL.items()}}
DNS = "127.0.0.77"


def ip(*args):
    subprocess.run(["ip", *args], check=True)


def serve(family, address, port, name):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((address, port)); s.listen(256)

    def talk(c):
        """Says who it is, and then sends back everything it gets."""
        with c:
            try:
                c.sendall(f"HTTP/1.0 200 OK\r\n\r\n{name} {c.getsockname()[0]}\n".encode())
                while d := c.recv(65536):
                    c.sendall(d)
            except OSError:
                pass

    def loop():
        while True:
            threading.Thread(target=talk, args=(s.accept()[0],), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()


def dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((DNS, 53))
    turns = {}
    while True:
        q, who = s.recvfrom(512)
        labels, i = [], 12
        while q[i]:
            labels.append(q[i + 1:i + 1 + q[i]].decode()); i += 1 + q[i]
        kind, name = struct.unpack(">H", q[i + 1:i + 3])[0], ".".join(labels).lower()
        if kind == 1 or name.startswith("six"):
            print("asked", name, flush=True)
        known = NAMES.get(name.removesuffix(".example"))
        if name == "slow.example":
            continue
        if name == "rebind.example":
            if kind == 1:
                turns[name] = turns.get(name, 0) + 1
            known = [PUBLIC if turns.get(name, 1) % 2 else "127.0.0.1"]
        found = [ipaddress.ip_address(a) for a in known or ()]
        found = [a.packed for a in found if a.version == {1: 4, 28: 6}.get(kind)]
        head = q[:2] + struct.pack(">HHHHH", 0x8180 if known else 0x8183, 1, len(found), 0, 0)
        answers = b"".join(b"\xc0\x0c" + struct.pack(">HHIH", kind, 1, 0, len(a)) + a for a in found)
        s.sendto(head + q[12:i + 5] + answers, who)


if sys.argv[1:2] == ["other"]:
    for port in (80, 443, 8443):
        serve(socket.AF_INET, PUBLIC if port == 443 and "registry" in sys.argv else "0.0.0.0", port, "INTERNET"); serve(socket.AF_INET6, "::", port, "INTERNET")
    print("up", flush=True)
    sys.stdin.read()
    sys.exit()

ip("netns", "add", "internet")
ip("link", "add", "up0", "type", "veth", "peer", "name", "eth9", "netns", "internet")
inside = ("-n", "internet")
ip("addr", "add", "10.77.0.1/24", "dev", "up0"); ip("addr", "add", f"{OWN}/32", "dev", "up0")
ip("addr", "add", "fd00:77::1/64", "dev", "up0", "nodad"); ip("link", "set", "up0", "up"); ip("link", "set", "lo", "up")
ip(*inside, "addr", "add", "10.77.0.2/24", "dev", "eth9"); ip(*inside, "addr", "add", "fd00:77::2/64", "dev", "eth9", "nodad")
ip(*inside, "link", "set", "lo", "up"); ip(*inside, "link", "set", "eth9", "up")
for a in (f"{PUBLIC}/32", f"{REGISTRY}/32", f"{SIX}/128"):
    ip(*inside, "addr", "add", a, "dev", "lo")
ip(*inside, "route", "add", f"{OWN}/32", "via", "10.77.0.1")
ip("route", "add", f"{PUBLIC}/32", "via", "10.77.0.2"); ip("route", "add", f"{REGISTRY}/32", "via", "10.77.0.2"); ip("-6", "route", "add", f"{SIX}/128", "via", "fd00:77::2")
other = subprocess.Popen(["ip", "netns", "exec", "internet", sys.executable, "-I", __file__, "other", *sys.argv[1:]], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
assert other.stdout.readline() == b"up\n"
# This machine's own services, on all of its addresses.
serve(socket.AF_INET, "0.0.0.0", 8443, "THIS-MACHINE"); serve(socket.AF_INET6, "::", 8443, "THIS-MACHINE")
conf = "/run/thrianta-test-resolv.conf"
open(conf, "w").write(f"nameserver {DNS}\noptions timeout:1 attempts:1\n")
os.chmod(conf, 0o644)
if not os.path.exists("/etc/resolv.conf"):
    open("/etc/resolv.conf", "x").close()
    if os.path.exists("/sys/fs/selinux/enforce"):
        subprocess.run(["restorecon", "/etc/resolv.conf"], check=True)
if os.path.exists("/sys/fs/selinux/enforce"):
    # The label of the file in whose place it is. Otherwise SELinux refuses it to the services
    # of the system that look up names, such as chronyd.
    os.setxattr(conf, "security.selinux", os.getxattr("/etc/resolv.conf", "security.selinux"))
subprocess.run(["mount", "--bind", conf, "/etc/resolv.conf"], check=True)
threading.Thread(target=dns, daemon=True).start()
print("ready", flush=True)
sys.stdin.read()  # until the test closes it
subprocess.run(["umount", "/etc/resolv.conf"]); subprocess.run(["ip", "netns", "del", "internet"]); subprocess.run(["ip", "link", "del", "up0"], stderr=subprocess.DEVNULL)
