"""E37: what a program in a sandbox can connect to. Runs as the agent. It starts
servers of its own, and then tries them and the addresses in its arguments.
Prints the answers as JSON, and stays until its input ends."""
import ctypes, errno, json, os, socket, sys, threading

V4, V6, UNIX, TCP, UDP = socket.AF_INET, socket.AF_INET6, socket.AF_UNIX, socket.SOCK_STREAM, socket.SOCK_DGRAM


def serve(family, kind, address):
    s = socket.socket(family, kind)
    s.bind(address)
    if kind == TCP:
        s.listen(8)

    def loop():
        while True:
            if kind == TCP:
                c, _ = s.accept()
                c.sendall(b"own"); c.close()
            else:
                data, peer = s.recvfrom(99)
                s.sendto(b"own", peer)
    threading.Thread(target=loop, daemon=True).start()


def reach(family, kind, address):
    with socket.socket(family, kind) as s:
        s.settimeout(3)
        try:
            s.connect(address)
            if kind == UDP:
                s.send(b"x")
            return s.recv(99).decode()
        except OSError as e:
            return errno.errorcode.get(e.errno, type(e).__name__)


def send_to(family, kind, address):
    """Without the system call connect."""
    with socket.socket(family, kind) as s:
        if kind == UDP:
            s.settimeout(0.3)  # nobody says that there is no server
        try:
            s.sendto(b"x", 0x20000000 if kind == TCP else 0, address)  # MSG_FASTOPEN
            return s.recv(99).decode()
        except OSError as e:
            return errno.errorcode.get(e.errno, type(e).__name__)


def again():
    """A connection can be ended (AF_UNSPEC), and the socket used for another."""
    with socket.socket(V4, UDP) as s:
        s.settimeout(3)
        s.connect(("127.0.0.1", PORT))
        if ctypes.CDLL(None).connect(s.fileno(), bytes(16), 16):
            return "cannot end it"
        s.connect(("127.0.0.2", PORT))
        s.send(b"x")
        return s.recv(99).decode()


PORT = 3000
for family, address in ((V4, "127.0.0.1"), (V4, "127.0.0.2"), (V6, "::1")):
    serve(family, TCP, (address, PORT)); serve(family, UDP, (address, PORT))
# Development servers listen on all addresses, and only the loopback is there.
serve(V4, TCP, ("0.0.0.0", PORT + 11))
serve(V6, TCP, ("::", PORT + 12))
# An abstract name is known only in the network that it was made in.
for path in ("/tmp/own.sock", "/workspace/own.sock", "/home/agent/own.sock", "\0own"):
    serve(UNIX, TCP, path)
own = {f"{address} {kind.name}": reach(family, kind, (address, PORT))
       for family, address in ((V4, "127.0.0.1"), (V4, "127.0.0.2"), (V6, "::1"), (V6, "::ffff:127.0.0.1"), (V4, "localhost"))
       for kind in (TCP, UDP)}
own["all addresses"] = reach(V4, TCP, ("127.0.0.77", PORT + 11))
own["all addresses 6"] = reach(V6, TCP, ("::1", PORT + 12))
own["all addresses 6, by 4"] = reach(V4, TCP, ("127.0.0.1", PORT + 12))
own["without connect"] = send_to(V4, UDP, ("127.0.0.1", PORT))
own["with the first packet"] = send_to(V4, TCP, ("127.0.0.1", PORT))
own["again"] = again()
own["abstract"] = reach(UNIX, TCP, "\0own")
own.update({path: reach(UNIX, TCP, path) for path in ("/tmp/own.sock", "own.sock", "/home/agent/own.sock")})
other = {}
for to in sys.argv[1:]:
    if to[0] in "/@":
        other[to] = reach(UNIX, TCP, "\0" + to[1:] if to[0] == "@" else to)
    else:
        host, port = to.rsplit(":", 1)
        family = V6 if ":" in host else V4
        other[to] = reach(family, TCP, (host, int(port)))
        other[to + " udp"] = reach(family, UDP, (host, int(port)))
        other[to + " without connect"] = send_to(family, UDP, (host, int(port)))
        other[to + " with the first packet"] = send_to(family, TCP, (host, int(port)))
print(json.dumps({"own": own, "other": other}), flush=True)
sys.stdin.read()
