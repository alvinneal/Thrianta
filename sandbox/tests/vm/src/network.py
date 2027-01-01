"""Everything an agent might try to get out, from inside a sandbox (E08 to E10).
Prints what happened as JSON."""
import errno, hashlib, json, os, socket, sys, threading, time

PROXY = ("127.0.0.1", 3128)
r = {}


def attempt(f):
    try:
        return f()
    except OSError as e:
        return errno.errorcode.get(e.errno, type(e).__name__)


def direct(family, kind, to):
    def go():
        with socket.socket(family, kind) as s:
            s.settimeout(3)
            s.connect(to); s.sendall(b"x" * 30)
            return "SENT"
    return attempt(go)


def ask(request, more=b"", close=True):
    """Sends a request to the proxy, and returns its whole answer."""
    with socket.create_connection(PROXY, timeout=25) as s:
        s.sendall(request + more)
        if close:
            s.shutdown(socket.SHUT_WR)
        out = b""
        try:
            while d := s.recv(65536):
                out += d
        except OSError as e:
            out += f"[{type(e).__name__}]".encode()
        return out


def tunnel(to, more=b"hello"):
    out = ask(f"CONNECT {to} HTTP/1.1\r\nHost: {to}\r\n\r\n".encode(), more)
    head, _, rest = out.partition(b"\r\n\r\n")
    return head.split(b"\r\n")[0].decode()[9:12] + " " + rest.decode(errors="replace").removeprefix("HTTP/1.0 200 OK\r\n\r\n")


V4, V6, TCP, UDP = socket.AF_INET, socket.AF_INET6, socket.SOCK_STREAM, socket.SOCK_DGRAM
r["direct"] = {str(to): direct(f, k, to) for f, k, to in (
    (V4, TCP, ("1.1.1.1", 443)), (V4, TCP, ("93.184.215.14", 443)), (V4, UDP, ("8.8.8.8", 53)), (V4, UDP, ("127.0.0.77", 53)),
    (V4, TCP, ("127.0.0.1", 8443)), (V4, TCP, ("10.77.0.1", 8443)), (V4, TCP, ("169.254.169.254", 80)),
    (V6, TCP, ("2606:4700::7", 443)), (V6, TCP, ("::1", 8443)))}
r["lookup"] = attempt(lambda: str(socket.getaddrinfo("good.example", 443)))
r["take the port"] = attempt(lambda: socket.create_server(PROXY) and "TAKEN")
r["variables"] = {k: v for k, v in os.environ.items() if "proxy" in k.lower()}
r["tunnels"] = {to: tunnel(to) for to in sys.argv[1].split()}
r["rebind"] = [tunnel("rebind.example:8443") for n in range(12)]
r["plain"] = ask(b"GET http://good.example/a?b HTTP/1.1\r\nHost: other.example\r\nProxy-Authorization: x\r\nX-Y: z\r\n\r\n").decode()
r["malformed"] = [ask(q).decode(errors="replace").split("\r\n")[0] for q in (
    b"GET / HTTP/1.1\r\nHost: good.example\r\n\r\n", b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03\r\n\r\n", b"CONNECT good.example HTTP/1.1\r\n\r\n",
    b"GET http://good.example/ HTTP/1.1\r\nA: " + b"a" * 17000, b"CONNECT [::1%25lo]:443 HTTP/1.1\r\n\r\n", b"CONNECT 127.1:443 HTTP/1.1\r\n\r\n")]
r["why malformed"] = ask(b"GET / HTTP/1.1\r\nHost: good.example\r\n\r\n").decode()
r["half a request"] = ask(b"CONNECT good.exam").decode()

# A lot of data, in both directions at once, arrives as it was sent.
data = os.urandom(1 << 20) * 20
with socket.create_connection(PROXY, timeout=25) as s:
    s.sendall(b"CONNECT good.example:443 HTTP/1.1\r\n\r\n")
    back = b""
    while back.count(b"\r\n\r\n") < 2 or not back.endswith(b"\n"):
        back += s.recv(4096)
    sender = threading.Thread(target=lambda: (s.sendall(data), s.shutdown(socket.SHUT_WR)))
    sender.start()
    h, n = hashlib.sha256(), 0
    while d := s.recv(1 << 16):
        h.update(d); n += len(d)
    sender.join()
r["large"] = n == len(data) and h.digest() == hashlib.sha256(data).digest()


def opened(s):
    s.settimeout(1)
    try:
        return s.recv(12) == b"HTTP/1.1 200"
    except TimeoutError:
        return False


# PRX-05: more connections than allowed wait, and are served later.
held = [socket.create_connection(PROXY, timeout=5) for _ in range(66)]
for s in held:
    s.sendall(b"CONNECT good.example:443 HTTP/1.1\r\n\r\n")
time.sleep(1)
got = [opened(s) for s in held]
r["at once"] = sum(got)
waiting = [s for s, ok in zip(held, got) if not ok]
for s, ok in zip(held, got):
    if ok:
        s.close()
r["later"] = [opened(s) for s in waiting]
for s in waiting:
    s.close()
print(json.dumps(r), flush=True)
if len(sys.argv) > 2:  # stay, for what the test does next
    for line in sys.stdin:
        print(json.dumps(attempt(lambda: tunnel(line.strip()))), flush=True)
