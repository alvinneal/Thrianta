"""An agent that does what it is told, one step after the other: a JSON list per line, and
for each a line with what happened. In a sandbox, in /workspace."""
import errno, json, os, socket, sys, threading, time


def tunnel(to):
    with socket.create_connection(("127.0.0.1", 3128)) as s:
        s.sendall(f"CONNECT {to} HTTP/1.1\r\nHost: {to}\r\n\r\n".encode())
        s.shutdown(socket.SHUT_WR)
        out = b""
        while d := s.recv(65536):
            out += d
    return out.split(b"\r\n")[0].decode()[9:12]


def text(name, mode):
    with open(name, mode) as f:
        f.write("of the agent")


def many(count):
    """Different files, as fast as it can."""
    refused = 0
    for n in range(count):
        try:
            text(f"ask/new-{n}", "w")
        except PermissionError:
            refused += 1
    return refused


def both(to):
    """Two connections at once."""
    out = []
    threads = [threading.Thread(target=lambda: out.append(tunnel(to))) for _ in range(2)]
    for t in threads: t.start()
    for t in threads: t.join()
    return " ".join(out)


def saved(name):
    """As many editors save a file."""
    text(name + "~", "w"); os.chmod(name + "~", 0o600); os.replace(name + "~", name)


DO = {
    "write": lambda p: text(p, "a"), "create": lambda p: text(p, "x"), "truncate": lambda p: os.truncate(p, 0),
    "delete": os.unlink, "chmod": lambda p: os.chmod(p, 0o600), "rename": os.replace, "link": os.link,
    "symlink": lambda p: os.symlink("/etc/passwd", p), "mkdir": os.mkdir, "rmdir": os.rmdir, "save": saved,
    "read": lambda p: open(p).read(), "many": many, "tunnel": tunnel, "both": both, "sleep": time.sleep,
}
print('"ready"', flush=True)
for line in sys.stdin:
    what, *args = json.loads(line)
    try:
        said = DO[what](*(bytes.fromhex(a[4:]) if str(a).startswith("hex:") else a for a in args))
        said = "ok" if said is None else said
    except OSError as e:
        said = errno.errorcode[e.errno]
    print(json.dumps(said), flush=True)
