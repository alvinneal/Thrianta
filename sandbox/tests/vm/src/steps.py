"""Does one thing with files for every line of input, and prints what came of it."""
import errno, json, os, sys

held = os.open("notes", os.O_WRONLY)
DO = {
    "read": lambda p: os.close(os.open(p, os.O_RDONLY)),
    "write": lambda p: os.close(os.open(p, os.O_WRONLY)),
    "create": lambda p: os.close(os.open(p, os.O_CREAT | os.O_EXCL | os.O_WRONLY)),
    "mkdir": os.mkdir,
    "delete": os.unlink,
    "chmod": lambda p: os.chmod(p, 0o600),
    "rename": os.rename,
    "write what is open": lambda: os.write(held, b"x"),
}
for line in sys.stdin:
    what, *names = json.loads(line)
    try:
        DO[what](*names)
        print("ok", flush=True)
    except OSError as e:
        print(errno.errorcode[e.errno], flush=True)
