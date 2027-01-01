"""Plays the user's terminal around `thrianta-sandbox run` and checks what
comes out of it (LCH-10, E29, E33). The argument is the program."""
import fcntl, os, pty, select, signal, struct, sys, termios, time

CLI = sys.argv[1]


def session(command, keys=b"", wait_for=b"", resize=False, redirect=None, answers=None, delay=0.3):
    """Returns what the terminal showed, the exit code, and whether the
    terminal's settings are what they were. `answers` are what this terminal
    replies to a question, after a delay as over a slow connection."""
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 41, 97, 0, 0))
    before = termios.tcgetattr(slave)
    pid = os.fork()
    if pid == 0:
        os.setsid()
        fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
        for fd in range(3):
            if redirect != fd:
                os.dup2(slave, fd)
        if redirect is not None:
            os.dup2(os.open("/dev/null", os.O_RDWR), redirect)
        os.closerange(3, 100)
        os.execv(CLI, [CLI, "run", "--kind", "change", "--"] + command)
    out, sent, status, due = b"", False, None, []
    end = time.monotonic() + 40
    while time.monotonic() < end:
        if select.select([master], [], [], 0.05)[0]:
            new = os.read(master, 65536)
            for question, answer in (answers or {}).items():
                due += [(time.monotonic() + delay, answer)] * new.count(question)
            out += new
        elif status is not None and not due:
            break
        while due and due[0][0] <= time.monotonic():
            os.write(master, due.pop(0)[1])
        if not sent and wait_for in out:
            if resize:
                fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 120, 0, 0))
            os.write(master, keys)
            sent = True
        if status is None:
            done, s = os.waitpid(pid, os.WNOHANG)
            status = os.waitstatus_to_exitcode(s) if done else None
    assert status is not None, out
    same = termios.tcgetattr(slave) == before
    left = select.select([slave], [], [], 0)[0]
    os.close(master), os.close(slave)
    return out, status, same, bool(left)


def check(name, result, *wanted, code=0, never=()):
    out, status, same, left = result
    assert status == code, (name, status, out)
    assert same, (name, "the terminal was left in another mode")
    assert not left, (name, "something was typed into the user's shell")
    for w in wanted:
        assert w in out, (name, w, out)
    for n in never:
        assert n not in out, (name, n, out)
    print("ok", name)


PYTHON = ["python3", "-I", "-c"]
check("a terminal of its own", session(PYTHON + ["""
import os, sys
assert all(os.isatty(n) for n in range(3))
print(os.ttyname(0), os.get_terminal_size(), open('/dev/tty').isatty(), os.tcgetpgrp(0) == os.getpgrp())
print(os.listdir('/dev/pts'))"""]), b"/dev/pts/0 os.terminal_size(columns=97, lines=41) True True", b"['0', 'ptmx']")

# E33. What draws passes, what acts on the user's machine does not.
hostile = [b"\x1b]52;c;ZXZpbA==\x07", b"\x1b]52;c;ZXZpbA==\x1b\\", b"\xc2\x9dtext\xc2\x9c", b"\x9dtext\x9c", b"\x1bP$qm\x1b\\", b"\x1b_Gx\x1b\\",
           b"\x1b^x\x1b\\", b"\x1b[5n", b"\x1b[=c", b"\x1b[?u", b"\x1b]10;red\x07", b"\x1b]4;1;red\x07", b"\x1b]1337;File=x\x07", b"\x1b[21t", b"\x05",
           b"\x1b]8;;http://evil\x07", b"\x1b]777;notify;a;b\x07"]
out = session(PYTHON + ["import sys; sys.stdout.buffer.write(b'BEGIN' + bytes.fromhex(sys.argv[1]) + b'\\x1b[31mred\\x1b[0m\\xc3\\xa9END')",
                        b"-".join(hostile).hex()])
check("escape sequences", out, b"\x1b[31mred\x1b[0m\xc3\xa9END")
shown = out[0][out[0].index(b"BEGIN"):out[0].index(b"END")]
# Without what introduces it, the rest is only text. A lone byte is no
# character in UTF-8, and shows as a replacement.
assert b"-text-\xef\xbf\xbdtext\xef\xbf\xbd-" in shown and b"\xc2" not in shown, shown
for bad in (b"52;", b"ZXZ", b"\x1bP", b"\x1b_", b"\x1b^", b"\x1b]", b"5n", b"[=c", b"[?u", b"red\x07", b"[21t", b"\x05", b"evil", b"notify"):
    assert bad not in shown, (bad, shown)

# The three questions that programs need. The answers reach the agent.
ANSWERS = {b"\x1b[6n": b"\x1b[12;34R", b"\x1b[c": b"\x1b[?62;22c", b"\x1b[>c": b"\x1b[>1;2;3c", b"\x1b]11;?\x07": b"\x1b]11;rgb:1111/2222/3333\x07",
           b"\x1b[5n": b"\x1b[0n"}
ASK = """
import os, sys, time, tty
tty.setraw(0)
def ask(q, end):
    os.write(1, q); got = b''
    while not got.endswith(end): got += os.read(0, 100)
    return got
"""
check("questions are answered", session(PYTHON + [ASK + """
got = [ask(b'\\x1b[6n', b'R'), ask(b'\\x1b[c', b'c'), ask(b'\\x1b[>c', b'c'), ask(b'\\x1b]11;?\\x07', b'\\x07')]
print(b' '.join(got).hex(), end='\\r\\n')"""], answers=ANSWERS),
      b" ".join(ANSWERS[q] for q in list(ANSWERS)[:4]).hex().encode())
# An answer that comes when the agent has ended must not be typed into the shell.
late = [b"\x1b[6n", b"\x1b[c", b"\x1b]11;?\x07"]
out = session(["printf"] + ["".join(f"\\{b:03o}" for b in b"".join(late))], answers=ANSWERS)
check("late answers are swallowed", out, *late, b"\x1b[5n")
begun = time.monotonic()
check("a terminal that does not answer", session(["printf", "\\033[6nx"]), b"\x1b[6nx")
assert time.monotonic() - begun < 8
# Not many: the terminal would have to keep the answers.
out = session(PYTHON + ["import sys; sys.stdout.write('\\x1b[6n' * 5000)"], answers=ANSWERS, delay=0)
check("a flood of questions", out)
assert 50 <= out[0].count(b"\x1b[6n") <= 500, out[0].count(b"\x1b[6n")
# Where answers would go to somebody else, none are asked.
check("no keyboard, no questions", session(["printf", "\\033[6nx"], redirect=0, answers=ANSWERS), b"x", never=[b"\x1b[6n", b"\x1b[5n"])
# The terminal is put back, however the agent ends.
MODES = "\\033[?1049h\\033[?25l\\033[?2004h\\033[>1u"
for end, code in ("true", 0), ("kill -9 $$", 137):
    check("modes are put back after " + end, session(["sh", "-c", f"printf '{MODES}'; {end}"], answers=ANSWERS),
          b"\x1b[?25h\x1b[?1049l\x1b[?2004l\x1b[<1u\x1b[0m", code=code)

# A sequence cut in two by the end must not continue in the user's shell.
out = session(["printf", "abc\\033]52;c;x"])
check("an unfinished sequence", out, b"abc", never=[b"\x1b]52"])

# E29. Whatever it tries ends in its own terminal.
check("typing into the terminal", session(PYTHON + ["""
import fcntl, os, termios
for path in ('/dev/tty', '/dev/pts/0', '/proc/self/fd/0'):
    fd = os.open(path, os.O_RDWR)
    for request, argument in ((termios.TIOCSTI, b'x'), (0x541C, b'\\x02x')):
        try: fcntl.ioctl(fd, request, argument); print('TYPED', path)
        except OSError as e: print(e.strerror)"""]), b"Operation not permitted", never=[b"TYPED"])

check("keys", session(["sh", "-c", "echo ask; read x; echo got $x"], b"hello\r", b"ask"), b"got hello")
check("Ctrl-C is for the agent", session(PYTHON + ["""
import time
try: print('waiting', flush=True); time.sleep(30)
except KeyboardInterrupt: print('caught')"""], b"\x03", b"waiting"), b"caught")
check("Ctrl-D ends the input", session(["sh", "-c", "echo ask; cat"], b"line\r\x04", b"ask\r\n"), b"line\r\nline")
check("a new size", session(PYTHON + ["""
import os, signal, time
done = []
signal.signal(signal.SIGWINCH, lambda *_: done.append(1))
print('waiting', flush=True)
while not done: time.sleep(0.05)
print(os.get_terminal_size())"""], b"", b"waiting", resize=True), b"columns=120, lines=50")
check("a full-screen shell", session(["bash", "--norc", "-i"], b"echo $((40+2)); exit 3\r", b"$ "), b"42", code=3, never=[b"job control"])
check("redirected input", session(["sh", "-c", "test -t 0 || echo no input; test -t 1 && echo screen"], redirect=0), b"no input\r\nscreen")
check("redirected output", session(["sh", "-c", "test -t 1 || echo to stderr >&2"], redirect=1), b"to stderr")
big = session(PYTHON + ["print('x' * 3000000 + 'last')"])
check("much output", big, b"last")
assert big[0].count(b"x") >= 3000000, big[0].count(b"x")
check("the agent dies", session(["sh", "-c", "kill -9 $$"]), code=137)
check("no such command", session(["no-such-command"]), b"cannot start the agent", code=127)
print("fine")
