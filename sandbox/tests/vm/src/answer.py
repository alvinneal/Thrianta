"""Plays the user at a terminal: gives each question the next answer, and none
before it is asked. Arguments: a JSON list of answers, then the command."""
import json, os, pty, select, sys, time

answers = json.loads(sys.argv[1])
pid, master = pty.fork()
if pid == 0:
    os.execv(sys.argv[2], sys.argv[2:])
out, asked = b"", 0
end = time.monotonic() + 30
while time.monotonic() < end:
    if not select.select([master], [], [], 0.1)[0]:
        continue
    try:
        new = os.read(master, 65536)
    except OSError:  # it has ended
        break
    if not new:
        break
    out += new
    while answers and out.count(b"Type yes") > asked and out.endswith(b": "):
        asked += 1
        time.sleep(0.2)  # what comes before the program reads is thrown away
        os.write(master, answers.pop(0).encode() + b"\n")
sys.stdout.buffer.write(out)
sys.stdout.flush()
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
