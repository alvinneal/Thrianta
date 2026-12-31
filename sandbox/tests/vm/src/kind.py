# The user's terminal at the start of `run`: what it shows, and what is typed. Arguments:
# the program, the answers (one for each question), and the arguments of `run`.
import json, os, pty, sys

cli, answers, args = sys.argv[1], json.loads(sys.argv[2]), sys.argv[3:]
pid, master = pty.fork()
if pid == 0:
    os.execv(cli, [cli, "run", *args])
shown, asked = b"", 0
while True:
    try:
        new = os.read(master, 65536)
    except OSError:
        break
    if not new:
        break
    shown += new
    while shown.count(b"files (change)? ") > asked:
        os.write(master, answers[asked].encode() if asked < len(answers) else b"\x04")
        asked += 1
code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
print(json.dumps({"asked": asked, "code": code, "shown": shown.decode(errors="replace")}))
