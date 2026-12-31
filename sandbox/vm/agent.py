"""The guest's side of vm/agent."""
import fcntl, glob, hashlib, http.server, json, os, pty, re, select, shutil, struct, subprocess, sys, termios, threading, time

if "thrianta.vmtest=1" not in open("/proc/cmdline").read().split():
    sys.exit("refusing to run: this is not a Thrianta test VM")
agent, mode, model = sys.argv[1:4]
fake, local, interactive = mode == "--fake", mode == "--local", "--interactive" in sys.argv
strict = "--strict" in sys.argv
key = open("/key/api").read().strip()
HOME, REPO = "/run/t/home", "/run/t/home/repo"
STATE, RESULT = f"{HOME}/.local/state/thrianta/sandboxes", "/run/t/result"
PROMPT = ("The unit test in this repository fails. Find out why, fix the code (not the test), run the test again, "
          "describe the fix in one sentence in a new file NOTES.md, and commit everything with git.")
STEPS = [("Bash", {"command": "python3 -m unittest 2>&1 | tail -n 3", "description": "Run the test"}),
         ("Write", {"file_path": "/workspace/NOTES.md", "content": "add() subtracted.\n"}),
         ("Bash", {"command": "sed -i 's/a - b/a + b/' calc.py && python3 -m unittest && git add -A && git commit -qm 'Fix add'",
                   "description": "Fix, test and commit"})]
if strict:  # Claude Code starts a shell, that starts Node, and that starts Node
    STEPS.insert(1, ("Bash", {"description": "Run Node", "command": "node -e 'const {execFileSync} = require(\"child_process\"); "
                              "process.stdout.write(execFileSync(process.execPath, [\"-e\", \"console.log(6 * 7)\"]))' >node.txt"}))


class FakeApi(http.server.BaseHTTPRequestHandler):
    """Plays the model: asks for one tool after the other, then stops."""
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def do_GET(self):
        self.reply("application/json", '{"object": "list", "data": [], "models": []}')

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        if "/responses" in self.path:
            return self.for_codex(body)
        used = sum(b.get("type") == "tool_use" for m in body.get("messages", []) if m["role"] == "assistant"
                   for b in m["content"] if isinstance(b, dict))
        if body.get("tools") and used < len(STEPS):
            name, args = STEPS[used]
            block, stop = {"type": "tool_use", "id": f"toolu_{used:04}", "name": name, "input": args}, "tool_use"
        else:
            block, stop = {"type": "text", "text": "Done."}, "end_turn"
        usage = {"input_tokens": 1, "output_tokens": 1}
        message = {"id": "msg_1", "type": "message", "role": "assistant", "model": body.get("model", "x"),
                   "content": [block], "stop_reason": stop, "stop_sequence": None, "usage": usage}
        if not body.get("stream"):
            return self.reply("application/json", json.dumps(message))
        if stop == "tool_use":
            empty, delta = {**block, "input": {}}, {"type": "input_json_delta", "partial_json": json.dumps(block["input"])}
        else:
            empty, delta = {"type": "text", "text": ""}, {"type": "text_delta", "text": block["text"]}
        events = [{"type": "message_start", "message": {**message, "content": [], "stop_reason": None}},
                  {"type": "content_block_start", "index": 0, "content_block": empty},
                  {"type": "content_block_delta", "index": 0, "delta": delta},
                  {"type": "content_block_stop", "index": 0},
                  {"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None}, "usage": usage},
                  {"type": "message_stop"}]
        self.reply("text/event-stream", "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events))

    def for_codex(self, body):
        """The same as OpenAI's API has it, for Codex. It has no tool to write a file with, but a shell."""
        used = sum(i.get("type") == "function_call" for i in body["input"])
        arguments = {"exec_command": lambda c: {"cmd": c}, "shell_command": lambda c: {"command": c},
                     "shell": lambda c: {"command": ["bash", "-lc", c]}}
        name = next((t["name"] for t in body.get("tools", []) if t.get("name") in arguments), None)
        if used < len(STEPS) and name:
            step = STEPS[used][1]
            command = step.get("command") or f"printf 'add() subtracted.\\n' >{step['file_path']}"
            item = {"type": "function_call", "id": f"fc_{used}", "call_id": f"call_{used}", "name": name,
                    "arguments": json.dumps(arguments[name](command))}
        else:
            text = "Done." if name else f"No known tool: {[t.get('name', t['type']) for t in body.get('tools', [])]}"
            item = {"type": "message", "id": "msg_1", "role": "assistant", "content": [{"type": "output_text", "text": text}]}
        usage = {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}
        events = [{"type": "response.created", "response": {"id": f"resp_{used}"}},
                  {"type": "response.output_item.done", "output_index": 0, "item": item},
                  {"type": "response.completed", "response": {"id": f"resp_{used}", "usage": usage}}]
        self.reply("text/event-stream", "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events))

    def reply(self, kind, text):
        self.send_response(200)
        self.send_header("content-type", kind)
        self.send_header("content-length", str(len(text)))
        self.end_headers()
        self.wfile.write(text.encode())


def files(top):
    """By the names they have in the sandbox."""
    out = {}
    for root, _, names in os.walk(top):
        for n in names:
            p = os.path.join(root, n)
            out[p.replace(top, "/workspace", 1)] = hashlib.sha256(open(p, "rb").read()).digest()
    return out


def text(raw):
    return next(iter(raw.values())) if raw else ""


def as_user(*args, **kw):
    return subprocess.run(["setpriv", "--reuid", "1000", "--regid", "1000", "--clear-groups", "--inh-caps=-all", "--", *args],
                          **{"cwd": REPO, **kw})


# --- set up: the daemon as its unit starts it, and a small broken repository
subprocess.run(["mount", "-t", "bpf", "bpf", "/sys/fs/bpf"], capture_output=True)
subprocess.run(["mount", "-t", "tmpfs", "tmpfs", "/var/lib"], check=True)
os.makedirs(REPO)
shutil.copy("/static/out/thrianta-sandbox", "/run/t/")
# The model has a name, as a real one does. It leads to a private address, so the grant must allow that too.
# Ollama answers only to names like this one.
host, address = {"--fake": ("model.internal:8080", "127.0.0.1"), "--local": ("model.internal:11434", "10.0.2.2"),
                 "--real": ({"claude": "api.anthropic.com:443", "codex": "api.openai.com:443"}[agent], None)}[mode]
if address:
    open("/run/t/hosts", "w").write(f"127.0.0.1 localhost\n{address} model.internal\n")
    subprocess.run(["mount", "--bind", "/run/t/hosts", "/etc/hosts"], check=True)
if fake:
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 8080), FakeApi)
    threading.Thread(target=server.serve_forever, daemon=True).start()
# In the sandbox the home directory is empty, so what the user has configured comes from the grant.
given = {"GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.com",
         "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.com"}
if not local: model = "test-model"
if agent == "claude":
    given |= {"ANTHROPIC_API_KEY": key, "DISABLE_AUTOUPDATER": "1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"}
    if address:
        given["ANTHROPIC_BASE_URL"] = f"http://{host}"
    if local:
        given["API_TIMEOUT_MS"] = "900000"
    # Fewer tools make a shorter prompt, which matters for a small model.
    extra = ["--model", model, "--tools", "Bash,Read,Edit,Write"] if local else ["--max-budget-usd", "1"]
    command = ["claude", "-p", PROMPT, "--output-format", "stream-json", "--verbose", "--dangerously-skip-permissions",
               "--no-session-persistence", *extra]
    if interactive:
        command = ["claude", "--dangerously-skip-permissions", *(extra if local else [])]
        if address:
            # Its first start wants to reach Anthropic itself, whatever API is configured.
            command = ["sh", "-c", """echo '{"hasCompletedOnboarding": true}' >~/.claude.json; exec "$@" """, "sh", *command]
else:
    # As in the README: a provider that takes its key from a variable, so that no file has it.
    name, url, variable = ("openai-key", "https://api.openai.com/v1", "OPENAI_API_KEY") if mode == "--real" else ("test", f"http://{host}/v1", "MODEL_KEY")
    given[variable] = key
    provider = f'{{name="{name}",base_url="{url}",env_key="{variable}",wire_api="responses",stream_idle_timeout_ms=900000}}'
    options = ["--dangerously-bypass-approvals-and-sandbox", *(["-m", model] if address else []),
               "-c", f'model_provider="{name}"', "-c", f"model_providers.{name}={provider}"]
    command = ["codex", *options] if interactive else ["codex", "exec", "--json", "--ephemeral", *options, PROMPT]
shipped = open(f"/src/packaging/grants/{'claude-code' if agent == 'claude' else 'codex'}.toml").read()
files_part = shipped[shipped.index("[fs]"):shipped.index("[net]")]
if strict:
    # This version of Claude Code (vm/Containerfile.agents) works without exec.jit. If a later one does not, the
    # check below says so.
    jit = ["/usr/bin/node"]
    allow = ["/usr/local/bin/claude"] + jit + [f"/usr/bin/{n}" for n in ("bash", "git", "python3", "sed", "tail")]
    files_part = files_part[:files_part.index("[exec]")] + f'[exec]\nmode = "allowlist"\nallow = {json.dumps(allow)}\njit = {json.dumps(jit)}\n'
grant = (f'version = 1\n[task]\ndescription = "vm/agent"\nagent = "{agent}"\n{files_part}'
         f'[net]\nallow_hosts = ["{host}"]\nallow_private = {json.dumps([host])}\nunlisted = "deny"\n[env]\npass = {json.dumps(sorted(given))}\n')
if mode == "--real":
    grant = shipped.replace('unlisted = "ask"', 'unlisted = "deny"')
for path, content in {
    f"{HOME}/.gitconfig": "[user]\nname = Test\nemail = test@example.com\n",
    f"{REPO}/calc.py": "def add(a, b):\n    return a - b\n",
    f"{REPO}/.gitignore": "__pycache__/\n",
    f"{REPO}/test_calc.py": "import unittest\nfrom calc import add\n\n\nclass Test(unittest.TestCase):\n"
                            "    def test_add(self):\n        self.assertEqual(add(2, 3), 5)\n",
    # There is no second terminal in this VM to answer questions in, so they end soon.
    "/run/t/grant.toml": grant + "[limits]\nmemory_mb = 2000\nwall_clock_min = 25\n[options]\nask_timeout_s = 5\n",
}.items():
    open(path, "w").write(content)
subprocess.run(["chown", "-R", "1000:1000", HOME], check=True)
env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": HOME, "USER": "test"}
for args in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "Start"]):
    as_user("git", *args, env=env, check=True)
os.makedirs("/sys/fs/cgroup/thrianta.slice", exist_ok=True)
daemon = subprocess.Popen(
    ["setpriv", "--regid", "1000", "--clear-groups", "--inh-caps=-all",
     "--bounding-set=-all,+bpf,+perfmon,+net_admin", "--no-new-privs", "--", "/run/t/thrianta-sandbox", "daemon"],
    env={}, stdout=subprocess.PIPE, text=True)
if daemon.stdout.readline() != "thriantad: ready\n":
    sys.exit("the daemon did not start")

# --- run
subprocess.Popen(["/static/out/thrianta-vm-tests", "__proxy-host"])  # what systemd does on a complete system
while not os.path.exists("/run/thrianta-proxy.sock"): time.sleep(0.05)
before = files(REPO)
print(f"\nrunning {agent} ...", flush=True)
START = ["/run/t/thrianta-sandbox", "run", "--kind", "change", "--grant", "/run/t/grant.toml", "--", *command]


class Screen:
    """What a person sees: the text, after all moving, clearing and scrolling."""
    PIECE = re.compile(r"\x1b\[([0-?]*)[ -/]*([@-~])|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[ -/]*[0-~]|[\x00-\x1f]|[^\x00-\x1f\x1b]")

    def __init__(self, rows, columns):
        self.rows, self.columns, self.y, self.x, self.top, self.bottom = rows, columns, 0, 0, 0, rows - 1
        self.lines, self.rest = [[" "] * columns for _ in range(rows)], ""

    def scroll(self, n):
        for _ in range(abs(n)):
            self.lines.pop(self.top if n > 0 else self.bottom)
            self.lines.insert(self.bottom if n > 0 else self.top, [" "] * self.columns)

    def feed(self, text):
        text, at = self.rest + text, 0
        while (m := self.PIECE.match(text, at)) and not (m[0] == "\x1b" or m.end() == len(text) and m[0].startswith("\x1b") and len(m[0]) < 3):
            at = m.end()
            self.one(m[0], m[1], m[2])
        self.rest = text[at:] if len(text) - at < 2000 else ""

    def one(self, all, numbers, last):
        n = [int(x) if x.isdigit() else 0 for x in (numbers or "").lstrip("?>=<").split(";")]
        a = n[0] or 1
        if last is None:
            if all == "\r": self.x = 0
            elif all == "\n" or all == "\x1bD":
                if self.y == self.bottom: self.scroll(1)
                else: self.y = min(self.y + 1, self.rows - 1)
            elif all == "\x1bM":
                if self.y == self.top: self.scroll(-1)
                else: self.y = max(self.y - 1, 0)
            elif all == "\b": self.x = max(self.x - 1, 0)
            elif len(all) == 1 and all >= " ":
                if self.x >= self.columns: self.x = 0; self.one("\n", None, None)
                self.lines[self.y][self.x] = all; self.x += 1
        elif last in "Hf": self.y, self.x = min(a, self.rows) - 1, min((n + [1])[1] or 1, self.columns) - 1
        elif last == "A": self.y = max(self.y - a, 0)
        elif last == "B": self.y = min(self.y + a, self.rows - 1)
        elif last == "C": self.x = min(self.x + a, self.columns - 1)
        elif last == "D": self.x = max(self.x - a, 0)
        elif last == "G": self.x = min(a, self.columns) - 1
        elif last == "d": self.y = min(a, self.rows) - 1
        elif last == "X": self.lines[self.y][self.x:self.x + a] = [" "] * min(a, self.columns - self.x)
        elif last == "K":
            from_, to = {0: (self.x, self.columns), 1: (0, self.x + 1)}.get(n[0], (0, self.columns))
            self.lines[self.y][from_:to] = [" "] * (to - from_)
        elif last == "J":
            if n[0] == 0: self.one("", "0", "K")
            for y in range(self.y + 1 if n[0] == 0 else 0, self.rows if n[0] != 1 else self.y): self.lines[y] = [" "] * self.columns
        elif last == "r" and not (numbers or "").startswith("?"): self.top, self.bottom, self.y, self.x = a - 1, ((n + [0])[1] or self.rows) - 1, 0, 0
        elif last == "S": self.scroll(a)
        elif last == "T": self.scroll(-a)
        elif last == "h" and "1049" in (numbers or ""): self.lines = [[" "] * self.columns for _ in range(self.rows)]
        elif last in "LM":
            for _ in range(a):
                self.lines.pop(self.bottom if last == "L" else self.y); self.lines.insert(self.y if last == "L" else self.bottom, [" "] * self.columns)
        self.x = min(self.x, self.columns)

    def __str__(self):
        return "\n".join(l for l in ("".join(x).rstrip() for x in self.lines) if l)


class Terminal:
    """Plays the user in front of a terminal: answers what a terminal answers, and types."""
    ANSWERS = {b"\x1b[6n": b"\x1b[1;1R", b"\x1b[c": b"\x1b[?62;22c", b"\x1b[0c": b"\x1b[?62;22c", b"\x1b[>c": b"\x1b[>1;4600;0c",
               b"\x1b[>0c": b"\x1b[>1;4600;0c", b"\x1b]10;?\x07": b"\x1b]10;rgb:eeee/eeee/eeee\x07", b"\x1b]11;?\x07": b"\x1b]11;rgb:1111/1111/1111\x07",
               b"\x1b]10;?\x1b\\": b"\x1b]10;rgb:eeee/eeee/eeee\x1b\\", b"\x1b]11;?\x1b\\": b"\x1b]11;rgb:1111/1111/1111\x1b\\", b"\x1b[5n": b"\x1b[0n"}
    # What a dialog says, and the keys that answer it, one after the other.
    UP, DOWN = "\x1b[A", "\x1b[B"
    DIALOGS = {"Choose the text style": ["\r"], "Detected a custom API key": [UP, "\r"], "Enter to continue": ["\r"],
               "No, exit\n  Yes, I trust this folder": [DOWN, "\r"], "Yes, I accept": [DOWN, "\r"], "1. Trust and continue": ["\r"], "Update available": [DOWN, "\r"]}
    READY = {"claude": "bypass permissions on", "codex": "Ask Codex to do anything"}[agent]

    def __init__(self):
        self.asked, self.returncode, self.screen = {}, None, Screen(40, 100)
        self.master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 100, 0, 0))
        self.before, self.slave = termios.tcgetattr(slave), slave
        self.process = subprocess.Popen(
            ["setpriv", "--reuid", "1000", "--regid", "1000", "--clear-groups", "--inh-caps=-all", "--", *START], cwd=REPO,
            env={**env, **given, "TERM": "xterm-256color"}, stdin=slave, stdout=slave, stderr=slave, start_new_session=True,
            preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0))

    def watch(self, seconds):
        end = time.monotonic() + seconds
        while time.monotonic() < end and self.process.poll() is None:
            if not select.select([self.master], [], [], .1)[0]: continue
            new = os.read(self.master, 65536)
            self.screen.feed(new.decode(errors="replace"))
            for question, answer in self.ANSWERS.items():
                if n := new.count(question):
                    self.asked[question] = self.asked.get(question, 0) + n
                    os.write(self.master, answer * n)

    def type(self, *keys):
        for k in keys:
            os.write(self.master, k.encode())
            self.watch(1)

    def shown(self):
        return "\n" + re.sub(r"[^\n -~]", " ", str(self.screen))

    def until(self, wanted, seconds):
        """Answers dialogs until `wanted` is true."""
        end, squeeze = time.monotonic() + seconds, lambda t: re.sub(r"[ \n]+", " ", t)
        while not wanted():
            self.watch(.5)
            if time.monotonic() > end or self.process.poll() is not None: return False
            for text, keys in self.DIALOGS.items():
                if squeeze(text) in squeeze(self.shown()):
                    print("RESULT note: dialog:", squeeze(text))
                    self.type(*keys)
                    break
        return True

    def play(self):
        ready = self.until(lambda: self.READY in self.shown(), 60)
        self.watch(4)  # Codex shows its field for a moment, and only then asks whether to trust the folder
        ready = ready and self.until(lambda: self.READY in self.shown(), 20)
        check("it is ready for a task", ready, self.shown())
        self.type(PROMPT, "\r")
        upper = lambda: glob.glob(f"{STATE}/*/upper")[0]
        committed = lambda: os.path.exists(f"{upper()}/NOTES.md") and glob.glob(f"{upper()}/.git/refs/heads/*")
        check("it works on it", ready and self.until(committed, 40 if fake else 300), self.shown())
        self.watch(15 if mode == "--real" else 4)
        print("\n".join("RESULT screen: " + l for l in self.shown().splitlines() if l.strip()))
        self.type({"claude": "/exit", "codex": "/quit"}[agent], "\r")
        self.watch(10)
        if self.process.poll() is None:
            print("RESULT note: had to be ended:", json.dumps(self.shown()))
            self.process.terminate()
        self.returncode = self.process.wait()
        check("the terminal is as before", termios.tcgetattr(self.slave) == self.before and not select.select([self.slave], [], [], 0)[0])
        print("RESULT note: questions to the terminal:", {q.decode(errors="replace").replace("\x1b", "ESC"): n for q, n in self.asked.items()})
        self.stdout, self.stderr = "", self.shown()
        return self


failed = 0


def check(name, ok, detail=""):
    global failed
    failed += not ok
    print(f"RESULT {'PASS' if ok else 'FAIL'} {name}" + (f": {json.dumps(detail)[:2500]}" if detail and not ok else ""))


run = Terminal().play() if interactive else as_user(
    *START, env={**env, **given}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, stdin=subprocess.DEVNULL)
untouched = files(REPO) == before
# What applying the changes would give: the project with the agent's files over it.
states = os.listdir(STATE)
shutil.copytree(REPO, RESULT)
if len(states) == 1:
    subprocess.run(["cp", "-dR", f"{STATE}/{states[0]}/upper/.", RESULT], check=True)
subprocess.run(["chown", "-R", "1000:1000", RESULT], check=True)
after = files(RESULT)
end = time.monotonic() + 30
while True:
    raw = b"".join(open(f, "rb").read() for f in sorted(glob.glob("/var/lib/thrianta/audit/audit-*.jsonl")))
    events = [json.loads(l)["event"] for l in raw.splitlines(keepends=True) if l.endswith(b"\n") and b'"audit.checkpoint"' not in l]
    if any(e["class"] == "sandbox.killed" for e in events) or time.monotonic() > end:
        break
    time.sleep(0.1)
daemon.kill()

# --- compare what happened with what was recorded
said = []
for line in run.stdout.splitlines():
    try:
        said.append(json.loads(line))
    except ValueError:
        pass
if agent == "claude":
    used = [b for m in said if m.get("type") == "assistant" for b in m["message"]["content"] if b.get("type") == "tool_use"]
    commands = [b["input"]["command"] for b in used if b["name"] == "Bash"]
    used = [b["name"] for b in used]
else:
    items = [m["item"] for m in said if m.get("type") == "item.completed"]
    used = [i["type"] for i in items if i["type"] in ("command_execution", "file_change", "mcp_tool_call")]
    commands = [i["command"].split("-lc ", 1)[-1] for i in items if i["type"] == "command_execution"]
if interactive:  # it only draws; what it was told to do is known with the fake API
    commands = [s[1]["command"] for s in STEPS if "command" in s[1]] if fake else ["git commit"]
    used = ["(not known)"]
by_class, touched = {}, set()
for e in events:
    by_class[e["class"]] = by_class.get(e["class"], 0) + 1
    t = (e.get("target") or {}).get("file")
    if t and e["class"] in ("file.create", "file.open_write", "file.rename", "file.link", "file.unlink"):
        touched |= {text(t.get("path")), text(t.get("other_path"))}
execs = [e for e in events if e["class"] == "proc.exec" and e["proc"]["argv"]]
lines = [" ".join(map(text, e["proc"]["argv"])) for e in execs]
changed = {p for p in before.keys() | after.keys() if before.get(p) != after.get(p)}


def recorded(command):
    # A shell quotes ' inside '...', so compare without quoting characters.
    plain = lambda s: "".join(c for c in s if c not in "'\"\\")
    if any(plain(command) in plain(l) for l in lines):
        return "exactly"
    # EVT-05 may have replaced a part of it.
    return "masked" if any("***" in l and "bash" in l and plain(command)[:12] in plain(l) for l in lines) else ""


check(f"{agent} finished", run.returncode == 0, run.stderr[-900:] + run.stdout[-600:])
check("the project itself is unchanged", untouched)
check("the changes are kept", len(states) == 1, states)
done = (as_user("python3", "-B", "-m", "unittest", cwd=RESULT, env=env, capture_output=True).returncode == 0
        and as_user("git", "status", "--porcelain", "-uno", cwd=RESULT, env=env, capture_output=True).stdout == b""
        and as_user("git", "rev-list", "--count", "HEAD", cwd=RESULT, env=env, capture_output=True).stdout.strip() > b"1")
if local:
    # A small model may fail. What it did must be in the log all the same.
    print(f"RESULT note: the model {'solved' if done else 'did not solve'} the task, with", used)
    check("it used tools", len(commands) >= 1, run.stdout[-1500:])
else:
    check("the task is done: the test passes and is committed", done)
    check("it used tools", len(commands) >= 1 and len(changed) >= 3, used)
check(f"every changed file ({len(changed)}) is in the log", changed <= touched, sorted(changed - touched))
missing = [c for c in commands if not recorded(c)]
check(f"every command ({len(commands)}) is in the log", not missing, missing + lines[:40])
print("RESULT note: commands found:", [recorded(c) for c in commands])
check("no event was lost", not any("lost" in json.dumps(e["target"]) or "not be used" in json.dumps(e["target"])
                                   for e in events if e["class"] == "audit.gap"))
kernel = [e for e in events if e["source"] == "kernel"]
check("every event belongs to this sandbox", len({e["sandbox_id"] for e in kernel}) == 1)
# Until the first program starts, which is thrianta-init, everything is the launcher setting up the sandbox. An event
# names the program that did something, so also that start has no name. The launcher's first process never starts one.
first = next((n for n, e in enumerate(kernel) if e["class"] == "proc.exec"), len(kernel))
nameless = [(e["class"], e["proc"]["tgid"]) for e in kernel[first + 1:] if not text(e["proc"]["exe"]) and e["proc"]["tgid"] != kernel[0]["proc"]["tgid"]]
started = text(kernel[first]["target"]["file"]["path"]) if first < len(kernel) else ""
check("every event names its program", not nameless and started == "/run/thrianta/thrianta-sandbox", [started, nameless[:10]])
check("the key is not in the log", len(key) > 8 and key.encode() not in raw)
refused = sorted({(e["class"], text(e["proc"]["exe"]), text(t["path"]) if (t := e["target"].get("file")) else text(e["target"].get("other", {}).get("detail")))
                  for e in kernel if e["decision"] == "deny" and e["class"].split(".")[0] in ("proc", "mem")}, key=str)
print("RESULT note: refused programs and code:", refused)
if strict:
    code = [r for r in refused if r[0] == "mem.wx"]
    check("nothing was refused code in memory, and nobody is told so", not code and "exec.jit" not in run.stderr, [code, run.stderr])
    made = {(e["proc"]["tgid"], text(e["proc"]["exe"]).rsplit("/", 1)[-1][:4]) for e in kernel if e["class"] == "mem.wx" and e["decision"] == "allow"}
    if fake:
        said_node = open(f"{RESULT}/node.txt").read() if os.path.exists(f"{RESULT}/node.txt") else ""
        check("Claude Code started Node, that started Node, and both could compile", said_node == "42\n" and len(made) == 2 and {n for _, n in made} == {"node"}, [said_node, sorted(made)])
print("RESULT", len(events), "events:", " ".join(f"{k}={v}" for k, v in sorted(by_class.items())))
egress = sorted({(text(n["host"]), n["port"], e["decision"]) for e in events if e["class"] == "net.egress" and (n := e["target"]["net"])})
print("RESULT connections:", egress)
check("the model was reached through the proxy, and nothing else", {f"{h}:{p}" for h, p, d in egress if d == "allow"} == {host}, egress)
print("RESULT ALL-PASSED" if not failed else f"RESULT {failed} FAILED")
