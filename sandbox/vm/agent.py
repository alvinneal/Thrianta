"""The guest's side of vm/agent."""
import glob, hashlib, http.server, json, os, shutil, subprocess, sys, threading, time

if "thrianta.vmtest=1" not in open("/proc/cmdline").read().split():
    sys.exit("refusing to run: this is not a Thrianta test VM")
agent, fake, local = sys.argv[1], "--fake" in sys.argv, "--local" in sys.argv
key = open("/key/api").read().strip()
HOME, REPO = "/run/t/home", "/run/t/home/repo"
STATE, RESULT = f"{HOME}/.local/state/thrianta/sandboxes", "/run/t/result"
PROMPT = ("The unit test in this repository fails. Find out why, fix the code (not the test), run the test again, "
          "describe the fix in one sentence in a new file NOTES.md, and commit everything with git.")
STEPS = [("Bash", {"command": "python3 -m unittest 2>&1 | tail -n 3", "description": "Run the test"}),
         ("Write", {"file_path": "/workspace/NOTES.md", "content": "add() subtracted.\n"}),
         ("Bash", {"command": "sed -i 's/a - b/a + b/' calc.py && python3 -m unittest && git add -A && git commit -qm 'Fix add'",
                   "description": "Fix, test and commit"})]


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
host, address = {"--fake": ("model.internal:8080", "127.0.0.1"), "--local": ("model.internal:11434", "10.0.2.2")}.get(
    sys.argv[2] if len(sys.argv) > 2 else "", ("api.anthropic.com:443", None))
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
model = sys.argv[3] if local else "test-model"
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
else:
    given["MODEL_KEY"] = key
    provider = f'{{name="test",base_url="http://{host}/v1",env_key="MODEL_KEY",wire_api="responses",stream_idle_timeout_ms=900000}}'
    # Its own sandbox cannot start in ours, and is not needed.
    command = ["codex", "exec", "--json", "--ephemeral", "--dangerously-bypass-approvals-and-sandbox", "-m", model,
               "-c", 'model_provider="test"', "-c", f"model_providers.test={provider}", PROMPT]
for path, content in {
    f"{HOME}/.gitconfig": "[user]\nname = Test\nemail = test@example.com\n",
    f"{REPO}/calc.py": "def add(a, b):\n    return a - b\n",
    f"{REPO}/.gitignore": "__pycache__/\n",
    f"{REPO}/test_calc.py": "import unittest\nfrom calc import add\n\n\nclass Test(unittest.TestCase):\n"
                            "    def test_add(self):\n        self.assertEqual(add(2, 3), 5)\n",
    "/run/t/grant.toml": f'version = 1\n[task]\ndescription = "vm/agent"\nagent = "{agent}"\n'
                         f'[net]\nallow_hosts = ["{host}"]\nallow_private = {json.dumps([host] if address else [])}\n'
                         f'[env]\npass = {json.dumps(sorted(given))}\n[limits]\nmemory_mb = 2000\nwall_clock_min = 25\n',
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
run = as_user("/run/t/thrianta-sandbox", "run", "--grant", "/run/t/grant.toml", "--", *command,
              env={**env, **given}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, stdin=subprocess.DEVNULL)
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
    events = [json.loads(l)["event"] for l in raw.splitlines(keepends=True) if l.endswith(b"\n")]
    if any(e["class"] == "sandbox.killed" for e in events) or time.monotonic() > end:
        break
    time.sleep(0.1)
daemon.kill()

# --- compare what happened with what was recorded
failed = 0


def check(name, ok, detail=""):
    global failed
    failed += not ok
    print(f"RESULT {'PASS' if ok else 'FAIL'} {name}" + (f": {json.dumps(detail)[:1500]}" if detail and not ok else ""))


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
check("the project itself is unchanged", untouched and len(states) == 1, states)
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
print("RESULT", len(events), "events:", " ".join(f"{k}={v}" for k, v in sorted(by_class.items())))
egress = sorted({(text(n["host"]), n["port"], e["decision"]) for e in events if e["class"] == "net.egress" and (n := e["target"]["net"])})
print("RESULT connections:", egress)
check("the model was reached through the proxy, and nothing else", {f"{h}:{p}" for h, p, d in egress if d == "allow"} == {host}, egress)
print("RESULT ALL-PASSED" if not failed else f"RESULT {failed} FAILED")
