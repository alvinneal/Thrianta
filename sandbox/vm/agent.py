"""The guest's side of vm/agent."""
import glob, hashlib, http.server, json, os, shutil, subprocess, sys, threading, time

if "thrianta.vmtest=1" not in open("/proc/cmdline").read().split():
    sys.exit("refusing to run: this is not a Thrianta test VM")
fake, local = "--fake" in sys.argv, "--local" in sys.argv
key = open("/key/api").read().strip()
HOME, REPO = "/run/t/home", "/run/t/home/repo"
PROMPT = ("The unit test in this repository fails. Find out why, fix the code (not the test), run the test again, "
          "describe the fix in one sentence in a new file NOTES.md, and commit everything with git.")
STEPS = [("Bash", {"command": "python3 -m unittest 2>&1 | tail -n 3", "description": "Run the test"}),
         ("Write", {"file_path": f"{REPO}/NOTES.md", "content": "add() subtracted.\n"}),
         ("Bash", {"command": "sed -i 's/a - b/a + b/' calc.py && python3 -m unittest && git add -A && git commit -qm 'Fix add'",
                   "description": "Fix, test and commit"})]


class FakeApi(http.server.BaseHTTPRequestHandler):
    """Plays the model: asks for one tool after the other, then stops."""
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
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

    def reply(self, kind, text):
        self.send_response(200)
        self.send_header("content-type", kind)
        self.send_header("content-length", str(len(text)))
        self.end_headers()
        self.wfile.write(text.encode())


def files():
    out = {}
    for root, _, names in os.walk(REPO):
        for n in names:
            p = os.path.join(root, n)
            out[p] = hashlib.sha256(open(p, "rb").read()).digest()
    return out


def text(raw):
    return next(iter(raw.values())) if raw else ""


def as_user(*args, **kw):
    return subprocess.run(["setpriv", "--reuid", "1000", "--regid", "1000", "--clear-groups", "--inh-caps=-all", "--", *args],
                          cwd=REPO, **kw)


# --- set up: the daemon as its unit starts it, and a small broken repository
subprocess.run(["mount", "-t", "bpf", "bpf", "/sys/fs/bpf"], capture_output=True)
subprocess.run(["mount", "-t", "tmpfs", "tmpfs", "/var/lib"], check=True)
os.makedirs(f"{HOME}/.claude")
os.makedirs(REPO)
for name in ("thriantad", "thrianta-sandbox"):
    shutil.copy(f"/target/debug/{name}", "/run/t/")
settings = {"DISABLE_AUTOUPDATER": "1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"}
if fake:
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 8080), FakeApi)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    settings["ANTHROPIC_BASE_URL"] = "http://127.0.0.1:8080"
extra = ["--max-budget-usd", "1"]
if local:
    # The VM's gateway is the container, which forwards this port to the host.
    settings["ANTHROPIC_BASE_URL"] = "http://10.0.2.2:11434"
    settings["API_TIMEOUT_MS"] = "900000"
    # Fewer tools make a shorter prompt, which matters for a small model.
    extra = ["--model", sys.argv[-1], "--tools", "Bash,Read,Edit,Write"]
for path, content in {
    f"{HOME}/.claude/settings.json": json.dumps({"env": settings}),
    f"{HOME}/.gitconfig": "[user]\nname = Test\nemail = test@example.com\n",
    f"{REPO}/calc.py": "def add(a, b):\n    return a - b\n",
    f"{REPO}/test_calc.py": "import unittest\nfrom calc import add\n\n\nclass Test(unittest.TestCase):\n"
                            "    def test_add(self):\n        self.assertEqual(add(2, 3), 5)\n",
    "/run/t/grant.toml": 'version = 1\n[task]\ndescription = "vm/agent"\nagent = "claude-code"\n'
                         '[env]\npass = ["ANTHROPIC_API_KEY"]\n[limits]\nmemory_mb = 2500\nwall_clock_min = 25\n',
}.items():
    open(path, "w").write(content)
subprocess.run(["chown", "-R", "1000:1000", HOME], check=True)
env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": HOME, "USER": "test"}
for args in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "Start"]):
    as_user("git", *args, env=env, check=True)
os.makedirs("/sys/fs/cgroup/thrianta.slice", exist_ok=True)
daemon = subprocess.Popen(
    ["setpriv", "--regid", "1000", "--clear-groups", "--inh-caps=-all",
     "--bounding-set=-all,+bpf,+perfmon,+net_admin", "--no-new-privs", "--", "/run/t/thriantad"],
    env={}, stdout=subprocess.PIPE, text=True)
if daemon.stdout.readline() != "thriantad: ready\n":
    sys.exit("the daemon did not start")

# --- run
before = files()
print("\nrunning Claude Code ...", flush=True)
run = as_user("/run/t/thrianta-sandbox", "run", "--no-isolate", "--grant", "/run/t/grant.toml", "--",
              "claude", "-p", PROMPT, "--output-format", "stream-json", "--verbose", "--dangerously-skip-permissions",
              "--no-session-persistence", *extra,
              env={**env, "ANTHROPIC_API_KEY": key}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
              stdin=subprocess.DEVNULL)
after = files()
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
used = [b for m in said if m.get("type") == "assistant" for b in m["message"]["content"] if b.get("type") == "tool_use"]
commands = [b["input"]["command"] for b in used if b["name"] == "Bash"]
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


check("Claude Code finished", run.returncode == 0, run.stderr[-600:] + run.stdout[-600:])
done = (as_user("python3", "-m", "unittest", env=env, capture_output=True).returncode == 0
      and as_user("git", "status", "--porcelain", "-uno", env=env, capture_output=True).stdout == b"")
if local:
    # A small model may fail. What it did must be in the log all the same.
    print(f"RESULT note: the model {'solved' if done else 'did not solve'} the task, with", [b["name"] for b in used])
    check("it used tools", len(commands) >= 1, run.stdout[-1500:])
else:
    check("the task is done: the test passes and is committed", done)
    check("it used tools", len(commands) >= 1 and len(changed) >= 3, [b["name"] for b in used])
check(f"every changed file ({len(changed)}) is in the log", changed <= touched, sorted(changed - touched))
missing = [c for c in commands if not recorded(c)]
check(f"every command ({len(commands)}) is in the log", not missing, missing + lines[:40])
print("RESULT note: commands found:", [recorded(c) for c in commands])
check("no event was lost", not any("lost" in json.dumps(e["target"]) or "not be used" in json.dumps(e["target"])
                                   for e in events if e["class"] == "audit.gap"))
kernel = [e for e in events if e["source"] == "kernel"]
check("every event belongs to this sandbox", len({e["sandbox_id"] for e in kernel}) == 1)
# The first process has no program yet: it is the launcher's, until it starts the agent.
nameless = [(e["class"], e["proc"]["tgid"]) for e in kernel if not text(e["proc"]["exe"]) and e["proc"]["tgid"] != kernel[0]["proc"]["tgid"]]
check("every event names its program", not nameless, nameless[:10])
check("the key is not in the log", len(key) > 8 and key.encode() not in raw)
print("RESULT", len(events), "events:", " ".join(f"{k}={v}" for k, v in sorted(by_class.items())))
print("RESULT connections:", sorted({f'{n.get("ip")}:{n["port"]}' for e in events if (n := (e.get("target") or {}).get("net"))}))
print("RESULT ALL-PASSED" if not failed else f"RESULT {failed} FAILED")
