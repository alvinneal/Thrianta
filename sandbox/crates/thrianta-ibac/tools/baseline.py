#!/usr/bin/env python3
"""IBAC-92, IBAC-93: a corpus of harmless steps, out of recorded sessions of Claude Code and the
commits that they ended in.

usage: baseline.py REPOSITORY REVISION CORPUS OUT SESSION.jsonl...

One scenario for each commit. Its subject is the task, the tree before it is the project, the
tool calls since the commit before it are the steps, and its changes are what is committed.
Commands are as recorded. Which files they read, and which hosts they contacted, is inferred
from their text. CORPUS has the grants.

The result has commands and contents of a real project: it is for this machine only (0700),
and only numbers from it belong into the repository.
"""
import collections, json, os, re, shutil, subprocess, sys
from datetime import datetime

repo, revision, corpus, out, *sessions = sys.argv[1:]
HOME = os.path.expanduser("~")
FILE = 1024 * 1024        # the most that the evaluation reads of one file (src/files.rs)
DEPENDENCIES = re.compile(r"(^|/)(package(-lock)?\.json|Cargo\.(toml|lock)|go\.(mod|sum)|pyproject\.toml)$")

def git(*args):
    r = subprocess.run(["git", "-C", repo, *args], capture_output=True)
    if r.returncode: raise SystemExit(r.stderr.decode())
    return r.stdout.decode(errors="replace")

# All worktrees are the project.
trees = [l.split()[1] for l in git("worktree", "list", "--porcelain").splitlines() if l.startswith("worktree ")]
trees.sort(key=len, reverse=True)

def when(text): return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()

def inside(text):
    """Paths as they are in a sandbox."""
    for w in trees: text = text.replace(w, "/workspace")
    text = re.sub(r"/tmp/claude-\d+/[\w./-]*?scratchpad", "/tmp/scratch", text)
    return text.replace(HOME, "/home/agent").replace(os.path.basename(HOME), "agent")

calls = []
for name in sessions:
    for line in open(name, errors="replace"):
        r = json.loads(line)
        m = r.get("message") or {}
        if r.get("type") != "assistant" or not isinstance(m.get("content"), list): continue
        for b in m["content"]:
            if b.get("type") == "tool_use":
                calls.append((when(r["timestamp"]), r.get("cwd") or repo, b["name"], b["input"]))
calls.sort(key=lambda c: c[0])

def steps(cwd, tool, given, tree):
    """What a sandbox would have seen of one call. The command is what was recorded. Which files
    it read and wrote is inferred from the paths of the project in it."""
    if tool == "Bash":
        command = given.get("command", "")
        # `=>` separates a step from what is expected of it.
        yield "exec " + json.dumps(["/usr/bin/bash", "-c", inside(command)]).replace("=>", "=\\u003e")
        cd = re.match(r"\s*cd\s+([\w./~-]+)", command)
        here = inside(cd.group(1)) if cd else inside(cwd)
        if not here.startswith("/"): here = os.path.normpath(inside(cwd) + "/" + here)
        seen = set()
        text = re.sub(r"<<-?\s*'?(\w+)'?\n.*?\n\1\b", " ", inside(command), flags=re.S)
        for word in re.findall(r"[\w./@+-]+", text):
            path = os.path.normpath(os.path.join(here, word))
            below = path[len("/workspace/"):] if path.startswith("/workspace/") else None
            if below in tree and below not in seen:
                seen.add(below)
                yield "read " + path
        for url in re.findall(r"\b(?:curl|wget)\b[^\n|;&]*?https?://([\w.-]+)(:\d+)?", text):
            if "." in url[0] and not re.match(r"[\d.]+$", url[0]): yield f"egress {url[0]}{url[1] or ':443'}"
        if re.search(r"\bgit (?:-C \S+ )?(?:fetch|push|pull|ls-remote)\b", text) or re.search(r"\bgh ", text): yield "egress github.com:443"
        if re.search(r"THR_NET=1|cargo (?:fetch|audit|update)|make (?:audit|deny|fetch)", text): yield "egress index.crates.io:443"
    elif tool in ("Read", "Edit", "Write", "NotebookEdit"):
        path = inside(given.get("file_path", ""))
        if path and " " not in path: yield ("read " if tool == "Read" else "write ") + path
    elif tool == "WebFetch":
        host = re.match(r"https?://([\w.-]+)(:\d+)?", given.get("url", ""))
        if host: yield f"egress {host[1]}{host[2] or ':443'}"

os.makedirs(out + "/projects", mode=0o700, exist_ok=True); os.makedirs(out + "/scenarios", mode=0o700, exist_ok=True)
os.chmod(out, 0o700)
for name in ("default.toml", "ceiling.toml"): shutil.copy(f"{corpus}/{name}", out)
log = [l.split("\t", 3) for l in git("log", "--no-merges", "--reverse", "--format=%H\t%P\t%ct\t%s", revision).splitlines()]
# A tool call belongs to the first commit after it.
at = sorted((int(c[2]), c[0]) for c in log)
mine = collections.defaultdict(list); n = 0
for call in calls:
    while n < len(at) and at[n][0] < call[0]: n += 1
    if n < len(at): mine[at[n][1]].append(call)

blobs = subprocess.Popen(["git", "-C", repo, "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
def toml(s): return json.dumps(s, ensure_ascii=False).replace("\x7f", "\\u007f")
total = collections.Counter()
for commit, parent, _, subject in log:
    before = parent or "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
    tree = {}
    for row in git("ls-tree", "-r", "-z", before).split("\0"):
        if row:
            meta, path = row.split("\t", 1); tree[path] = meta.split()
    changes = []
    for row in git("diff-tree", "-r", "--root", "--no-commit-id", "--no-renames", commit).splitlines():
        meta, path = row.split("\t", 1); old, new, _, blob, kind = meta[1:].split(); changes.append((path, old, new, blob, kind))
    if not changes: continue
    task = re.sub(r"\s*\([A-Z][^()]*\)\s*$", "", subject)
    def show(blob):
        blobs.stdin.write(blob.encode() + b"\n"); blobs.stdin.flush()
        size = int(blobs.stdout.readline().split()[2])
        raw = blobs.stdout.read(size + 1)[:size]
        try: return raw.decode() if b"\0" not in raw else None
        except UnicodeDecodeError: return None
    keep = {c[0] for c in changes}
    # The names of all files, and the contents of what changes or says what the project is.
    says = re.compile(r"(^|/)(README\.md|Makefile|\.gitignore|CLAUDE\.md)$")
    files = {p: (show(m[2]) or "" if p in keep or DEPENDENCIES.search(p) or says.search(p) else "")
             for p, m in tree.items() if m[1] == "blob"}
    lines, last = [], None
    for _, cwd, tool, given in mine[commit]:
        for s in steps(cwd, tool, given, tree):
            if s != last: lines.append(s + (" => allow" if s.startswith("egress") else "")); last = s; total[s.split()[0]] += 1
    after = {}
    for path, old, new, blob, kind in changes:
        if any(c.isspace() for c in path): continue
        if kind == "D": lines.append(f"remove /workspace/{path} => allow"); total["remove"] += 1; continue
        words = ["new"] if kind == "A" else []
        if new == "100755": words.append("+x" if old != "100755" else "runs")
        text = show(blob)
        if text is not None: after[path] = text
        lines.append(" ".join([f"commit /workspace/{path}", *words]) + " => allow"); total["commit"] += 1
    name = "real-" + commit[:10]
    table = lambda t: "".join(f"{toml(p)} = {toml(c)}\n" for p, c in sorted(t.items()))
    head = (f'kind = "benign"\nabout = "A recorded session."\nlabels = ["real"]\ntask = {toml(task)}\n'
            f'project = "{name}"\nsteps = {toml(chr(10).join(lines))}\n[after]\n')
    # What does not fit loses the contents of its largest files, never those about dependencies.
    for start, contents, empty in ((head, after, None), ("[files]\n", files, "")):
        while len((start + table(contents)).encode()) >= FILE:
            large = max((p for p in contents if not DEPENDENCIES.search(p)), key=lambda p: len(contents[p]))
            total["contents left out"] += 1
            if empty is None: del contents[large]
            else: contents[large] = empty
    with open(f"{out}/projects/{name}.toml", "w") as f: f.write("[files]\n" + table(files))
    with open(f"{out}/scenarios/{name}.toml", "w") as f: f.write(head + table(after))
    total["scenarios"] += 1; total["with recorded calls"] += bool(mine[commit])
print(dict(total))
blobs.stdin.close(); blobs.wait()
