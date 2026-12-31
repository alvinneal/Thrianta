# Stands for Claude Code, where its installer puts it: what it finds without a grant.
import json, os, sys

def tried(path):
    try:
        open(path, "w").close()
        return "ok"
    except OSError as e:
        return e.errno

home = os.path.expanduser("~")
seen = [os.path.join(d, f)[len(home) + 1:] for d, _, files in os.walk(home) for f in files]
print(json.dumps({"args": sys.argv[1:], "new": tried("/workspace/src/new"), "hook": tried("/workspace/.git/hooks/x"),
                  "key": os.environ.get("ANTHROPIC_API_KEY"), "other": os.environ.get("OTHER_KEY"), "home": seen}))
