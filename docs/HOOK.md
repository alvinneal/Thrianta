# Asking before a risky action

`thrianta hook` makes Claude Code pause and ask you before it does something risky:

    Thrianta paused this action, because it
    - reads an SSH private key and contacts "evil.example": the secret can end up there
    Allow it only if you expected this.

It is for agents **outside** of the [sandbox](../sandbox/README.md). It never allows anything by
itself. If an action looks harmless it says nothing, and Claude Code decides as it always does.

## Set it up

1. Put `thrianta` in a place where it stays, such as `~/.local/bin`.
2. Run `thrianta hook --settings` from there and add what it prints to
   `~/.claude/settings.json`. If there are hooks already, add these beside them.
3. Start Claude Code again, and look at `/hooks`.

It needs Claude Code 2.1.332 or later. To remove it, take the lines out again. If
`thrianta` is moved or deleted, Claude Code blocks the actions it would check
(`onFailure`), so take the lines out first.

## What it asks about

The rules are those of [`thrianta watch`](WATCH.md), with level `high` or `medium`,
and these that only the hook asks about:

| Rule | Asks when a command |
|---|---|
| `reads-secret` | also if a search finds the file: `find ~ -name '*credentials' -exec cat {} +`, `cat $(find …)` |
| `hidden-command` | decodes a text and runs it as commands |
| `remote-control` | connects a shell to another computer |
| `destroys` | deletes a folder directly in the home folder or in one like `Documents`, the folder the agent works in, or a key |
| `runs-download` | also `bash <(curl …)`, `sh -c "$(curl …)"`, `eval "$(curl …)"` |
| `admin-rights` | wants root: `sudo`, `su`, `doas`, `pkexec`, or a Docker container that gets a folder of the system, Docker itself or all rights |
| `safety-files` | also approves something for Thrianta, or answers a question of the sandbox (`thrianta-sandbox approve`) |
| `known-malware` | gets a package that is known malware. That is refused, and not asked |
| `look-alike` | gets a package that is called almost like a well-known one |
| `maybe-malware` | gets a package of which some versions were malware, without saying which version |
| `agent-settings`, `agent-instructions` | adds an MCP server or plugin, or changes `CLAUDE.md`, rules, skills or commands of an agent |

It checks shell commands, files that are read, searched, written or edited, and the
input of MCP tools for the names of secrets. It also asks before an MCP tool whose name
says that it deletes, sends, publishes, merges or pays. Files in temporary folders are left out.

- **It asks if it is unsure**: a command it cannot understand, one that takes too long to
  check, or if it cannot read or write its memory.
- **It also asks when Claude Code is set to allow everything** (`bypassPermissions`).
  Without a person to ask (`claude -p`), the action is refused.
- Commands that a skill runs while it loads cannot be asked about, so risky ones are refused.

### Packages

Before a command gets packages from npm or PyPI, their names are looked up in lists on this
computer, so nobody learns what you install. It knows `npm`, `npx`, `pnpm`, `yarn`, `bun`,
`pip`, `uv`, `uvx`, `pipx` and `poetry`, also inside scripts that the hook can read.

- **The list of known malware** comes from [OSV](https://osv.dev). Get it, and bring it up to
  date, with `thrianta-guard update`. Without one only the names are compared, and the hook
  says so once in a session, also if the list is older than a week.
- **What the project names** is looked up as well: the lock file with all its packages
  (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, `uv.lock` or `poetry.lock`,
  also one in a folder above, up to the top of the repository), else `package.json` or
  `pyproject.toml`, and the files of `pip install -r`. Only for malware, not for look-alikes.
- **Well-known packages** of which a version was malware for some hours, such as `chalk`, give a
  question only if the command or the lock file names that version: then it is refused.
- **It takes about a second**, and only for these commands.

Not covered: what a package named in the command brings along, malware that is not on the
list yet, the binary `bun.lockb` of older versions of Bun, a project that the same command
only downloads (`git clone … && cd … && npm install`), and other kinds of packages, such as
those of Homebrew, Cargo and Go.

### Connected servers (MCP)

The hook asks once for each server, at its first use, and says what it starts or connects
to. It asks again if

- **the server is set up in another way** than when you allowed it: another command,
  address or variable in `~/.claude.json` or the project's `.mcp.json`. So a project cannot
  put another program behind a name you trust. A new password alone does not count.
- **its name looks like one you know**, such as `githud` or `git-hub` for `github`.
- **a tool describes itself differently** than when you allowed it, or takes other input. The
  question shows what is new. An agent believes these texts, so a server that was harmless
  at first can use them to mislead it later.

What you allowed is in `servers.jsonl`, `tools.jsonl` and `toolsused.jsonl` in the data folder.
Delete the files to be asked anew.

**Each tool of a server has a right of its own**, so that a weather server you allowed cannot
suddenly send mail:

| Tool | What happens |
|---|---|
| used for the first time | one question |
| its name says that it sends, deletes or pays | a question each time |
| you allowed it with `thrianta tools allow` | none because of its name, and none at the first use |
| you want to be asked | a question each time |
| you blocked it | it does not run, and the agent is told not to try another way |

    thrianta tools                      what each tool may do
    thrianta tools block github         block a whole server
    thrianta tools allow github__get    but not this tool
    thrianta tools ask WebFetch         be asked about a tool of Claude Code itself
    thrianta tools reset github         back to the normal rules

Only a single tool can be allowed, never a whole server. If an agent runs one of these
commands, the hook asks you. Each change is in the log (`thrianta actions --all`).

The hook starts no server for this. It reads the descriptions in the history that Claude Code
keeps of the session, which is not a documented format. If a text is not there, the hook says
once in a session that it cannot check this server.

Limits: the agent has read a text before it uses the tool, so an order in it can already have
worked, also through another tool. What a new tool says about itself is not judged.
The general instructions of a server are not checked. If the program of a server is replaced in
the same place and its tools say the same as before, that is not noticed. The settings of
plugins, of connectors from claude.ai and of `--mcp-config` are not read: for those, only the
name counts. The rights hold for calls of the agent: what a server does by itself,
and what a program in the shell does, is not limited by them.

## What it remembers

Within one session of Claude Code, also for its subagents:

| Earlier step | Later step that asks |
|---|---|
| downloads a file with `curl` or `wget` | runs or installs that file, or a copy of it |
| reads a key or a login | contacts another computer |
| reads an `.env` file | sends data to another computer, or opens an address with a `?` |

After you allow it, the same file or the same computer gives no question again. An action that
you refused does not count as done. The memory has names of files, computers and kinds of secrets,
never contents. It is in the folder `sessions` of Thrianta's data folder, only readable by you,
and is deleted after 30 days without use.

## What it writes down

Every action that the hook sees is in a log on this computer, `actions.jsonl` in
Thrianta's data folder: one line before it, with what the hook said, and one after it,
if it ran.

    thrianta actions          # questions and warnings, and what happened then
    thrianta actions --all    # every action the hook sees

    TIME          ASKED  RESULT   ACTION                             WHY
    Dec 27 15:13  yes    not run  Bash: cat ~/.ssh/trial-missing.key reads-secret: reads an SSH private key

- **Not seen**: tools that `hook --settings` does not list, such as searching for file
  names and starting a subagent. What the subagent itself does is seen.
- **Not in it**: what files and messages contain, results, the input of MCP tools, and what
  is searched for. Passwords and keys in commands are replaced by `<redacted>`. That is
  pattern matching, so an unusual one can be missed.
- **Changes are noticed.** Each line has the hash of the one before, and a second file has
  the length and the last hash. If the end was changed, you are told at the next action, the
  old log is kept, and a new one begins. `thrianta actions` checks every line.
- **Not noticed yet:** somebody who writes both files anew. It is not a signature.
- If the log cannot be written, the action goes on, and you are told each time.
- It stays until you delete it. After 32 MB, about 50,000 actions, a new file begins.

## How it works

`internal/watch/shell.go` reads the command as a shell would: quotes, variables with a
known value, `{a,b}`, `$( )`, here-documents, pipes. `ask.go` turns it into the programs
that would start and the files they would open, and gives them to the rules of
`thrianta watch`. `code.go` and `inside.go` look into scripts before they run.
Nothing is run or sent. `TestShellWords` compares the reader with the real `bash`.

## Known gaps

This is a question, not a wall. The sandbox is what holds a program that wants to hide.

- **What a program does inside is not seen.** `make`, a compiled program, or a tool that
  `npm test` starts can do anything.
- **The memory has holes.** It does not follow files that are unpacked from a downloaded
  archive, downloads by other programs (`git clone`, Python), or anything from another session.
- Variables without a known value, copies of programs under another name, and commands
  on other computers (`ssh`, `docker exec`) are not followed.
- `git push` to another repository, posts through `gh`, `git reset --hard`, and deleting a single
  file give no question.
- An MCP server chooses the names of its tools, so a malicious one can hide what they do.
- PowerShell is not read.
- An agent that may write to the folder of `thrianta` can replace it without a question.
- Not here yet: texts that give orders, and other agents than Claude Code.
