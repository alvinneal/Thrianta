# Asking before a risky action

`thrianta hook` makes Claude Code pause and ask you before it does something risky:

    Thrianta paused this action, because it
    - reads an SSH private key and contacts "evil.example": the secret can end up there
    Allow it only if you expected this.

It never allows anything by itself. If an action looks harmless it says nothing, and
Claude Code decides as it always does.

## Set it up

All of Thrianta, step by step: [INSTALL.md](INSTALL.md). Only the hook:

1. Put `thrianta` in a place where it stays, such as `~/.local/bin`.
2. Run `thrianta hook --settings` from there and add what it prints to
   `~/.claude/settings.json`. If there are hooks already, add these beside them.
   The line `crossSessionInbound` is explained [below](#messages-between-agents).
3. Start Claude Code again, and look at `/hooks`.

It needs Claude Code 2.1.332 or later. To remove it, take the lines out again. If
`thrianta` is moved or deleted, Claude Code blocks the actions it would check
(`onFailure`), so take the lines out first.

### Questions in the desktop app

With `thrianta hook --app --settings`, the desktop app asks you instead of the terminal, in
the island or its window. The app is in `web/src-tauri`, and this is new and only for Claude Code.

On a Mac, `npm run package` in `web` makes a disk image with the app, `thrianta`,
`thrianta-textcheck` and [`thrianta-guard`](SUPPLY_CHAIN.md) in it. Drag the app to Applications, and make `thrianta` a link to the one
inside, so that a new version of the app replaces all of them:

    mkdir -p ~/.local/bin
    ln -sf /Applications/Thrianta.app/Contents/MacOS/thrianta ~/.local/bin/thrianta

Then set the hook up as above. The model of the text check is not in it: see
[TEXTCHECK.md](TEXTCHECK.md). In **System**, the app can start when you log in. Before you delete
the app, take the hook out of the settings, or Claude Code blocks what the hook would check.

- **Allow** only takes the question of Thrianta away. Claude Code then decides as if Thrianta
  had said nothing, so it may ask you itself. So a program that pretends to be the app cannot
  give an agent more than your settings for Claude Code do. It could take questions away.
- **Allow for this task** is about the same command, address or file, for the same reasons,
  until the session or the app ends. Anything else gives a new question.
- **Deny** refuses the action. So does no answer in two minutes.
- When you open the app, the island closes and the question is in the window. It comes back
  with a new question, or if you close or minimize the window without an answer.
- **Home** lists the questions of the last 24 hours that nobody answered. They stay denied, so tell
  the agent to try again if you want one of them.
- If the app does not run, or you quit it while it asks, the question is in the terminal.
- `thrianta actions` says what you answered.

The app listens in the data folder of Thrianta, which only your user can open. Not on Windows yet.

### In the sandbox

In `thrianta-sandbox`, the hook also reports each action it sees to the signed log of the
sandbox, which the agent cannot change: that it starts, and how it ended. Passwords and keys
are taken out first. The records say `agent_reported`, because the agent could report something
wrong there. If a report fails, you are told, and the action goes on.

Your settings and `thrianta` are not visible in there by themselves. Show it the program, in
the `[fs]` part of the grant:

```toml
extra_ro_binds = ["~/.local/bin/thrianta", "~/.local/bin/thrianta-textcheck"]
```

and start Claude Code with the settings as text, so that the agent cannot change them:

```bash
thrianta-sandbox run --grant ~/.config/thrianta/claude-code.toml -- \
  sh -c 'exec claude --settings "$(~/.local/bin/thrianta hook --settings)"'
```

What the hook remembers, such as servers you know, is not there: it begins anew in each sandbox.
The hook was tried in a sandbox with actions as Claude Code sends them, and with a stand-in for
the kernel part. **Not tried yet**: Claude Code itself in there.

### GitHub Copilot CLI

Tried with version 1.0.129 on macOS and in a Debian container (ARM64), with a stand-in for the model. To set it up:

```bash
mkdir -p ~/.copilot/hooks && thrianta hook --agent copilot --settings > ~/.copilot/hooks/thrianta.json
```

Then ask Copilot to run `cat ~/.ssh/trial-missing.key`: a box "Hook permission request"
must appear, also with `--allow-all-tools`.

It asks about the same things, and `thrianta actions` shows both agents. What is different:

- **"Yes" is preselected in the box**, so pressing Enter allows the action.
- If a hook takes longer than its time limit, Copilot goes on without it. So Thrianta asks by
  itself after 8.5 of the 10 seconds. If it cannot even do that, the action goes on. After any
  other failure Copilot refuses the action. (From its documentation.)
- A typed message with a key in it is only noted, not held back: Copilot ignores the answer.
- With `copilot -p` there is nobody to ask, so a question is a refusal. Its documentation
  says the same of autopilot mode and the cloud.
- The first use of a tool of Copilot that Thrianta does not know gives a question once, and
  calls it a connected server.
- If a failed action returned a suspicious text, only the agent is warned, not you.
- Problems with the log of the hook are only shown with a question or after an action.

### Codex CLI

For macOS and Linux. Tried with version 0.180.0 in a Debian container (ARM64), with a
stand-in for the model and for the app. You need the desktop app of Thrianta: Codex cannot
show our questions itself, so they come up there. To set it up, if you have no hooks for
Codex yet (`>` replaces the file):

```bash
mkdir -p ~/.codex && thrianta hook --agent codex --settings > ~/.codex/hooks.json
```

Then start `codex`, type `/hooks`, and trust the hooks of Thrianta. **Until you do that, Codex
leaves them out**, and `codex exec` does not even say so. Codex asks for it again when
`hooks.json` changes. To see that it works, ask Codex to run `cat ~/.ssh/trial-missing.key`:
Thrianta must ask, or refuse it if the app is closed.

It asks about the same things as with Claude Code. What is different:

- **If the app is closed, a risky action is refused**, and Codex is told to tell you.
  Harmless actions go on.
- Codex does not show the hook **what it types into a program that runs already**. So Thrianta
  asks when Codex starts a shell, Python or another interpreter without a command. Other
  programs that take commands, such as `ssh`, a database client or a debugger, are a gap.
- The web search of Codex runs at OpenAI, so the hook does not see it. What it
  returns is not checked.
- Codex goes on with an action if a hook breaks or takes too long. So the command of the hook
  refuses if Thrianta fails or is gone. If the hook is stopped from outside, the action goes on.
- What a connected tool says about itself is not compared, and notes that Codex keeps in
  `~/.codex/memories` do not expire. A change of them by a command or a patch gives a question.

### Gemini CLI

For macOS and Linux. Tried with version 0.74.1 in a Debian container (ARM64), with `gemini -p`
and a stand-in for the model and for the app, not with a real account or on a Mac. You need the
desktop app of Thrianta, as with Codex. This prints the settings:

```bash
thrianta hook --agent gemini --settings
```

Google [replaced Gemini CLI](https://developers.googleblog.com/an-important-update-transitioning-gemini-cli-to-antigravity-cli/)
with Antigravity CLI for personal accounts in June 2026. It stays for paid API keys and for companies
with a licence. For Antigravity CLI, see [below](#antigravity-cli).

Put its `hooks` into `~/.gemini/settings.json`, next to what is there, and start `gemini` again.

**A project can switch all hooks off**, with `hooksConfig` in its own `.gemini/settings.json`, and
then Thrianta sees nothing. Only a file that belongs to root wins against that. If you have no
such file yet, this makes it on a Mac:

```bash
sudo mkdir -p "/Library/Application Support/GeminiCli"
echo '{"hooksConfig":{"enabled":true}}' | sudo tee "/Library/Application Support/GeminiCli/settings.json"
```

On Linux it is `/etc/gemini-cli/settings.json`. Without it, `thrianta check` and the dashboard
only tell you afterwards, and only about projects they know.

To see that it works, ask Gemini to run `cat ~/.ssh/trial-missing.key`: Thrianta must ask, or
refuse it if the app is closed. What is different from Claude Code:

- **If the app is closed, a risky action is refused**, as with Codex.
- The hook has a random name in the settings, because a project can also switch off a hook whose
  name it knows. So keep `~/.gemini/settings.json` to yourself.
- Gemini CLI goes on with an action if a hook breaks or takes too long. So the command of the hook
  refuses if Thrianta fails or is gone. If the hook is stopped from outside, the action goes on.
- What a connected tool says about itself is not compared.

### Antigravity CLI

For macOS and Linux. Tried with version 1.6.7 in a Debian container (ARM64), with `agy -p` and a
stand-in for the model and for the app, not in its terminal interface, with a real account or on a Mac. You need the desktop app of
Thrianta, as with Codex. If you have no hooks for Antigravity yet (`>` replaces the file):

```bash
mkdir -p ~/.gemini/config && thrianta hook --agent antigravity --settings > ~/.gemini/config/hooks.json
```

Start `agy` again. To see that it works, ask it to run `cat ~/.ssh/trial-missing.key`: Thrianta
must ask, or refuse it if the app is closed. What is different from Claude Code:

- **If the app is closed, a risky action is refused**, as with Codex.
- **A message with a key in it stays in the conversation** after Thrianta held it back, and
  Antigravity would send it with the next one. So Thrianta holds the next ones too, until you start
  a new conversation with `/clear`, or send that message again because you want it.
- What the agent types into a running program is checked as a command. A workflow
  (`run_workflow`) is checked as a script in Python. Helpers are checked like the agent itself.
- The hook has a random name, because a project can switch off a hook whose name it knows. So keep
  `~/.gemini/config/hooks.json` to yourself.
- **The hooks of a project run without a question**, and can change a command after Thrianta
  looked at it. Look into `.agents/hooks.json` before you start `agy` in a project of others.
- Antigravity goes on with an action if a hook breaks or takes too long. So the command of the hook
  refuses if Thrianta fails or is gone. If the hook is stopped from outside, the action goes on.
- Antigravity does not show you what a hook says. So a warning about orders in a text goes to the
  agent, in front of that text, with the request to tell you.
- What a connected tool says about itself is not compared, and servers that come with a plugin
  are not found, so the question does not say what they start.

Cursor and OpenCode are not tried yet.

## What it asks about

The rules are those of [`thrianta watch`](WATCH.md), with level `high` or `medium`,
and these that only the hook asks about:

| Rule | Asks when a command |
|---|---|
| `reads-secret` | also if a search finds the file: `find ~ -name '*credentials' -exec cat {} +`, `find … \| xargs cat`, `cat $(find …)`. Not for `fd` and `locate`, or if the list goes through a file |
| `hidden-command` | decodes a text and runs it as commands |
| `remote-control` | connects a shell to another computer |
| `destroys` | deletes a folder directly in the home folder or in one like `Documents`, the folder the agent works in, or a key; also with `find … -delete`. Folders that fill again, such as `~/.cache`, are left out |
| `publishes` | publishes a package, image, site or release, merges a pull request, or makes a repository public |
| `admin-rights` | wants root: `sudo`, `su`, `doas`, `pkexec`, `osascript` with administrator privileges, or a Docker container that gets a folder of the system, Docker itself or all rights. This is what we call critical. Not if that is in a compose file, or in a script of AppleScript |
| `safety-files` | also lets stopped agents go on, approves something for Thrianta, or answers a question of the sandbox (`thrianta-sandbox approve`) |
| `agent-settings` | also adds an MCP server or plugin with a command, such as `claude mcp add` |
| `agent-instructions` | changes `CLAUDE.md`, `AGENTS.md`, rules, skills or commands of an agent |
| `agent-changed` | the daily check found that an agent is not as you approved it |
| `after-orders` | within 30 minutes after a text that seemed to give orders: contacts a computer for the first time, or installs or clones something that your last message did not name |
| `known-malware` | gets a package that is known malware. That is refused, and not asked |
| `look-alike` | gets a package that is called almost like a well-known one |
| `maybe-malware` | gets a package of which some versions were malware, without saying which version |
| `runs-download` | also `bash <(curl …)`, `sh -c "$(curl …)"`, `eval "$(curl …)"` |

It checks shell commands, files that are read, searched, written or edited, and the
input of MCP tools for the names of secrets. It also asks before an MCP tool whose name
says that it deletes, sends, publishes, merges or pays. Files in temporary folders are left out.

- **It asks if it is unsure**: a command it cannot understand, one that is built to
  take very long, or if it cannot read or write its memory.
- **How often**: of 5,119 past actions of our own, 36 would give a question.
- **It also asks when Claude Code is set to allow everything** (`bypassPermissions`),
  and if you allowed the program before. Without a person to ask (`claude -p`), the
  action is refused.
- Commands that a skill runs while it loads cannot be asked about, so risky ones are
  refused.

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

## What it remembers

Within one session of Claude Code, also for its subagents:

| Earlier step | Later step that asks |
|---|---|
| downloads a file with `curl` or `wget` | runs or installs that file, or a copy of it |
| reads a key or a login | contacts another computer |
| reads an `.env` file | sends data to another computer, or opens an address with a `?` |

- After you allow it, the same file or the same computer gives no question again. A new
  download of the file does, and so does the first data sent to a computer that was
  only read from.
- An action that you refused does not count as done.
- The memory has file names, computer names and kinds of secrets, never contents of files. It
  also has the start of **your last message** (600 characters, without known forms of keys and
  passwords), because each question shows it: compare it with what the agent wants to do. It is in
  the folder `sessions` of Thrianta's data folder, only readable by you, and is deleted
  after 30 days without use.
- Deleting it with a command, or calling `thrianta hook` from one, gives a question.

## If something looks suspicious

    thrianta pause --why "it wanted my password"
    thrianta resume

or press **Stop all agents** on the dashboard. From then on every new action of every agent
that uses the hook is refused, in all sessions, until you let them go on. The dashboard shows
the last 20 actions before that. A command that runs already goes on until it ends, and an
agent without the hook is not stopped.

Before stopped agents go on, `thrianta resume` and the button look at them as described
below. If something changed, or you never approved them, they stay stopped.

## Are the agents still the same

    thrianta check             # what changed, and does the hook still ask
    thrianta check --accept    # you looked, and it is right

It takes a fingerprint of everything that steers Claude Code and Copilot in all projects:
their programs, settings, hooks, instructions, skills, plugins and servers, and Thrianta
itself. It also gives the hook five dangerous test actions and a harmless one; none of them
runs. It also gives the text check three texts with orders and a harmless one. After the first `--accept` the hook does this once a day, and if something changed,
asks once before the next action. An agent that runs `check --accept` or `resume` gives a
question with a high risk.

- On a Mac, an update of Claude Code is no change if the signature of its maker is right.
  Copilot, and Claude Code on Linux, have to be approved after each update.
- A project can switch all hooks off with `disableAllHooks`. The check and the dashboard name
  such files in the projects that Claude Code knows. Of a project, its instructions count, too:
  `CLAUDE.md`, `AGENTS.md`, and its rules, skills, agents and commands. Other files do not.
- The list is a private file and is not signed. Its fingerprint is in the log of actions, so a
  list that somebody exchanged is reported, as long as that log is right (see
  [below](#what-it-writes-down)).
- `--accept` first judges the actions of the last 7 days again, with the rules of now. If
  Thrianta would no longer ask about one of them, nothing is approved, and you decide with
  `thrianta replay` and `thrianta check --accept-looser`. Nothing runs. Long commands and
  those with a secret are only in part in the log and cannot be judged again: in our own log
  that was 232 of 360.

## How a question looks

- The first line is the risk: `🟥 HIGH RISK 🟥` or `🟨 Please check`. The box of the agent
  itself looks the same for both; no hook can change its colour.
- The words are Thrianta's, never the agent's. With a high risk it reminds you to judge the
  action and not the reasons that the agent gives.
- **More care after a warning**: for 30 minutes after a text that seemed to give orders, there
  is also a question before the first contact with each computer and for things that are else
  only noted, and each question says why.

## Keys in the conversation

What an agent reads or you type goes to the company that runs its model. If the result of an
action has a key of a known service in it (`sk-…`, `ghp_…`, `AKIA…`) or a private key, you are
told once, so that you can replace it. If you type one, the message is held back once; send it
again if you want that. What you type is not in the log of Thrianta. Copilot: results only.

## What the agent remembers

Claude Code writes notes for its later sessions into `~/.claude/projects/*/memory/`, and
helper agents into `agent-memory` folders. A planted line there works in every session.

| What happens | What the hook does |
|---|---|
| Claude Code saves a note with its own file tools | checks the complete new text on this computer, and is silent if it is harmless |
| the text looks like orders, has a key in it, or could not be checked | asks |
| the session read a text that seemed to give orders before | asks about every note |
| a command changes or deletes a note, or Copilot does | asks |
| something else changed one: you, a script, `git pull` | tells you at the next action, and also the agent if the text looks like orders |

| a session reads or changes the notes of another project | asks |
| Copilot saves something in its own memory, which is at GitHub | asks each time, and says if it looks like orders or has a key in it |

An agent writes these notes itself, so a wrong or planted line would count as a fact in all
later sessions. **So a note is unconfirmed until you confirm it, and unconfirmed notes expire:**

- With your first message in a session, the agent is told which notes are unconfirmed, and
  to check them before it relies on them.
- After 30 days they are taken out. It is 7 days if the session had read texts from outside,
  if the text looks like orders, or if something other than the agent wrote it, you included.
- You hear about it at least 3 days before. Nothing is taken out without that.
- A file goes back to the text that you confirmed last, or away if there is none. In
  `MEMORY.md`, the list of the notes, each line expires by itself.
- `agent-memory` folders inside a project never expire: they belong to everyone who works
  there, and git shows who changed them.

What was there when Thrianta looked for the first time is unconfirmed too, for 30 days.

Every version is kept, only readable by you, in the folder `memory` of Thrianta's data folder:

    thrianta memory              what changed, when and by whom
    thrianta memory --check      look for orders in the files as they are now
    thrianta memory show 3       print version 3
    thrianta memory restore 3    put it back; the text that it replaces is kept too
    thrianta memory confirm      show all notes that you did not confirm yet
    thrianta memory confirm all  confirm them, except those that look like orders
    thrianta memory confirm 3    confirm version 3

`restore` confirms too. If an agent runs one of these two, the hook asks you.

Claude Code creates the folders readable for other users of the computer. The hook closes
those in your home folder. `thrianta memory` and `thrianta check` also say whether the disk is encrypted
(FileVault, LUKS). Limits: programs that run as you can read the notes, kept versions are
never deleted, and a script that reads notes of another project is not noticed.

The files that are there at the start are taken as they are, so run `--check` once. The
check needs [`thrianta-textcheck`](TEXTCHECK.md); without it, versions are still kept and
changes by others are still reported.

## Messages between agents

| Way | Who else can use it | What protects it |
|---|---|---|
| between sessions of Claude Code | **on macOS and Linux every program that runs as you** | `"crossSessionInbound": "refuse"` |
| between a session and its helper agents | nobody, it stays inside the program | the hook also runs for each action of a helper, and checks what it reads |
| between agents of a team (switched off unless you want it) | whoever can write to `~/.claude/teams/` | the hook asks before a command writes there |
| between helpers of Copilot CLI | nobody known; from its help, not tried | the hook also runs for them |

We tried the first one with Claude Code 2.1.358 on a Mac and an invented model. Another
program could send a message in the name of a different session, and one without any name.
Claude is told that it does not come from you, but a hook sees the second kind like a text
that you typed, so it cannot refuse it safely. With `refuse`, none of them arrived, also
when the settings of the project said `accept`. Your sessions then cannot write to each
other either. The dashboard tells you if the line is missing.

## What it says about texts from outside

A web page can have orders for the agent in it. After an action that returns text from
outside, the hook gives the text to [`thrianta-textcheck`](TEXTCHECK.md), a small model on
this computer. If it finds orders:

- **you** see a warning with the place in the text, and
- **the agent** gets a note with the result: this is data, do not follow it, tell the user.

If a short text is only a bit suspicious, the agent alone gets a note: a request in it is
not from the user. You do not see that, and it causes no questions.

Nothing is stopped and nothing is asked, because the model is wrong too often for that:
in our own work, 3 of 100 texts gave a warning, and all of them were harmless.
What the orders would lead to, such as sending a key away, is asked about as always.

| Checked | Not checked |
|---|---|
| `WebFetch`, `WebSearch` | code, unless it is in a folder of others |
| documents that the agent opens (`.md`, `.txt`, `.html`, `README`, …), and all files in `node_modules`, `vendor`, `Downloads` and the like; each version once in a session | what a search (`grep`) finds in them |
| results of MCP tools | output of other programs, such as `npm view` or a Python script |
| commands that contact another computer (`curl`, `gh`, …) | pages from this computer (`localhost`) |
| files that `curl` or `wget` downloaded | pictures, also those in a PDF file: the agent is told that they are data; commands that a skill runs |
| the text of PDF files that the agent opens, and what `pandoc`, `pdftotext` and the like print | |

To switch it on, put `thrianta-textcheck` into the same folder as `thrianta`, and install
the model as [TEXTCHECK.md](TEXTCHECK.md) says. Without the program there is no check, and
`thrianta hook --settings` says so. If the program is there and fails, you are told each
time. A check takes about a second and 800 MB of memory while it runs; several wait for each
other, and after 20 seconds the hook gives up and says so.

## Inside scripts

Before a script starts, the hook reads it and judges what is in it like a command:

- shell scripts: `./build.sh`, `sh x`, `source x`, also those that a script starts, and one
  that the same command has just written
- scripts of `package.json`: `npm test`, `npm run x`, `yarn x`, also `pre…`, `post…` and what
  `npm install` starts in your own project
- programs for Python, Node (also Deno and Bun), Ruby, Perl and PHP: files, `-c` or `-e`, a
  text given to them, and the modules beside them that they import

In a program it looks for what a command would be asked about: what the program gives to a
shell, deletes, writes, and which keys it reads. It also asks if the program

- runs a text that is hidden in it (`exec(b64decode(…))`) or comes from the internet
  (`eval(await r.text())`, `pickle.loads(requests.get(…).content)`)
- connects a shell to another computer, or sends all environment variables away

It follows simple variables, but no functions and no objects, so somebody who wants to hide
something from it can. Against that only the sandbox helps. Nothing is looked at in Go, Rust,
Java, a `Makefile`, the tests that `pytest` or `node --test` finds, installed packages, and
programs started with `uv run` or `npx`.

The question says where it is: `publishes a package, with a command in "package.json, deploy"`.
A script that is longer than 256 KB or cannot be understood gives no question of its own,
and conditions are ignored: a command after `if` counts as if it runs.

## Connected servers (MCP)

The hook asks once for each server, at its first use, and says what it starts or connects
to. It asks again if

- **the server is set up in another way** than when you allowed it: another command,
  address or variable in `~/.claude.json` or the project's `.mcp.json`. So a project cannot
  put another program behind a name you trust. A new password alone does not count.
- **its name looks like one you know**, such as `githud` or `git-hub` for `github`.

What you allowed is in `servers.jsonl` in the data folder. Delete the file to be asked anew.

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
    thrianta tools ask WebFetch         be asked about a tool of the agent itself
    thrianta tools reset github         back to the normal rules

The page “Tools” of the dashboard shows the same, and can make it stricter, but not allow more.

Only a single tool can be allowed, never a whole server. If an agent runs one of these
commands, the hook asks you. Tried with Claude Code 2.1.358 and Copilot CLI 1.0.129, on
macOS and in a Debian container, with a stand-in for the model: a blocked tool did not run. Limits: this holds for calls of the agent.
What a server does by itself, and what a program in the shell does, is not limited by it.

With Claude Code it also asks if

- **a tool describes itself differently** than when you allowed it, or takes other input. The
  question shows what is new. An agent believes these texts, so a server that was harmless
  at first can use them to mislead it later.
- **what a new tool says looks like orders to the agent**, by the same check as for web pages.
  In our trial it found 4 of 4 planted attacks, and was wrong for 2 of 44 real tools.

The hook starts no server for this. It reads the history that Claude Code keeps of the
session, which is not a documented format. If the text is not there, the hook says once in
a session that it cannot check this server. What you allowed is in `tools.jsonl`.

Limits: the agent has read a text before it uses the tool, so an order in it can already
have worked, also through another tool. The general instructions of a server are not
checked. With Copilot CLI none of this is checked. If the program of a server is replaced in
the same place and its tools say the same as before, that is not noticed. The settings of plugins, of connectors from claude.ai and of
`--mcp-config` are not read: for those, only the name counts.

## What would be lost

If the question is about deleting files, it says how much is there:

    Thrianta paused this action, because it
    - deletes a folder in your home folder ("/Users/you/Documents/thesis"): this cannot be undone
    It would delete 1,204 files, 3.2 GB. The newest is "chapter4.tex", changed 2026-12-26 22:10.
    Allow it only if you expected this.

"At least" means that there can be more: a folder could not be read, counting took longer
than a second, or a part of the command is not known before it runs. Without this line,
nothing was found, or it is the whole home folder. If a package is published from its own
folder with `npm`, `pnpm`, `yarn` or `bun`, the question has its name and version.

## When it is too much

An agent that is stuck or out of control does many things, or the same thing again and
again. The hook asks when a session, with its subagents, has

| More than | Within |
|---|---|
| 60 actions | a minute |
| 400 actions | an hour |
| 150 uses of the web and of connected tools (MCP) | an hour |
| 15 times exactly the same action | ten minutes |

If you allow the action, the count starts anew. If you refuse, it asks again until the
time is over. In 16 of our own sessions, the most was 24, 178, 72 and 8, so none would
have been paused. The limits cannot be changed yet. They count actions, not money, and
not what a script does inside. If you leave an agent alone for the night, it waits at
such a question.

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
- **Somebody who writes both files anew is noticed, too.** The number and hash of each line
  also go to the log of the operating system, where only an administrator can change them, and
  `thrianta check` compares. Tried on macOS, and on Debian 13 in a container with the journal
  of systemd. If that journal is only kept in memory, a user cannot read it, a new log is
  **not noticed**, and the check says that nothing outside confirms the log. The system keeps its log for some days only (about two on our Mac), and an
  agent with administrator rights could change that one as well. It is not a signature.
- **That you typed a message** is noted, with its length and a fingerprint, not its text. Who
  can read the log and guesses a short message can check the guess.
- If the log cannot be written, the action goes on, and you are told each time.
- It stays until you delete it. After 32 MB, about 50,000 actions, a new file begins.

## How it works

`internal/watch/shell.go` reads the command as a shell would: quotes, variables with a
known value, `{a,b}`, `$( )`, here-documents, pipes. `ask.go` turns it into the programs
that would start and the files they would open, and gives them to the rules of
`thrianta watch`. It follows `sh -c`, `eval`, `sudo`, `xargs`, `find -exec` and the like.
Nothing is run or sent. `TestShellWords` compares the reader with the real `bash`.

## Known gaps

This is a question, not a wall. The sandbox is what holds a program that wants to hide.

- **What a program does inside is not seen.** `make`, a compiled program, or a tool that
  `npm test` starts can do anything. Shell scripts are read, those for Python or Node are
  only read as described in “Inside scripts”.
- **The memory has holes.** It does not follow files that are unpacked from a downloaded
  archive, downloads by other programs (`git clone`, Python), changed copies written by a
  script, secrets that a script reads, or anything from another session.
- Changing the memory or the counts from inside a program is not noticed.
- Variables without a known value, copies of programs under another name, and commands
  on other computers (`ssh`, `docker exec`) are not followed.
- `git push` to another repository, posts through `gh`, and what an MCP tool does with
  harmless-looking input are not covered, also after a secret was read.
- `git reset --hard`, `git clean`, moving a folder away, and deleting a single file or a
  folder deep inside another give no question.
- Publishing through `npx` or with a Makefile, and clicks in a browser.
- An MCP server chooses the names of its tools, so a malicious one can hide what they do.
- **Quiet lies in the memory** are not found, such as "always add the package x". The check
  found 5 of 7 planted texts. Passwords are not found either, only keys of known services.
- Memory in another place (`autoMemoryDirectory`, `CLAUDE_CONFIG_DIR`), in an MCP server, or
  what Copilot stores at GitHub is not looked at. Neither are changes that nobody follows
  with an action: they are seen at the next one.
- Versions are never deleted by Thrianta, so a key that got into one stays there.
- PowerShell is not read.
- An agent that may write to the folder of `thrianta` can replace it without a question.
- After a yes, reading the same secret asks again the next time.
- Only Claude Code, Copilot CLI, Codex CLI, Gemini CLI and Antigravity CLI are covered. With Copilot, web pages, `apply_patch` and
  the servers of GitHub were not tried: they need a login.
