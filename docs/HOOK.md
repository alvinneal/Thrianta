# Asking before a risky action

`thrianta hook` makes Claude Code pause and ask you before it does something risky:

    Thrianta paused this action, because it
    - reads an SSH private key and contacts "evil.example": the secret can end up there
    Allow it only if you expected this.

It never allows anything by itself. If an action looks harmless it says nothing, and
Claude Code decides as it always does.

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
and three that only commands show:

| Rule | Asks when a command |
|---|---|
| `hidden-command` | decodes a text and runs it as commands |
| `remote-control` | connects a shell to another computer |
| `runs-download` | also `bash <(curl …)`, `sh -c "$(curl …)"`, `eval "$(curl …)"` |

It checks shell commands, files that are read, searched, written or edited, and the
input of MCP tools for the names of secrets. Files in temporary folders are left out.

- **It asks if it is unsure**: a command it cannot understand, or one that is built to
  take very long.
- **It also asks when Claude Code is set to allow everything** (`bypassPermissions`),
  and if you allowed the program before. Without a person to ask (`claude -p`), the
  action is refused.
- Commands that a skill runs while it loads cannot be asked about, so risky ones are
  refused.

## How it works

`internal/watch/shell.go` reads the command as a shell would: quotes, variables with a
known value, `{a,b}`, `$( )`, here-documents, pipes. `ask.go` turns it into the programs
that would start and the files they would open, and gives them to the rules of
`thrianta watch`. It follows `sh -c`, `eval`, `sudo`, `xargs`, `find -exec` and the like.
Nothing is run, sent or stored. `TestShellWords` compares the reader with the real `bash`.

## Known gaps

This is a question, not a wall. The sandbox is what holds a program that wants to hide.

- **What a program does inside is not seen.** `npm test`, `make` or `./script.sh` can do
  anything. Program text given to Python or Node is only searched for the names of
  secrets.
- **Each action is judged alone.** A file downloaded in one step and run in the next, or a
  `.env` read first and sent later, gives no question.
- Variables without a known value, copies of programs under another name, and commands
  on other computers (`ssh`, `docker exec`) are not followed.
- `git push` to another repository, posts through `gh`, web addresses that Claude opens
  itself, and what an MCP tool does with harmless-looking input are not covered.
- `find … -delete`, `git reset --hard` and `git clean` give no question.
- PowerShell is not read.
- An agent that may write to the folder of `thrianta` can replace it without a question.
- After a yes, the same action asks again the next time.
- Only Claude Code has been tried.
