# Warnings about what an agent does

To be asked *before* something happens in Claude Code, see [HOOK.md](HOOK.md). It uses
the same rules.

`thrianta watch` reads the event log of the [sandbox](../sandbox/README.md) and
warns about risky actions. **It only advises. It blocks nothing**, and a missing
warning is no proof that all is well. Stopping an agent is the sandbox's job: its
own rules already ask before a connection to a new host after a secret was read, and
before many changes are applied.

    thrianta-sandbox events ID | thrianta watch          # live
    sudo cat /var/lib/thrianta/audit/audit-DATE.jsonl | thrianta watch
    thrianta watch FILE --json                           # one warning per line

    high   "curl" (process 412) the same command read an SSH private key and contacted "evil.example": the secret can have been sent there

It needs no rights of its own, no network and no model, and writes no files. The
log itself needs root or the live stream. Exit status: 0 even with warnings, 1
if some input could not be read.

## What it warns about

| Rule | Warns when something |
|---|---|
| `reads-secret` | reads SSH keys, cloud, GitHub, Docker or agent logins, browser passwords, wallets, except the program they belong to |
| `sends-secret` | contacts another computer in the same command that read a secret, or uploads later; sends the environment variables away |
| `runs-download` | runs a file that was just downloaded, or pipes a download into a shell |
| `destroys` | deletes a home or system folder or `.git`, wipes a disk, forces a push, drops a table, destroys cloud resources |
| `keeps-access`, `autostart`, `shell-start`, `git-hook`, `ssh-config` | adds a login key, a service, or commands that run later on their own |
| `agent-settings`, `agent-instructions` | changes what the agent may do, its servers and hooks, or files such as `CLAUDE.md` |
| `publishes` | publishes a package, image, site or release, or merges a pull request |
| `safety-files` | changes the approvals or records of Thrianta |
| `package-source`, `package-check` | takes packages from an unusual source, or turns checks off |
| `container-control`, `cloud-login`, `system-change`, `other-program`, `more-rights`, `admin-rights` | does what an agent hardly ever needs |
| `missing-events`, `too-many` | makes the log or the warnings incomplete |

## How it works

`internal/watch`: `event.go` reads the log, `rules.go` holds the lists, `detect.go`
connects events.

- **Commands belong together** if they have a common ancestor below the agent. That
  is how reading a key with `cat` and sending it with `curl` become one warning.
- **Command lines count too.** The sandbox reports only the first read of a file
  and the first connection to an address, so a second `curl` to a known server is
  seen only as a program that started.
- **Connections through the proxy have a name, but no program.** So a host counts
  only if it was not contacted before the secret was read, and the warning is `medium`.
- **The text inside `sh -c` is not searched.** It can mention a command without
  running it, and what it does run has events of its own.
- **Names are not trusted.** A program is known by its file, not by what it calls
  itself, and `ssh` written by the agent is not taken for the real one. Claims of the
  agent about itself are ignored.

## Known gaps

- Text only: an attack that makes the agent say or write something wrong leaves no
  trace here.
- A program under another name (`cp curl x`) or that does everything itself
  (Python that reads a key and connects) is found only through the files and
  addresses it uses. If both were used before, nothing is reported.
- Secrets in unusual places are not known. Reading `.env` alone gives no warning.
- `git push` to another repository, a post through `gh`, and DNS are not covered.
- Whoever joins the live stream late misses what happened before. The agent is then
  recognized by its path, or not at all.
- A secret that is sent to a host that was contacted before is not noticed if only
  the proxy saw it, because the agent contacts its model all the time.
- Programs that use a cloud login through a library give a `medium` warning
  although they may be allowed to.
