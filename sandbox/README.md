# Thrianta sandbox

Runs one AI coding agent per task in an isolated Linux environment that is
observed and controlled from outside. Specification: `docs/SANDBOX_SPEC.md`.
Decisions and open questions: `docs/DECISIONS.md`.

**v0 is a preview.** Do not rely on it as your only protection.

An agent runs in a sandbox that shows it one project and the programs of the system,
and nothing else of the machine. It reaches only the hosts that a grant names. The
kernel enforces the rules of a grant for files, `[fs]`, and programs, `[exec]`, and
refuses connections past the proxy. What a grant leaves open, you are asked about.

**In v0, the engine runs as root.** It is the part that looks at what the agent did before
and makes a decision stricter if that is a reason: a new host after a secret was read, for
example. It runs inside of the daemon, and reads names and command lines that the agent has
chosen. A fault in it could give the agent the rights of the daemon. It has no `unsafe` code,
its input has a limit, and an error or 5 seconds without an answer count as a no. A process
of its own without rights is planned for v0.1.

So far this has only ever run in the test VMs. Do not install it by hand on a machine
you care about (`docs/DECISIONS.md`, Q10).

## Check a machine

    thrianta-sandbox doctor              # as your normal user; changes no settings
    thrianta-sandbox doctor --json

Tiers: `full` (the kernel can enforce everything), `fallback` (no BPF LSM:
fixed Landlock and seccomp rules), `unsupported`. For every failed check it
prints the exact fix and never applies one.

## Run an agent

Needs the daemon (`thrianta-sandbox daemon`), running as root, and membership
of the group `thrianta`.

    cd ~/my-project
    thrianta-sandbox run -- claude       # with the rules for Claude Code
    thrianta-sandbox run -- COMMAND [ARG...]                 # any other: can only read
    thrianta-sandbox run --grant ~/.config/thrianta/web.toml -- COMMAND
    thrianta-sandbox ls
    thrianta-sandbox events ID           # JSON lines, live
    thrianta-sandbox kill ID
    thrianta-sandbox tighten ID --deny /workspace/secret     # or --ask: stricter from now on
    thrianta-sandbox approve             # show what an agent asks for, and answer
    thrianta-sandbox approve --wait      # the same, and stay for the next question
    thrianta-sandbox resume ID           # let a paused agent go on
    thrianta-sandbox diff                # sandboxes that left changes
    thrianta-sandbox diff ID [PATH]      # what the agent changed, with a path line by line
    thrianta-sandbox commit ID [PATH…]   # show it, and apply it to the project if you say yes
    thrianta-sandbox discard ID          # delete it

The agent sees a copy of the project as `/workspace`, and the project itself
stays as it is until you say otherwise (see "Take over the changes"). The copy is instant and takes no space on btrfs and xfs. ext4 cannot do
that, so there the agent sees the project itself, read-only, and you should not
change it in the meantime.

Its home (256 MB) and `/tmp` (1 GB, `tmp_mb` in a grant) are empty and disappear
at the end. If a large project's package cache does not fit into the home, put it
into `/tmp`, for example with `npm ci --cache /tmp/npm`. `ps aux`, `free` and
`uptime` do not work, as the sandbox does not show the machine's memory and load.

What it changes in the project can take 10 GB (`upper_mb` in a grant). At that
limit, or when less than 5 % of your disk is free, the agent is paused, and
nothing is lost. `run` then says how to let it go on or end it.

Tools from your home directory are shown, read-only, only if a grant names them:

    version = 1
    [task]
    description = "fix the login page"
    agent = "claude"
    [fs]
    write = ["/workspace/"]
    extra_ro_binds = ["~/.nvm"]
    [net]
    allow_hosts = ["api.anthropic.com:443", "registry.npmjs.org:443", "*.example.org:443"]
    unlisted = "ask"                            # any other host; "deny" refuses it without asking.
                                                # Only for ports 80 and 443. Others have to be listed.

The sandbox has no network of its own, only a proxy on 127.0.0.1:3128, which
common tools find through `HTTPS_PROXY`. It connects to the listed hosts and to those you
say yes to, unless a name leads to a private address or to this machine; for that, a host
must be in `allow_private` as well. Every attempt is in the log, also the refused ones.
Servers that the agent starts, such as a test server on `localhost:3000`, work as
usual, and only this sandbox can reach them.

What the agent may do with the files of the project (paths as in the sandbox):

    [fs]
    write = ["/workspace/src/", "/workspace/tests/"]
    ask = ["/workspace/package.json"]           # a person decides about each change
    read_only = ["/workspace/src/generated/"]   # reading and running, no change
    deny = ["/workspace/.env"]                  # not even reading

A slash at the end means everything in that directory. The strictest rule that
matches wins. **Without a grant, or without `write` in it, the agent can only read.** The one exception is
`run -- claude`, which gets the rules that `thrianta-sandbox grant` prints.
What was refused is in the log, with the rule. A directory with a protected file in it cannot be renamed, or
the file would lose its protection. Nothing can be made setuid.

### Questions

When the agent wants to change something in `ask`, or to reach a host that is in no list, it
is paused as a whole, and `run` says so. Answer in **another terminal**:

    $ thrianta-sandbox approve
    Question 3f0c…
      Agent      claude-code in sandbox 9a41…
      It wants to write to /workspace/package.json
      Program    /usr/bin/node
      Rule       fs.ask
      Time left  112 s, and then it is a no

- `yes` is for exactly this file, or this host and port, and ends 10 seconds after it was first
  used, or after 10 minutes if it was not. `task` holds until the sandbox ends. `no` and
  `never` are the same for a refusal.
  `approve ID` and `deny ID`, both also with `--task`, do it without a dialogue.
- A yes to a file covers every change of it, also deleting it, since saving a file takes several steps.
  Moving a directory is a question of its own, as everything in it comes along.
- Without an answer within 2 minutes, it is a no (`ask_timeout_s` in `[options]`).
- A file is refused first, and the agent has to try again after your yes. Most agents do. A
  connection waits for your answer.
- A yes is for the reasons that you saw. If the agent reads something like a secret after it, a
  host outside of the grant is refused without a question.
- After more than 20 refused connections in a minute, the agent is paused until `resume`.
- After more than 10 questions in a minute, all are refused, and the agent stays paused until
  `resume`. The same happens to an open question when the daemon is restarted.
- After a restart of the daemon, a host outside of the grant is a question once more, also after
  a yes for the task: what the agent has read before is not known any more.
- `tighten ID --ask PATH` takes back a yes for the task.

**Never answer a question in the agent's own terminal.** The agent can print anything there,
also something that looks like a question from Thrianta. Thrianta never asks there.

Nobody there to answer, as in a script? Set `unlisted = "deny"` and a short `ask_timeout_s`.

### Take over the changes

    $ thrianta-sandbox commit 9a41…
    Changes of sandbox 9a41…, for /home/me/my-project:
      changed  src/login.rs
      added    src/session.rs
      changed! package.json
    Together: 1 added, 2 changed, 14 KB

    These need your answer:
    ! package.json: can make your machine run something, or tells agents what to do (package.json)
      line 6
      -     "test": "jest"
      +     "test": "jest --coverage"

      yes    apply all of it, also what is marked with a !
      no     apply nothing

- **All or nothing.** If one change cannot be applied, none is. If you changed one of the files
  yourself since the start, it is a conflict, and nothing is overwritten.
- If `commit` is killed halfway, or the power fails, the next command completes it. It applies only what you said
  yes to. Until then no agent starts in that project.
- Values that look like passwords, tokens or private keys are shown as `***`, on both sides of a change. This finds
  known forms and names; a secret in an unusual place is shown.
- New packages are listed apart, and need your yes. So does what makes the project less secure, such as a
  check that is turned off, and with `run --task` whatever is outside of the task.
- `commit ID PATH` applies a part, and the rest stays for later. If the agent made commits, `files` applies
  the files without its `.git`.
- **You are asked about** git hooks and settings, CI, build files, manifests and lock files of
  packages, editor tasks, settings and instructions for agents, and lines that look like a key.
  Of `package.json` and `pyproject.toml`, you are not asked about names, versions, texts and
  lists of packages, and about every other part.
- **Refused:** links that lead out of the project, devices, pipes and sockets, and more than 500 files or 50 MB
  (`max_files`, `max_bytes` in `[commit]`). Setuid bits are taken off.
- **Left out:** `node_modules`, virtual environments, caches and build results, as your tools can make them
  again on your side. More names go into `skip` in `[commit]`.
- `--yes` is for scripts. It applies only what needs no answer.
- Read what you apply. The gate finds what runs by itself, not a mistake or a back door in ordinary code.

### Programs

Which programs it may start. Without this, all that it can see:

    [exec]
    mode = "allowlist"
    allow = ["/usr/bin/git", "/usr/bin/node"]   # the agent itself has to be in it
    allow_workspace = true                      # also programs that it makes or downloads

**Keep `allow_workspace = true` for most projects.** Native tools in `node_modules`, such as
esbuild, swc, sharp and better-sqlite3, need it, and so do compiled packages in a virtual
environment. The grants in `packaging/grants` allow every program and only record them.

The files count, not the names: a copy of `git` is another program, and a link to
`git` is `git`. Some systems have many commands in one file, as Ubuntu has `env`,
`id` and about 100 others, so listing one of them lists them all. A script needs its
interpreter in the list, too. A listed program in the project must be one that the agent
cannot change, for example by `read_only`.

**Strict** is a list without `allow_workspace`. It works, but it is **not ready for daily
use**: every single command has to be listed by hand. Ready-made lists, such as one for
the usual shell commands, come before the end of phase 3. You have to choose it yourself:

    [exec]
    mode = "allowlist"
    allow = ["/usr/bin/git", "/usr/bin/node", "/usr/bin/bash"]
    jit = ["/usr/bin/node"]                     # those that compile code while they run

The list then blocks native code that the agent compiles or downloads: it cannot be
started, and listed programs load it neither as a library nor as a compiled module, unless
you list that file and the agent cannot change it. Libraries of the system load as always.
Listed programs also cannot make code in memory. Compilers at run time have to, such as
Node, Java and Python's `cffi` callbacks, so they need to be in `jit` as well. This can
differ between distributions: on Arch, Python also needs it for `ctypes`. If one is
refused and then fails, the end of the run names it. `grep -P`, `git grep -P` and `rg -P`
work without it. The right belongs to the program and not to what it starts: `node`
started by `node` has it, and any other program needs its own entry. Debuggers and
`strace` do not work. The agent and every command that it is to use have to be in
`allow`. Whether an agent also needs `jit` can change with its version. If it does, it
fails, and the end of the run says so.

**The list does not limit what a listed program does.** Listed interpreters and programs
in `jit` can still run any code they are given. Some in `jit` can also be given native
code: Python can, through `ctypes`.

Your settings and logins are not in the sandbox either, so an agent needs its
key from a variable, and `git commit` a name:

    [env]
    pass = ["ANTHROPIC_API_KEY", "GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL"]

`packaging/grants` has a grant for Claude Code and one for Codex, each with the one
host that it needs. They allow changes everywhere in the copy, except for
`.git/hooks/`, `.git/config` and the settings of agents, such as `.mcp.json`, as git and agents run what is
named there. Your hooks run
when the agent commits. `git init`, `git config` and `git push -u` do not work in
there for now, as they write to these. Both agents try to reach more hosts, which
stays blocked. Tell them to skip their own permission questions and sandbox, which
cannot start in this one. Do that only in here.

    thrianta-sandbox run -- claude --dangerously-skip-permissions

At the start it asks once whether the agent only reads (`review`) or changes files (`change`).
`--kind review` or `--kind change` answers it beforehand. A script has to do that, or nothing
starts. In a review the project cannot be changed, whatever the grant says. Tests still run:
what `cargo`, `npm`, `go`, `pytest` and others build or cache goes to `/tmp` in the sandbox. A tool
that insists on writing into the project needs an option, as with `jest --coverageDirectory`.

Say what is to be done, and the rules are made for it:

    thrianta-sandbox run --task "fix the login page" --path src/login/ -- claude --dangerously-skip-permissions

They come from the grant, and never allow more than it but for package registries that your
ceiling (`~/.config/thrianta/ceiling.toml`) has. You see them, and nothing starts before your
yes. The agent does not get the text, so tell it yourself. `thrianta-sandbox --help` has the
other options, such as `--host`, `--forbid network` and `--yes` for scripts.

After the agent has read something that looks like a secret, each host is asked about again,
also one that the grant names. Such a yes is for one connection. An `.npmrc` in the project
counts as a secret only if it has a credential in it, or names a variable that has one.

    thrianta-sandbox run --grant ~/.config/thrianta/codex.toml -- codex --dangerously-bypass-approvals-and-sandbox \
      -c 'model_provider="openai-key"' \
      -c 'model_providers.openai-key={name="openai-key",base_url="https://api.openai.com/v1",env_key="OPENAI_API_KEY",wire_api="responses"}'

For Claude Code, that needs no grant if it is in `/usr` or where its own installer puts it. The
sandbox then sees that one version, and nothing else of your home. To change its rules:

    mkdir -p ~/.config/thrianta
    thrianta-sandbox grant > ~/.config/thrianta/claude-code.toml

The last two lines let Codex take its key from the variable. Without them it wants
a login, which is gone at the end.

If the sandbox cannot be built, the agent does not start. `run --no-isolate`
starts one without a sandbox and with all of your permissions, and only records
what it does.

The log is in `/var/lib/thrianta/audit`, readable only by root. Each record
names the hash of the one before it, and every minute, or after 1,000 records,
the daemon signs what is there. When events were lost, it was restarted or the
clock was changed, the log says so. Secrets in command lines are replaced by `***`.
That is pattern matching: common forms are caught, an unusual one can be missed.

    sudo thrianta-sandbox audit verify                  # was it changed?
    thrianta-sandbox audit verify --key KEY PATH        # a copy, on any machine

This finds the first record that was changed, removed or added.

What the signatures show is tampering by users who are not root, and changes made to
the files offline by somebody without the key. **They do not stop root:** the key is on
the same machine, in `/var/lib/thrianta/keys`, so root can sign a forged log, unless the
signatures are kept somewhere else as well. Records cut off at the very end do not show
in the log itself either. For both, the daemon writes its public key and, once a minute,
the last signed record into the journal (`journalctl -u thriantad`). Root can change that
too, so send the journal to another machine if this matters to you. Thrianta does not do
that yet (v0.1).

If somebody deletes, replaces, shortens or changes the log while the daemon runs, it
notices within about a second. It moves what is left to `/var/lib/thrianta/audit-changed-…`
and starts a new log, which says what was found and names the last record of the old one.
Connected clients are told at once, `run` at its end, and every command shows a warning until
root removes that directory. The same if the log is gone when the daemon starts. What was
recorded in that second is lost, and root can hide a change from this check.

A daemon that finds its log changed when it starts, or its key missing, does not start. A log from a
version without signatures is refused as well. This sets it aside and starts a new one,
which says where the old one is. Nothing does it for you:

    sudo systemctl stop thriantad
    sudo thrianta-sandbox audit archive
    sudo systemctl start thriantad

A sandbox has a socket, `/run/thrianta/intent.sock`, where the hook of an agent can
report each tool call. These records are marked `agent_reported`: they are what the
agent says, and it can lie. What the kernel saw is recorded in any case.

To see it work, in a test VM and with nothing installed:

    vm/demo                      # a short example
    vm/demo COMMAND [ARG...]     # your own

## What it protects

Tested by attacks on Linux 6.1, 7.0 and 7.3 and on complete Fedora, Ubuntu,
Debian and Arch systems. The agent cannot

- see or change files outside of the project: keys, browser data, other projects;
- change the project itself, or in its copy what the grant does not allow, also not
  through links, moved directories, or mounts and overlays of its own;
- reach a service of the machine: Docker, D-Bus, ssh and GPG agents, the display;
- reach a host that the grant does not name, your local network, or a server on this machine, directly or through a name;
- reach the metadata service of a cloud, even if the grant names it;
- look up names, or connect to anything without a record in the log;
- see or signal other programs, or trace the first process of the sandbox;
- type into your terminal, or read or fill your clipboard. Of the questions that
  a terminal answers, three pass: cursor position, abilities, and colours;
- start a program that is not in the list, if the grant has one, or with a strict list
  run native code of its own in one that is (see the limits above);
- gain privileges, mount, load kernel code, or use the kernel interfaces that
  attackers prefer (`io_uring`, `bpf`, user namespaces, keys, unusual sockets);
- fill your disk, or make your system read what is in a crashed program;
- keep running when you, the launcher or the daemon's kill command end it.

## What it will not protect against

The first three will always be true. Later phases improve the others.

- **A serious bug in the Linux kernel**, which the agent shares with your machine.
- **`nested_userns = true` in a grant.** It lets the agent create its own user
  namespaces, which some tools need for their own sandbox. The agent then
  reaches much more of the kernel, such as mounting and network configuration,
  and that is where most escapes from sandboxes like this one were found. It is
  off by default. Leave it off unless a tool does not work without it.
- **Data sent to an allowed site.** If `github.com` is allowed, the agent can
  upload there.
- **Domain fronting.** An allowed host on a CDN can be used to reach other sites
  on the same CDN. The proxy sees only the allowed name.
- **Data sent to the model.** Everything the agent reads can go to its model
  provider's API.
- **Protocols other than HTTP and TLS through a proxy.** Tools that ignore the
  proxy settings, such as `git` over ssh, have no network.
- **Passing the disk limit for a moment.** What the agent has written but is still
  in memory is written after the pause: up to `memory_mb`, which is 4 GB if the
  grant says nothing. On a fast disk, what it writes in the few tenths of a second
  until the pause comes on top. An agent that tries hard can also hide
  some of what it uses from the count, but not from the check that 5 % of the
  disk stay free.
- **Reading its own API key**, if you pass one in with `env.pass`.

## Develop

You need podman, make and `/dev/kvm`. The toolchain lives in containers and
privileged tests run in VMs inside them. Nothing is installed on the host and
nothing uses sudo.

    make images      # once, a few minutes
    make fetch       # download dependencies
    make check       # everything below
    make fmt clippy test deny audit
    make vm-test     # the kernels of Fedora 45, Ubuntu 26.04, Debian 12 (6.1) and
                     # Rocky Linux 10, and one without BPF LSM
    vm/scopes        # the daemon with the systemd of Debian 13, Ubuntu 24.04 and Rocky 10
    make system-test # complete systems: Fedora on an encrypted disk, Ubuntu 26.04 and 24.04,
                     # Debian, Arch, Rocky Linux and openSUSE Tumbleweed;
                     # not on a laptop: CI runs them after a push
    make fuzz-smoke  # 60 s per target
    make program     # the program as it ships, in dist/
    vm/overhead      # the cost in time; about four minutes, not part of `make check`
    vm/agent --fake  # the real Claude Code in a sandbox, with a fake API: no key, no cost
    vm/agent --fake codex
    vm/agent --fake claude --strict  # only listed programs, and exec.jit for Node
    vm/agent --local # with a model in Ollama on this machine: no key, no cost
    vm/agent         # with the real API; asks for a key, which it never stores
    vm/agent codex   # the same with Codex. All of these also take --interactive

For `--local`, Ollama's default context is too short for Claude Code. This adds
a variant with a longer one, without a second download:

    printf 'FROM qwen3.5:4b\nPARAMETER num_ctx 32768\n' > /tmp/Modelfile
    ollama create thrianta-test -f /tmp/Modelfile

All containers together get a quarter of your memory at most, and less if that would
not leave you 3 GB (`vm/limits`; `THR_MEMORY_MB=8000 make vm-test` sets another limit).
If they need more, the kernel ends a test VM and none of your programs.

Containers run without capabilities, with the sources mounted read-only.
Builds and tests have no network, so a dependency's build script cannot
download or send anything.

## One program

Everything is one static file, `thrianta-sandbox`, which is the same on every
distribution. Its first argument picks the role: `daemon` (root), `proxy`,
`init` (inside the sandbox), or a command such as `run`. Each role is a process
of its own with its own privileges.

It must belong to root, with mode 0755 and without setuid or file capabilities,
because the daemon runs it as root. `packaging/install.sh` does that, and
`doctor` warns when it is not so.

A new version is installed the same way, also while agents run. The kernel goes on with
the rules it has until the new version has taken over, so there is no moment without
them. If the new version does not start, the installer puts the one from before back. A
version that cannot read the rules of a running sandbox does not take over, and says so.

## Layout

| Path | Content | State |
|---|---|---|
| `crates/thrianta-common` | events, TaskGrant, IPC messages, display escaping | in use |
| `crates/thrianta-sys` | system calls; the only crate that may use `unsafe` | grows per phase |
| `crates/thrianta-bpf` | BPF programs and loader | decide about files, programs, connections and mounts, and record |
| `crates/thrianta-cli` | the program; picks the role, and the user's commands | `doctor`, `run`, `ls`, `events`, `kill`, `approve`, `deny`, `tighten`, `resume`, `diff`, `commit`, `discard`, `audit verify`, `audit archive` |
| `crates/thriantad` | the privileged daemon | puts the rules in force, asks the user, records |
| `crates/thrianta-run` | launcher and client library, runs as the user | private view, terminal, project copy |
| `crates/thrianta-audit` | hash-chained and signed log | in use |
| `crates/thrianta-init` | first process in the sandbox: gives up privileges, filters system calls | in use |
| `crates/thrianta-proxy` | the only way to the network, one process per sandbox | in use |
| `crates/thrianta-policy` | what a grant allows, in Cedar and as rules for the kernel | in force |
| `crates/thrianta-commit` | checks what an agent changed, and applies it to the project as a whole | in use |
| `packaging` | systemd units, AppArmor profile, installer | used in the test VMs only |
| `tests/vm` | privileged tests, run only in a VM | |
| `fuzz` | fuzz targets for every parser | |
| `vm` | container and VM scripts, experiments | |
