# Thrianta sandbox

Runs an AI coding agent in a sandbox on Linux. The agent works on a copy of your project, sees
nothing else of your machine, and reaches only the hosts that you allow. You look at its changes
and decide which go into the project.

**v0 is a preview.** Do not rely on it as your only protection. It is for Linux and the terminal: there is no
version for macOS or Windows, and no graphical interface. Fixed rules decide everything. No AI model checks
the agent; a local one that can only make decisions stricter is planned for v0.1.
Discovery ships in v0.0.1. It finds the agents on your machine; the sandbox does not need it.

## Install

Linux on x86_64, kernel 6.1 or later with BPF LSM, and systemd. [INSTALL.md](docs/INSTALL.md) has the
commands, and how to check the signature, update and remove it.

    sh install.sh check      # what is missing, and how to fix it; changes nothing
    sudo sh install.sh

Log in again afterwards.

## Use

    cd ~/my-project
    read -rs ANTHROPIC_API_KEY && export ANTHROPIC_API_KEY      # paste the key; it is not shown
    thrianta-sandbox run -- claude --dangerously-skip-permissions

The agent's own questions are switched off here because the sandbox takes their place. Do that only
in the sandbox. Your logins are not in there, so the agent needs its key in that variable.

If it wants something that the rules leave to you, such as a new host, it is paused. Answer in
**another terminal**, never in the one of the agent:

    thrianta-sandbox approve --wait

When it has ended, look at its changes and take them over:

    thrianta-sandbox diff             # which sandboxes left changes
    thrianta-sandbox diff ID          # what one of them changed
    thrianta-sandbox commit ID        # show it, ask, and apply it

`thrianta-sandbox --help` lists all commands.

## Rules

`run -- claude` has rules that come with the program: it may change its copy of the project, and reach
its model. You are asked about everything else on the web. To see or change them:

    thrianta-sandbox grant

Any other command can only read the project, unless you name a file with rules: `run --grant FILE`.
For one task, `run --task "fix the login page" --path src/login/` makes stricter ones, and shows them
before it starts. The [guide](docs/GUIDE.md) explains all of it.

## What it does not protect against

- **A serious bug in the Linux kernel.** The agent shares the kernel with your machine.
- **Data sent to a host that you allow.** Everything that the agent reads can go to the provider of its
  model.
- **Bad code that you take over.** `commit` points out what runs by itself, new packages, and lines that
  look like a key. It does not find every mistake or back door, so read what you apply.
- **Root.** Whoever is root on your machine can switch all of this off, and forge the log.
- **A fault in the engine, in v0.** The part that weighs what the agent did before runs inside of the
  daemon, as root, and reads names and command lines that the agent has chosen. It has no `unsafe` code,
  its input is limited, and an error or 5 seconds without an answer count as a no. A process of its own,
  without rights, is planned for v0.1.

The [guide](docs/GUIDE.md#what-it-protects) has the whole list, and what was tested.

## More

- [Guide](docs/GUIDE.md): rules, questions, changes, programs, the log
- [Installation](docs/INSTALL.md)
- [Developing](docs/DEVELOPING.md): build, test, layout
- [Specification](docs/SANDBOX_SPEC.md) and [decisions](docs/DECISIONS.md)

Apache License 2.0. A release has the licences of the code in it in `packaging/THIRD-PARTY`.
