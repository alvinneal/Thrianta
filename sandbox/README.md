# Thrianta sandbox

Runs one AI coding agent per task in an isolated Linux environment that is
observed and controlled from outside. Specification: `docs/SANDBOX_SPEC.md`.
Decisions and open questions: `docs/DECISIONS.md`.

**Status: phase 1 (observe). Nothing is isolated or blocked yet.** An agent can
be started in a cgroup of its own, and everything it and its children do is
recorded: files, programs, network connections, mounts. It still runs with all
of your permissions. There is no installer; do not install it by hand on a
machine you care about (`docs/DECISIONS.md`, Q10).

## Check a machine

    thrianta-sandbox doctor              # as your normal user; changes no settings
    thrianta-sandbox doctor --json

Tiers: `full` (the kernel can enforce everything), `fallback` (no BPF LSM:
fixed Landlock and seccomp rules), `unsupported`. For every failed check it
prints the exact fix and never applies one.

## Observe an agent

Needs the daemon (`thrianta-sandbox daemon`), running as root, and membership
of the group `thrianta`. So far this has only ever run in the test VMs.

    thrianta-sandbox run --no-isolate -- claude
    thrianta-sandbox ls
    thrianta-sandbox events ID           # JSON lines, live
    thrianta-sandbox kill ID

The log is in `/var/lib/thrianta/audit`, readable only by root. Each record
names the hash of the one before it. When events were lost, the log says how
many. Secrets in command lines are replaced by `***`. That is pattern matching:
common forms are caught, an unusual one can be missed.

To see it work, in a test VM and with nothing installed:

    vm/demo                      # a short example
    vm/demo COMMAND [ARG...]     # your own

## What it will not protect against

Also after isolation (phase 2) and policy (phase 3) exist:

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

## Develop

You need podman, make and `/dev/kvm`. The toolchain lives in containers and
privileged tests run in VMs inside them. Nothing is installed on the host and
nothing uses sudo.

    make images      # once, a few minutes
    make fetch       # download dependencies
    make check       # everything below
    make fmt clippy test deny audit
    make vm-test     # Fedora 45, Ubuntu 26.04, Linux 6.1, and no BPF LSM
    make system-test # complete Fedora (SELinux), Ubuntu (AppArmor), Debian and Arch
    make fuzz-smoke  # 60 s per target
    make program     # the program as it ships, in dist/
    vm/overhead      # about four minutes; not part of `make check`
    vm/agent --fake  # the real Claude Code with a fake API: no key, no cost
    vm/agent --local # with a model in Ollama on this machine: no key, no cost
    vm/agent         # with the real API; asks for a key, which it never stores

For `--local`, Ollama's default context is too short for Claude Code. This adds
a variant with a longer one, without a second download:

    printf 'FROM qwen3.5:4b\nPARAMETER num_ctx 32768\n' > /tmp/Modelfile
    ollama create thrianta-test -f /tmp/Modelfile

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

## Layout

| Path | Content | State |
|---|---|---|
| `crates/thrianta-common` | events, TaskGrant, IPC messages, display escaping | in use |
| `crates/thrianta-sys` | system calls; the only crate that may use `unsafe` | grows per phase |
| `crates/thrianta-bpf` | BPF programs and loader | feasibility probe, observe-only programs |
| `crates/thrianta-cli` | the program; picks the role, and the user's commands | `doctor`, `run --no-isolate`, `ls`, `events`, `kill` |
| `crates/thriantad` | the privileged daemon | observes and records |
| `crates/thrianta-run` | launcher and client library, runs as the user | no isolation yet |
| `crates/thrianta-audit` | hash-chained log | unsigned (signatures: phase 5) |
| `crates/thrianta-init` | first process in the sandbox: gives up privileges, filters system calls | tested, not used by `run` yet |
| `crates/thrianta-proxy`, `-policy`, `-commit` | later | skeletons |
| `packaging` | systemd unit, AppArmor profile, installer | used in the test VMs only |
| `tests/vm` | privileged tests, run only in a VM | |
| `fuzz` | fuzz targets for every parser | |
| `vm` | container and VM scripts, experiments | |
