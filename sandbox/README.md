# Thrianta sandbox

Runs one AI coding agent per task in an isolated Linux environment that is
observed and controlled from outside. Specification: `docs/SANDBOX_SPEC.md`.
Decisions and open questions: `docs/DECISIONS.md`.

**Status: phase 1 (observe). Nothing is isolated or blocked yet.** An agent can
be started in a cgroup of its own, and everything it and its children do is
recorded: files, programs, network connections, mounts. It still runs with all
of your permissions. There is no installer; do not install it by hand on a
machine you care about (`docs/DECISIONS.md`, Q10 and Q11).

## Check a machine

    thrianta-sandbox doctor              # as your normal user; changes no settings
    thrianta-sandbox doctor --json

Tiers: `full` (the kernel can enforce everything), `fallback` (no BPF LSM:
fixed Landlock and seccomp rules), `unsupported`. For every failed check it
prints the exact fix and never applies one.

## Observe an agent

Needs the daemon `thriantad`, running as root, and membership of the group
`thrianta`. So far this has only ever run in the test VMs.

    thrianta-sandbox run --no-isolate -- claude
    thrianta-sandbox ls
    thrianta-sandbox events ID           # JSON lines, live
    thrianta-sandbox kill ID

The log is in `/var/lib/thrianta/audit`, readable only by root. Each record
names the hash of the one before it. When events were lost, the log says how
many. Command line arguments are recorded as they are, including any secrets
in them.

## Develop

You need podman, make and `/dev/kvm`. The toolchain lives in containers and
privileged tests run in VMs inside them. Nothing is installed on the host and
nothing uses sudo.

    make images      # once, a few minutes
    make fetch       # download dependencies
    make check       # everything below
    make fmt clippy test deny audit
    make vm-test     # Fedora 45, Ubuntu 26.04, Linux 6.1, and no BPF LSM
    make fuzz-smoke  # 60 s per target
    vm/overhead      # about four minutes; not part of `make check`

Containers run without capabilities, with the sources mounted read-only.
Builds and tests have no network, so a dependency's build script cannot
download or send anything.

## Layout

| Path | Content | State |
|---|---|---|
| `crates/thrianta-common` | events, TaskGrant, IPC messages, display escaping | in use |
| `crates/thrianta-sys` | system calls; the only crate that may use `unsafe` | grows per phase |
| `crates/thrianta-bpf` | BPF programs and loader | feasibility probe, observe-only programs |
| `crates/thrianta-cli` | `thrianta-sandbox` command | `doctor`, `run --no-isolate`, `ls`, `events`, `kill` |
| `crates/thriantad` | the privileged daemon | observes and records |
| `crates/thrianta-run` | launcher and client library, runs as the user | no isolation yet |
| `crates/thrianta-audit` | hash-chained log | unsigned (signatures: phase 5) |
| `crates/thrianta-init`, `-proxy`, `-policy`, `-commit` | later phases | skeletons |
| `packaging` | systemd unit | never installed or run |
| `tests/vm` | privileged tests, run only in a VM | |
| `fuzz` | fuzz targets for every parser | |
| `vm` | container and VM scripts, experiments | |
