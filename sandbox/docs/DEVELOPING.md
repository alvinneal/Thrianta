# Developing

Specification: [SANDBOX_SPEC.md](SANDBOX_SPEC.md). Decisions and open questions: [DECISIONS.md](DECISIONS.md).
Making a release: [RELEASING.md](RELEASING.md). What is left for v0: [V0_CHECKLIST.md](V0_CHECKLIST.md).

## Develop

You need podman, make and `/dev/kvm`. The toolchain lives in containers and
privileged tests run in VMs inside them. Nothing is installed on the host and
nothing uses sudo.

    make images      # once, a few minutes
    make fetch       # download dependencies
    make check       # everything below
    make fmt clippy test deny audit
    make third-party # the licences of what is linked are up to date; third-party-fix writes them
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

To see it work, in a test VM and with nothing installed:

    vm/demo                      # a short example
    vm/demo COMMAND [ARG...]     # your own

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
| `packaging` | systemd units, AppArmor profile, installer, licences | in every release |
| `tests/vm` | privileged tests, run only in a VM | |
| `fuzz` | fuzz targets for every parser | |
| `vm` | container and VM scripts, experiments | |
