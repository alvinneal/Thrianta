# Thrianta sandbox

Runs one AI coding agent per task in an isolated Linux environment that is
observed and controlled from outside. Specification: `docs/SANDBOX_SPEC.md`.
Decisions and open questions: `docs/DECISIONS.md`.

**Status: phase 0 (probe). There is no sandbox yet.** Only `doctor` works. The
other programs refuse to start.

## Check a machine

    thrianta-sandbox doctor              # as your normal user; changes no settings
    thrianta-sandbox doctor --json

Tiers: `full` (the kernel can enforce everything), `fallback` (no BPF LSM:
fixed Landlock and seccomp rules), `unsupported`. For every failed check it
prints the exact fix and never applies one.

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

Containers run without capabilities, with the sources mounted read-only.
Builds and tests have no network, so a dependency's build script cannot
download or send anything.

## Layout

| Path | Content | State |
|---|---|---|
| `crates/thrianta-common` | events, TaskGrant, IPC messages, display escaping | done for phase 0 |
| `crates/thrianta-sys` | system calls; the only crate that may use `unsafe` | grows per phase |
| `crates/thrianta-bpf` | BPF programs and loader | feasibility probe only |
| `crates/thrianta-cli` | `thrianta-sandbox` command | `doctor` |
| `crates/thriantad`, `-run`, `-init`, `-proxy`, `-policy`, `-audit`, `-commit` | later phases | skeletons |
| `tests/vm` | privileged tests, run only in a VM | |
| `fuzz` | fuzz targets for every parser | |
| `vm` | container and VM scripts, experiments | |
