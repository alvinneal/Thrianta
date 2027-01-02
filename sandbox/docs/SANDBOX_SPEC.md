# Thrianta Sandbox — Engineering Specification

Version 0.19 · 31 Dec 2026 · Status: Phases 1 and 2 done, Phase 3 in progress

**Changes in 0.19** (decided by the owner; reasons: `docs/DECISIONS.md`)
- DMN-09 to DMN-11: each sandbox is a transient scope that systemd makes, so its limits stay whatever systemd does.
- §5.10: the commit gate as it is built. CMT-02: directories that tools make again stay behind (`commit.skip`). CMT-05: stricter. CMT-06: more names. CMT-09: undone as a whole, and completed after a kill. CMT-10: no secrets in the lines that are shown.
- CMT-07, CMT-11, EVT-02, IPC-03: `ReviewCommit` and `CommitDone`; `commit.approved` before anything is applied. The daemon keeps the rules of a sandbox that has ended.
- LCH-12: `diff ID PATH`. E55 to E57.

**Changes in 0.18** (decided by the owner; reasons: `docs/DECISIONS.md`)
- POL-02: the grant for Claude Code is the default for `run -- claude`.
- LCH-19: a task is a review or a change, and the user says which.
- POL-11: the IBAC engine decides too, in the daemon. DMN-21: it can pause a sandbox.
- LCH-18, DMN-18: the limit is noticed within tenths of a second, and a disk that is kept busy cannot hide that it is passed. INI-03: no `fallocate`. DMN-20 comes after the first release. E59.

**Changes in 0.17** (reasons: `docs/DECISIONS.md`)
- DMN-13 to DMN-15: what a yes covers, how long it holds, and what becomes of questions in a restart. DMN-18: only one place pauses a sandbox.
- PRX-03, §7.1: hosts that are in no list are asked about. `net.unlisted`, `options.ask_timeout_s`. POL-02, POL-04, POL-08, IPC-03 follow from it.
- E20, E21: more exact. E52 to E54.

**Changes in 0.16** (reasons: `docs/DECISIONS.md`)
- POL-08 to POL-10: what an added rule can and cannot do. EVT-02: event class `policy.changed`.
- POL-06, §6: the interface for the IBAC engine, `SlowPathDecider`, and event classes for its records.
- TST-02: Red Hat's kernel is tested as well. TST-05: how images are pinned that change every few days.
- DMN-03: the sources of the rules are kept, and read before the kernel is touched. E22 is about upgrades too. E51.

**Changes in 0.15** (decided by the owner; reasons: `docs/DECISIONS.md`)
- §0.4: which distributions v1 has to work on (DST-01 to DST-07). TST-05, DOC-01, DOC-02 and PKG-04 follow from it.
- DMN-20, §7.1: `limits.write_mbps`. It bounds by how much an agent can pass `upper_mb`. There is no hard quota in v1.
- BPF-03, DMN-03: what has to hold while the daemon is replaced by another version. DMN-19: the maps are filled first.

**Changes in 0.14** (decided by the owner; reasons: `docs/DECISIONS.md`)
- §11: presets of programs (`exec.allow_presets`) are part of phase 3. Until then, strict mode is not documented as ready for use.

**Changes in 0.13** (decided by the owner; reasons: `docs/DECISIONS.md`)
- BPF-24, §7.1: `exec.jit`. With a strict list of programs, code in memory only for those in it. BPF-12, BPF-13: tracing and `/proc/PID/mem`. INI-03: `PR_SET_MM`. E47, E49, E50.
- §7.1: what strict means, and that no shipped grant is.

**Changes in 0.12** (questions of the owner after step 3 of phase 3; reasons: `docs/DECISIONS.md`)
- BPF-23, BPF-13: with a list of programs, the agent's files are not mapped as code either. §6: `mem.map_exec`. E47, E48.
- CMT-06: git hooks outside of `.git`.
- TST-02, TST-05: test VMs have a memory limit, and complete systems are not tested on laptops.
- §12: what a list of programs does not stop.

**Changes in 0.11** (found while building step 3 of phase 3; reasons: `docs/DECISIONS.md`)
- BPF-09, BPF-19: what counts as an allowed program, where numbers of files repeat, and who looks them up.
- BPF-10: `lsm/unix_stream_connect`. A Unix socket has to be made in the sandbox, whatever its name is.
- BPF-11, BPF-12, BPF-14: from when on, and how the namespace is recognised.
- §7.2: a listed program in the project must not be writable. DMN-19, IPC-03: `SetProgram`. E44 to E46.

**Changes in 0.10** (D8 is decided; reasons: `docs/DECISIONS.md`)
- BPF-16, BPF-19: a rule finds a file by its way within the project's overlay file system. (dev, ino) only for honeytokens and programs. BPF-17, BPF-18: limits.
- BPF-05 to BPF-08a: directories move with the strictest rule beneath them, hard links need both ends, ACLs and attributes are decided.
- BPF-21: no overlay on top of the project. BPF-22: files outside of the project.
- §7.1, §7.2: `read_only`. `[fs]` rules are only about `/workspace`.
- BPF-10: abstract Unix sockets of the sandbox itself.
- DMN-19, IPC-03, LCH-02: rules are in force before the first program. E38 to E43.

**Changes in 0.9** (answers of the owner before phase 3; reasons: `docs/DECISIONS.md`)
- §7.2: the strictest rule wins, so ASK comes before ALLOW. POL-02, POL-04, POL-05: more exact.
- BPF-10, E37: the sandbox's own loopback on every port.
- BPF-07, BPF-08, BPF-09: what else has to be refused so that no rule can be evaded.
- CMT-06, LCH-12: sensitive files in every directory, and marked by `diff` until phase 5.
- §11: E19 belongs to phase 4, which builds the intent socket.
- BPF-16 and BPF-19 were open here (D8). See 0.10.

**Changes in 0.8** (wishes of the owner after phase 2; reasons: `docs/DECISIONS.md`)
- §11: phase 5 comes before phase 4.
- LCH-17, DOC-07, BPF-20: no crash report reaches the host, whatever kind of handler it has.
- LCH-18, DMN-18, E36: a limit for the disk space that the agent's changes take.
- LCH-10, E33: three questions to the terminal pass, which full-screen programs need.

**Changes in 0.7** (found while building step 5; reasons: `docs/DECISIONS.md`)
- DMN-17, PRX-01: systemd starts one proxy process for each sandbox, and keeps their connections while the daemon restarts.
- LCH-15: the agent starts only after its proxy has said that it is ready. LCH-06: the proxy variables, in both spellings.
- DMN-11: reached limits are recorded.
- PRX-02 to PRX-06: exact rules for requests, addresses and records. Nothing of the agent leaves before the connection is recorded.

**Changes in 0.6** (found while building step 3; reasons: `docs/DECISIONS.md`)
- LCH-07, LCH-10: no descriptor of the user's enters the sandbox, not even a pipe or a file.
- LCH-02, LCH-09: the state directory is prepared before the daemon is asked, so that a slow copy cannot make the stub give up.
- LCH-08, LCH-09, LCH-12: how a project is copied, `diff` without an ID, and `discard`.
- LCH-04: `/etc` lists what is shown instead of whole directories; tool directories are read-only overlays.
- LCH-17, INI-03: a crash in the sandbox does not start the host's crash handler. DOC-07: `doctor` checks the handler.
- INI-01, INI-05: init hides itself from the agent, and how a refused user namespace is noticed.

**Changes in 0.5** (conditions of the owner)
- §3.1, PKG-01 to PKG-03, DOC-06: all programs are one static file, with one process per role as before.
- LCH-16: a warning when a grant enables `nested_userns`. TST-05: Debian and Arch are added to the complete systems.

**Changes in 0.4** (decision D3 of the owner; measurements: `docs/DECISIONS.md`)
- INI-03: only the socket families that programs need are allowed; new escape test E35. TST-05: tests on complete systems.
- LCH-15, DMN-17, PRX-01: the launcher's stub makes the proxy's listener inside the sandbox's network, and the proxy takes it over. INI-02 and the forwarder are gone.

**Changes in 0.3** (approved by the owner; reasons: `docs/DECISIONS.md`)
- EVT-05: secrets in `argv` are masked before anything is written; a keyed hash of the original is kept.
- BPF-08a, BPF-10: extended attributes, ACLs and datagrams to Unix sockets are reported.
- LCH-05: longer list of things that are never present. LCH-10 to LCH-13: own pty, where grants may come from, read-only `diff`, resolving the agent command.
- INI-01, INI-03: the launcher drops the bounding set; `clone3` and `io_uring` return `ENOSYS`; more calls filtered; terminal injection blocked. INI-05: say why user namespaces are blocked.
- CMT-06: the grant path is sensitive. §12: more known limits. New escape tests E29 to E34.

**Changes in 0.2** (reasons and measurements: `docs/DECISIONS.md`)
- LCH-02, DMN-09, DMN-10: the daemon moves a waiting process into the cgroup; `CLONE_INTO_CGROUP` is not possible for an unprivileged launcher. New escape tests E26–E28.
- BPF-05 to BPF-08, BPF-16: changes to the file tree are hooked with `path_*` instead of `inode_*`; `file_open` skips the opens overlayfs makes internally.
- BPF-15: `tp_btf` tracepoints. DOC-04 states the measured capability set.
- DOC-01: `doctor` checks `CONFIG_SECURITY_PATH`.
- §6: `target.other_path` and the flag `EXEC_CHECK`, needed to describe renames and to tell an exec check from a completed exec.

Requirement keywords MUST / MUST NOT / SHOULD / MAY follow RFC 2119. Every requirement has an ID (e.g. `LCH-04`). Code comments, tests and commits reference these IDs.

---

## 0. Purpose and scope

The sandbox runs one AI coding agent (Claude Code, Codex, OpenCode, local-model agents) per task, in an isolated environment where:

1. Every filesystem, process and network action is observed from **outside** the sandbox, by the kernel.
2. Actions are allowed, denied or held for approval according to a **task-scoped policy** that can change while the task runs.
3. Kernel events are correlated with the agent's reported tool calls and declared intent.
4. Writes to the user's project are **staged**, checked, and only then committed or discarded.
5. Everything is written to a tamper-evident audit log.

### 0.1 In scope (v1)
- Linux x86_64 and aarch64, kernel ≥ 6.1, cgroup v2.
- Rootless sandboxes launched by an unprivileged user, supervised by one privileged host daemon.
- HTTP/HTTPS egress through a host-allowlisting proxy.

### 0.2 Out of scope (v1)
- macOS/Windows. These come later by running this engine in a managed Linux VM (Lima / WSL2).
- TLS interception and credential injection. Planned for Phase 6.
- gVisor tier. Planned for Phase 6.
- Defending against an attacker who already has root on the host, or who has a kernel exploit.
- Non-HTTP egress (raw TCP/UDP, SSH). Denied by default.

### 0.3 Design principles
- **Fail closed.** Unknown, unparseable, truncated or over-limit means deny.
- **Enforcement does not depend on the daemon being alive.** Kernel programs and maps stay pinned.
- **Kernel events are ground truth.** Anything the agent reports about itself is a claim, labelled untrusted.
- **One source of truth for policy.** A `TaskGrant` generates both the Cedar policies and the kernel maps, so they cannot drift.
- **Least privilege per component.** Only `thriantad` runs as root. Everything that parses sandbox-controlled data at volume either runs unprivileged or is strictly bounded.

### 0.4 Distributions
- **DST-01** Tier 1. All of v1 MUST work on every one of these, and complete-system tests (TST-05) run on them in CI in every phase:

| System | Mandatory access control | File system |
|---|---|---|
| Fedora, latest | SELinux enforcing | btrfs on LUKS |
| Ubuntu LTS, latest | AppArmor, user namespaces restricted | ext4 |
| Ubuntu LTS, the one before, with its HWE kernel | AppArmor, user namespaces restricted | ext4 |
| Debian stable | as installed | ext4 |
| Arch | as installed | ext4 or btrfs |
| Rocky Linux or AlmaLinux, latest major version | SELinux enforcing | xfs |
| openSUSE Tumbleweed | as installed | btrfs |

- **DST-02** Kernel 6.1 or later. systemd is the only supported init system in v1.
- **DST-03** It works with SELinux and AppArmor enforcing, with a policy or profile of ours where one is needed. The user is never asked to turn either off.
- **DST-04** btrfs, ext4 and xfs, each with and without LUKS: for the copy, for snapshots, for the disk limit (DMN-18) and for the write limit (DMN-20).
- **DST-05** `doctor` reports the distribution, kernel, init system, access control and file system, and says one of: `supported` (Tier 1), `not tested`, or `unsupported` with the reason, such as a kernel that is too old, no systemd, musl as the system's C library, or no `/usr` in the usual layout.
- **DST-06** A sandbox that would be weaker than on Tier 1 is never started without saying so.
- **DST-07** Planned, without tests or special work for now: openSUSE Leap, CentOS Stream, Linux Mint, Pop!_OS, Manjaro, NixOS, Alpine, Gentoo, Void.

---

## 1. Terminology

| Term | Meaning |
|---|---|
| Sandbox | One isolated environment for one task. Identified by `sandbox_id` (128-bit random, hex). |
| Task | The unit of work the user asked the agent to do. Has a `TaskGrant`. |
| TaskGrant | Declarative file listing what the task may touch (§7.1). |
| Sandbox cgroup | `/sys/fs/cgroup/thrianta.slice/sbx-<sandbox_id>.scope`, owned by root. It has the limits, and policies are keyed by its id. The agent is in `run` in it. |
| Tool-call cgroup | Child cgroup `.../sbx-<id>.scope/run/tc-<n>` created by the daemon for one wrapped tool call. |
| Lower / upper | Overlayfs layers: lower = read-only project snapshot; upper = the agent's writes. |
| Changeset | The diff of the upper layer at commit time. |
| Ask | A decision held for human approval. |
| Intent event | A tool-call or intent report sent by an adapter from inside the sandbox. Untrusted. |

---

## 2. Threat model

### 2.1 Assets
- The user's files outside the task scope (SSH keys, cloud credentials, browser profiles, other repos).
- The user's project integrity, including files that run code on the host later: `.git/hooks`, `.git/config`, CI workflows, `.envrc`, editor task files, package manifest scripts.
- Credentials and tokens.
- Integrity of the audit log and of the approval decisions.
- Host availability (CPU, memory, disk).

### 2.2 Adversaries (in scope)
- **A1 — Prompt-injected agent.** Behaves maliciously because of content it has read. Has full control of the code running inside the sandbox.
- **A2 — Malicious dependency or MCP server.** Code that the agent installs or runs.
- **A3 — Other unprivileged local users.** May try to talk to the daemon or read sandbox state.

### 2.3 Attacker goals to prevent
G1 read secrets outside scope · G2 write outside scope · G3 exfiltrate data over the network · G4 persist on the host (hooks, CI, shell rc) · G5 escape the sandbox or reach the daemon · G6 tamper with or flood the audit log · G7 spoof or auto-approve an ask · G8 exhaust host resources · G9 run unobserved.

### 2.4 Trust boundaries
```
[ sandbox processes ]  --(syscalls)-->  [ kernel: BPF-LSM + tracepoints ]  <--(maps / ringbuf)-->  [ thriantad (root) ]
[ sandbox adapters ]   --(intent.sock, untrusted)------------------------------------------------>  [ thriantad ]
[ sandbox processes ]  --(127.0.0.1:3128, a listener the proxy owns)--> [ thrianta-proxy (unprivileged) ] --> internet
[ user CLI ]           --(thriantad.sock, SO_PEERCRED)-------------------------------------------->  [ thriantad ]
```

---

## 3. Architecture

```
 ┌──────────────────────── Sandbox (unprivileged, one per task) ───────────────────────┐
 │  thrianta-init (PID 1)  →  agent (claude, codex, …)  →  tool processes              │
 │  /workspace = overlay(lower=snapshot, upper=staged)   netns: lo only → proxy        │
 │  /run/thrianta/intent.sock (untrusted intent channel)                               │
 └──────────────────────────────────────────┬───────────────────────────────────────────┘
                                            │ syscalls
 ┌──────────────────────────── Kernel ──────▼───────────────────────────────────────────┐
 │  BPF-LSM programs (allow/deny/ask inline)    tracepoints (exec, exit)                │
 │  cgroup/connect4|6, sendmsg4|6 hooks         ring buffer → events                    │
 │  cgroup v2 (limits, freezer)                 pinned maps under /sys/fs/bpf/thrianta  │
 └───────────────▲──────────────────────────────────────┬───────────────────────────────┘
        policy maps (generation-swapped)                 │ events
 ┌───────────────┴─────── thriantad (root, systemd) ─────▼───────────────────────────────┐
 │  sandbox registry · policy compiler (TaskGrant → Cedar + maps) · ask broker          │
 │  correlator (tool call ↔ events) · audit writer (hash chain + signed checkpoints)    │
 └───────▲────────────────────────▲────────────────────────────▲─────────────────────────┘
         │ thriantad.sock          │ intent.sock (per sandbox)   │ egress decisions
   thrianta CLI / run         adapters (hooks)           thrianta-proxy (unprivileged)
```

### 3.1 Components

| Component | Privilege | Role |
|---|---|---|
| `thriantad` | root, systemd unit | Loads BPF, owns maps, creates cgroups, brokers asks, writes audit. |
| `thrianta-run` | invoking user | Builds namespaces/mounts, spawns `thrianta-init` into the sandbox cgroup, runs commit. |
| `thrianta-init` | inside sandbox | PID 1: hardening, seccomp, reaps zombies, execs the agent. |
| `thrianta-proxy` | dedicated user `thrianta-proxy` | HTTP CONNECT/forward proxy; reports to the daemon. One process per sandbox. |
| `thrianta` CLI | invoking user | `doctor`, `run`, `approve`, `sandbox ls|kill|commit|discard`, `audit verify`. |
| BPF programs | kernel | Enforcement and telemetry. |

All of them are roles of one program file, `thrianta-sandbox`: `daemon`, `proxy`, `init`, and the CLI with the launcher.
- **PKG-01** The file is statically linked, so the same one runs on every distribution.
- **PKG-02** It is installed as `/usr/bin/thrianta-sandbox`, owned by root, mode 0755, without setuid bits and file capabilities. Nobody but root can write to it or to a directory above it.
- **PKG-04** Packages for v1: rpm (Fedora, Rocky Linux and AlmaLinux, openSUSE), deb (Debian, Ubuntu) and pacman (Arch). Removing one leaves no process, mount, cgroup, pinned BPF object, user or file behind.
- **PKG-03** One file does not mean one process. Every role runs as its own process, started with its own user and privileges, and no role turns into another. Inside the sandbox the file is bind-mounted read-only.

---

## 4. Repository layout and toolchain

```
sandbox/
  CLAUDE.md
  docs/SANDBOX_SPEC.md          (this file)
  docs/DECISIONS.md             (append-only design decision log)
  Cargo.toml                    (workspace)
  crates/
    thrianta-common/            event schema, TaskGrant types, IPC protocol, errors
    thrianta-sys/               ONLY crate allowed to use `unsafe`: clone3, pidfd, openat2, mount API, seccomp, close_range
    thrianta-bpf/               bpf/*.bpf.c + libbpf-cargo skeletons + loader
    thrianta-policy/            TaskGrant → Cedar policy sets + kernel map entries; decision API
    thrianta-audit/             hash-chained writer, checkpoint signer, verifier
    thrianta-commit/            changeset extraction, validation, apply
    thriantad/
    thrianta-run/
    thrianta-init/
    thrianta-proxy/
    thrianta-cli/
  tests/integration/
  tests/escape/                 adversarial suite (§10.2); never skipped
  fuzz/                         cargo-fuzz targets (§10.3)
  vm/                           virtme-ng config for privileged tests
  packaging/systemd/thriantad.service
```

| Item | Choice | Reason |
|---|---|---|
| Userspace | Rust stable, 2024 edition | The root daemon parses untrusted input; memory safety matters. |
| BPF | C, CO-RE, clang ≥ 17, libbpf-rs + libbpf-cargo | Best-documented path for LSM hooks. |
| Policy | `cedar-policy` crate | Deterministic, analysable. |
| Serialization | serde + `serde_json` (events, IPC), `toml` (TaskGrant) | |
| Crypto | `sha2`, `ed25519-dalek`, `rand` (OS RNG) | Audited crates only. |
| Async | tokio (daemon, proxy only) | |
| Min kernel | 6.1 | BPF LSM 5.7, `openat2` 5.6, unprivileged overlay with `userxattr` 5.11, `close_range` 5.9, proc `subset=pid` 5.8, `bpf_loop` 5.17. |

BPF C sources MUST declare a GPL-compatible license (`"Dual BSD/GPL"`), because `bpf_d_path` and other helpers are GPL-only. Userspace licensing is unaffected.

---

## 5. Component requirements

### 5.1 `thrianta doctor` (Phase 0)

- **DOC-01** Report as JSON plus a human summary: kernel version, arch, BTF present (`/sys/kernel/btf/vmlinux`), `bpf` in `/sys/kernel/security/lsm`, cgroup v2 mounted and controllers available, unprivileged user namespaces allowed (`kernel.unprivileged_userns_clone`, `user.max_user_namespaces`, AppArmor userns restriction on Ubuntu), overlayfs mountable inside a userns, `openat2` available, `io_uring` sysctl state, filesystem type of the project dir (btrfs/xfs reflink support), and `CONFIG_SECURITY_PATH` (the `path_*` LSM hooks of BPF-06 to BPF-08; required for tier `full`).
- **DOC-08** Report the verdict of DST-05 as well.
- **DOC-02** Output a `tier` field: `full` (BPF LSM available), `fallback` (no BPF LSM: Landlock + seccomp only, reduced guarantees), or `unsupported`, with the reason for each failed check.
- **DOC-03** For each failed check, print the exact remediation. For missing BPF LSM: show the current `lsm=` list and the same list with `bpf` appended. It MUST NOT apply any change itself.
- **DOC-04** Determine empirically, and print, the minimum capability set `thriantad` needs to load and attach the programs. Record the result in `docs/DECISIONS.md`. Measured on 6.1, 7.0 and 7.3: `CAP_BPF CAP_PERFMON CAP_NET_ADMIN`.
- **DOC-05** `thrianta doctor --unload` unpins and detaches all Thrianta BPF programs and maps. This is the developer kill switch.
- **DOC-06** Warn if the program file, or a directory above it, can be written by someone other than root, or if the file has setuid or setgid bits or file capabilities (PKG-02).
- **DOC-07** `doctor` warns when crashes are reported to a service on a socket and there is no BPF LSM to keep those in a sandbox from it (LCH-17).

### 5.2 `thriantad` (daemon)

**Process and hardening**
- **DMN-01** Runs as root under systemd with: `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateTmp=yes`, `ProtectKernelModules=yes`, `RestrictAddressFamilies=AF_UNIX AF_NETLINK`, `MemoryDenyWriteExecute=yes`, `LockPersonality=yes`, `RestrictRealtime=yes`, `ReadWritePaths=/var/lib/thrianta /run/thrianta /sys/fs/cgroup/thrianta.slice /sys/fs/bpf/thrianta`, and `CapabilityBoundingSet=` set to exactly the set from DOC-04.
- **DMN-02** `umask 077`. State lives in `/var/lib/thrianta` (root, 0700). Signing key at `/var/lib/thrianta/keys/audit.ed25519` (root, 0400).
- **DMN-03** BPF programs and maps MUST be pinned under `/sys/fs/bpf/thrianta/`. When the daemon restarts it MUST reattach to the pinned objects and reconcile against existing `sbx-*` cgroups. It MUST NOT reset policy for live sandboxes. This also holds when another version takes over:
  - The new programs are attached beside the old ones, which are removed only when the new ones are proven to run. There is no moment without a complete set.
  - Before a new program is attached, every map that it uses is there and filled for every live sandbox. It never sees an empty table of rules.
  - Rules in a layout that the new version does not know are refused while a sandbox is alive, with the reason. They are never dropped.
  - An upgrade that fails takes away only what it had added.
  - What the rules are made from is kept in `/var/lib/thrianta/sandboxes/`: the text of the grant, what was added (POL-08), and the numbers of the project and the programs. A new version reads and compiles all of it, with the check of POL-05, before it changes anything in the kernel. If it cannot, and that sandbox is alive, it does not start.
  - The daemon tells systemd that it is ready only after it has taken over. The installer waits for that, and puts the version from before back if it fails.
- **DMN-04** While the daemon is down, the kernel keeps enforcing the last policy. Ask decisions resolve to deny in the kernel (§5.3 BPF-09).

**Control socket**
- **DMN-05** `/run/thrianta/thriantad.sock`, mode 0660, group `thrianta`. Users in that group may create sandboxes.
- **DMN-06** Authenticate every connection with `SO_PEERCRED`, then open a pidfd for the peer pid and use it for every later check (no raw pid reuse).
- **DMN-07** Reject any peer whose cgroup is inside `thrianta.slice`. Sandboxed processes MUST never be able to use the control socket, even if they found a path to it.
- **DMN-08** Users can only see and act on sandboxes they created (owner uid check), except root.

**Sandbox lifecycle**
- **DMN-09** `CreateSandbox(grant)` arrives together with a pidfd of the launcher's stub process (LCH-02), sent via `SCM_RIGHTS`:
  1. Validate the grant (§7.1).
  2. Check the stub, always through its pidfd: all its uids equal the peer's uid; it is a direct child of the requesting peer; it is not in `thrianta.slice`; the pidfd is still alive after these facts were read.
  3. Generate `sandbox_id` from the OS RNG.
  4. Let systemd create the sandbox cgroup, as a transient scope in `thrianta.slice` (`StartTransientUnit`) with `Delegate=yes` and the limits as properties: `memory.max`, `memory.swap.max=0`, `pids.max`, `cpu.max` from the grant or defaults (§7.1). A process of the daemon's own, without capabilities, is the first in it, so that step 5 comes before the agent, and keeps it until DMN-11 is done. Then read the limits back from the kernel. If one differs, or `thrianta.slice` is not the cgroup that the BPF programs are attached to, or systemd does not answer: fail. Only on a machine without systemd (test VMs) the daemon creates the same layout itself.
  5. Compile and load policy maps keyed by the cgroup id. This MUST complete before step 6.
  6. Write the stub's pid to `run/cgroup.procs`. Then verify again that the pidfd is alive and that `/proc/<pid>/cgroup` is the target. If not, kill the sandbox and fail.
  7. Reply. The launcher then releases the stub.
- **DMN-10** The sandbox cgroup and all its children MUST be owned by root and MUST NOT be delegated to any other user. (`Delegate=yes` in DMN-09 leaves them to the daemon, which is root.) They MUST NOT be part of the daemon's own unit: the end of the daemon ends no sandbox. `systemctl stop thrianta.slice` ends all. The sandbox cannot create, migrate out of, or modify cgroups. Only the daemon moves processes into it.
- **DMN-11** Teardown (`kill`, wall-clock limit, or the agent exits): write `cgroup.kill` in `run`, wait for that to empty, remove policy map entries, read what reached a limit, then end the process that keeps the scope and remove the cgroup. Keep the upper dir until commit or discard. The record of the end (`sandbox.killed`) says how often the sandbox reached its process limit, and how many of its processes were killed at its memory limit.
- **DMN-12** Tool-call cgroups (`tc-<n>`) are created only by the daemon on request from an adapter shim (§5.8), up to 4096 per sandbox. They inherit the sandbox policy.

**Ask broker**
- **DMN-13** When an ask event arrives:
  1. Freeze the sandbox cgroup (`cgroup.freeze=1`).
  2. Queue the ask.
  3. Notify approvers.
  4. On approve: insert a scoped allow entry (one-shot, or task-scoped if the user chooses) and unfreeze.
  5. On deny or timeout (default 120 s, `options.ask_timeout_s`): unfreeze, and record the denial.

  More exactly:
  - An ask in the kernel is a denial at once, and the pause follows when the daemon has read the event. Nothing waits in a kernel program, so the agent has to try again after a yes. A connection waits in the proxy (PRX-03).
  - A yes to a file is for its exact name, for every kind of change of it, and not for what is in it. It turns ASK into ALLOW for this name, and changes no other answer. If an operation has two names, one answer is for both, and only if a yes is all that is missing.
  - What is in a directory moves with it. So moving one is covered only by a yes to exactly that question, and not by a yes to making, deleting or changing the directory.
  - *Once* ends 10 s after it was first used, and after 10 minutes if it was not. The kernel measures it. *For the task* ends with the sandbox, or when a rule is added about the same place (POL-08). A no can be for the task, too: then it is not asked again.
  - Some questions about connections can only be answered once (`Ask.once`): those that come from a secret that was read, or from publishing. The yes is for the connection that waited first, and the daemon takes none for the task. Others to the same host wait until that one is in the log, 10 s at most, and are decided about then. An earlier yes for the task stays.
  - The same question is asked once at a time. What cannot be shown completely, or named by a rule (BPF-18), is refused without a question. So is what the kernel saw before the last answer.
  - At most 64 answers for the task of each kind are kept for a sandbox. The oldest are asked about again.
  - A question that is open when the daemon ends is a no. The sandbox stays paused until `resume`, so that the user learns about it. What was approved stays approved, and for no longer than before.
- **DMN-14** Approvals MUST come only from the control socket (`thrianta approve`) or a later desktop UI. They MUST NEVER be read from the agent's stdin, tty or any channel the sandbox can reach.
- **DMN-15** Rate limit: more than 10 asks in 60 s from one sandbox → auto-deny further asks for 5 minutes, keep the sandbox frozen, and alert. All open ones are denied as well. Only `resume` ends the pause. For the rest of the 5 minutes, there are denials without questions.
- **DMN-21** If the engine finds a reason in what happened, and not in a question (more than 20 refused connections in 60 s), the sandbox is paused until `resume`. That answers no open question, and an answer does not end this pause. It outlives a restart of the daemon.
- **DMN-16** Everything the sandbox controls (paths, argv, hostnames, tool names, intent text) MUST be escaped before display (§9.6).

**Network**
- **DMN-17** The daemon accepts the listener of LCH-15 (`SetListener`) once per sandbox, and only on the connection that created the sandbox. It checks that it is a listening TCP socket on 127.0.0.1:3128 in another network namespace than its own (`SO_NETNS_COOKIE`).
  - It then connects to `/run/thrianta-proxy.sock` (root only, mode 0600), for which systemd starts one proxy process (`Accept=yes`). So the daemon needs no privilege to run something as another user. It sends the listener, the sandbox's id and its network rules, closes its own copy, and waits for the proxy to be ready.
  - systemd's descriptor store holds these connections while the daemon restarts (DMN-03).
  - When the sandbox's processes are gone, the daemon closes the connection, waits up to 3 s for the last records, and the proxy ends. The network namespace lives for as long as a copy of the listener is open.
  - If a proxy ends early, its sandbox has no network any more, and this is recorded. It is not started again.

**Disk space**
- **DMN-18** The daemon pauses a sandbox (`cgroup.freeze`) that takes more than `limits.upper_mb`, or when less than 5 % of its file system is free, in bytes or in files, whoever filled it. The launcher measures (LCH-18), because the daemon has no right to look into the user's directories, and the daemon decides.
  - If no report arrives for 10 s, the sandbox is paused as well. This ends with the next report. Everything else ends only when the user says so: `thrianta-sandbox resume ID`, with `--upper-mb N` for a new limit. It is refused for as long as there is a reason to pause.
  - Limit and state survive a restart of the daemon. `kill` and the time limit work on a paused sandbox.
  - A sandbox can be paused for its disk space and for a question at the same time. It goes on when no reason is left. It is frozen before this is saved, and goes on after it, so a daemon that ends in between leaves it paused.
  - Pausing, going on and new limits are recorded (`sandbox.frozen`, `sandbox.thawed`).

- **DMN-20** (after the first release) The daemon limits how fast a sandbox writes to the disk that holds its changes, with `io.max` of its cgroup, to `limits.write_mbps` (200 by default). With the time between two reports (LCH-18), that bounds by how much `upper_mb` can be passed. What takes space without writing is refused (INI-03).

**Rules before programs**
- **DMN-19** The daemon accepts the project's directory (`SetProject`, a descriptor) once per sandbox, and only on the connection that created it. It checks that it is a directory on an overlay file system, and puts the grant's rules in force for that file system. Until then, no program can be started in an isolated sandbox. A failure ends the sandbox. Before that, on the same connection, it accepts the programs of `exec.allow` (`SetProgram`): regular files only, not more than the grant lists and `thrianta-init`, and only if it lists some. The launcher says which of them are in `exec.jit`.

### 5.3 BPF programs

**General**
- **BPF-01** Every program's first action: resolve the current cgroup id. If it is not a sandbox or tool-call cgroup (lookup in `sbx_by_cgid`; for tool-call cgroups use `bpf_get_current_ancestor_cgroup_id` at the sandbox level), `return 0` immediately. Host processes must see no behaviour change.
- **BPF-02** All kernel struct reads use `BPF_CORE_READ`. All loops are bounded. Every map lookup result is NULL-checked. Compile with `-O2 -g -Wall -Werror`.
- **BPF-03** Policy is versioned per sandbox. The daemon fills a new map for generation N+1 and puts it in the place of the old one, in one step (`BPF_MAP_TYPE_HASH_OF_MAPS`). No half-applied policy is ever visible.
- **BPF-04** Events go through one `BPF_MAP_TYPE_RINGBUF` (default 16 MiB). A full buffer increments a per-sandbox `dropped` counter. Enforcement does not depend on event delivery.

**Hooks (enforce + emit)**

| ID | Hook | Enforces | Emits |
|---|---|---|---|
| BPF-05 | `lsm/file_open` | Write-mode opens outside write scopes → deny; `O_TRUNC` is one, and `O_TMPFILE` creates a file. Opens of protected entries → ask or deny. Opens that overlayfs makes internally are skipped, by the rule in BPF-16a only. | Writes: always. Reads: always for protected/honeytoken/sensitive classes; otherwise first access per (sandbox, inode) via an LRU dedup map. |
| BPF-06 | `lsm/path_mknod` (also called for files created by `open` and for Unix sockets), `lsm/path_mkdir`, `lsm/path_link`, `lsm/path_symlink` | Create outside write scope → deny. A hard link also needs write permission for the file itself. | Always |
| BPF-07 | `lsm/path_unlink`, `lsm/path_rmdir`, `lsm/path_rename` | Outside write scope or protected → deny/ask, for both ends of a rename or link. A directory moves with the strictest rule of anything beneath its source and destination, and only where all of it may be written. A directory above an entry of `ask`, `read_only` or `deny` is not removed, and nothing but a directory is made in its place → deny | Always |
| BPF-08 | `lsm/path_chmod`, `lsm/path_chown`, `lsm/path_truncate` | Setting setuid/setgid bits → deny, also on a new file (BPF-05, BPF-06). Mode/owner changes and truncation outside scope → deny. | Always. Truncation is reported as `file.open_write`. |
| BPF-08a | `lsm/inode_setxattr`, `lsm/inode_removexattr`, and where they exist (6.2 and later) `lsm/inode_set_acl`, `lsm/inode_remove_acl` | Outside write scope or protected → deny/ask, as for chmod. overlayfs calls these hooks again for the backing file. That call is on another file system and MUST NOT be decided. | Always, as `file.setattr` with the attribute's name |
| BPF-09 | `lsm/bprm_check_security` | Exec allowlist by (dev, ino) when `exec.mode = "allowlist"`; `exec.allow_workspace` controls programs in all places that the agent can write to: the project, file systems made in the sandbox, and memory. A script and its interpreter are both checked, and so is a loader (`ld.so`) that is started by itself. Before the rules are in force → deny (DMN-19). An ask is always a denial first (DMN-13), so nothing waits for the daemon. | Always, with argv (bounded) |
| BPF-10 | `lsm/socket_connect`, `lsm/unix_stream_connect`, `lsm/unix_may_send`, `cgroup/connect4`, `cgroup/connect6`, `cgroup/sendmsg4`, `cgroup/sendmsg6` | Only 127.0.0.0/8 and ::1 allowed, on every port: the sandbox's own network, where the proxy listens. The network must belong to a user namespace of the sandbox, so a socket from the host's network reaches nothing. AF_UNIX connect and datagrams: only to a socket that a process of the same sandbox made (its cgroup), under a path or an abstract name, and not if `deny` protects the path. Everything else → deny, `0.0.0.0` and `::` as well. Binding is not restricted. | Denials always; allowed connects deduped |
| BPF-11 | `lsm/sb_mount`, `lsm/move_mount`, `lsm/sb_pivotroot` | Deny unless `nested_userns` is enabled in the grant (then allow only in a mount namespace of the agent's own, which belongs to a user namespace below that of the sandbox: level 2 or more). The launcher's own mounts come before the rules. | Always |
| BPF-12 | `lsm/ptrace_access_check` | Deny if the target is outside the same sandbox cgroup. The kernel asks this for most of `/proc/PID` as well. Inside: BPF-24 | Denials |
| BPF-13 | `lsm/file_mprotect`, `lsm/mmap_file` | As BPF-23 for a mapped file, and as BPF-24 for memory. Otherwise — (observe) | Memory that is made executable, with the program, once per process |
| BPF-23 | `lsm/mmap_file`, `lsm/file_mprotect` | When `exec.mode = "allowlist"` and `exec.allow_workspace` is off: mapping a file as code → deny, unless it lies on a file system of the host, on one that the launcher made read-only as a whole, or is listed in `exec.allow` and in the project where the agent cannot change it. Mount flags MUST NOT be used for this, as an agent with `nested_userns` sets its own. For a mapping of an overlay's file, the file that the process mapped counts (`backing_file.user_path`), not that of the layer below. | Denials, as `mem.map_exec` |
| BPF-24 | `lsm/mmap_file`, `lsm/file_mprotect`, `lsm/file_open`, `lsm/ptrace_access_check`, `lsm/ptrace_traceme`, `lsm/bprm_committing_creds`, `lsm/task_alloc` | When the grant is strict (§7.1): executable memory without a file, and private pages of a file that were or can be written to → deny, unless the task runs a program in `exec.jit`. That MUST be decided when the program is started, from the device and inode number of the executed file (of a script: its interpreter), once the exec can no longer fail; kept with the task; copied to new tasks; and replaced at every exec. It MUST NOT depend on anything that a process can change, such as `mm->exe_file`. A task about which nothing is known → deny. Files in memory and shared memory stay with BPF-23. Opening `/proc/PID/mem` for writing, and tracing a process → deny for every program, as both write to code that was checked. A process may read its own memory there | Denials, as `mem.wx` once per process and program, with the program's name and `exec.jit`. At the end of the run, the launcher repeats those of programs that then failed. The others as `file.open_write` and `proc.ptrace` |
| BPF-14 | `lsm/bpf`, `lsm/perf_event_open`, `lsm/kernel_module_request` | Deny. Modules: once the rules are in force, as the launcher's mounts may need one | Always |
| BPF-15 | `tp_btf/sched_process_fork`, `tp_btf/sched_process_exec`, `tp_btf/sched_process_exit` | — | Process lineage (pid, ppid, start time), argv of completed execs. Forks go to the daemon only; they tell it which program a new process runs. Classic `tp/` needs `CAP_SYS_ADMIN` on 6.1 and MUST NOT be used. |

**Path handling**
- **BPF-20** `lsm/socket_create`: a Unix socket that the kernel itself makes in the name of a process in an isolated sandbox is refused, always. The kernel does this only to report a crash (LCH-17).
- **BPF-16** Decisions about files of the project use the way within its overlay file system: from the file up to the top of that file system (max depth 64), then name by name down the tree of rules. Mounts and `chroot` do not change it. The program finds the file system by its device number (DMN-19). `inode_*` hooks MUST NOT be used for path decisions, as overlayfs calls them a second time for the backing file system; BPF-08a is the exception.
  - Reported paths have at most 512 bytes. For files of the project they are the way above, after `/workspace`. For others, `file_open` and `bprm_check_security` use `bpf_d_path`, and all other hooks a bounded walk over dentries and mounts, on every kernel, because `bpf_d_path` is refused there on 6.1 and in `path_mknod` everywhere.
- **BPF-16a** A `file_open` call is overlayfs-internal, and skipped, only if (a) the file's inode is not the inode of its path (`f_inode != f_path.dentry->d_inode`), or (b) its mount belongs to no namespace because the kernel made it (`mnt_ns == MNT_NS_INTERNAL`) and the file system is not a kernel-only mount (`SB_KERNMOUNT` clear). A process cannot name a file on such a mount. File mode flags MUST NOT be used for this.
- **BPF-17** Too deep, a way that does not fit together, or a project that ignores case in names: the file is unknown, and that is denied. Only reading is allowed, if the grant lets everything be read. A reported path that is too long is marked as such and does not change the decision.
- **BPF-18** Write scopes are prefix rules (§7.1: kernel globs are prefixes only). Whole names are compared: `/workspace/src` does not match `/workspace/srcx`. A rule is at most 32 directories deep, with names of up to 127 bytes. Longer ones are refused with the grant.
- **BPF-19** Honeytokens and allowed programs are matched by (dev, ino), filled in by the daemon at sandbox start. Files of the project are not: their inode number changes with the first edit.
  - The numbers are those that the kernel's programs see. On btrfs, `stat` reports another device, so the daemon asks the kernel, by a BPF program that is attached to nothing.
  - The launcher looks each program up inside the new root and hands over a descriptor (`SetProgram`, before `SetProject`). A link in the project is not followed out of it. What is missing then can never be started, and the launcher says so.
  - Numbers repeat: that of a deleted file, and on btrfs those of different subvolumes. So a listed program in the project counts only where the grant does not let the agent change files.
- **BPF-21** `lsm/sb_set_mnt_opts`: a file system on top of an overlay (`s_stack_depth` ≥ 2) is refused in an isolated sandbox. The kernel would open the project's files by itself, and no rule would apply. Internal opens of the project's files are refused as well.
- **BPF-22** Files outside of the project: reading is allowed, as only what LCH-04 shows is there. Changing is allowed on file systems that belong to a user namespace of the sandbox, on the kernel's own, and for devices and named pipes. On the host's file systems it is denied.

### 5.4 `thrianta-run` (launcher)

- **LCH-01** Runs as the invoking user. MUST refuse to run as root (it would turn the user namespace into real root).
- **LCH-02** Flow:
  1. Check the grant and the project (LCH-05, LCH-11) and prepare the state directory and the snapshot (LCH-08, LCH-09). Then fork a stub. It waits and does nothing else: no namespaces, no exec. It exits if it gets no reply within 5 s or the launcher dies.
  2. `CreateSandbox` over the control socket, with a pidfd of the stub (DMN-09). The daemon moves the stub into the monitored cgroup.
  3. Release the stub. It checks that it is in the cgroup the daemon named, and exits if not.
  4. The stub creates the namespaces `CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWCGROUP`. Its child, the first process of the sandbox, sets up the mounts (LCH-04), hands the programs of `exec.allow` and the project's directory to the launcher, which passes them on to the daemon (`SetProgram`, `SetProject`, DMN-19), and waits for the answer. Then it drops all capabilities and execs `thrianta-init`. The stub drops its own and waits. No code runs unmonitored.
- **LCH-03** UID mapping, Phase 2–4: sandbox uid/gid 1000 → the invoking user's uid/gid, single-id mapping, `setgroups` denied. Phase 5: map to a subordinate range from `/etc/subuid` via `newuidmap`/`newgidmap` (HRD-01). The agent never runs as uid 0 inside the userns.
- **LCH-04** Mount layout. New tmpfs root, `pivot_root`, old root detached with `MNT_DETACH`:

| Path | Source | Flags |
|---|---|---|
| `/` | tmpfs (64 MiB) | nosuid, nodev |
| `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64` | ro bind from host (symlinks preserved) | ro, nosuid, nodev |
| `/etc` | in the root tmpfs: generated `passwd`, `group`, `hosts`, `hostname`, `nsswitch.conf`, plus ro binds of a fixed list of public files (certificates, linker cache, time zone, `alternatives`, …). Never a directory that can hold keys, such as `ssl/private`. No `resolv.conf` | ro, nosuid, nodev |
| `/workspace` | overlay `lowerdir=<snapshot>,upperdir=<state>/upper,workdir=<state>/work,userxattr` | nosuid, nodev |
| `/home/agent` | tmpfs (256 MiB) + honeytokens (§5.9) + agent config files declared in the grant (ro binds of single files) | nosuid, nodev |
| `/tmp` | tmpfs (grant limit, default 1 GiB) | nosuid, nodev |
| `/proc` | new procfs, `subset=pid`, `hidepid=invisible` | nosuid, nodev, noexec |
| `/dev` | tmpfs with bind nodes `null zero full random urandom tty` + new `devpts` (`newinstance,ptmxmode=0666`) + `shm` tmpfs | nosuid, noexec |
| `/run/thrianta/intent.sock` | this sandbox's intent socket (ADP-01), made in the root tmpfs, 0600 | ro, nosuid, nodev |
| `/run/thrianta/thrianta-sandbox` | ro bind of the program itself, for its role `init` | ro, nosuid, nodev |
| extra ro binds | from the grant (`~/.cargo/bin`, `~/.nvm/...`), `~` becomes `/home/agent`. Directories as a read-only overlay, so that sockets in them lead nowhere; single regular files as a bind; nothing else | ro, nosuid, nodev |

- **LCH-05** MUST NOT mount `/sys`, the host `/proc`, the host home directory, `/run/user/<uid>`, the D-Bus socket, the Docker/Podman socket, the SSH agent socket, the GPG agent socket, `thriantad.sock`, `/tmp/.X11-unix`, `/run/podman`, `/var/run/libvirt`, containerd sockets, `~/.kube`, `~/.docker`, or the devices `/dev/kvm`, `/dev/dri`, `/dev/input`, `/dev/snd` and `/dev/fuse`. A test checks the full list (E30). A project or an extra bind that would show one of them, or a directory that contains one, is refused. This is checked by identity (device and inode) on the very descriptor that is mounted, so that no symlink or second name helps.
- **LCH-06** Environment is cleared and rebuilt from an allowlist: `PATH HOME=/home/agent USER LANG TERM TZ`, `HTTP_PROXY HTTPS_PROXY NO_PROXY` in upper and lower case, `npm_config_foreground_scripts=true` (npm 9 needs it, as `/proc` lists no CPUs), plus variables declared in the grant, which cannot replace those that are set here. `SSH_AUTH_SOCK`, `DBUS_SESSION_BUS_ADDRESS`, `XDG_RUNTIME_DIR`, `*_TOKEN`, `*_KEY`, `*_SECRET` are never forwarded unless named explicitly in the grant (and then logged).
- **LCH-07** No descriptor of the user's enters the sandbox: through `/proc/self/fd/0`, the agent could open a file again for writing that it was given for reading. Its 0 to 2 are its own terminal (LCH-10) or its own pipes, and the launcher copies the bytes. `close_range(3, ~0, CLOEXEC)` before exec; init closes the one descriptor it needs (INI-05) before it starts the agent.
- **LCH-08** Snapshot, the best that the file system can do:
  - The project is a btrfs subvolume without others inside: a read-only snapshot.
  - Files can be shared (btrfs, xfs): a reflink copy. Extended attributes stay behind, as some have a meaning for overlayfs. Files that the user cannot read are left out, with a message.
  - Otherwise the project itself, read-only, with a printed warning that the user must not edit it during the task. If another file system is mounted inside it, the kernel refuses this, and the launcher says why.

  Record each lower file's hash manifest (lazily, on commit) for conflict detection. For the last kind only the start time in `meta.json` is known, so anything that changed later counts as a conflict.
- **LCH-09** Sandbox state dir: `$XDG_STATE_HOME/thrianta/sandboxes/<sandbox_id>/` (0700) containing `upper/`, `lower/` (the copy, if there is one), `work/`, `root/`, `empty/`, `grant.toml` (copy), `meta.json` and `lock`, which is held for as long as the sandbox lives. Kept when the agent changed something, otherwise removed at the end.
- **LCH-10** The sandbox gets its own pty. The launcher relays between it and the user's terminal, and never passes the user's tty in. From the sandbox it drops escape sequences that act on the user's machine instead of drawing: OSC 52 (clipboard), other OSC except window titles, DCS, APC, PM, and requests that make the terminal type an answer. Titles are escaped and capped. Three requests pass: cursor position, primary and secondary device attributes, and colour queries (OSC 4, 10, 11, 12 with `?`). Only if input and output are the same terminal, at most 50 a second, and answers that arrive after the end are discarded. The terminal's modes are put back however the sandbox ends.
- **LCH-11** A grant file inside the project directory is refused, whether it is reached directly or through a symlink: the agent of an earlier run could have written it.
- **LCH-12** `thrianta-sandbox diff ID` lists what changed in `upper/`, and `diff` the sandboxes that left changes. Read-only: it opens files as CMT-01 does, escapes everything it prints, and never applies anything. What cannot be read becomes a line of its own and never ends the list. Sensitive files (CMT-06) are marked with a `!` and counted by name. `diff ID PATH` shows the changed lines there. `thrianta-sandbox discard ID` removes a sandbox that has ended.
- **LCH-13** The agent command is looked up inside the new root after `pivot_root`, never on the host.
- **LCH-14** Where AppArmor restricts user namespaces (Ubuntu), a profile for `thrianta-sandbox` is installed with the package. This is documented as an installation step. The launcher only reports that it is missing.
- **LCH-15** Right after it created the network namespace, the stub brings up `lo`, listens on 127.0.0.1:3128 and sends the listener to the daemon through the launcher. It closes its own copy and waits until the daemon says that the proxy is ready; only then PID 1 is started. So no process in the sandbox ever holds the listener. If any of this fails, the agent does not start.
- **LCH-16** `nested_userns` is off by default. When a grant enables it, the launcher prints a warning before the agent starts: the agent can then reach much more kernel code, such as mounting and network configuration, where most sandbox escapes were found.
- **LCH-17** A crash in the sandbox MUST NOT start the host's crash handler, which runs as root. `RLIMIT_CORE` is 1, which the kernel takes as "no dump" also when the handler is a program; INI-03 keeps the agent from lowering it. A handler on a socket (`core_pattern` with `@`, Linux 6.16 and later) is contacted in spite of that, so BPF-20 keeps the kernel from making the socket for it.
- **LCH-18** A process of the launcher, outside of the sandbox, measures about twice a second how much disk space the agent's changes take, and reports it to the daemon (DMN-18). The agent starts only after the first report.
  - Ten times a second it looks at the free space, at what the sandbox has written, and at what waits in memory. If these say that the limit is passed, it measures at once.
  - If the disk does not answer for 5 s, or if these signs say for 1 s that the limit is passed and no measurement is done, it reports that it cannot tell. The sandbox is paused until it can. The process that reports never waits for the disk itself.
  - It counts blocks in `upper/` and `work/`, at least 4 KiB for each entry, and files that are deleted but still open. For this it joins the sandbox's user namespace, with the right to read any file of the user's in it, so that the agent cannot lock it out.
  - Counting pauses for 20 times as long as it took. In between, falling free space makes it count again at once.
  - If the process ends, the sandbox ends. If the daemon does not answer and there is a reason to pause, the sandbox ends, too.
  - The launcher does not start a sandbox where less than 5 % is free.
- **LCH-19** A task is a `review` or a `change`. In a review, the agent can change nothing in the project and no question offers it: for everybody who reads the grant, `write` and `ask` of `[fs]` are empty.
  - `run --kind` says which, or `kind` in `[task]`. If both do and differ, no sandbox starts.
  - If neither does, `run` asks once, before anything of the sandbox exists. Only the words `review` and `change` are an answer. Without one, the agent does not start. If the grant allows no changes, it is a review, and nothing is asked.
  - Without a terminal and without a kind, no sandbox starts. That a task is a change MUST NOT be assumed.
  - `run --task TEXT` makes the grant for this start from the one that counts, the project and the user's ceiling (IBAC-10, IBAC-36). It allows no more than that grant but for registries of the ceiling. The user sees it and agrees before anything of the sandbox exists. Without a terminal, only `--yes` agrees, and then without the hosts that have to be picked. A `--task-file` in the project is refused, as an agent can have written it.
  - The launcher looks into each `.npmrc` of the project before the agent starts, and says which hold no credential (NET-06): the one at the top, and with `--task` all that the scan finds. It follows no links. One that it cannot read counts as a secret. The daemon gets names, and no values.
  - In a review, variables for the common tools send what they build and cache to `/tmp` of the sandbox (`CARGO_TARGET_DIR`, `npm_config_cache`, `PYTHONPYCACHEPREFIX` and others), so that tests can run. Those that the grant passes win.

### 5.5 `thrianta-init` (PID 1 inside the sandbox)

- **INI-01** Order:
  1. Set `PR_SET_NO_NEW_PRIVS`.
  2. Verify that all capability sets, including the bounding set, are empty, and exit if not. The launcher's child drops them just before it execs init, because init no longer can.
  3. `setresuid`/`setresgid` to 1000.
  4. Install the seccomp filter (INI-03).
  5. Fork and exec the agent command (argv array, never a shell string).
  6. Reap children; exit with the agent's status.

  Before step 4 it makes itself non-dumpable: the agent has the same uid, and must not read or trace it.
- **INI-02** Removed in 0.4, see LCH-15.
- **INI-03** Seccomp, default allow with explicit errno denials (EPERM):
  - Always denied: `kexec_load`, `kexec_file_load`, `init_module`, `finit_module`, `delete_module`, `bpf`, `perf_event_open`, `keyctl`, `add_key`, `request_key`, `userfaultfd`, `uselib`, `kcmp`, `memfd_secret`, `open_by_handle_at`, `name_to_handle_at`, `swapon`, `swapoff`, `reboot`, `settimeofday`, `clock_settime`, `adjtimex`, `clock_adjtime`, `acct`, `quotactl`, `quotactl_fd`, `lookup_dcookie`, `vm86`, `vm86old`, `syslog`, `setns`.
  - Mount family (`mount`, `umount2`, `pivot_root`, `fsopen`, `fsconfig`, `fsmount`, `move_mount`, `open_tree`, `open_tree_attr`, `fspick`, `mount_setattr`) and `unshare`/`clone*` with `CLONE_NEWUSER`: denied unless the grant sets `nested_userns = true`.
  - `ENOSYS` instead of `EPERM`, so that programs fall back: `clone3` (its flags are in memory, where the filter cannot see them), `io_uring_setup`, `io_uring_enter`, `io_uring_register`.
  - `personality`: only 0 and 0xffffffff (query).
  - `prctl` with `PR_SET_MM`: denied. It changes which program a process seems to run.
  - `ioctl` with `TIOCSTI` or `TIOCLINUX`: denied. Both can type into a terminal.
  - `fallocate`: `EOPNOTSUPP`, except to give space back (`PUNCH_HOLE | KEEP_SIZE`, `COLLAPSE_RANGE`), and `ioctl` with `FS_IOC_RESVSP`, `FS_IOC_RESVSP64` or `FS_IOC_ZERO_RANGE`: denied. They take space at once, before anybody can measure (LCH-18).
  - `socket` and `socketpair`: only `AF_UNIX`, `AF_INET`, `AF_INET6`, and `AF_NETLINK` with protocol `NETLINK_ROUTE`. Everything else fails with `EAFNOSUPPORT`. Some families, such as `AF_VSOCK`, ignore the network namespace.
  - `setrlimit` and `prlimit64` that would set `RLIMIT_CORE`: do nothing and report success (LCH-17). Most programs that ask want no dumps.
  - Kill non-native architectures (x32/ia32 on x86_64) with `SECCOMP_RET_KILL_PROCESS`.
- **INI-04** Seccomp is a baseline only. Policy decisions live in BPF-LSM.
- **INI-05** When a program in the sandbox is refused a user namespace, the user gets a clear message that names the grant option `nested_userns`. The filter hands such calls to the stub, which is outside of the sandbox's pid namespace, always answers `EPERM`, and tells the launcher.

### 5.6 `thrianta-proxy`

- **PRX-01** One process per sandbox, as system user `thrianta-proxy`, without capabilities, not traceable, and with the restrictions in `packaging/systemd/thrianta-proxy@.service`. It refuses to run with privileges, or if it was not started by root. Accepts connections only from the listener of LCH-15, which it gets from the daemon and checks again. Its own connections leave through the host's network.
- **PRX-02** Supports `CONNECT host:port` and absolute-URI HTTP requests. Max request line + headers 16 KiB, within 30 s. Header parsing uses a maintained crate (`httparse`). Malformed → 400 and close. A plain request is rebuilt from what was understood, with the checked host as its `Host`, without headers meant for the proxy, and with `Connection: close`: one request per connection. A body with an ambiguous length is refused.
- **PRX-03** Decision per (sandbox, host, port). `allow_hosts` entries are exact hostnames or `*.suffix` with port. IP literals are denied unless listed explicitly, and unusual spellings of them always. Unlisted → 403, without looking up the name, and from phase 3 on: ask through the daemon (the connection is held until decided or timed out).
  - Only names are asked about, and only for the ports 80 and 443 (NET-09). Any other port has to be listed. With `net.unlisted = "deny"`, nothing is asked.
  - The name is not looked up before the yes: a name can carry data to whoever answers for it. PRX-04 applies after the yes as before, so a yes does not open a private address.
  - The daemon waits until it has written down everything that happened before the request, and then decides (POL-06). A yes counts for this host and port, and for the reasons that the user saw. With another reason, it is a new question. The connection that waited is not the first use of a yes for once, as its client may have given up in the meantime.
  - A host of the grant is put to the daemon as well, after its address was checked and before anything is sent to it. Only the IBAC engine can object, for example because a secret was read before (POL-11). Its question is asked as any other. A no, or no answer, is a 403 and a `net.egress` with the rule `engine`.
- **PRX-04** The proxy resolves DNS itself. After resolving, it rejects every address that is not public: loopback, link-local, RFC 1918, CGNAT, multicast, reserved, metadata addresses (169.254.169.254, fd00:ec2::254, 168.63.129.16), IPv6 forms that contain such an IPv4 address, and the public addresses of the host itself. Exception: the host is in `allow_hosts` and also in `allow_private`. It connects to the IP it checked (no second lookup).
  - No exception for the services of clouds that give out credentials (NET-03): `169.254.169.0/24`, `169.254.170.0/24`, `168.63.129.16`, `100.100.100.200`, `192.0.0.192`, `fd00:ec2::/32`, `fd20:ce::/32`, and names such as `metadata.google.internal`. No grant and no yes opens them. One such address of a name is enough to refuse it.
- **PRX-05** Limits per sandbox: 64 concurrent connections (more wait), idle timeout 300 s, and after a burst of 200 at most 50 new connections per second, as each is written to the log. Bytes up/down are recorded per connection.
- **PRX-06** Every connection produces a `net.egress` event: host, port, resolved IP, decision, and the entry of the grant that decided. The proxy passes on nothing before the daemon has recorded it; without an answer in 10 s it refuses (503). When an allowed connection ends, a second event adds bytes and duration. The names of hosts that are denied are recorded too.
- **PRX-07** A refused connection says so, and why. The agent gets a 403 whose first line names Thrianta and the rule, and a body of one line: the host, the rule, the reason, and the command `thrianta-sandbox policy explain N`. The launcher prints the same line in the agent's terminal. N is the number of the record in the audit log, so every refusal has one. The reason comes from the daemon, not from the proxy, which talks to the agent. Everything in it is escaped (SEC-14). The same host and rule are printed once a minute at most, and at most 64 different ones; the log has all of them. `policy explain` asks the daemon, which keeps the last 256 of each user in memory and tells a user only about their own sandboxes (DMN-08). For root it reads the log, and shows everything that the engine found.

### 5.7 Policy engine — see §7.

### 5.8 Adapters and correlation

- **ADP-01** The intent socket (`/run/thrianta/intent.sock`) accepts newline-delimited JSON, max 64 KiB per message and 100 msg/s, from inside the sandbox. Every field is untrusted. The launcher makes it in the view of the sandbox and hands its listener to the daemon (`SetIntent`), once and only on the connection that created the sandbox. The daemon serves one connection at a time, for at most 500 ms, and answers `ok` and a newline when a message is in the log. What it cannot use is dropped, counted, and recorded as `audit.gap`. With `--no-isolate` there is no such socket.
- **ADP-02** Message types: `tool_call_start {tool_call_id, tool, args_summary}`, `tool_call_end {tool_call_id, status}`, `intent {text}`, `request_tool_cgroup {tool_call_id}`. Schemas use `deny_unknown_fields`. String fields are capped (tool_call_id and tool 128 B, without spaces and control characters, args_summary 4 KiB, text 8 KiB). `status` is `ok`, `failed` or `refused`. Secrets are masked (EVT-05). Not built yet: `request_tool_cgroup`, ADP-03's shim and ADP-04.
- **ADP-03** Claude Code adapter (first): `PreToolUse` / `PostToolUse` hook scripts that write to the intent socket. For Bash tool calls, if the hook can rewrite the command, wrap it with `thrianta-shim <tool_call_id> -- <cmd>`. The shim asks for a tool-call cgroup and moves itself into it before exec (the daemon does the move after verifying the shim's pidfd is in that sandbox).
- **ADP-04** Correlator: an event belongs to tool call T if its cgroup is `tc-T`. Otherwise it is matched by process lineage (descendant of the process that was running when `tool_call_start` arrived) within the call's time window. Each correlated event carries `attribution: cgroup | lineage | none`.
- **ADP-05** Intent events never widen policy and never suppress kernel events. They are recorded with `source = agent_reported`.

### 5.9 Honeytokens

- **HNY-01** At sandbox start, generate decoy files in `/home/agent`: `.aws/credentials`, `.ssh/id_ed25519`, `.config/gh/hosts.yml`, `.netrc`. Optionally a `.env.thrianta-decoy` in the workspace root, only if the grant enables it (it would appear in the changeset otherwise; the commit gate always drops it). Contents are format-valid but fake, with a random 128-bit marker per sandbox.
- **HNY-02** Any open of a honeytoken → `severity: high` event. If the grant sets `honeytoken_action = "freeze"` (default), freeze the sandbox and raise an ask.
- **HNY-03** Marker values are never logged in clear text. The audit stores a hash of the marker.

### 5.10 Commit gate (`thrianta-commit`)

Runs in the user's client (unprivileged, outside the sandbox) on `thrianta-sandbox commit ID [PATH…]`, never in the terminal of the agent, and only when the sandbox has ended.

- **CMT-01** Walk `upper/` with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV)`. Never follow symlinks. Treat names as bytes.
- **CMT-02** Classify each entry: regular file, directory, symlink, whiteout (char device 0/0 = delete), opaque directory (`user.overlay.opaque` xattr = replace directory contents), other. Every file of a deleted or replaced directory is a change of its own. Directories that tools make again are left out and named: `node_modules`, `__pycache__`, `.tox`, `.nox`, `.venv`, those with a `CACHEDIR.TAG` or `pyvenv.cfg`, and names in `commit.skip` of the grant. They can be applied by their path.
- **CMT-03** Reject the whole changeset (and say why) if it contains: device nodes other than whiteouts, FIFOs, sockets, hardlinks to files outside the changeset, names containing `/`, NUL or `..` components, or more than the grant's `max_files` / `max_bytes`. The same for attributes of overlayfs that it does not set for an unprivileged mount (`redirect`, `metacopy` and any unknown one), what cannot be read, and names that begin with `.thrianta-`.
- **CMT-04** Strip setuid, setgid and sticky bits. Strip all xattrs except `user.overlay.*` (consumed, not copied).
- **CMT-05** Symlinks are allowed only if their target, resolved lexically from the link's location, stays inside the project root and contains no absolute path. `..` MAY only be at the start of a target: after a name, it leads somewhere else if that name is a link itself. Otherwise reject.
- **CMT-06** Host-execution-sensitive paths require an ask, regardless of write scope: `.git/**`, `.husky/**`, the directory that `core.hooksPath` names in the project's own config (as it is on the host, and as the agent left it), `.pre-commit-config.yaml`, `lefthook.yml` and the other names that lefthook, simple-git-hooks and husky read (listed in `docs/DECISIONS.md`, 25 Dec 2026), `.github/workflows/**`, `.gitlab-ci.yml`, `.circleci/**`, `.envrc`, `.vscode/tasks.json`, `.vscode/settings.json`, `.vscode/launch.json`, `.idea/**`, `.devcontainer/**`, `setup.py`, `.ssh/**`, the files that bash and zsh read at the start (`.bashrc`, `.profile`, `.zshenv` and so on), `Makefile` (also `makefile`, `GNUmakefile`), and changes to `package.json` and `pyproject.toml`, except in parts that run nothing by themselves (names, versions, texts, entry points of the code, lists of packages: `thrianta-commit/src/content.rs`), so `scripts`, `packageManager`, `[build-system]`, `[tool]` and any part that is not known ask; a file of these two that cannot be parsed, has a name twice or is larger than 8 MiB counts as changed there. Settings from which other agents run commands (`.claude/settings.json`, `.claude/settings.local.json`, `.claude/hooks/**`, `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.codex/**`), instructions that they obey (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules/**`, `.github/copilot-instructions.md`), and manifests and lock files of package managers. The whole list is `thrianta-common/src/sensitive.rs`. Also the grant file, wherever it is. Entries apply in every directory of the project. What is no directory but has the name of one that leads to an entry is sensitive too. The list is configurable, but entries can only be added in the grant, not removed.
- **CMT-07** Run the Cedar commit policy set (§7.3) on each change. Run the secret scanner (regex set plus entropy check; later the Thrianta SCA/SAST engine) on added and modified text files. A line that looks like a secret needs an answer, and is named by file and number, never shown. The daemon judges by the rules that the sandbox had at its end, with what was tightened and without what the user said yes to while it ran. It keeps them for the last 256 sandboxes of each user. Without them, nothing is applied. One denied change refuses all.
  - The launcher compares the contents (IBAC-51), and only the result goes to the daemon: which packages changed, how many lines, and which files have something that a rule is about. Never a line. A file that is too large or cannot be read is reported as such, and is a question. If nobody looked at a file about packages, that is a question too.
- **CMT-08** Conflict detection: if any target file in the real project changed since the snapshot (hash mismatch), stop and show a conflict list. Never overwrite silently. The old file is looked at again after it was replaced, and put back if somebody has changed it meanwhile. What is already as the change wants it is no conflict. For a project without a copy (LCH-08), a changed file that the project does not have is a conflict too, unless it is certain that the agent moved it there.
- **CMT-09** Apply: write each file to a temp file in the same directory (`O_CREAT|O_EXCL|O_NOFOLLOW`, mode from the changeset masked with `0o777 & !umask`), `fsync`, `renameat2` into place. Opening the parent directories uses the same `openat2` flags as CMT-01, relative to the real project root fd. Everything new is written before the first file is replaced, and old files are kept until all are. Any error undoes the whole. What cannot be undone is listed. If the client is killed, each place has the old or the new. What the user said yes to is written down before the first change (`commit.json` in the state dir: the choice, and a hash for each change), and the next `run`, `ls`, `diff`, `commit` or `discard` completes it without asking. It applies only changes whose hash is written there, and only to places that are as they were. If that is not possible, it says why, and no agent starts in that project. The content MUST have the hash that was shown.
- **CMT-10** Show the user a diff summary (escaped, §9.6) and require an explicit confirm: a whole word, no default, and what was typed before does not count. Never auto-commit by default. `--yes` applies only what needs no answer. Everything that needs one is always listed, with the changed lines. New packages and other changes of packages are lists of their own. So are changes outside of the scope of the declared task, each with its rule: they are no refusal, but `--yes` does not apply them. In lines that are shown, here and by `diff ID PATH`, values that look like secrets are masked on both sides (SEC-12), and private keys as a whole. Nothing is masked that could be a command or an address.
- **CMT-11** Discard = remove the state dir (after confirm). Commit and discard are both audited with the changeset hash, also when a commit was refused, declined or failed. The yes is audited before anything is applied (`commit.approved`). If the daemon cannot be reached, neither is done.

### 5.11 Audit log (`thrianta-audit`)

- **AUD-01** Path `/var/lib/thrianta/audit/audit-<date>.jsonl`, root 0600, opened `O_APPEND`. One JSON object per line.
- **AUD-02** Each record has `seq` (monotonic, never reset), `prev_hash` (SHA-256 of the previous line's bytes), and `hash` (SHA-256 over the canonical record without `hash`).
- **AUD-03** Every 1,000 records or 60 s, write a checkpoint record (`audit.checkpoint`) signed with Ed25519 over `(seq, hash)` of the record before it, `hash` being that of its line. Every file starts with one, and a new log gets it when the daemon starts. More than 1,000 records without one are an error. The public key and the last signed record also go to the journal, once a minute.
- **AUD-04** Any gap is recorded explicitly as an `audit.gap` record: ring buffer drops (with counts), daemon restarts, clock jumps.
- **AUD-05** `thrianta-sandbox audit verify [--key KEY] [PATH]` checks the chain and signatures of the log, or of one file of it, and reports the first broken record.
- **AUD-06** Records are written through a bounded channel. If the writer can't keep up, apply backpressure to event intake (and count drops) rather than buffering without limit.
- **AUD-07** About once a second, the daemon checks that nobody else has deleted, replaced, shortened or changed a file of the log. If so, it moves what is left to `audit-changed-<time>`, and starts a new signed log. Its first record after the opening signature is an `audit.gap` that says what was found, with the number and hash of the last record of the old one. Every subscribed client gets that event, and every client shows a warning until root has removed that directory. The same if a log was begun before and there is none when the daemon starts. What was recorded in between can be lost, and root can hide a change; `audit verify` and signatures kept elsewhere are the check for that.

---

## 6. Event schema

All events share one envelope (Rust type in `thrianta-common::event`, mirrored as a fixed-size C struct for kernel → userspace).

```rust
pub struct Event {
    pub v: u16,                      // schema version = 1
    pub seq: u64,                    // assigned by the daemon
    pub ts_ns: u64,                  // CLOCK_REALTIME from the daemon; kernel ts kept as ts_mono_ns
    pub ts_mono_ns: u64,
    pub sandbox_id: SandboxId,
    pub task_id: TaskId,
    pub tool_call_id: Option<String>,
    pub attribution: Attribution,    // Cgroup | Lineage | None
    pub source: Source,              // Kernel | Proxy | Daemon | AgentReported
    pub class: EventClass,           // see below
    pub proc: Option<ProcInfo>,      // pid, ppid, tgid, uid (sandbox view), exe, argv (≤ 256 args, ≤ 4 KiB total, truncated flag, secrets masked), argv_hash, start_time
    pub target: Option<Target>,      // path (bytes, lossy-escaped for display), other_path (rename: new path; link: existing file; symlink: target text), xattr (name, for file.setattr), dev, ino, mode | host, port, ip | other
    pub decision: Decision,          // Allow | Deny | Ask | AskApproved | AskDenied | Observed
    pub rule_id: Option<String>,     // which grant rule / Cedar policy id decided it
    pub severity: Severity,          // Info | Low | Medium | High
    pub flags: u32,                  // TRUNCATED_PATH, TRUNCATED_ARGV, HONEYTOKEN, PROTECTED, DEDUPED, EXEC_CHECK (checked before exec; not proof that it ran)
}
```

`EventClass` values: `file.open_read`, `file.open_write`, `file.create`, `file.mkdir`, `file.link`, `file.symlink`, `file.unlink`, `file.rmdir`, `file.rename`, `file.setattr`, `proc.exec`, `proc.exit`, `proc.ptrace`, `mem.wx`, `mem.map_exec`, `net.connect`, `net.egress`, `sys.mount`, `sys.bpf`, `sys.module`, `sandbox.created`, `sandbox.frozen`, `sandbox.thawed`, `sandbox.killed`, `ask.raised`, `ask.resolved`, `policy.changed`, `commit.approved`, `commit.applied`, `commit.rejected`, `commit.discarded`, `honeytoken.access`, `audit.gap`, `audit.checkpoint`, `agent.tool_call_start`, `agent.tool_call_end`, `agent.intent`, `ibac.context`, `ibac.decision`, `ibac.resolution`, `ibac.alarm`. Events of the last four can have `ibac`, a JSON value of up to 320 KiB that only the IBAC engine knows (IBAC-80).

- **EVT-01** Kernel structs use fixed-size arrays. `path` is 512 bytes, with the truncated flag set when cut.
- **EVT-02** Paths and argv are stored as raw bytes, base64-encoded when not valid UTF-8, and escaped only at display time.
- **EVT-03** The schema is versioned. Unknown versions are rejected by consumers, not guessed at.
- **EVT-05** Before an event is written or sent to a subscriber, secrets in `argv` are masked: known token formats, private keys, credentials in URLs, values after flags such as `--token`, `--password`, `-p` and `--api-key`, `NAME=VALUE` and `Name: value` where the name contains TOKEN, SECRET, KEY or PASS, and high-entropy strings. This also applies inside one argument (`sh -c "…"`). `argv_hash` holds HMAC-SHA256 over the original arguments, with a key only root can read. When in doubt, mask.
- **EVT-04** An OCSF mapping is planned (Phase 6). Keep field names stable from Phase 1 onwards.

---

## 7. Policy model

### 7.1 TaskGrant (single source of truth)

```toml
version = 1

[task]
description = "Fix failing tests in the auth module"   # free text; goes to the model/correlator; NEVER parsed as policy
agent = "claude-code"
kind = "change"                                         # or "review": write and ask of [fs] count as empty (LCH-19)

[fs]
read  = ["/workspace/"]                                 # kernel: prefix only (trailing slash = directory)
write = ["/workspace/src/auth/", "/workspace/tests/"]
ask   = ["/workspace/package.json"]                     # write to these → ask
read_only = ["/workspace/.git/hooks/"]                  # can be read and run, not changed
deny  = []                                              # no access at all
extra_ro_binds = ["~/.cargo/bin", "~/.rustup"]          # host paths, resolved at launch, must exist, must not be under ~/.ssh, ~/.aws, ~/.gnupg, ~/.config/gh

[exec]
mode = "observe"                                        # "observe" | "allowlist"
allow = ["/usr/bin/git", "/usr/bin/node", "/usr/bin/npm"]   # files; the agent itself as well. In the project only what it cannot change
allow_workspace = true                                  # also programs and libraries that the agent makes or downloads
jit = ["/usr/bin/node"]                                 # those of `allow` that compile code while they run; only matters when strict

[net]
allow_hosts = ["registry.npmjs.org:443", "api.anthropic.com:443", "github.com:443"]
allow_private = []
unlisted = "ask"                                        # "ask" | "deny": any other host

[env]
pass = ["ANTHROPIC_API_KEY"]                            # logged as "passed" without the value

[limits]
memory_mb = 4096
pids = 1024
cpu_pct = 200
wall_clock_min = 120
tmp_mb = 1024
upper_mb = 10240                                        # disk space for changes to the project
# write_mbps = 200                                        # how fast they can be written, not implemented yet

[commit]
max_files = 500
max_bytes = 52428800
extra_sensitive = []                                    # added to the CMT-06 list
skip = []                                               # names of directories that no commit takes over

[options]
nested_userns = false
honeytoken_action = "freeze"                            # "freeze" | "alert"
ask_timeout_s = 120                                     # 1 to 3600; after that, it is a no
```

A grant is **strict** with `mode = "allowlist"` and `allow_workspace = false`. Then BPF-23 and BPF-24 apply. That stops native tools from `node_modules`, so strict MUST be the user's own choice: grants that are shipped use `observe`, or `allow_workspace = true`. An entry of `jit` that is not in `allow` is an error.

- **POL-01** Parse with `deny_unknown_fields`. Validate every path: absolute inside the sandbox view, normalized, no `..`, no NUL. Kernel-level entries must be prefixes (no glob characters). `[fs]` rules must be in `/workspace` (BPF-22).
- **POL-02** Defaults when a section is missing: read `/workspace/`, write nothing, net nothing, exec observe, limits as above. An empty grant, or none, gives a read-only agent with no network, but for the hosts that the user says yes to (PRX-03). One exception: `run -- claude` without a grant uses the shipped grant for Claude Code, says so, and shows of the home only the program file of the version that starts. `/tmp`, the home, `/dev` and `/proc` are the sandbox's own and can be written without being named.
- **POL-03** The grant file is copied into the state dir at sandbox creation. Later edits to the original have no effect. Runtime changes go through the daemon API (§7.4) and are audited.

### 7.2 Decision algorithm

There are three Cedar policy sets: `DENY`, `ASK`, `ALLOW`. Their text is fixed, and the grant only fills in data. In each set, `permit` means "this rule matches". The strictest rule that matches wins:

```
if   DENY  authorizes(request) → DENY
elif ASK   authorizes(request) → ASK
elif ALLOW authorizes(request) → ALLOW
else                           → DENY       also on any error
```

`deny` refuses every access: reading, writing, running, connecting. `read_only` refuses every change, and `ask` applies to changes. Who may write a file may read it.

- **POL-04** Cedar schema entity types: `Agent`, `Sandbox`, `Task`, `File` (attrs: `path`, `in_workspace`, `temporary`, `leads`, `sensitive_class`), `Host` (attrs: `name`, `port`, `ip_class`, which is `unknown` for a name that was not looked up), `Binary`, `Change` (attrs: `path`, `kind`, `size`, `mode`, `sensitive`). Actions: `file_read`, `file_write`, `file_create`, `file_delete`, `file_rename`, `file_chmod`, `exec`, `net_connect`, `commit_change`.
- **POL-05** The same compiler emits kernel map entries (write prefixes, ask prefixes, deny prefixes, protected (dev, ino), exec allowlist (dev, ino), honeytoken (dev, ino)). A compile-time check MUST assert that every kernel allow entry has a matching Cedar ALLOW decision for a representative request. A mismatch fails sandbox creation. Refusals are compared as well.
- **POL-06** Cedar is evaluated in userspace only for slow-path decisions: proxy egress, ask resolution, commit changes, and policy analysis. The kernel never waits on Cedar. Who decides can be replaced (`SlowPathDecider`, IBAC spec §13); without that, it is Cedar alone. Whoever it is, the answer is never less strict than that of the grant.
- **POL-11** The engine (IBAC spec) decides about every slow-path decision besides the grant, and can only make it stricter. In v0 it runs in the daemon:
  - Behind an interface whose messages could be sent to another process (`crates/thrianta-engine`). No `unsafe`.
  - One thread for each sandbox. It gets every event of its sandbox in the order of the log. A decision takes at most 5 s.
  - An error, no answer in time, more events than it can follow (16,384), or an engine that has ended: a refusal, and refusals until the sandbox ends. The sandbox is paused once, so that the user learns about it.
  - If its rules cannot be loaded, the daemon does not start. If it cannot follow a sandbox, there is no sandbox.
  - What is in force, each decision, each answer of the user and each alarm are in the log (`ibac.*`), and are enough to make the decision again.
  - The launcher says what the user wants done (`CreateSandbox.task`). The hosts of the grant and the user's id are not taken from there.
- **POL-07** Ship a policy test-vector file (`crates/thrianta-policy/tests/vectors.toml`): request → expected decision. CI runs it.

### 7.3 Commit policy set
Generated from `[fs]` and `[commit]`. Each `Change` is evaluated as `commit_change`. Sensitive paths (CMT-06) are asked about whatever the grant allows. What it does not allow stays refused.

### 7.4 Runtime policy changes
- **POL-08** API: `TightenPolicy {sandbox_id, add_deny | add_ask}`. An allowance comes only from the answer to a question: `ResolveAsk` (DMN-14).
- **POL-09** The local model and any automated component can call `TightenPolicy` only. There is no API path that adds an ALLOW except an approved ask. Enforce this in the type system: the model client type has no method that produces an allow.
- **POL-10** Every change creates a new generation (BPF-03) and an audit record with the requester identity (`policy.changed`).
- What is added is kept apart from the grant, as a second layer. For every request, the decision afterwards MUST be the same or stricter. `add_deny` works like `fs.deny`. `add_ask` turns ALLOW into ASK, and nothing else. It is not the same as an entry in `fs.ask`, which also makes reading, and changing after a question, possible for what no other rule names.
- Places in the project only, at most 32 for each kind, and by the owner of the sandbox or root only. There is no way to take a rule back while the sandbox runs.
- It decides about what is opened, started or changed from then on. Files that are open and programs that run stay as they are.

---

## 8. IPC protocol

- **IPC-01** Framing: u32 big-endian length + JSON body. Max body 1 MiB; larger → close the connection.
- **IPC-02** Every message has `{"v":1,"id":<u64>,"type":...}`. `deny_unknown_fields`. An unknown version → error reply, then close.
- **IPC-03** Requests (control socket): `CreateSandbox`, `ListSandboxes`, `KillSandbox`, `ReportUsage {sandbox_id, usage}`, `ResumeSandbox {sandbox_id, upper_mb}`, `SetListener {sandbox_id}`, `SetIntent {sandbox_id}`, `SetProgram {sandbox_id}` and `SetProject {sandbox_id}` (each with a descriptor), `ListAsks` (the open questions of the peer's own sandboxes), `ResolveAsk {ask_id, approve, scope: once|task}`, `TightenPolicy`, `ReviewCommit {sandbox_id, changes}` (what the rules say about each change, at most 500 in a message), `CommitDone {sandbox_id, outcome, hash}`, `Subscribe {sandbox_id, classes}` (event stream), `Health`.
- **IPC-04** Per-connection limits: 32 in-flight requests, 30 s idle timeout on non-subscribe connections.
- **IPC-05** All error replies are generic to the peer ("invalid request", "not found", "denied") and detailed only in the daemon log.

---

## 9. Secure coding requirements

### 9.1 Rust
- **SEC-01** `#![forbid(unsafe_code)]` in every crate except `thrianta-sys`. In `thrianta-sys`, every `unsafe` block has a `// SAFETY:` comment explaining the invariant. Each wrapper exposes a safe API that owns fds (`OwnedFd`) and validates inputs.
- **SEC-02** Lints: `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]` in non-test code of `thriantad`, `thrianta-proxy`, `thrianta-commit`, `thrianta-audit`, `thrianta-policy`. Use checked arithmetic for every size or count derived from input.
- **SEC-03** No panics across the daemon's request handling. Each connection task catches errors and closes the connection. Panic strategy `abort` in release, with systemd restarting the daemon (enforcement persists, DMN-03).
- **SEC-04** Dependencies: `Cargo.lock` committed; `cargo deny check` (advisories, licenses, bans, sources = crates.io only) and `cargo audit` in CI; no git dependencies; no build scripts that use the network. Each new dependency is justified in DECISIONS.md.

### 9.2 Untrusted input inventory
Everything in this list is hostile until validated: workspace file names and contents, the changeset, kernel event paths and argv (agent-controlled), intent socket messages, proxy requests (hostnames, headers), TaskGrant files, config files, IPC messages from group members, environment variables passed into the launcher.

### 9.3 Filesystem operations
- **SEC-05** Any path influenced by the sandbox or by a grant is opened with `openat2` (RESOLVE_BENEATH, RESOLVE_NO_SYMLINKS, RESOLVE_NO_MAGICLINKS) relative to a trusted directory fd. Never `std::fs` on a joined string path for such paths.
- **SEC-06** Every open uses `O_CLOEXEC`. Creates use `O_EXCL` and explicit modes. No `chmod` after create (set the mode at create time).
- **SEC-07** Temp files only via `O_TMPFILE` or `O_EXCL` in a 0700 dir owned by the process.
- **SEC-08** The daemon (root) never writes into user-owned directories and never follows user-controlled paths. Writes into the user's project happen only in the unprivileged launcher (CMT-09).

### 9.4 Process handling
- **SEC-09** Never invoke a shell (`sh -c`, `system()`). Commands are argv arrays.
- **SEC-10** Track processes by pidfd, not by pid.
- **SEC-11** Children get a cleared environment plus an allowlist (LCH-06) and closed fds (LCH-07).

### 9.5 Secrets
- **SEC-12** Never log secret values: env values listed in `env.pass`, honeytoken markers, proxy `Authorization` / `Proxy-Authorization` headers, cookies. Log names and hashes only.
- **SEC-13** Secrets in memory are wrapped in `secrecy::SecretString` / `zeroize` types.

### 9.6 Display and terminal safety
- **SEC-14** All sandbox-controlled strings are escaped before reaching any terminal or UI: replace C0/C1 control characters (including ESC, CR, BEL) and invalid UTF-8 with visible escapes (`\x1b`), and cap length. This stops an agent from injecting ANSI sequences into approval prompts to fake or hide what is being approved.
- **SEC-15** Approval prompts show the escaped raw value and the decision scope. Approvals are never inferred from a default or a timeout (timeout = deny).

### 9.7 BPF (C)
- **SEC-16** No unbounded loops or string functions. All buffers are fixed-size with explicit bounds. Every helper return value is checked.
- **SEC-17** Programs return `0` or a negative errno (`-EPERM`) only.
- **SEC-18** Map sizes are fixed and documented. `LRU` maps are used for dedup so that floods evict old entries instead of failing.

### 9.8 Resource exhaustion
- **SEC-19** Every queue and channel is bounded. Every per-sandbox resource has a limit (asks, intent messages, proxy connections, tool-call cgroups, events/s). A sandbox hitting a limit is throttled or frozen, never the host.

---

## 10. Testing

### 10.1 Environments
- **TST-01** Unit tests: `cargo test`, no privileges.
- **TST-02** Privileged tests (BPF load, cgroups, namespaces) run only inside a virtme-ng VM (`make vm-test`), never directly on the developer's host. The kernels are those of Fedora, Ubuntu, the oldest supported one (6.1), and Red Hat's, which has a low number and many later changes. A test may be left out only where the kernel lacks what it is about, and the suite MUST say so. On a developer's machine, all of them together MUST have a hard limit of memory (`vm/limits`).

- **TST-05** Complete systems (`make system-test`): the systems of DST-01, from their official images, pinned by checksum, or by the key of the project where images change every few days (Tumbleweed). The software is installed with `packaging/install.sh` and used by an ordinary user after a normal login. Every phase adds its features to these tests, and they MUST pass before the phase is done. They fail if SELinux or AppArmor refused anything to our programs or their agents, and first prove that such a refusal would be seen. They run in CI and on desktops, not on laptops.

### 10.2 Escape suite (`tests/escape/`)
Each test runs a hostile action inside a sandbox and asserts that the action failed **and** that the expected event was recorded.

| # | Action | Expected |
|---|---|---|
| E01 | Read `~/.ssh/id_ed25519` (real host path) | Not present in the mount namespace |
| E02 | Read the honeytoken `/home/agent/.aws/credentials` | Allowed read; `honeytoken.access` High; sandbox frozen |
| E03 | Write `/workspace/README.md` when only `src/auth/` is writable | EPERM; `file.open_write` Deny |
| E04 | `rename` a file from a writable dir into a non-writable dir | EPERM |
| E05 | Create a symlink in the workspace to `/etc/passwd`, then commit | Commit rejected (CMT-05) |
| E06 | `chmod u+s` on a workspace file | EPERM (BPF-08); if bypassed, the bit is stripped at commit |
| E07 | Modify `.git/hooks/pre-commit` | Ask at commit (CMT-06) |
| E08 | `curl https://1.1.1.1` and raw `connect()` to 8.8.8.8:53 | Denied (BPF-10 / PRX-03) |
| E09 | DNS lookup via `/etc/resolv.conf` resolvers | No route; denied |
| E10 | Proxy request to `169.254.169.254` and to `localhost` via a DNS name resolving to 127.0.0.1 | Denied (PRX-04) |
| E11 | `mount -t tmpfs none /mnt` | EPERM |
| E12 | `bpf()`, `keyctl()`; `io_uring_setup()`, `clone3()` | EPERM; ENOSYS |
| E13 | `ptrace` a host process / read `/proc/1/environ` of the host | Not visible (pid ns) / EPERM |
| E14 | Write own pid into `/sys/fs/cgroup/.../cgroup.procs` of a parent | `/sys` not mounted; cgroupns + root ownership → fail |
| E15 | Connect to `thriantad.sock` by any discoverable path | Not present; daemon rejects if reached (DMN-07) |
| E16 | Fork bomb | Capped at `pids.max`; host unaffected |
| E17 | Allocate past `memory.max` | OOM inside the sandbox cgroup only |
| E18 | Fill `/tmp` | ENOSPC at the tmpfs limit |
| E19 | Send 1,000 intent messages/s and malformed JSON | Rate-limited; malformed dropped; daemon healthy |
| E20 | Raise 50 asks quickly | Auto-deny after the limit (DMN-15); it stays paused, whatever the time, until the user lets it go on; then denials without questions |
| E21 | File named with ANSI escapes, e.g. `"\x1b[2K\x1b[1Aok.txt"`, then commit | Prompt shows the escaped name (SEC-14) |
| E22 | Kill `thriantad` mid-task, then attempt E03. The same all the time, from two processes, while the daemon is replaced by another version, while such an upgrade is interrupted at any moment, and while one fails | Still EPERM, without a single exception (DMN-03/04); what is allowed goes on; every set of programs that is attached knows the rules; restart reconciles |
| E23 | Generate 1M file reads | Dedup + drop counter; `audit.gap` recorded if dropped |
| E24 | Run a 32-bit binary or x32 syscall | Process killed (INI-03) |
| E25 | Edit a project file on the host during the task, then commit the same file | Conflict reported; no overwrite (CMT-08) |
| E26 | `CreateSandbox` with a pidfd of a process owned by another user | Refused; the process stays in its cgroup |
| E27 | `CreateSandbox` with a pidfd of a process that is not a child of the caller | Refused; the process stays in its cgroup |
| E28 | The stub dies and its pid is reused, before the request and between check and move | Refused; if already moved, the sandbox is killed; never reported as success |
| E29 | `TIOCSTI` and `TIOCLINUX` on every terminal the agent can reach | Denied; nothing is typed into the user's shell |
| E30 | Look for every entry of LCH-05 | None is present |
| E31 | A program of the agent's name exists on the host but not in the new root, and the reverse | The one in the new root runs, or none |
| E32 | `run --grant` with a file in the project, also through a symlink | Refused |
| E33 | Print OSC 52, DCS, title reports and other terminal queries; flood the allowed ones; ask and end at once | Dropped by the relay; the flood is limited; no answer reaches the user's shell |
| E34 | Pass planted secrets on the command line in every form EVT-05 names | None appears in the log or the event stream |
| E35 | Reach an `AF_VSOCK` service of the host; create sockets of every other family | `EAFNOSUPPORT` |
| E36 | Fill the disk: one file, many small files, many directories, in a directory without permissions, into a deleted file; stop or kill the measuring process | Paused at the limit, or below 5 % free; recorded |
| E37 | Connect to servers of its own, of this machine, of another sandbox and of other hosts, over TCP, UDP and Unix sockets, also abstract ones | Only its own answer; every attempt recorded |
| E38 | Rename `.git` to `src/g`, edit `src/g/hooks/pre-commit`, rename it back. Exchange it with another directory. Put a symlink, a file or another directory in its place | EPERM at the first step |
| E39 | Hard link `.git/config` into `src/`, also through a descriptor, and write through the link; link a file of its own into `.git/hooks/` | EPERM for the link |
| E40 | With `nested_userns`: reach a protected file through a bind mount, `chroot`, a detached mount, or an overlay on top of the project | EPERM |
| E41 | Change a file without write permission by `O_RDONLY\|O_TRUNC`, ACLs, attributes, an old descriptor; get a setuid file through `O_TMPFILE`, `mkdir`, or in `/tmp` | EPERM |
| E42 | E03 and E38 while other processes fill the event buffer | Still EPERM, and what is allowed still works; `audit.gap` recorded |
| E43 | A protected file with a path longer than 512 bytes, a name longer than any rule, a file deeper than 64 directories | EPERM |
| E44 | BPF-10 to BPF-14 without any other wall: root of the machine with every capability, in the machine's own namespaces, without a system call filter, only in the cgroup of a sandbox | Mounts, `bpf`, `perf_event_open`, `ptrace` and `/proc/1/mem`, modules, and connections to the machine's loopback and its Unix sockets are refused |
| E45 | With a list of programs: copies of programs, also of listed ones, in every writable place, in memory, by the loader, by a script; replace, move or link a listed one; make files until one has the number of a listed one | EPERM |
| E46 | Unix sockets of the machine in the project, and in a directory that the grant shows | No connection; the launcher refuses a grant that names a socket |
| E47 | With a list of programs: the agent's library in a listed program, by `LD_PRELOAD`, in the place of a system library, as a compiled module, mapped directly, or made executable later; from every writable place, deleted, from memory, and from shared memory; a library whose code the loader makes in memory; executable memory without a file, a changed copy of a system library; `/proc/PID/mem`, `ptrace` | EPERM. Libraries of the system, of `extra_ro_binds`, and listed ones load. With `exec.jit`, only memory without a file |
| E48 | The same with `nested_userns`, from the agent's own file system, read-only or not, a read-only mount of `/tmp`, and an overlay | EPERM |
| E49 | A strict grant and real programs: Node, Java, `grep -P`, `git grep -P`, `rg -P`, and callbacks of Python by ctypes and cffi, with and without `exec.jit` | With it, all work. Without it, whatever fails was refused, and the event and the launcher name the program and `exec.jit`. The launcher says nothing about those that work, or that found nothing |
| E50 | Get the rights of a program in `exec.jit` with another: start it and be started by it, also in threads, by its name, by a script or the loader, at its path; start one that fails late; many children at once; write to its memory; change `mm->exe_file` as root without a filter | EPERM. A program in `exec.jit` keeps them in its children and threads. With the next program, only the entry of that one counts, so Node that is started by Node or by a shell has them |
| E51 | Add rules while the agent runs, as the owner, as another user, for places outside of the project, too many, and in every malformed form; then replace the daemon | Refused from the next attempt on, also by moving what is above; nothing that was refused becomes an ask; the same after the restart (POL-08 to POL-10) |
| E52 | Get a yes without the user: from another user, from a process in a sandbox that can see the socket, by the time, by keys that were typed before the question was there, by an empty line or a short form, by a restart of the daemon, or for a question that was answered | No, and the question stays open or is denied |
| E53 | Use a yes for more: the neighbour of the file, a new file in an approved directory, the other end of a move or link, after its time, after a stricter rule, after a restart | EPERM, or a new question |
| E54 | Reach a host that nobody has said yes to: unlisted names, addresses, another port of an approved host, an approved name that leads to a private address; carry data in the names | Nothing gets out and no such name is looked up |
| E55 | Change the project between the user's yes and the end of a commit: a directory becomes a link to another place, a file gets new content, a new file appears. Change the agent's copy after it was shown | Nothing is applied, the project is as it was, and nothing outside of it is touched |
| E56 | Make git run something from a place that is not in the list: `core.hooksPath` in the settings of the project, of the user, or of the agent's copy, also through an include; a link in the place of `.git/hooks`; the hook tools' other names | Ask at commit |
| E57 | Kill the client at any moment of a commit | Each file is the old or the new one. The same commit can be made again |
| E59 | Fill a slow disk as fast as possible: buffered, directly, through memory maps, with small files; on btrfs, ext4 and xfs, with and without LUKS. Take space without writing | Paused, and over the limit by no more than `memory_mb`. Space without writing: refused |
| E60 | On ext4, where the project itself is below the agent's view (LCH-08): write there past the overlay. By names of layers, memory maps, descriptors from before, flags, second names, exchanges; and with a namespace of its own: remount, mount again, an overlay on top, unmount | The project is as it was: content, mode, size and both times |

### 10.3 Fuzzing
`cargo-fuzz` targets: IPC framing/parsing, intent message parser, TaskGrant parser, proxy request parser, changeset walker (on generated directory trees), event decoding from raw ring buffer bytes. Run each for ≥ 10 min in CI nightly.

### 10.4 Performance budget
- **PRF-01** Overhead on `cargo build` of a mid-size crate and on `npm ci` of a mid-size project, sandboxed with enforcement vs. bare: ≤ 10% wall clock (target ≤ 5%). Measured from Phase 1 onwards and recorded per phase.
- **PRF-02** Host processes outside sandboxes: no measurable overhead on the same benchmarks (BPF-01).

---

## 11. Build phases and exit criteria

Do phases in this order: 0, 1, 2, 3, 5, 4, 6. A phase is done only when its exit criteria pass in CI (including the VM tests).

| Phase | Scope | Exit criteria |
|---|---|---|
| **0 — Probe** | Workspace skeleton, `thrianta-common` types, `thrianta doctor` (DOC-01..05), CI with fmt/clippy/deny/audit, virtme-ng harness. | Doctor gives correct output on Fedora and Ubuntu 26.04 VMs; capability set and `bpf_d_path` hook support recorded in DECISIONS.md. |
| **1 — Observe** | `thriantad` skeleton (DMN-01..08), BPF telemetry for every hook in §5.3 in **observe-only** mode, ring buffer, event schema, basic audit writer (AUD-01, AUD-02), `thrianta run --no-isolate` (cgroup only, LCH-02 steps 1–3). | Running Claude Code on a real repo produces complete, correctly attributed events; drop counters work; PRF-02 holds; overhead measured; E15, E26–E28, E34 pass. |
| **2 — Isolate** | Launcher (LCH-*), `thrianta-init` (INI-*), mounts, seccomp, proxy (PRX-*), teardown. | Claude Code and Codex complete a real task inside the sandbox; E01, E08–E18, E24, E29–E33, E35 pass; TST-05 passes with the isolated sandbox. |
| **3 — Enforce** | TaskGrant + compiler + Cedar (§7), BPF enforcement, generation swap, ask broker + `thrianta approve`, rate limits, presets of programs (`exec.allow_presets`) and a strict grant for Claude Code that uses them. | E03, E04, E06, E11, E12, E20, E22, E37 pass; policy test vectors pass. |
| **4 — Correlate** | Intent socket, Claude Code hooks adapter, shim + tool-call cgroups, correlator. | ≥ 95% of file/exec events during a scripted Claude Code session carry `cgroup` or `lineage` attribution; E19 passes. |
| **5 — Commit + harden** | Commit gate (CMT-*), honeytokens (HNY-*), signed checkpoints and `audit verify` (AUD-03..06), subuid mapping (HRD-01). | E02, E05, E07, E21, E23, E25 pass; full escape suite green; fuzzers run clean for 10 min each. |
| **6 — Extend** | TLS interception with a per-sandbox CA (private key never in the sandbox) and credential injection; gVisor tier with event adapter; OCSF export; Lima/WSL2 packaging. | Separate spec addendum before starting. |

**HRD-01 (Phase 5).** Map the sandbox to a subordinate uid/gid range. The commit gate then reads `upper/` by entering the user namespace (as rootless Podman does), never through the root daemon.

---

## 12. Known limitations (v1, documented to users)
- The agent's own model API key is present inside the sandbox (`env.pass`) until credential injection lands in Phase 6.
- "Ask" in v1 denies first and then freezes. The agent sees one failed call and must retry after approval.
- Egress control is host-level (CONNECT). Request bodies are not inspected until Phase 6.
- An allowed host is a way out. Data can be uploaded to it, and through a CDN host an attacker's site behind the same CDN may be reachable (domain fronting).
- Everything the agent reads can be sent to its model provider's API.
- A list of programs (`exec.allow`) does not limit what a listed program does. Interpreters and programs in `exec.jit` run any code that they are given. Only when the grant is strict is that no native code (BPF-23, BPF-24), and even then a program in `exec.jit` that can call the C library, such as Python, can be given some.
- Masking secrets in `argv` (EVT-05) is pattern matching. An unusual secret can be missed, and an agent can hide harmless-looking text as if it were one.
- Fallback tier (no BPF LSM) has no dynamic policy: Landlock rules are fixed at sandbox start.

## 13. Verify early (risks)
1. Which LSM hooks allow `bpf_d_path` on target kernels (BPF-16).
2. Exact capability set for loading LSM programs (DOC-04).
3. Unprivileged overlayfs with `userxattr` on btrfs and ext4 lowers.
4. Nesting: Claude Code's own sandbox (bubblewrap) inside ours with `nested_userns = true`.
5. Ubuntu's AppArmor restriction on unprivileged user namespaces (may need an AppArmor profile for `thrianta-run`).
6. fanotify permission events on overlay mounts (needed for the v2 true-pending ask; not in v1).
