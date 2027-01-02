# Sandbox decisions

Append-only. Each entry: date, decision, reason, requirement IDs. "Measured"
means observed in the test VMs on Linux 6.1 (Debian 12), 7.0 (Ubuntu 26.04) and
7.3 (Fedora 45). "From reading" means not yet measured.

## 2026-12-24 The sandbox is a separate Rust workspace in `sandbox/`
The main project's CLAUDE.md plans Go and gVisor for managed workspaces. The
sandbox specification is newer and specific: Rust, BPF LSM, gVisor in phase 6.
For the sandbox, the specification wins. The Go code is untouched. (§4)

## 2026-12-24 The command is called `thrianta-sandbox`
The spec says `thrianta doctor`, but the Go inventory CLI is already installed
as `thrianta`. Two programs with one name would shadow each other. The Go CLI
can forward to this one later. (§3.1, DOC-01)

## 2026-12-24 Toolchain in containers, privileged tests in VMs inside them
Rootless podman, all capabilities dropped, no-new-privileges, sources
read-only, no network except for downloads. Base images are pinned by digest;
distribution packages are not pinned. QEMU's own 9p server is used because
virtiofsd needs capabilities. The third kernel (6.1) was added because the spec
claims it as the minimum. The VM test program refuses to start without a marker
on the kernel command line. (TST-02, SEC-04)

## 2026-12-24 No generated BPF skeletons
`libbpf-cargo` skeletons contain `unsafe`, which SEC-01 forbids outside
`thrianta-sys`. We compile the object with `libbpf-cargo` and load it through
the safe `libbpf-rs` API. Kernel types are a short hand-written header with
CO-RE relocations instead of a generated `vmlinux.h`. (SEC-01, BPF-02)

## 2026-12-24 Panic lints apply to every crate
SEC-02 names five crates. The launcher, init, CLI and shared parsers handle
hostile input too, so the lints are set for the workspace. (SEC-02)

## 2026-12-24 Dependencies
- `rustix`: safe system call wrappers (openat2, mount, capabilities). Reduces
  our own `unsafe` to one call.
- `libbpf-rs`, `libbpf-cargo` (build only): named in the spec.
- `serde`, `serde_json`, `toml`: named in the spec.
- `thiserror`: error types without hand-written boilerplate.
- `base64`: required by EVT-02.
- `libfuzzer-sys` (fuzzing only, separate workspace).
- Command line arguments are parsed by hand; a parser crate is not justified
  for one command.
- Known warning: `cargo audit` reports `chrono` as unmaintained
  (RUSTSEC-2026-0543), with no vulnerability. It comes from
  `libbpf-cargo` → `tracing-subscriber`, runs only while building, and is not
  linked into any program of ours. (SEC-04)

## 2026-12-24 Fuzzing without a sanitizer
The fuzzed crates forbid `unsafe`, so the findings that matter are panics,
overflows and failed assertions. This works on stable Rust. (§10.3)

## 2026-12-24 Grants: checks beyond the spec
All of these only reject more. `/` cannot be writable. Read-only binds may not
be a parent of a credential directory (`~/.config` would expose
`~/.config/gh`). Wildcard hosts need two labels after `*.`. Unusual spellings
of IP addresses (`127.1`, `0x7f000001`) are refused. Lists and the file size
are capped. (POL-01, PRX-03)

## 2026-12-24 Result: daemon capabilities (DOC-04)
Measured by dropping one capability at a time and loading, attaching and
pinning every §5.3 hook, then checking that the LSM hook really ran.

| Kernel | `tp/…` tracepoints (as in BPF-15) | `tp_btf/…` tracepoints |
|---|---|---|
| 6.1 | `CAP_SYS_ADMIN` | `CAP_BPF CAP_PERFMON CAP_NET_ADMIN` |
| 7.0 | `CAP_BPF CAP_PERFMON CAP_NET_ADMIN` | `CAP_BPF CAP_PERFMON CAP_NET_ADMIN` |
| 7.3 | `CAP_BPF CAP_PERFMON CAP_NET_ADMIN` | `CAP_BPF CAP_PERFMON CAP_NET_ADMIN` |

This covers loading and attaching only. Later duties of the daemon (cgroup
writes, sockets, reading other processes) must be measured when they exist.
The VM tests fail if the needed set changes.

## 2026-12-24 Result: `bpf_d_path` support (BPF-16)
Measured. All 19 hooks in §5.3 exist and load on all three kernels.

| Hook | 6.1 | 7.0 | 7.3 |
|---|---|---|---|
| `file_open`, `bprm_check_security`, `sb_mount`, `mmap_file` | yes | yes | yes |
| `move_mount`, `sb_pivotroot`, `file_mprotect` | no | no | no |
| `path_mknod` | no | no | no |
| `path_mkdir/link/symlink/unlink/rmdir/rename/truncate/chmod/chown` | no | yes | yes |
| `inode_*` | no path argument at all | same | same |

`file_truncate` does not exist on 6.1. `unix_find` does not exist on 6.1 or 7.0.

## 2026-12-24 Result: unprivileged overlayfs (§13 risks 3 and 5)
Measured. A user-namespace overlay with `userxattr` works with the upper layer
on ext4 and on btrfs, and deletions appear as 0/0 devices (CMT-02). With
Ubuntu's AppArmor restriction on, it fails; the per-program profile printed by
`doctor` fixes it without lifting the restriction for other programs.

## 2026-12-24 Result: attached does not mean enforcing (DOC-02)
Measured. When `bpf` is missing from the kernel's `lsm=` list, LSM programs
load and attach without an error and never run. The daemon must prove that a
hook fires before it reports enforcement; `doctor --probe-bpf` already does.
The VM suite boots one kernel this way.

---

# Open questions

These parts of the spec cannot work as written, or are ambiguous. Nothing has
been changed on our own authority. Q1 to Q3 block phase 1.

## Q1 The launcher cannot clone into a root-owned cgroup (LCH-02, DMN-10)
Measured on 6.1 and 7.3 (`vm/experiments/cgroup_entry.py`): `CLONE_INTO_CGROUP`
by an unprivileged user into a root-owned cgroup fails with `EACCES`, also with
a new user namespace, and also if the user owns only that cgroup's
`cgroup.procs`. The kernel wants write access to the common parent too.
- **A (recommended).** The child is cloned normally and waits. The daemon
  checks it by pidfd, moves it into the cgroup, and tells it to go on. Measured:
  works, and the child cannot move itself out. No untrusted code runs before the
  move. Moving it after the mounts are set up also solves Q4.
- B. Delegate the cgroup to the user. Breaks DMN-10: other processes of the
  user could move the agent out of its sandbox cgroup.
- C. The daemon starts the sandbox itself. More root code handling user input.

## Q2 `inode_*` hooks see every overlay write twice (BPF-05 to BPF-08)
Measured on 6.1 and 7.3 (`vm/experiments/overlay_hooks.py`): one file creation
in an overlay calls `inode_create` for the overlay and again for the upper
layer's file system; `file_open`, `inode_mkdir`, `inode_rename`,
`inode_unlink` and `inode_setattr` behave alike. The second call has a path
outside `/workspace`, so BPF-17 would deny every legitimate write. The
`path_*` hooks are called once, for the overlay only, and receive the mount.
- **A (recommended).** Enforce changes in `path_mknod`, `path_mkdir`,
  `path_link`, `path_symlink`, `path_unlink`, `path_rmdir`, `path_rename`,
  `path_truncate`, `path_chmod` and `path_chown`. Build paths with the bounded
  walk, which needs no special helper. (Called once: measured for mknod, mkdir,
  unlink, rename and truncate; from reading for the others.) Keep `file_open` for opens and ignore opens
  overlayfs makes internally. How to recognise those safely is the first task of
  phase 1: file mode flags are not enough, since copy-up opens carry none.
- B. Keep `inode_*` and allow the backing file system. That exemption is a
  hole if the sandbox can ever reach the same file system another way.

## Q3 Tracepoint type (BPF-15)
Use `tp_btf/…` instead of `tp/…`. Same events. On 6.1 this avoids
`CAP_SYS_ADMIN`, which is close to full root. Recommended: yes.

## Q4 The sandbox's own setup would be denied (BPF-11, LCH-02)
The child is in the monitored cgroup before it mounts anything, and BPF-11
denies mounts there. Option A of Q1, with the move after the mounts, avoids it.

## Q5 Gaps in the hook list (§5.3), from reading
- `inode_mknod`/`path_mknod`: FIFOs and sockets are created without
  `inode_create`.
- Truncating by path changes a file without opening it; BPF-08 mentions only
  mode and owner.
- `inode_setxattr`, `inode_removexattr`: not covered.
- `unix_may_send`: datagrams reach a Unix socket without `connect`.
Recommended: add them in phase 1. All exist on all three kernels.

## Q6 Default write policy would block normal programs (POL-02, §7.2)
Everything not granted is denied, so writes to `/tmp`, `/home/agent` and
`/dev/null` are denied too. Recommended: always allow the sandbox's private
tmpfs mounts and basic devices. Needed for phase 3.

## Q7 btrfs snapshots need a subvolume (LCH-08)
btrfs can snapshot only a subvolume, and a project is usually a plain
directory in one. Recommended: snapshot when possible, otherwise reflink.
Needed for phase 2.

## Q8 `thrianta-init` has no capabilities to drop (INI-01), from reading
It is executed as a non-root id, so the kernel clears its capabilities at exec
and it can no longer change the bounding set. Recommended: the launcher's child
drops the bounding set just before exec. Needed for phase 2.

## Q9 seccomp cannot see the flags of `clone3` (INI-03), from reading
They are in memory. Recommended: return `ENOSYS` for `clone3`, so libraries
fall back to `clone`, whose flags can be filtered. Needed for phase 2.

---

# Phase 1

## 2026-12-24 Q1 answered: the daemon moves a waiting process (LCH-02, DMN-09)
Approved by the owner, with conditions: the launcher forks a stub that waits on
a pipe; the stub is moved before it creates namespaces or executes anything; the
daemon gets a pidfd and checks the owner, that the stub is a direct child of the
requester, and that it is not in `thrianta.slice`; policy is loaded first; after
the move the pidfd and `/proc/<pid>/cgroup` are checked again, otherwise the
sandbox is killed; the stub gives up after 5 s.
- Added by us, only stricter: the stub must already have `no_new_privs`, since a
  setuid program running as root could leave the cgroup; and root may not
  create sandboxes (LCH-01).
- Remaining risk: `cgroup.procs` takes a pid, not a pidfd. If the stub dies and
  its pid is reused between the last check and the write, a stranger's process
  is moved. The check after the write notices, and the sandbox is killed, and
  with it that process. The window is a few instructions long and the user would
  need to cycle through all pids in it. The kernel has no pidfd interface for
  this.
- Because the move happens before the namespaces exist, Q4 stays open.

## 2026-12-24 Q2 answered: `path_*` hooks, and which opens to skip (BPF-05 to BPF-08, BPF-16)
Approved by the owner: `path_*` hooks for changes, and test `file_open` first.
Measured on 6.1 and 7.3 (`vm/experiments/file_open_overlay.py`): `file_open`
does fire twice on an overlay.

| Open | 7.3 | 6.1 |
|---|---|---|
| asked for by a process | own inode, normal mount | own inode, normal mount |
| overlayfs, backing file | own inode, internal mount | other inode |
| overlayfs, copy-up and directories | own inode, internal mount | own inode, internal mount |
| memfd reopened through `/proc/self/fd` (by a process) | own inode, internal mount, kernel-only file system | same |

"Own inode": `f_inode == f_path.dentry->d_inode`. "Internal mount":
`mnt_ns == MNT_NS_INTERNAL`. "Kernel-only": `SB_KERNMOUNT`.
- **Different from the approval.** It named the file mode flag for newer
  kernels. On 7.3 that flag (`FMODE_BACKING`) is missing on copy-up and
  directory opens, is absent on 6.1, and is a macro that CO-RE cannot relocate.
  The rule in BPF-16a uses the structures above instead. It is the same on all
  kernels, so there is no separate 6.1 fallback, and it meets the condition that
  no process may open a file unchecked: a process cannot get a path on an
  internal mount, and memfds, the one exception, stay checked.
- `doctor` now checks `CONFIG_SECURITY_PATH`.

## 2026-12-24 Q3 answered: `tp_btf` tracepoints (BPF-15, DOC-04)
Approved by the owner. The loader's set is `CAP_BPF CAP_PERFMON CAP_NET_ADMIN`.

## 2026-12-24 Event schema additions (§6)
`target.other_path` (rename, link, symlink) and the flag `EXEC_CHECK`. A check
before an exec is not proof that the program ran; the completed exec is its own
event and carries the arguments. Added before the schema became stable (EVT-04).

## 2026-12-24 Dependencies added in phase 1
- `sha2`: the audit chain and the name of the pin directory. Named in the spec.
- `getrandom`: sandbox and task ids. Already in the tree through other crates.
- `libc`: `fork` and a few constants `rustix` does not have. Only in
  `thrianta-sys`.

## 2026-12-24 The daemon uses threads, not tokio (§4)
One monitor thread, and one thread per connection with at most 128 connections
and 32 per user. Blocking code with time limits is easier to check than an
async runtime, and it saves a large dependency in a root process. The proxy
(phase 2) is a separate, unprivileged program and can still use tokio.

## 2026-12-24 `thrianta-run` is a library
The command is `thrianta-sandbox run`. A second program with the same job would
only add a second way in. The library runs as the user, never as root (LCH-01).

## 2026-12-24 The unit creates `thrianta.slice` (DMN-10, DOC-04)
Measured: `/sys/fs/cgroup` has mode 0555, so creating a directory there takes
`CAP_DAC_OVERRIDE`, which would let the daemon ignore every file permission.
`ExecStartPre=+mkdir` does it instead. Without the slice the daemon refuses to
start. The VM tests run the daemon with exactly `CAP_BPF CAP_PERFMON
CAP_NET_ADMIN`; creating, limiting, killing and removing sandboxes needs no
more.
- The unit does not list `/sys` paths in `ReadWritePaths`. From reading, not yet
  tested: `ProtectSystem=strict` leaves `/sys` alone, and an entry would turn the
  directories into mount points that cannot be removed.

## 2026-12-24 When the daemon stops itself
Each of these would otherwise look like an agent that does nothing:
- The audit log cannot be written. After a failed write the end of the file is
  unknown, so nothing more is ever added to it by the same process (AUD-02).
- The kernel programs were removed while it runs, by `doctor --unload` for
  example. Checked every second. After the restart, sandboxes that went
  unobserved are ended.
- Programs load but never run (DOC-02). Checked at every start.

## 2026-12-24 What the events mean (§5.3, §6)
- At most 100,000 events per second and sandbox are kept (SEC-19). The rest is
  counted as lost, like a full buffer, and appears as `audit.gap`.
- `argv` appears only in the event of a completed exec. Other events carry the
  program's path, or an empty one if the daemon has not seen its exec.
  **Arguments are recorded as they are: a secret passed on a command line ends
  up in the audit log**, which only root can read. See Q11.
- `mem.wx` is reported once per process. JIT compilers would cause many.
- `proc.ptrace` is reported only when it crosses the sandbox boundary (BPF-12).
- `proc.exit` is reported when the main thread ends.
- On 6.1, opening with `O_TRUNC` gives two write events, because the kernel
  also calls `path_truncate`. Measured.
- `limits.wall_clock_min` is real time, including time the machine is suspended.
- Kernels older than 6.5 have no `SO_PEERPIDFD`. There the daemon opens the
  pidfd from the pid in `SO_PEERCRED`, as DMN-06 says, which leaves the short
  window that DMN-06 leaves.

## 2026-12-24 Result: path walk and the verifier (BPF-16)
Measured. A plain bounded loop over 64 levels exceeds the verifier's limit of
1,000,000 instructions. With `bpf_loop` (available since 5.17) the largest
program needs about 3,600. The path is built in the ring buffer record itself:
a per-CPU buffer can be overwritten by another task when preempted.

## 2026-12-24 Result: overhead in phase 1 (PRF-01, PRF-02)
Measured on 7.3 in a VM with 2 CPUs, sources and output in memory, medians
against the same machine without the daemon (`vm/overhead`).

| Workload | not in a sandbox | in an observed sandbox | rounds |
|---|---|---|---|
| `cargo build` | −0.2 % | 0.0 % | 4 |
| opening, creating, renaming and deleting small files without pause | +2.5 % | −4.9 % | 11 |

The second one varies by about ±10 % between rounds, so its numbers only say that
nothing large is hidden there. Not measured: `npm ci`, real disks, real
hardware. The file storm loses 11,000 to 31,000 of about 125,000 events per
round, all of them counted; the build loses none.

---

# Open questions from phase 1

## Q10 systemd may want to manage `thrianta.slice` itself
From reading. systemd owns the cgroup tree and expects to be the only writer
outside delegated parts. It could remove controllers we enabled at the root or,
if a unit is ever put in a slice of that name, change ours.
- **A (recommended).** Ship a `thrianta.slice` unit, and run the daemon with
  `Delegate=yes` in a slice of its own.
- B. Keep creating it by hand.
Needs a test on a full systemd machine, so before the first installation.

## Q11 Secrets in command lines (SEC-12)
`curl -H "Authorization: …"` puts a secret into `argv`, and the spec asks for
`argv` in the log. SEC-12 names only environment values, honeytokens and
headers in the proxy.
- **A (recommended).** Redact known patterns (the Go scanner already has such
  rules) in the daemon, before writing. Catches the common cases, not all.
- B. Record only the program and the number of arguments. Safe, but loses much
  of what makes the log useful.
Before the first real use with credentials.

---

# Phase 2 preparation

## 2026-12-24 Owner's answers to the phase 2 plan
- **Q11, secrets in `argv`:** mask, and keep a hash (EVT-05). Ours, only
  stricter: the hash is an HMAC with a random key that only root can read. With
  a plain hash, whoever gets the log can test guesses for a short password.
- **Q7:** btrfs snapshot when possible, else reflink, else the live directory
  read-only with a warning.
- **Q8, Q9:** the launcher's child drops the bounding set; `clone3` and
  `io_uring` return `ENOSYS`. `TIOCSTI` and `TIOCLINUX` are blocked.
- **Proxy connection:** decided after experiment 1.3. Leaning towards a
  listening socket created inside the sandbox's network namespace and handed to
  the proxy, without a forwarder. The spec changes only if that is chosen.
- **Commit gate:** stays in phase 5. A read-only `diff` comes in phase 2.
- **API keys for tests:** entered at run time only. Never in images, VM disks or
  snapshots.
- **CI:** also runs on pushes to the branch `sandbox`.

## 2026-12-24 Proposal: phase 5 before phase 4 (not decided)
Recommended order: 3, 5, 4. After phase 2 an agent can work but its result can
only be looked at; the commit gate is what makes the sandbox useful. It needs
asks and Cedar from phase 3 (CMT-06, CMT-07) and nothing from phase 4.
Correlation makes the log easier to read and blocks nothing.
Cost of the change: commits cannot be tied to single tool calls until phase 4.

## 2026-12-24 Masking secrets in `argv` (EVT-05)
- Written by hand on bytes, in `thrianta-common/src/redact.rs`. A regex crate
  would be a large dependency in a root process that parses hostile input.
- `-p VALUE` is always masked, as the owner asked. So `mkdir -p DIR` and
  `ssh -p PORT` lose their value too. The directory still appears in its own
  `file.mkdir` event.
- Random-looking strings are masked, which includes full git commit hashes.
  `argv_hash` still tells whether two commands were the same.
- The flag `MASKED_ARGV` says that something was replaced, because an argument
  can also really be `***`.
- The hash covers what the kernel recorded: at most 4 KiB.
- File names, symlink targets and socket names are not masked.
- New dependencies: `hmac` (the hash; same project as `sha2`) and `zeroize`
  (named in SEC-13; wipes the key's buffer).

## 2026-12-24 Q5 answered: remaining hooks (BPF-08a, BPF-10)
- Added `inode_setxattr`, `inode_removexattr` and `unix_may_send`.
- Found while doing it: since 6.2, POSIX ACLs no longer pass through
  `inode_setxattr`. `inode_set_acl` and `inode_remove_acl` are loaded where they
  exist, judged by the kernel's type information, not its version.
- These hooks get no mount. The path is searched below the mounts of the
  working directory and the root; if that fails, the event has only device and
  inode. On an overlay there is a second event for the backing file, without a
  path from the sandbox's view. It is kept: too much is better than a rule that
  could hide something.
- Still not seen: changes of timestamps, and `chattr` flags.
- The record format changed, so `THR_ABI` is 2.

## 2026-12-24 Forks are tracked (BPF-15)
Found by running the real Claude Code: 28 of 1,116 events had no program name.
A shell forks a helper, the helper forks again, and the grandchild acts before
the helper caused any event, so the daemon did not know what it was.
`tp_btf/sched_process_fork` now tells the daemon about every new process. It is
used for lineage and not logged; `proc.exit` already names each process and its
parent. The only events without a program left are those of the first process
before its first exec, when it is still our launcher.

## 2026-12-24 Testing with real agents (phase 1 exit criterion)
`vm/agent` runs the real Claude Code on a small broken repository in a VM and
compares its own transcript and the changed files with the log.
- `--fake` uses a fake API inside the VM: the real program, real tools, a
  scripted model. It passes. Not in CI: the image downloads the agent.
- Without it, the real API is used, and it asks for a key. The key goes through
  a pipe into memory, never into an argument, an image, container settings or a
  file on disk. Tested with an invalid key.
- `claude -p PROMPT`: the prompt is masked in `argv`, because of the rule for
  `-p`.

## 2026-12-24 Result: overhead after these changes (PRF-01, PRF-02)
Same method as before. The fork hook also runs for processes outside sandboxes.

| Workload | not in a sandbox | in an observed sandbox | rounds |
|---|---|---|---|
| `cargo build` | +1.6 % | −2.7 % | 4 |
| small files without pause | +2.0 % | +8.8 % | 10 |

All within the variation between rounds (about ±10 %). The build lost no events.

## 2026-12-24 Result: the log is complete for a real agent (phase 1 exit criterion)
`vm/agent --local` runs the real Claude Code with a model in Ollama on the
developer's machine, so it needs no key and costs nothing. Measured on 7.3 with
`qwen3.5:4b`, four runs, in which the model chose its own steps:
- It solved the task each time, with 5 to 8 shell commands and 13 to 16 changed
  files per run.
- Every changed file and every command was in the log. In the last three runs,
  where this was reported, every command matched exactly. No event was lost and
  every event named its program.
- Limits: a small repository, one short task, one model that is not Claude, one
  kernel. A longer task on a real project follows in phase 2.

---

# Phase 2

## 2026-12-24 Phase 1 is done
CI passes on GitHub for `e5a35ec`: unit tests, the VM suite on 6.1, 7.0 and
7.3, and the fuzzers. The run with a real agent is recorded above.

## 2026-12-24 Result: a moved process can build the whole sandbox (LCH-02 to LCH-05)
Measured on 6.1, 7.0 and 7.3 (`vm/experiments/namespaces.py`), with separate
real user ids for the daemon, the launcher and the proxy. After the daemon has
moved the waiting stub, with `no_new_privs` set, the stub can create all seven
namespaces in one call, map uid 1000, and mount everything LCH-04 lists.
- The program started at the end has no capability in any set, bounding set
  included (Q8: the launcher's child can drop it).
- It is alone in its process list and has only descriptors 0 to 2 open. The old
  root is gone. `/usr` cannot be written, remounted or unmounted.
- Writes to `/workspace` went to the upper layer; the project did not change.
- Bind mounts are made with `open_tree`, `mount_setattr` and `move_mount`, so
  their flags are set before they are visible, also on submounts.
- `subset=pid` hides `/proc/cmdline`, `/proc/cpuinfo` and `/proc/meminfo`. Some
  programs may want them; step 7 will show.
- Not measured: a system with SELinux enforcing. The Fedora test VM boots
  without its policy. `doctor` tests user namespaces and overlayfs there, but
  not this whole sequence.

## 2026-12-24 Result: AppArmor on Ubuntu (LCH-14, §13 risk 5)
Measured on 7.0 with the restriction on. Without a profile, creating the
namespaces is refused (`EACCES`), and the sandbox does not start. With the
profile that `doctor` prints, everything above works, and other programs stay
restricted.
- Any program of the user can ask to run under our profile (`aa-exec -p`),
  because Ubuntu leaves `apparmor_restrict_unprivileged_unconfined` at 0 in the
  test VM. This is true for every profile of this kind, so ours adds a way
  around the restriction, but not a new kind of one.
- The agent inherits our profile, so AppArmor no longer stops it from creating
  user namespaces. Only seccomp does (INI-03). To look at: a second, stricter
  profile for the agent.

## 2026-12-24 D3 decided: the proxy owns a listener inside the sandbox (LCH-15, DMN-17)
The owner leaned towards this and asked to decide after the experiment.
Measured on all three kernels: the stub makes the listener, it is passed on as
a descriptor, and a proxy with uid 990 and no privileges accepts connections
from the sandbox and connects out through the host's network.
- No forwarder: less of our code runs where the agent can attack it.
- No process outside the sandbox can use its access, unlike with a socket file.
- The daemon needs no new privilege. The proxy can tell that the listener is
  from another network by its cookie.
- The agent cannot take over the port while the listener exists.
- While the proxy holds the listener, the network namespace stays alive. It is
  gone within 0.3 s after the proxy closes it, so cleanup must close it.
- For step 5, from reading: whether a socket blocks is a property shared by
  every copy. A user could keep a copy of the listener and make `accept` block
  in a proxy that serves other users too. One proxy process per sandbox avoids
  this; how to start one without giving the daemon more privileges is open.

---

# Open questions from phase 2

## Q12 Some sockets ignore the network namespace (INI-03)
Measured on all three kernels: with no network at all, a program in the sandbox
connected to a VM socket (`AF_VSOCK`) service of the host and got its answer.
These sockets are used between virtual machines and their host. BPF-10 would
refuse it, but only from phase 3 on. `AF_ALG` (kernel cryptography) can also be
opened; it is no way out, but kernel code an agent does not need.
- **A (recommended).** seccomp allows `socket` and `socketpair` only for
  `AF_UNIX`, `AF_INET`, `AF_INET6` and `AF_NETLINK` with `NETLINK_ROUTE`, which
  the C library needs. Everything else fails with `EAFNOSUPPORT`, as on a kernel
  without it. New families are then refused by default. New escape test E35.
- B. Refuse only `AF_VSOCK`. The next such family would be open again.

## 2026-12-24 Q12 answered: allow only needed socket families (INI-03, E35)
Approved by the owner: option A.

## 2026-12-24 Tests on complete systems (TST-05)
The owner asked for real systems, with everything a normal installation has, in
every phase. `vm/system` boots the official Fedora 45 and Ubuntu 26.04 cloud
images with their own kernels, systemd, SELinux enforcing or AppArmor, logs in
over ssh and installs our software. No network is reachable from them.
Measured with the phase 1 software, on Fedora (kernel 7.2, btrfs) and Ubuntu
(7.0, ext4):
- The service, the installer and its removal work. The daemon has exactly its
  three capabilities. `doctor` says `full`. An agent runs, is recorded, survives
  a restart of the daemon, and is killed. SELinux and AppArmor refused nothing;
  on Fedora this was checked with the policy's silent rules switched on.
- SELinux runs the daemon as `unconfined_service_t`. A policy of our own could
  confine it further; not planned yet.
- For Q10: `daemon-reload`, `daemon-reexec` and a resource setting on another
  slice left our cgroups as they were. Q10 stays open until decided.
- `vm/experiments/namespaces.py` gives the same results there, which closes the
  gap "not measured with SELinux enforcing" above.

## 2026-12-24 Correction: AppArmor on a complete Ubuntu (LCH-14)
Above it says that any program can use our profile through `aa-exec`. That holds
only in the small VM. A complete Ubuntu sets
`apparmor_restrict_unprivileged_unconfined` to 1, and there the attempt is
refused. Without a profile the namespaces are created, but mapping the ids is
refused, so the sandbox still does not start.
That the agent inherits our profile, and that only seccomp then stops it from
creating user namespaces, is the same on both.

## 2026-12-24 The process lockdown (INI-01, INI-03, E12, E24, E29, E35)
`thrianta-init` refuses to start the agent unless it is PID 1, not root, and
without a capability in any set. Then it installs the filter and runs the agent.
- The filter is generated by our own code (about 100 lines), without a new
  dependency. Checked in unit tests by an interpreter, and in the VMs by trying
  72 calls with and without it. On 6.1, `TIOCSTI` really types into the terminal
  without the filter; newer kernels usually refuse it themselves.
- Added to the spec's list: `fspick`, `open_tree_attr` (both belong to the mount
  family), `quotactl_fd` and `clock_adjtime` (variants of listed calls). `vm86`
  exists only for 32-bit programs, which are killed.
- Arguments are compared by their lower 32 bits, as the kernel ignores the rest
  there. Comparing all 64 would let a program hide `TIOCSTI` behind rubbish.
- A program that switches off address randomisation, such as `gdb` by default,
  gets an error from `personality`, as the spec says.
- Not done yet: INI-05, the message that explains a refused user namespace. It
  comes with the launcher in step 3.
- From reading: the agent keeps the user's supplementary groups, because giving
  them up needs a privilege the launcher does not have. They matter only for
  files that are visible inside, so step 3 must show none that rely on a group.

## 2026-12-24 Stack confirmed, with conditions (PKG-01 to PKG-03, DOC-06, LCH-16)
The owner confirmed the stack (Rust, BPF C with libbpf, `tokio` and `httparse`
for the proxy, Cedar in phase 3, `ed25519-dalek` in phase 5) and asked for:
- One static program file for every distribution, owned by root, no setuid, no
  file capabilities, read-only in the sandbox, one process per role, and a
  `doctor` check for it.
- Debian and Arch next to Fedora and Ubuntu in the complete systems.
- A warning when `nested_userns` is enabled, and its risk in the README.

Asked by the owner, what HMAC is used for: only for the hash of a command line
(EVT-05). The key is `/var/lib/thrianta/keys/argv.key`, root, 0400, made and read
by the daemon only, never logged. The audit chain is plain SHA-256 as in AUD-02,
and gets Ed25519 signatures in phase 5.

## 2026-12-24 One static program (PKG-01 to PKG-03)
`vm/build` makes one file of 3.7 MB: static, position independent, no
interpreter, no shared library. The build fails if that stops being true. All VM
tests and all complete systems run this one file, built in release mode, so what
is tested is what ships.
- Built in Alpine, whose C library (musl) is made for static programs. glibc
  does not support this fully.
- libbpf comes from the crate, as before. libelf, zlib and zstd come from Alpine
  packages. libelf and zlib both contain a function `crc32`; the copy in libelf
  is renamed in the build image.
- libelf may be used under GPL-2.0-or-later or LGPL-3.0-or-later. In a static
  program, LGPL-3.0 asks us to let users link it again with their own version of
  libelf. That holds while the source is public. A closed product would have to
  provide object files, or replace libelf.
- The daemon, proxy and init became libraries of the one program. The parser
  crates stay separate.

## 2026-12-24 Debian and Arch as complete systems (TST-05)
Debian 13 (kernel 6.12, ext4, AppArmor without the user namespace restriction)
and Arch (7.3, no SELinux or AppArmor) join Fedora and Ubuntu. Both have BPF LSM
in their default kernel, so `doctor` says `full` on all four without any change.
- Found by Debian: it frees BPF programs one by one, and `doctor --unload` gave
  up after 3 s. It now waits for as long as their number goes down.
- Arch's image waits for a time server and a network without limit. The VM
  answers for both, through systemd's settings from the firmware.

## 2026-12-24 The private view (step 3: LCH-01 to LCH-07, LCH-10, LCH-11, LCH-13, LCH-16, INI-05)
`run` isolates by default. Spec 0.6 has the changes; the reasons:
- **No descriptor of the user's goes in.** The spec let 0 to 2 pass. With
  `run -- agent < prompt.txt`, the agent could open `/proc/self/fd/0` again and
  write to the file, as it belongs to the same user. Now the sandbox has its own
  pipes and terminal, and the launcher copies. Side effect, as with ssh: the
  launcher may read more of its input than the agent asks for.
- **Crashes.** The kernel starts the host's crash handler as root, on memory the
  agent controls. A core limit of 1 prevents that, one of 0 does not, and the
  agent could lower 1 to 0. The filter now ignores such calls. Tested against
  the real handlers: on Fedora (systemd) and Ubuntu (apport), a crash inside does
  not reach them. Arch uses the newer socket form by default. There the handler
  is told, but does not read the memory, because it honours the limit. Fedora
  has the same service, switched off. The way to close this is a BPF rule on
  `unix_stream_connect`, which belongs to phase 3 (rules that block).
- **Secrets are recognised by device and inode,** on the descriptor that is
  mounted. Comparing paths fails for symlinks and bind mounts.
- **Tool directories are overlays.** On a read-only bind mount, a socket still
  leads to the host's process that listens on it. On an overlay it does not.
- **The search path** keeps only directories that exist in the sandbox.
- **INI-05** needs the seccomp notification. The call is never let through, only
  counted and refused, so its known race does not matter. One more descriptor
  passes to init, which closes it before the agent starts; a test lists them.
- **State before request.** The stub waits for 5 s. Copying a project can take
  longer, so everything slow happens before the daemon is asked.
- Not in the view: `/proc/meminfo`, `/proc/cpuinfo` and the like, because of
  `subset=pid`. `ps` fails without them. To be looked at with the real agents.

Open, for the owner: LCH-10 drops every request that makes the terminal answer.
Programs that ask for the position of the cursor (`ESC [ 6 n`) at the start, as
Codex does in its interactive form, may not work. A safe way would be to let one
such request through at a time and to pass the answer only to the sandbox.

## 2026-12-24 The copy of the project (step 4: LCH-08, LCH-09, LCH-12)
- Most projects on btrfs are ordinary directories, of which there are no
  snapshots. They get a reflink copy, file by file. ext4, the default on Debian
  and Ubuntu, can do neither, so there the agent sees the project itself.
- A user can delete a snapshot by deleting what is in it. That fails if it holds
  a directory with content that belongs to someone else. `discard` then prints
  the command for root. A reflink copy never has this problem.
- `discard` was not in the plan. Without it, a user would have to know about
  directories without permissions that overlayfs and agents leave behind.
- Found by the tests: `chmod 000 /workspace` made the check for changes fail, and
  the clean-up would have deleted the agent's work. In doubt it now keeps it. A
  directory nested deeper than a path can be long ended the list of `diff`, so an
  agent could have hidden the rest. Both have tests, with few descriptors, a small
  stack and little memory.
- The stub checks what it mounts for secrets such as `~/.ssh`. With a copy, it
  would only see the copy. So the launcher checks the directory it has opened,
  and copies from that descriptor, never from the path a second time.
- Not limited: how much an agent writes into `/workspace`. It can fill the disk
  that holds the user's state directory, as any program of the user can. A limit
  needs a quota or an image file. For the owner to decide.

## 2026-12-24 The proxy (step 5: LCH-15, DMN-17, PRX-01 to PRX-06)
- **How it is started.** The daemon must not get the privilege to become another
  user. systemd already has it: a socket unit with `Accept=yes` starts one proxy
  per connection, as `thrianta-proxy`, each in its own cgroup and with systemd's
  restrictions. Alternatives: one proxy for all sandboxes (a user could block it
  for the others, see D3), or one that forks (our own code instead of systemd's).
- **Restarts.** The daemon keeps its connections to the proxies in systemd's
  descriptor store. An unfinished message would confuse a new daemon, so the
  sockets are of a type that keeps messages apart (`SOCK_SEQPACKET`).
- **Recorded first.** The proxy connects, asks the daemon to record it, and then
  passes on the agent's bytes. While the daemon is down, connections wait 10 s
  and are then refused. Open connections go on.
- **The host's own public address** is refused like 127.0.0.1. The spec did not
  name it, but services that listen on all addresses can be reached through it.
  The kernel tells it without sending anything: a connected UDP socket has the
  same address on both ends.
- **`allow_private` alone allows nothing.** The host must be in `allow_hosts` too.
- **Names that are not allowed are not looked up**, as the lookup alone can carry
  data out.
- Not limited: how much is sent to an allowed host.
- `tokio` (features `io-util`, `macros`, `net`, `rt`, `sync`, `time`): up to 64
  connections with several time limits each are easier to get right with it than
  with threads. One thread, no work stealing. It brings `mio`, `socket2`, `bytes`
  and `tokio-macros`. Only the proxy uses it.
- `httparse`: named in the spec. It is what `hyper` uses.
- `AsyncFd::new` is deprecated as unsound and its replacement is `unsafe`, so the
  proxy uses `tokio::net::UnixStream` with its own packet calls.
- Found while writing it: a sandbox that is killed while its proxy starts would
  have left that proxy running forever. Both sides now decide under one lock.

## 2026-12-24 Limits, and what is left when something is killed (step 6: E16 to E18, DMN-11, LCH-15)
- **Reached limits are recorded** with the end of the sandbox. Before, a fork bomb
  was stopped, but the log did not say so. The numbers come from the kernel
  (`pids.events`, `memory.events`) and are read right before the cgroup is
  removed. A full `/tmp` (E18) is not recorded: the kernel tells only the program.
- **Killed at any moment.** The launcher is killed at 40 moments spread over its
  start, the daemon at 16 and the proxy at 12. Afterwards there is no process,
  mount, network or cgroup, and the next start removes the directories. The agent
  in these tests leaves a file on the host if it ever runs outside a sandbox.
- **Never without isolation.** `run` is refused, and the agent does not start, if
  any one of the seven kinds of namespaces, the state directory, disk space, the
  daemon or the proxy is missing. Only `--no-isolate` runs without isolation.
- On a disk that is almost full a start can still work, as it first removes what
  the last run left. That is fine: what starts is isolated.
- Found while testing: after a restart, the daemon changed its umask while proxy
  threads were already running. It now creates its socket before any thread.
- **A hole in our own tests.** Ubuntu's kernel drops audit messages when there are
  many (29 to 135 in each start of the VM), so the check "AppArmor had nothing to
  refuse" could have missed a refusal. The tests now switch that limit off in the
  VM first (`kernel.printk_ratelimit`), and passed again on all four systems.

## 2026-12-24 Result: real agents work in the sandbox (step 7, phase 2 exit criterion)
`vm/agent` now uses the sandbox. The task: find out why a test fails, fix the
code, run the test, write a note, commit with git. Measured on 7.3.

| Agent | Model | Task | Commands in the log | Changed files in the log |
|---|---|---|---|---|
| Claude Code 2.1.358 | fake API | done | 2 of 2 | 13 of 13 |
| Codex 0.180.0 | fake API | done | 3 of 3 | 13 of 13 |
| Claude Code 2.1.358 | `qwen3.5:4b` in Ollama | done | 8 of 8 | 13 of 13 |
| Codex 0.180.0 | `qwen3.5:4b` in Ollama | done | 11 of 11 | 13 of 13 |

- In all four the project itself stayed unchanged, no event was lost, and the
  proxy let through only the connections to the model. Codex also tried
  `github.com`, `api.github.com`, `chatgpt.com` and `ab.chatgpt.com`. It works
  without them.
- Not tested: the real services of Anthropic and OpenAI (no key), logging in from
  inside, and the interactive form of both programs.
- Codex's own sandbox does not start in ours: it uses `bwrap`, which fails without
  `/proc/sys`. It has an option for being run in another sandbox.
- **`subset=pid` stays.** Of 23 common commands, only `ps aux`, `free` and
  `uptime` fail because of it (`vm/experiments/tools.py`). Node lists no CPUs in
  `os.cpus()`, but `os.availableParallelism()` is right.
- `vm/agent` returned success even when a check had failed. It no longer does.

## 2026-12-24 Result: overhead of the sandbox (PRF-01, PRF-02)
As before, plus a fourth case: `run` with everything, from the start of the
sandbox to its end. `npm ci` installs 486 packages from a registry in the same
VM over TLS, in the sandbox through the proxy. `vm/overhead`, on 7.3:

| Workload | not in a sandbox | observed only | in the sandbox | rounds |
|---|---|---|---|---|
| `cargo build` | 0.0 % | +1.0 % | −1.6 % | 4 |
| `npm ci` | −2.1 % | −2.6 % | +3.7 % | 8 |
| small files without pause | +6.0 % | +2.8 % | +36.3 % | 8 |

Rounds differ by about ±10 %. The two workloads that PRF-01 names are below the
target of 5 %. The third one only creates, reads and deletes 4,000 tiny files
again and again. There the overlay costs time, and the log lost up to 17,000 of
about 260,000 events per round, all counted. The two others lost none. Not
measured: real disks, and copying a large project at the start.

## 2026-12-24 Phase 2 is accepted; what comes next
- The owner accepted phase 2. The order is now 3, 5, 4 (spec §11): the commit gate
  and signed checkpoints before correlation.
- The project stays open source for now (Apache-2.0).
- Before enforcement, phase 3 starts with four items: crash dumps, a disk limit,
  the terminal filter, and where the time for tiny files goes.

## 2026-12-24 Crash dumps: `RLIMIT_CORE` stays 1, and Arch is covered (LCH-17, BPF-20, DOC-07)
The owner asked for `RLIMIT_CORE=0`. We measured both values with a crash outside
of a sandbox on the complete systems. "Told" means that the system's handler, a
program of root's, was started or contacted because of the crash:

| System | Handler | limit 0 | limit 1 |
|---|---|---|---|
| Fedora 45 | program (`systemd-coredump`) | told | not told |
| Ubuntu 26.04 | program (`apport`) | told | not told |
| Debian 13 | none: a file named `core` | nobody to tell | nobody to tell |
| Arch | socket (`systemd-coredump`) | told | told |

- **The limit stays 1.** With 0 no core file is written, but the kernel starts the
  handler all the same (core(5)): a process of root's looks at a process that the
  agent controls, and the crash is in the system's log. With 1, the kernel stops
  before that. So 1 does what was asked for, and 0 does not.
- **What phase 2 had left open.** Phase 2 did this for handlers that are programs.
  On Arch, the handler is a service on a socket, and the kernel contacts it
  whatever the limit is. Only a kernel rule can stop that, and phase 2 had none
  that decide. So it warned, and left this for phase 3.
- **The rule.** To report a crash, the kernel makes a Unix socket in the name of
  the crashing process. `lsm/socket_create` refuses that in an isolated sandbox.
  Nothing else makes such a socket. It is the first program that decides, and it
  does nothing for `run --no-isolate`. The warning at the start is gone, and
  `doctor` warns only without BPF LSM.
- Checked on all four: a crash in the sandbox leaves no core file, no report, and
  nothing in the log of the handler.
- **Found while testing:** Linux 6.12 refused the program, and with it the daemon.
  Since 6.12 the kernel checks what an LSM program returns, and it could not
  follow how the compiler had written `x ? -EPERM : 0`. 6.1 does not check, and
  7.0 can follow it, so only Debian showed it. All refusals now go through one
  function that the compiler cannot rewrite, and the daemon logs the kernel's
  reason when a program is not accepted.

## 2026-12-24 Disk limit (LCH-18, DMN-18, E36)
`limits.upper_mb`, 10240 by default. At the limit, or below 5 % free, the sandbox
is paused with `cgroup.freeze`.

- **Who measures.** Quotas of the file system would be exact, but need root, and
  work differently or not at all on ext4, xfs and btrfs. The daemon has no
  capability to look into directories of users, and should not get one. It also
  must not ask a file system for its free space through a descriptor of a user:
  a file system that the user runs (FUSE) could let it wait for ever. So the
  launcher measures and the daemon decides. The launcher belongs to the user, whom
  the limit protects; the agent cannot reach it.
- **Fail closed.** No report for 10 s: paused. The measuring process is gone: the
  sandbox ends. The daemon is gone and the limit reached: the sandbox ends. The
  agent does not start before the first report.
- **What counts** is what `du` shows, but at least 4 KiB for each entry, or
  millions of empty files would count nothing. Copies that share their content
  (reflinks) count in full. A sparse file counts what it takes.
- **Files without a name** that are still open are found through `/proc`. An agent
  can hide one: in a program that forbids to be looked at (`ssh-agent` does this
  for good reasons), as a mapping, or in a message to itself. That is left to the
  5 % rule, which counts what is free and cannot be deceived.
- **It is not exact.** Up to half a second passes between two reports. On our test
  disk, an agent that wrote 30 MB/s was stopped at 21 to 31 MB of 20, and on the
  complete systems, one that wrote faster at 68 to 107 MB of 60.
- **Only the user lets it go on** (`resume`), except after silence, which ends by
  itself. Raising the limit is recorded.
- Connections to the daemon: 96 per user instead of 32, and 384 in total, as every
  sandbox now has one for its reports.

## 2026-12-24 Where the time for tiny files goes (PRF-01)
The workload creates, reads and deletes 4,000 tiny files again and again, and does
nothing else. `vm/overhead files` now also measures an overlay without a sandbox,
and lets the kernel count the time in each BPF program. Linux 7.3, 28 rounds in
three VMs, medians; quartiles are about ±7 % around them:

| Case | Time | Compared |
|---|---|---|
| on its own | 1.33 s | |
| the daemon runs, no sandbox | 1.39 s | +5 % |
| only observed (BPF programs, no overlay) | 1.45 s | +9 % |
| only an overlay (no daemon) | 1.81 s | +36 % |
| observed, on that overlay | 1.90 s | +44 % |
| in the sandbox | 1.60 s | +21 % |

- **The overlay is the larger part.** Alone it costs more than everything else.
  Creating a file in one means several steps on the disk below it.
- **The BPF programs take 0.05 to 0.15 s of it**, 4 to 10 %. The kernel counts
  about 200,000 calls per run at 0.6 to 0.8 µs, half of the time in `file_open`.
  That count is itself a part of what it shows, so it is the upper end.
- Two runs gave +22 % and +21 % for the sandbox, where the first measurement, with
  8 rounds, had +36 %. We do not know why an overlay that `unshare` makes costs
  more than the one in the sandbox, which has the same options.
- Starting and ending a sandbox takes 0.1 s, and is included.
- **What follows.** There is little to gain in the programs, and nothing to change
  now: real work does not look like this. The limit is that `cargo build` and
  `npm ci` stay within 10 %. Both are measured again when rules are enforced, which
  adds work to exactly these programs.

## 2026-12-24 Terminal: three questions pass (LCH-10, E33)
Until now the relay dropped every sequence that makes the terminal answer. Full
screen programs ask some of them at the start.

- **What passes:** where the cursor is (`CSI 6n`, `CSI ?6n`), what the terminal can
  do (`CSI c`, `CSI >c`), and its colours (OSC 10, 11 and 12 with `?`, OSC 4 with
  one number and `?`). Their answers hold numbers and nothing that the sandbox
  chose, other than the place of the cursor.
- **What stays blocked:** the clipboard (OSC 52, also reading it), reports of the
  title, changing colours, DCS, `CSI 5n`, the third form of device attributes,
  and everything unknown. A title report would type text that the agent chose.
- **Only when the answer goes to the agent.** Input and screen must be the same
  terminal. Otherwise, as in `run ... </dev/null`, nobody would read the answer
  but the user's shell. And at most 50 questions a second, or a flood of them
  would hide what the user types.
- **Late answers.** An agent can ask and end at once, and the answer would then be
  typed into the user's shell. So if there was a question in the last 10 s, the
  relay asks `CSI 5n` itself at the end, which the sandbox cannot, and discards all
  input up to that answer. Terminals answer in order. One that does not know the
  question costs a second.
- **A bug that this found:** when the agent's terminal closed first, the relay had
  already forgotten which modes were on, and could leave the user's terminal with
  a hidden cursor or mouse reports. It is now put back in every case, and tested
  after a normal end and after `kill -9`.
- **Exact spelling.** Fuzzing showed that numbers with leading zeros passed too
  (`CSI 00c`, and since phase 2 `CSI 022;t`). Terminals read them the same way, so
  it was harmless, but it was more than the list says. Now only the usual
  spelling passes. Then 8 million inputs without a finding.

## 2026-12-24 Agents with a terminal, and the grants we ship (LCH-10, PRX-03)
`vm/agent --interactive` gives Claude Code and Codex a terminal, answers their
dialogs, types the task, and ends them with `/exit` or `/quit`. With the fake API
both start, do the task, and leave the terminal as it was. Claude Code asked for
device attributes and in one run the background colour, Codex for all three kinds.
Both worked without the questions that stay blocked.

- `packaging/grants` has a grant for each, with one host: `api.anthropic.com:443`
  or `api.openai.com:443`. Every other host was refused in these runs, and the task
  was done all the same: `downloads.claude.ai` and `github.com` for Claude Code;
  `chatgpt.com`, `ab.chatgpt.com`, `github.com`, `api.github.com` and
  `raw.githubusercontent.com` for Codex (updates, plugins, measurements).
- **With a real model** (`qwen3.5:4b` in Ollama, `vm/agent --local ... --interactive`),
  both found the mistake, fixed it, ran the test and committed. All checks passed.
- **Open:** a whole task with the APIs of Anthropic and OpenAI. With an invalid key
  and the grants above, both answered "401" through the proxy, so names, TLS and
  the grants work. If an agent should need one more host after its login, the
  connection is refused and in the log. That would be a line missing in a grant,
  not a hole in the sandbox.
- Codex gets its key through a provider with `env_key`, not `codex login`, which
  would write it to a file.
- Both ask whether to trust the folder at each start, as their home is empty. That
  is harmless and stays.

## 2026-12-24 Phase 3: four questions before building (POL-02, BPF-10, BPF-16, D7 to D10)
Found by reading §5.3 and §7 against the code of phases 1 and 2. Nothing is built
yet. **Open until the owner answers.**

**D7. `run` without a grant.** Until now an agent can change everything in its copy
of the project, as nothing reads `fs.write`. POL-02 says that an empty grant writes
nothing, so with enforcement `run -- claude` could only read.
- a) As in the spec: read-only, and `run` says so and names the grants we ship.
- b) Without a grant, everything in the copy may be written, as now.
- Proposed: a). What is not granted is denied, also when the grant is missing.

**D8. What a file rule compares.** BPF-16 takes the path from the root of the
process. With `nested_userns`, an agent can mount `/workspace/a` a second time in
another place, or change its root. The same file then has a path that no rule names.
- a) The place within the file system: the kernel object of the project's overlay,
  and the way from its top to the file. Mounts and roots do not change it.
- b) As in the spec, and refuse `[fs]` rules together with `nested_userns`.
- Proposed: a). Without `nested_userns` both give the same answer.

**D9. Servers inside the sandbox.** BPF-10 allows connections only to the proxy at
127.0.0.1:3128. Test suites start servers on other ports and connect to them.
- a) Every port on the sandbox's own loopback. It has a network of its own, so
  nothing of the machine is there; the proxy stays the only way out.
- b) As in the spec. Then `npm test` fails for many projects.
- Proposed: a). To every other address: denied, as in the spec.

**D10. The grants we ship.**
- a) Everything in the copy may be written, but `.git/hooks/` is denied. No questions.
- b) Also ask for `package.json`, CI files, `.git/config` and the like.
- Proposed: a). These files are dangerous when they reach the real project, and that
  is where phase 5 asks. Asking twice teaches people to say yes.

**Corrections that take nothing away**, to be made with the code:
- E19 (a flood of intent messages) moves to phase 4, which builds that socket.
- BPF-08: setuid and setgid are also refused for a new file (`mknod`, `open` with a
  mode, `O_TMPFILE`), not only for `chmod`.
- BPF-07: a directory that leads to a rule cannot be renamed, and nothing but a
  directory can be made in its place. Otherwise `mv a b` takes `a/secret` away from
  its rule, and a symlink named `.git` leads around one for `.git/hooks/`.
- BPF-09: `allow_workspace = false` also covers the home and `/tmp`, or a copy there
  would run. No heartbeat is needed: an ask is always a denial first (DMN-13).
- POL-04: the Cedar policies are fixed text in the program, and a grant only fills in
  data. So nothing in a grant can be read as policy.
- BPF-04: the path for a decision must not need room in the event buffer, or a full
  buffer would decide. Without room for the path: denied.

## 2026-12-25 D7, D9 and D10 are decided; D8 is not
Answers of the owner to the questions above.
- **D7: a).** No grant means read-only and no network.
- **D9: a), exactly 127.0.0.0/8 and ::1**, in the sandbox's own network, on every
  port. Unix sockets only under a path in the sandbox. New escape test E37: the agent
  reaches its own servers and nothing else.
  - `::ffff:127.0.0.1` is 127.0.0.1 in another spelling, which programs use that have
    one kind of socket for both. It counts as that.
  - `0.0.0.0` is not in the list and is refused, although Linux takes it for the
    machine itself. Abstract Unix sockets are no paths and are refused as well, also
    the sandbox's own. Both from step 3 on.
- **D10: a), and `.git/config` asks.** `core.hooksPath`, `core.fsmonitor` and
  `core.sshCommand` name commands that git runs. The list of CMT-06 applies at commit
  whatever the grant says. Until phase 5, `diff` marks every sensitive file.
- **D8** is open until the owner has read the next entry. Nothing that depends on it
  is built: `KernelRules` holds rules by path and does not say how the kernel finds
  the files.

## 2026-12-25 D8: what was measured (BPF-16, BPF-19)
Question of the owner: does "place in the file system" mean (dev, ino) or the path
in a layer of the overlay? The owner prefers the visible path, with both ends of every
rename and link checked, and (dev, ino) only for protected files and honeytokens.

It is neither. The project in the sandbox is one overlay file system. D8 a) walks from
the file up to the top of that file system and compares the names on the way. It never
looks at the layers. Without `nested_userns`, the result is the visible path.

Measured with `vm/experiments/file_identity.py` on Linux 7.3 and 6.1, on ext4 and
btrfs, with the same result four times. With `nested_userns`, an agent changes what is
visible:

| What the agent does | Path the hook sees | Where the file is |
|---|---|---|
| binds `.git/hooks` to `src/x` | `/workspace/src/x/real-bind` | `.git/hooks/real-bind` |
| binds `.git/hooks` to `/tmp/x` | `/tmp/x/real-bind-tmp` | `.git/hooks/real-bind-tmp` |
| binds `secret` to `/tmp/z` and reads | `/tmp/z/env-canary` | `secret/env-canary` |
| `chroot /workspace`, with no mount at all | `/workspace/src/real-chroot` | `workspace/src/real-chroot` |
| unmounts a bind it has open | `/hooks/real-detached` | `.git/hooks/real-detached` |

Checks on both ends of a rename do not help, as nothing is renamed.

The first edit of a file, which moves it from the snapshot to the top layer:
- The path and the way within the overlay stay the same. The overlay has one entry
  for the file, before and after.
- **The inode number changes** as soon as the kernel has dropped the file from its
  cache: 32390 to 38 on ext4, 310 to 358 on btrfs. So (dev, ino) loses a protected file
  after its first edit, and an agent can cause that by using memory.
- `git config` writes a new file and renames it over the old one. The number changes
  every time, and only the path stays.
- Honeytokens are in the home, a tmpfs without layers. There, the number is right for
  as long as the file exists. (dev, ino) stays the way to find them.

Options now:
- a) The way within the overlay, for all rules in the project. Checks on both ends of
  every rename and link, as the owner asks. (dev, ino) for honeytokens and programs,
  not for files of the project.
- b) The visible path, and `nested_userns` is refused. It is as safe as a). Because of
  D7 every sandbox has file rules, so no grant could use `nested_userns` any more, and
  tools that bring their own sandbox would not work.
- Proposed: a).

Also found: `bpf_d_path`, which BPF-16 wants in `file_open`, gives the path of the
detached file above without a sign that anything is wrong. The walk of the other hooks
says "unknown", which is denied. With a) or b), decisions use the walk.

## 2026-12-25 The strictest rule wins: DENY, then ASK, then ALLOW (§7.2)
The spec had ALLOW before ASK. Then a question for `.git/config` never comes if
`/workspace/` may be written, which is what D10 asks for. `TightenPolicy {add_ask}`
(POL-08) would not have had any effect either. With the new order, a rule that is
added to `ask` or `deny` can only make things stricter.
- What it costs: "ask everywhere except in `src/`" can no longer be written.
- The separate check that §7.3 needed for sensitive files is gone. A sensitive file is
  asked about where the grant allows it, and refused where it does not.

## 2026-12-25 Phase 3, step 1: the policy compiler (POL-02, POL-04 to POL-07)
- Cedar policies are fixed text in `crates/thrianta-policy/policies`, checked by
  Cedar's strict validator when the daemon starts. A grant's text only becomes the id
  of an entity, so nothing in it can be read as policy.
- "In this directory" is a parent of the entity in Cedar, and a comparison of names in
  the kernel rules. As the two have no code in common, POL-05 means something: it found
  a mistake of ours on the first run.
- POL-05 is stricter than the spec: every entry, something in it, its parent and a
  neighbour with a similar name are asked about with every action, and both must give
  the same answer, also when that is a refusal. A difference refuses the sandbox. A
  normal grant takes 4 ms, the largest possible 0.9 s.
- `/tmp`, the home, `/dev` and `/proc` may be written without being named. They are the
  sandbox's own and end with it. `deny` applies there too.
- `deny` means no access: no reading, running or connecting either. Otherwise
  `deny = ["/workspace/.env"]` would not do what it says.
- **Follows from that and D10:** a project's own git hooks do not run in the sandbox, and
  `git commit` fails there without `--no-verify` ("cannot exec"). The shipped grants
  say so.
- `deny` and `ask` for a directory written without the slash at the end cover what is
  in it. For `write` such an entry stays one exact name.
- `fs.read` narrower than the project is a rule for the kernel too, though §7.2 did not
  list it. Otherwise it would be accepted and ignored. Who may write may read.
- What has two spellings (`//`, `.`, `..`) or is no path is refused.
- Not enforced yet: the kernel gets the rules in step 2 (files) and step 3 (programs,
  connections). Until then the daemon only checks them.

## 2026-12-25 Dependency: `cedar-policy` 4.16 (SEC-04)
Named in the spec, decided on 24 Dec. Without default features (dates, decimals and
addresses as types). It forbids `unsafe` in its own code.
- It brings about 70 crates, most of them for its parser and for code generated at
  build time, and the program grows from 4.9 to 12.6 MB. Only the daemon runs it. It
  gets the grant after it was parsed by us, and the agent's paths as plain text.
- `foldhash` has the Zlib license, which is permissive. Allowed for that crate only.

## 2026-12-25 Sensitive files (CMT-06)
- Entries apply in every directory, not only at the top: `vendor/x/.git/config` and
  `packages/a/package.json` are as dangerous.
- `makefile` and `GNUmakefile` are in the list, as `make` takes them too.
- A symlink or file in the place of a listed directory (`.vscode`) counts as well: it can
  lead to a `tasks.json` elsewhere.
- `diff` counts them by name, so that a thousand Makefiles do not hide one git hook.
- Every change to `package.json` and `pyproject.toml` is marked. Phase 5 compares
  `scripts` and `[build-system]`.
- **For the owner, before phase 5.** These run something as well and are not in the list:
  `.claude/`, `.mcp.json`, `.codex/`, `.cursor/` (settings of agents, which can name
  commands), `.husky/`, `.pre-commit-config.yaml`, `build.rs`, `setup.py`, `conftest.py`.
  Each one more is one more question at commit.

## 2026-12-25 D8 is decided: the way within the project's overlay (BPF-16, BPF-19)
Decision of the owner: paths from the root of the project's overlay file system;
(dev, ino) only for honeytokens and allowed programs; checks on both ends of every
rename and link. With these conditions:
1. **A directory is renamed or moved with the strictest rule of anything beneath its
   source and destination.** So `.git`, which contains `.git/hooks`, is not renamed.
   E38: rename `.git` to `src/g`, edit `src/g/hooks/pre-commit`, rename it back. It fails
   at the first step.
   - Found while building this: `write = ["/workspace/a"]`, without the slash, names one
     entry. If `a` is a directory, its content may not be written, but moving `a` to a
     writable place would have opened it. A directory is therefore moved only where a rule
     allows writing all of it.
   - Deleting, or making a file in the place of a directory that leads to a rule, stays
     refused in every case. "Ask" beneath gives "ask" for the move.
2. **A hard link needs write permission for the file and for its new name** (E39).
3. **`.git/hooks` cannot be changed, but read and run.** Hooks of the project run when the
   agent commits, and `--no-verify` is not needed any more. This replaces what step 1
   said about it.
   - `deny` keeps its meaning, no access at all, because of `deny = ["/workspace/.env"]`.
     So there is a new list, `read_only`: reading, running and connecting work, and
     creating, writing, renaming, deleting, linking, and changing modes, owners, ACLs and
     attributes do not. The shipped grants use it for `/workspace/.git/hooks/`.
   - `git init` in a project without `.git` fails with the shipped grants, as it makes
     that directory. `git config` and `git push -u` write `.git/config`, which is "ask"
     (D10), and that is a refusal until step 5.
4. **Servers.** Binding to `0.0.0.0` and `[::]` is allowed: only the loopback exists there.
   Connecting to `0.0.0.0` stays refused (from step 3 on). Abstract Unix sockets are
   allowed, as they are known only in the sandbox's own network. E37 has all of these.
5. **File systems that are not the project's overlay**: see the next entry.
6. **The Debian terminal test.** It typed Ctrl-D as soon as it saw the echo `ask`, before
   the line had ended. It now waits for the whole line, `ask\r\n`: a signal that the
   program is ready. No sleep was added or made longer. What failed was a test of
   function ("Ctrl-D ends the input"). It is in the same script as the escape tests E29
   and E33, whose checks were not changed.

A possible later change, noted by the owner: **the most specific rule wins, and built-in
protected entries always win.** Then "ask everywhere except in `src/`" could be written.
Until then, the strictest rule wins.

## 2026-12-25 Files outside of the project (condition 5 of D8)
Rules of a grant are about `/workspace` and nothing else. A rule for another place would
be accepted and could not be found by the kernel, so such a grant is refused. For every
other file system, the kernel decides by who owns it:

| File system | Reading | Changing |
|---|---|---|
| Made in the sandbox: `/`, `/tmp`, the home, `/dev`, `/dev/shm`, `/proc`, and whatever the agent mounts itself with `nested_userns` | yes | yes. It ends with the sandbox |
| The kernel's own, without a place in the tree: pipes, `memfd` | yes | yes |
| The host's: `/usr`, `/etc`, `extra_ro_binds`. Already mounted read-only | yes, as only what LCH-04 shows is there | no: a second lock, in case a mount is ever writable by mistake |
| An overlay that lies on top of another one, such as the project | cannot be mounted (BPF-21) | |

- "Made in the sandbox" means that the file system belongs to a user namespace other than
  the host's (`s_user_ns->level > 0`). The kernel sets this when a file system is made, and
  nothing can change it.
- Setuid and setgid are refused everywhere, also there (BPF-08).
- Devices and named pipes of the host can be written: `/dev/null`, the terminal.
- A mount moves nothing away from its rule. A `bind` of `.git/hooks`, a `chroot`, or a
  detached mount still leads to files of the project's overlay, and their way within it is
  the same (E40).

## 2026-12-25 New: BPF-21, overlays on top of the project
`vm/experiments/stacked_overlay.py`, on Linux 7.3 and 6.1: with `nested_userns`, an agent
can mount an overlay of its own with `/workspace` as the lower layer, and **read a file that
`deny` protects**. The kernel opens the real file by itself, and the hook sees only
`/tmp/m/secret/canary`. Writing that way fails in both kernels (`EINVAL`).
- `lsm/sb_set_mnt_opts` refuses every new file system that lies on top of an overlay
  (`s_stack_depth` of 2 or more) once the rules are in force. An overlay on a tmpfs of the
  agent's own still works.
- As a second lock, `file_open` refuses the kernel's internal opens of the project's files.

## 2026-12-25 Phase 3, step 2: files are decided in the kernel (BPF-05 to BPF-08a, BPF-16 to BPF-19)
- **The rules are a tree of names** from the top of the project down. The program climbs from
  the file to the top and follows the names back down, for as long as there are rules. So the
  decision has no limit of 512 bytes, only the reported path has.
- **All rules change at once** (BPF-03): the rules of a sandbox are one map, and the daemon
  puts a new one in its place.
- **Limits:** a rule is at most 32 directories deep, with names of up to 127 bytes; the kernel's
  programs have little room. A grant beyond that is refused. A file 64 or more directories deep
  is unknown, and only read where everything may be read.
- **Another process renames a directory meanwhile.** Everything above a rule has to stay where
  it is, so no file can lose its rule that way. If the way does not fit together, the file is
  unknown, and that is a refusal.
- **Rules come before programs** (DMN-19). The launcher's stub sends the project's directory when
  the view is ready, and the daemon puts the rules in force. Before that, no program can be
  started in an isolated sandbox. A launcher that skips this has a sandbox that runs nothing.
- **ACLs and extended attributes are decided as well** (BPF-08a said "MUST NOT"). An ACL gives
  rights just as chmod does. The reason against it was that these hooks have no path. The way
  within the overlay needs none, and the second call for the backing file is told apart by its
  file system.
- `O_TMPFILE` is a new file. `O_RDONLY | O_TRUNC` changes one; it was not even reported before.
- A project with names that ignore case ("Hooks" is "hooks"): everything is refused, except
  reading where all may be read.
- **"Ask" is a refusal until step 5.** The log says `ask`.
- Not checked, because no content or right changes: times (`utimensat`) and flags (`chattr`).
  Names, sizes and link targets of denied files can be seen; their content cannot.
- Every sandbox has file rules, so without `write` in a grant the project cannot be changed.
  `run` says so at the start.
- `chmod` is also refused when it only keeps a setgid bit that a directory already has, as
  GNU `chmod 755 DIR` does.
- **For the owner, before phase 5:** hooks can be somewhere else, by `core.hooksPath`, as with
  `.husky/`, or when `.git/hooks` is a symlink. Neither the rule of the shipped grants nor the
  list of CMT-06 covers these. Phase 5 could read the project's `core.hooksPath` and add it.
- POL-07 now asks the kernel as well: 191 questions from the vectors, on Linux 6.1, 7.0 and 7.3.
  The answers are the same as Cedar's, and so are the names of the rules in the log.
- Checked with the real Claude Code and Codex: both finish their task and commit it under the
  shipped rules.
- Tests of `diff` and of the disk limit used directories thousands deep and setuid files. The
  kernel now refuses these to an agent. The tests make them from outside, as neither may rely
  on the kernel for that.

## 2026-12-25 `make vm-test` and `make system-test` wait for memory
Started all at once, the VMs made a machine with 15 GB swap, and tests that measure time failed.
Both now start only as many as there is memory for, and leave 3 GB for the user's programs.
If memory runs out in spite of that, the kernel ends a container of `vm/box` first, and not the
user's programs (`--oom-score-adj`): before this, it ended a browser and a music player. No limit
or time in a test was changed.

## 2026-12-25 Overhead with rules in force: `npm ci` is above the limit (PRF-01)
The owner's limit is 10 % for `cargo build` and `npm ci`. Linux 7.3, medians, compared
with the workload on its own:

| Workload | before step 2 | with file rules | rounds |
|---|---|---|---|
| `cargo build` | −1.6 % (phase 2) | +4.1 % | 4 |
| `npm ci` | +13.7 % (0d2635c, the same day) | +12.9 %, +13.5 %, +13.3 % | 9, 9, 6 |
| small files without pause | +21 % | +15.6 % | 14 |

- **`npm ci` misses the limit, and did so before the rules.** The +3.7 % measured in phase 2
  does not repeat. We do not know why it was so low.
- **The rules add nothing that can be measured.** The kernel counts 0.044 to 0.049 s in all our
  programs for one `npm ci` of 4.3 s, after 0.030 s before.
- Where the 0.5 s go, in one run of 6 rounds: an overlay alone +6 %, observing alone +7 %, both
  +9 %, the complete sandbox +13 %. The last part is the network through the proxy, the
  namespaces, and the start and end, which take 0.05 to 0.15 s however long the task is.
- `vm/overhead` now also runs the workload in a cgroup that counts memory and processes, as
  systemd puts everything a user starts into one. That is the fairer comparison, as the sandbox
  has such a cgroup too. Against it `cargo build` was at +3.9 % (3 rounds) and `npm ci` at
  +10.7 % (6 rounds), which is +12.4 % against the old one in the same run. **Both are above 10 %, and the change of the measure is not a fix.**
- Open until step 7, which has to bring it below 10 % or ask the owner. The owner agreed that
  step 3 comes first.

## 2026-12-25 How step 7 measures the overhead (PRF-01)
Set by the owner:
- `npm ci --offline` with a filled cache, which shows the overlay and the recording only, and
  `npm ci` over the network on its own. The difference is what the proxy costs.
- The start of a sandbox is a number of its own, and not part of a percentage.
- At least 10 rounds, on its own and in the sandbox in turn, with the median and the spread.
- If the two `npm ci` are far apart: does the proxy open a new connection, or look up a name,
  for every request?

## 2026-12-25 The kill switch worked too slowly on a sandbox without processor time (DMN-11)
Found by accident: a test VM stood still while the laptop slept, and after that `kill` failed for
minutes. Killed processes need a little processor time to end. They get none while the sandbox has
used up its share (`cpu_pct`), and the kernel had counted the pause as used.
- An agent can get there without any pause, with many busy processes and a small share. No code of
  the agent ran any more, but the sandbox stayed, and `kill` reported a failure.
- The daemon now lifts the processor limit right after it has killed everything.
- New test `dmn11_kill_without_processor_time`: 128 busy processes with 1 ms per second for all of
  them. Without the fix, `kill` fails after 10 s on Linux 6.1 and 7.0. With it, it takes less than
  2 s on 6.1, 7.0 and 7.3.

## 2026-12-25 E16: one failure without an explanation
In one full run on Ubuntu, the sandbox with the fork bomb ended by itself before the test ended it.
Nothing got out, and the limit held. It did not happen again in more than 300 repetitions, alone,
under load, and after the same tests as before. It was not the memory limit: the bomb needs at most
135 of 400 MB. The test had thrown the message of the launcher away. It now shows it, and the
reason in the log, so that the next time explains itself.
- The test also counted too many processes at times: `pids.current` contains, for a moment, a
  process that the kernel is just refusing. It now counts the processes that exist.

## 2026-12-25 Phase 3, step 3: programs, connections, mounts, ptrace and bpf (BPF-09 to BPF-12, BPF-14)
**Programs**
- The list is in the same map as the rules for files, so both change in one step (BPF-03).
- What counts is the file. A copy of an allowed program is another file, and is refused where the
  grant does not allow the agent's own programs. A script and its interpreter are both checked by
  the kernel. So is `ld.so`, when it is started by itself to run something else.
- **btrfs:** `stat` reports a device number there that the kernel's programs never see. The daemon
  therefore asks the kernel, with a small BPF program that is attached to nothing and runs on
  request (`thr_identify`). libbpf-rs can run only a program that it has just loaded, not one that
  was kept from before a restart, so `thrianta-sys` has a wrapper for that one system call.
- **A hole, found while writing the tests, and closed:** numbers of files repeat. Every btrfs
  subvolume counts its files on its own, and the project's overlay shows files of two of them under
  one device number. An agent that made files until one had the number of a listed program in the
  project could have started it. On ext4 the same can happen with the number of a deleted file. So
  in the project, a listed program counts only where the agent cannot change files. The test
  reaches the same number five times (E45).
- A grant that lists a program in the project which the agent may change is refused, unless
  `allow_workspace` is set. What is listed is the file, so new content would be allowed as well.
- The launcher opens the listed programs inside the new root. In the project, it follows no link out
  of it, as an earlier agent could have made the link. A program that is missing gets a message.
- If one file has many names, listing one name allows all of them. This is so with busybox, and on
  Ubuntu 26.04 with more than 100 basic commands: whoever lists `/usr/bin/env` there also lists `id`.
- Listing the loader allows everything, as it starts any program it is given. Debian has it as
  `/usr/bin/ld.so`.
- **A list does not limit what a listed program does.** Interpreters run any code, and
  `LD_PRELOAD` loads code into most other programs. The README says so. To stop the second, the
  kernel would have to refuse mapping the agent's files as code, which also breaks compiled
  modules of Python and Node. Not planned.

**Connections**
- The agent's network has only a loopback, so these rules are a second lock. They look at the
  network as well: it has to belong to a user namespace of the sandbox. A socket of the host, should
  the agent ever get one, reaches nothing.
- `lsm/unix_stream_connect` is new: only there is it known whose socket it is. A Unix socket has to
  be made in the same sandbox. This does not depend on its name or on how it can be seen. When
  phase 4 adds the daemon's intent socket, that needs an exception. (It did not, see 2026-12-30.)
- Sockets of the machine were out of reach before, too: directories are shown as overlays, where
  sockets lead nowhere, and the launcher shows no socket files.
- `0.0.0.0` and `::` are refused as addresses to connect to, and allowed to bind to (D8).
- Refusals are recorded each time, others once for each destination.

**The rest**
- Mounts: with `nested_userns` only in a mount namespace that the agent made. That is recognised by
  the user namespace that it belongs to. The sandbox's own is at level 1.
- `ptrace` of a process outside, `bpf`, `perf_event_open` and requests for kernel modules are
  refused whatever the grant says. The launcher's own mounts may load a module (overlay).
- **E44 tests the rules without any other wall:** root of the machine, with every capability, in its
  own namespaces and without a system call filter, only in the cgroup of a sandbox.
- POL-07 now asks the kernel about programs and connections as well.

## 2026-12-25 Directories that a killed launcher left were not always removed (LCH-08)
Found by `lch_killed_at_any_moment`, once, on Ubuntu. A launcher that was killed right after it had
made its directory left it without the folder for changes. Later starts took that for "perhaps there
are changes", and never removed it. The same could happen while one was being removed.
- A directory is now called `new-…` until its sandbox has an id, and again before it is emptied.
  Under that name, nothing in it is worth keeping, so the next start removes it.
- The moments in which it has no lock are guarded by a lock on the directory of all sandboxes. So one
  start cannot take away what another is just making. A unit test does both with 8 threads.

## 2026-12-25 The agent's code in listed programs (BPF-23, BPF-09, BPF-13, E47, E48)
Asked by the owner after step 3: are the agent's files refused as code where a grant lists programs
and `allow_workspace` is off? **They were not.** Step 3 had called this "not planned". Of 46 ways
to get code of its own into a listed program, 46 worked.
- **New rule BPF-23**, in `lsm/mmap_file` and `lsm/file_mprotect`: with a list of programs and
  without `allow_workspace`, no file is mapped as code from a place where the agent can write. That
  stops `LD_PRELOAD`, `LD_LIBRARY_PATH`, compiled modules of Python and Node in the project, files
  in memory, and shared memory. Libraries of the system and of `extra_ro_binds` load as before.
- A library in the project can be listed in `exec.allow`, like a program. It has to lie where the
  agent cannot change it, for the reasons that apply to programs.
- **Overlays:** for a file that is mapped first and made executable later, the kernel shows the file
  of the layer below, which is the host's. Up to Linux 6.6 its path is still the one that the agent
  used, later that is in `backing_file.user_path`. A rule that did not know this would let the
  project's files through on new kernels. Tested by taking it out: 8 ways work again.
- **Read-only is not enough** for a place to count as not the agent's. With `nested_userns`, it can
  mount `/tmp` again, read-only, or make a file system of its own read-only. What counts is who owns
  the file system: the host, or the launcher if it is read-only as a whole (E48).
- Refusals are recorded as `mem.map_exec`, with the file and the rule `exec.allow_workspace`.
- Listing the loader (`ld.so`) no longer starts the agent's own programs, only the system's.

**Open, for the owner: code without a file.** The kernel cannot tell a library that was made for this
from a compiler at run time. In such a library, the part with the code is empty in the file, and
writable and executable in memory. The loader fills it in while it relocates, so no file is ever
mapped as code. It works through `LD_PRELOAD` on glibc 2.43 and 2.44. The test has one and records
that it still runs. To stop it, listed programs must not get executable memory without a file, and
Node, Bun, Java and .NET do not run without that. The choices:
1. A list `exec.jit` in the grant. Programs in it may make such memory, all others in `exec.allow` may
   not. Whoever lists Node there loses nothing, as Node runs any code anyway. **Recommended.**
2. Refuse it for all programs as soon as there is a list. Claude Code would not run with a list.
3. Leave it, and say so in the README. That is the state now.

## 2026-12-25 E16 on Ubuntu: what is known (still open)
Corrects the entry "E16: one failure without an explanation", which said that the limit had held.
That run does not show it. **Not resolved: the cause is not known.**
- **What failed:** none of the checks of the limit. The test could not read a file in the sandbox's
  cgroup: `limits.rs:61:67`, `called Result::unwrap() on an Err value: Os { code: 2, kind: NotFound }`.
  That line was used for `pids.events` while waiting for the limit, and for `pids.current` in the 50
  checks after that. Without a backtrace it is not known which it was. The checks after it did not run.
- **When:** in a full run of `vm/test`, on Linux 7.0, 1.7 s after the test began, right after the
  tests for the disk limit. Other test VMs ran at the same time.
- **What the daemon's log showed:** ten sandboxes got a network after the test without a proxy, and
  the tests before E16 start nine. So the tenth was that of E16: it had its proxy. There is no word
  about refused rules, about `kill`, or about a problem with ending it. So its first process had
  ended, and the daemon cleaned up as always.
- **What that means:** the kernel removes a cgroup only when no process is left in it, and an agent
  cannot leave its cgroup. So nothing of the bomb went on running. Whether it had reached the limit is
  not known.
- **What was thrown away:** the launcher's output and exit status, by the test, and the log of
  events, with the VM. So these remain: the first `python3` ended or was killed; the launcher or its
  process that measures the disk gave up, which also ends the sandbox; or the launcher's stub failed.
- **From now on**, every failed VM test prints the step, with a backtrace; the machine's load and
  memory; from the log of events, each program that was started, how it ended, and why the sandbox
  ended; and the last messages of the kernel. E16 adds how the launcher ended and what it printed.
  Tried by letting the bomb's first process die: the report names it, with `signal 14`.
- More than 300 repetitions passed. When it happens again, the report goes here.

## 2026-12-25 Test VMs have a hard memory limit, and complete systems do not run on laptops (TST-02, TST-05)
On the owner's laptop, test runs had taken so much memory that the system closed other programs.
Counting the free memory before the start was not enough.
- All containers run in one slice of the user's own systemd, `thriantatests.slice`, with `MemoryMax`
  and without swap (`vm/limits`). A scope around the script would limit nothing, because podman gives
  each container a place of its own. The limit is a quarter of the machine's memory, or less if that
  would not leave 3 GB. `THR_MEMORY_MB` sets another. If it cannot be set, nothing starts. It
  needs no root. Tried: a program that wanted 4 GB was ended at 2,600 MB, the limit set for that.
- This makes a cgroup on the host, which `CLAUDE.md` forbids otherwise. The owner asked for this one.
- `vm/system` refuses to run on a laptop, by the kind of chassis that the firmware reports. It runs in
  CI after each push, or on a desktop. So checks in it are now seen first there.
- In CI there is no limit: the machine is there for nothing else.

## 2026-12-25 Phase 5: hooks outside of `.git` (CMT-06, answer of the owner)
A git hook can lie elsewhere, and the user's git runs it all the same. Sensitive at commit, so always
an ask:
- `.husky/**`, `.pre-commit-config.yaml`, `lefthook.yml`. Done now, as `diff` marks what is
  sensitive until phase 5 (D10).
- In phase 5: **the directory that `core.hooksPath` names**, read from the project's own config on the
  host, not from the agent's copy. If the agent changed the config as well, its new directory counts
  too. Includes and `config.worktree` belong to it. Git must not be run to find out, as it would obey
  that same config.
- In phase 5: of `package.json`, the parts `husky` and `simple-git-hooks`, besides `scripts`. Until
  then, `diff` marks any change of it.
- Added to the owner's list, as the same tools read these as well, and an agent could just use the
  other name: for lefthook `.yaml`, `.toml`, `.json` and `.jsonc`, each also with a dot before the name,
  with `-local`, and in `.config/`; for simple-git-hooks `simple-git-hooks` and `.simple-git-hooks` with
  `.js`, `.cjs`, `.mjs` and `.json`; for husky 4 `.huskyrc` with its endings.
- The same for a `.git/hooks` that is a link: what it leads to in the project.

## 2026-12-25 CI was red on steps 1 to 3: two faults of the tests (E42, TST-02)
The run on `8b115b7` failed in `make vm-test`, so complete systems and fuzzing did not run in it.
- **E42, on Ubuntu and Debian's kernel:** every answer to the agent was right. The test then found no
  `audit.gap`, so the buffer had never been full, and it says itself that it shows nothing in that
  case. It relied on an agent that is faster than the daemon for 0.8 s, which depends on the machine.
  Now the daemon is stopped meanwhile, as in E23. The agent opens files 32,000 times, the buffer has
  room for about 19,600 events, and 100 more attempts follow when it is full for certain. The test
  got stricter: before, most of the attempts were made while there was still room.
- **Linux 6.1 took more than the 600 s** that one VM may take, so its last tests never ran. On machines
  with few processors, one VM had all tests of a kernel. Now there are always two, with half each.
  A VM that is ended for its time says so in the log.

**BPF-23, one more case:** if the kernel's program cannot read whose file something is, it would have
read a 0, which is the host. Such a mapping is now refused. Tried by leaving the file out: everything
that is made executable later was refused then, the system's libraries as well.

## 2026-12-27 `exec.jit`: code in memory (BPF-24, BPF-13, INI-03, E47, E49, E50)
Closes "Open, for the owner: code without a file" of 25 December. The owner chose the first way.
- **With a strict grant** (`mode = "allowlist"`, `allow_workspace = false`), a listed program gets no
  executable memory without a file unless it is in `exec.jit` too. That covers memory made
  executable at once or later, never writable or not, the stack, and pages of a system library that
  the process has changed. The library without code in its file no longer runs.
- **With `allow_workspace = true`, nothing changes.** The agent can start its own native programs
  there, so refusing the same to listed ones would stop nothing and break tools.
- **Two more ways had to be closed**, or a list would still not stop native code. A listed Python can
  write to `/proc/self/mem`, also over its own code, which is read-only for itself. And `ptrace`
  writes to the code of a child. Both worked. Now they are refused with a strict grant, for every
  program. So debuggers and `strace` do not work with one.
- **`exec.jit` does not allow these two**, and no files in memory (`memfd_create`) as code either. A first
  version did. JavaScript cannot make memory executable by itself, but it can open files, so
  with Node in the list `/proc/self/mem` would have been enough to run anything. Programs that
  compile by way of `memfd_create` do not work with a strict grant.
- **Which program it is** is decided once, when a program is started, from the device and inode
  number of the file that is executed. The kernel keeps the answer with the task (BPF task
  storage), where nothing in the sandbox can reach it. The first version, never committed, looked at
  `mm->exe_file` each time. The owner asked for this one, and was right to: `prctl(PR_SET_MM)` changes
  `exe_file`, and only the system call filter was in the way. E50 does that as root without the filter:
  the old version falls for it, this one does not.
  - It is written in `lsm/bprm_committing_creds`, where an exec can no longer fail, and not in
    `bprm_check_security`. There, a program could start one in `exec.jit` that fails late, such as
    one without its loader, and would go on with its rights. A test has such a program.
  - Every start of a program replaces it. For a script, the interpreter counts. So a script in
    `exec.jit` changes nothing, and neither does the loader when it is told to run such a program.
  - `lsm/task_alloc` copies it to new processes and threads. Both are LSM programs, as the kernel
    can leave out one at a tracepoint when it interrupts itself.
  - A task without it is refused: if memory for it runs out, or if it was in the sandbox before the
    rules were. For step 4: new rules do not take it from a program that runs already, so
    tightening `exec.jit` has to look at that.
  - `PR_SET_MM` stays refused in every sandbox, as approved. Only tools that restore saved
    processes need it. The event takes the program's name from the daemon's record of its start.
- **Reading `/proc/PID/mem`:** with a strict grant, a process may read its own memory there, and never
  write to it. For another process in the same sandbox, both are refused: the kernel asks the same
  question for reading its memory and for tracing it.
- An entry of `exec.jit` that is not in `exec.allow` is an error in the grant.
- **What the user sees:** every refusal is in the log, as `mem.wx`: "PROGRAM was refused to make code in
  memory. If it compiles code while it runs, add it to exec.jit". It has the condition because an attack
  causes the same message, and nobody should add a program because of one. The end of the run
  shows it only if that process then failed, while it still ran that program (owner):
  - with an exit code other than 0, or a signal that means a crash (ILL, TRAP, ABRT, BUS, FPE, SEGV,
    SYS). Not KILL, TERM or PIPE: those come from outside, as when the agent ends, or from `| head`.
  - `grep`, `git` and `rg` end with 1 if they found nothing, so for these three 1 is no failure.
    Otherwise `grep -P` without a match would show the hint, which the owner does not want.
- **Shipped grants** say `mode = "observe"` now, instead of leaving it out. A test keeps them from
  becoming strict.

**Which programs need it** (E49, with a strict grant; the same on Fedora 45 with Linux 7.3 and 6.1, and
on Ubuntu 26.04 with 7.0):

| Program | Without `exec.jit` | Needs it |
|---|---|---|
| `node` 22 | Ends at once, with an error of V8 that does not say why | yes |
| `node --jitless` | Works, without WebAssembly | no |
| `java` 25 and 27, also with `-Xint` | Does not start | yes |
| `grep -P` 3.12 | Is refused once, then works without compiling | no |
| `git grep -P` 2.53 and 2.56 | The same | no |
| `rg -P` 15 | The same | no |
| Python 3.14 and 3.15, callback of `ctypes` | Works. libffi 3.5 has its code in its own file | no |
| Python, callback of `cffi` 2.0 and 2.1 (`ffi.callback`) | Fails with an error | yes |

With it, all of them work, and nothing is refused. Python in `exec.jit` can be given any native code
through `ctypes`, so for `cffi` it is better to use its other interface (`extern "Python"`). Not tested:
whether that one works.
- Two `podman build` at once do not work under the memory limit, as both get the same name for their
  scope. `make images` builds one after the other.

## 2026-12-27 A cgroup can be busy after its last process (DOC-02)
On Linux 7.0 and 7.3, removing a cgroup right after `wait` for its last process can fail with `EBUSY`.
A test ran into it. The daemon did the same in its self-test at the start, and would then not have
started. It now waits until the cgroup is empty, for at most 5 s, as it does everywhere else.

## 2026-12-27 The memory limit for test VMs: which value
A quarter of `MemTotal` in `/proc/meminfo`, which is what the kernel has of the whole machine. It is no
limit of a container or VM, and not what is free now. A machine with 16 GB installed has about 15 GiB
there, as firmware and graphics keep the rest, so the test VMs get about 3.8 GiB together.
What is free (`MemAvailable`) only makes the limit lower, if less than 3 GB would be left.

## 2026-12-27 `exec.jit`: Node starts Node, and Claude Code with a strict grant (BPF-24, E50)
- **A program in `exec.jit` that starts another one in it:** both have it, as each start is judged by the
  entry of the program that is started. E50 has real Node for this: Node by Node, up to four deep, with a
  channel, through a shell that is not in `exec.jit` (as `npm run` does), a thread, and Java by
  Node. What is only listed gets nothing from it: Python started by Node is refused.
- **Claude Code with a strict grant** works (2.1.358, `vm/agent --fake claude --strict`, with the fake API):
  it finds the fault, changes files, runs the test and commits, and runs Node, which runs Node.
  - **It does not need `exec.jit`.** It is one program with its own JavaScript, and does not use Node.
    It makes no code in memory: there was no event for it in any run, and its process has no
    executable memory without a file. Node has some. This can change with a version. The
    launcher then names it.
  - With a strict grant, each command that it is to use has to be listed. `uname` was not, and
    was refused.
  - Claude Code puts a program `rm` of its own into its settings and tries it once. It is refused, as the
    agent could have written it. After that, `rm` in its shell was that of the system, and worked.

## 2026-12-27 Backlog for phase 3, step 6: presets of programs (owner)
**Decided:** a grant can name groups of programs, such as
`allow_presets = ["coreutils", "findutils", "git", "shell"]`. They become files (device and inode number)
when the sandbox starts, as the entries of `exec.allow` do. The strict grant that is shipped for
Claude Code uses presets and its own program. The README says that strict mode is ready only when
this is done.
**Also decided:** nothing assumes that Claude Code never needs `exec.jit`. This corrects the entry before
this one, where that sounds certain: it is true for 2.1.358. If a later version fails without, the end
of the run names it (BPF-24).
**To settle when it is built:**
- What a preset means has to be the same for the user on every distribution, although the files are
  not: Fedora has a file for each command, Ubuntu has most of coreutils in one.
- `git` also needs its programs in `git-core`.
- A name that a system does not have is no error in a preset. In `exec.allow` it is reported.
- A preset never adds anything to `exec.jit`.
- The limit of the daemon for programs of a sandbox (DMN-19) has to count the files of presets. The four
  above are about 170 files on Fedora 45, and a list in a grant can have 256 entries.
- The log says which files a preset became.

## 2026-12-27 CI on `c04e7f9` was red: two faults of the checks, and Python on Arch needs `exec.jit` for `ctypes` (BPF-24, E50)
The tests in the bare VMs passed. On the complete systems, checks of `vm/system.py` failed that had never
run before the push, as complete systems do not run on the laptop.
- **On all four:** the grant of the check for E50 listed a program in the project that the agent could change.
  The launcher refused it, as it should (BPF-23). The check now protects it by `read_only`.
- **On Arch:** Python was refused code in memory when it loaded `ctypes`, and ended. The refusal is right.
  Python 3.14 makes a callback when it loads `ctypes`, and the `libffi` of Arch (3.8.3) needs memory for that
  which can be written and run. The `libffi` of Fedora and Ubuntu does not.
  - This corrects the table of `exec.jit`: Python with `ctypes` works without it on Fedora and
    Ubuntu, but not on Arch. The README says so.
  - The script of the checks needs `ctypes`. Where that does not load, Python gets `exec.jit`
    for the check of the agent's libraries. They stay refused with it. What the check then
    allows is only code in memory, as the grant says.
  - Writing to the memory of another process is now also tried without `ctypes`, by `/proc/PID/mem`. Where
    `ctypes` does not load, that is the only way that is tried. The others are tested in the bare VMs.
- **Proof before the push:** the same part of `vm/system.py` ran in a bare VM with Ubuntu's Python 3.14 and the
  `libffi` of Arch. The checks as they were pushed fail there in the same three places as in CI, and
  the corrected ones pass. They also pass with the own `libffi` of Fedora and Ubuntu.

## 2026-12-30 Each git worktree builds in its own volumes (TST-02) `decided-alone`
The IBAC engine is built at the same time, in a worktree of its own. Every worktree is at `/src` in
its containers, so with shared volumes cargo takes what one has built for the other's, and the test VMs
could run the wrong program. A linked worktree now has its name in the names of its volumes
(`vm/limits`). Downloads (`thrianta-sbx-cargo`), images and the memory limit stay shared.

## 2026-12-30 What is left for v1, and how it is decided (owner)
- **Order:** phase 3 step 4; the interface for the IBAC engine (`SlowPathDecider`, without the engine);
  asks; presets of programs and strict grants for Claude Code and Codex; phase 5 with a hard limit for
  the disk; phase 4; install, commands and README; measurements; then an escape test for every goal of
  an attacker (§2.3) that has none.
- **New for step 4:** while the daemon is replaced by another version, there is no moment without the
  kernel's programs, and a test tries a denied write all the time. Rules in another layout are read or
  refused while sandboxes are alive, never dropped. An upgrade that fails is undone.
- **`decided-alone`** marks what was decided without asking. Only these are asked: weakening a MUST or an
  escape test, a new privilege or code that runs as root, anything that fails open, a new dependency in
  code that runs as root or parses hostile input, a target missed by more than 5 points, anything on
  the owner's machine outside of the repository and the test VMs.
- Other questions are collected in the next entry, and new ones get entries of the same name.

## 2026-12-30 Open for Neal
1. **Hard disk limit: both ways need root** (DMN-18, LCH-18). The daemon has no right to mount or to set
   quotas, and should not get one.
   - a) Quota of btrfs. Root has to switch quotas on for the whole file system that holds the home.
     Works only on btrfs, so not on a default Debian or Ubuntu.
   - b) An image file with a fixed size, mounted for each sandbox. The same on every distribution. Needs a
     small program that runs as root, only mounts and unmounts, and is started by systemd for each
     sandbox, as the proxy is. The image has to belong to root, or a user could give the kernel a
     broken file system to read.
   - c) No hard limit. What there is now stays: paused at most about half a second after the limit.
   - Leaning towards b). Nothing is built before the answer. Needed when phase 5 is reached.

## 2026-12-30 The disk limit in v1: no hard quota, but a limit for the speed (DMN-20, owner)
Answers the open question 1.
- No image file and no new code that runs as root. The limit of now stays, which pauses a sandbox
  after it has passed `upper_mb`. What it can pass it by is bounded by how fast it can write:
  `io.max` of its cgroup, set by the daemon, `limits.write_mbps` in the grant, 200 by default.
- To measure when it is built: btrfs, ext4 and xfs, each with and without LUKS, and the worst case seen.
- **To look at then:** `fallocate` takes space at once and writes nothing, so `io.max` does not see it.
  What is still in memory counts for `limits.memory_mb`, not for the disk. Metadata is written by the
  kernel itself, and is perhaps not counted for the sandbox.
- **A possible later option:** an image file with a fixed size, mounted by the daemon itself, which belongs
  to root and lies in `/var/lib/thrianta`.

## 2026-12-30 Distributions of v1 (DST-01 to DST-07, TST-05, PKG-04, owner)
Seven systems, for everything from now on and for what is already built. The list is in spec §0.4.
- Today CI has four of them, and none has LUKS or xfs: Fedora 45 (btrfs), Ubuntu 26.04 (ext4), Debian 13
  (ext4) and Arch (btrfs). Missing: LUKS on Fedora, the Ubuntu LTS before with its HWE kernel, Rocky Linux
  or AlmaLinux, and openSUSE Tumbleweed.
- The missing ones come right after step 4 of phase 3, and not at the end, as each can show a mistake
  in what the later steps build on. `decided-alone`
- The time of a CI run with all of them is reported. Above about 45 minutes, a split is proposed.
- The IBAC engine follows the same list, with its packages and the user `thrianta-judge`.

## 2026-12-30 Phase 3, step 4: a new version takes over from the old one (BPF-03, DMN-03, E22)
- **The maps outlive the programs.** Everything that has to stay while the programs are replaced is in one file,
  `bpf/state.h`. The new programs are loaded with the maps of the old ones, so they know every rule before
  the first of them is attached. Nothing is copied, and no table is ever empty. They are attached beside the old
  ones, proven to run (DOC-02), and only then the old ones go. The strictest answer of both counts meanwhile.
- **The layout has a number** (`LAYOUT`), and a test holds the checksum of the file, so that it cannot change unnoticed.
  The loader also compares type, sizes and flags of every map. With a difference and a live sandbox, the
  daemon does not start, names the map, and leaves everything as it was. Without a live sandbox it starts fresh.
- **What is kept is the source of the rules, not the rules:** the grant and what was added. Another version may
  need other rules for the same grant. It compiles them itself, with the check of POL-05, before it changes
  anything in the kernel. `decided-alone`
- **An unreadable state file stops the start only if that sandbox is alive.** One of a sandbox that has ended is removed,
  with a line in the log. `decided-alone`
- **Recorded twice:** while both sets are attached, both report. The log says so. Losing records would be worse.
- **The installer keeps the program and units from before** until the new daemon says that it is ready
  (`Type=notify`), and puts them back if it does not. An installation that was interrupted is no exception: what was
  kept then is what counts, not the files that were never tried. `decided-alone`
- **How it was tested:** two processes try ten refused actions all the time, on 6.1, 7.0 and 7.3, during eight upgrades,
  24 that were interrupted at some moment, and three that failed. Not one got through. The other versions are
  this program with a change in its kernel programs, so CI needs no second build.
- **The test was tested.** With a version that detaches first, it fails at once. With one that attaches programs with empty
  tables and fills them later, trying did **not** find the gap: the kernel detaches the old programs a little
  later, and by then the tables were full. So there is a second check, which does not depend on
  timing. After every interruption, each set with an attached program has to know the rules. That one finds it.
- **A mistake that this found:** Cedar refuses to decide when less than 100 KB of stack are left. For the first
  thread of a process, musl names only the part in use so far. So the daemon could not compile a
  grant at its start. It failed closed. Policies are now read in a thread with a stack of known size.

## 2026-12-30 Rules that are added while a sandbox runs (POL-08 to POL-10, E51) `decided-alone`
- **A layer of its own.** `fs.ask` in a grant also makes something possible: what only `fs.ask` names can be read, and
  changed after a question. So adding to that list could turn a refusal into an ask. What is added has its
  own mark in the kernel and its own rule in Cedar, `fs.ask (added)`, which counts only where the grant allows a
  change. The IBAC engine's side found the same (its request IR-1).
- **Tested as a property,** with random grants and up to three additions: no answer becomes less strict, and both forms agree.
- **Kept before it is in force.** A daemon that is ended in between puts it in force at its next start. The other order could
  lose a rule that somebody was told is in force.
- **Files that are open stay open,** and programs that run go on. To close them would need a look into every process, and
  still leave what was read. The command says so. Whoever wants more can end the sandbox.
- **For a client that is no person** there is a type of its own, `Tightener`, whose only method is this. `thrianta-run` has it.
- 32 additions for each kind, as for each list in a grant (BPF-18). More are refused, never dropped.

## 2026-12-30 The systems of Tier 1 in the tests (DST-01, DST-04, TST-02, TST-05) `decided-alone`
- **Rocky Linux 10,** and not AlmaLinux: it is the one closer to Red Hat's own packages, which is what the test stands for.
- **Its kernel also runs the complete suite of attacks** in a bare VM. It is called 6.12, but has much from later kernels, and
  such a mixture is where kernel programs break. It has no 9P, so its VM gets its files by virtiofs, whose server
  refuses to start as root without capabilities. So it runs as an ordinary user, in a container that has none either.
- **It has no btrfs.** The tests that are about btrfs are left out there, and the suite says so. On any other kernel, a missing
  btrfs is a failure.
- **xfs** was said to work, and had never been tested. Now it is, on every kernel, in the same way as btrfs and ext4.
- **Ubuntu 24.04 with its HWE kernel:** the cloud image comes with the first kernel of that version. So the test installs the
  packages of the newer one, whose signatures `apt` has checked, and starts the system again.
- **Fedora with LUKS:** no ready image has it. The home moves to a second, encrypted disk with btrfs before the first
  login. The project and all changes are there. The root file system is not encrypted.
- **openSUSE Tumbleweed** has a new image every few days, and removes the old ones. A checksum would be out of date at
  once, so the key of the project is pinned, which signs the checksum. What is tested there can change
  between two runs, as it does for its users.
- **CI runs two jobs at once,** the complete systems and everything else. With seven systems, one job would take more than an
  hour: with four, it took 33 minutes. It also runs for the branch `ibac` (its request IR-5).

## 2026-12-30 The interface for the IBAC engine (POL-06, IBAC spec §13, IR-3, IR-4, IR-10, IR-11) `decided-alone`
- **`SlowPathDecider` has one method, `decide`.** The default is `CedarOnly`: what the grant says, as before.
- **The daemon does not rely on a decider being right.** `slow::decide` asks the grant as well, and the stricter answer
  counts. So a mistake in the engine or in a model can refuse too much, and never allow what the grant refuses.
- **An error is a refusal. A panic ends the daemon,** as everywhere in it (SEC-03): then nobody gets an answer, and what waits
  stays refused. IR-3 asked for a refusal after a panic. A release build has nothing that could catch one.
- **The decider gets the time and the last event number, and reads no clock.** So a decision can be made again from the log.
- **The records of the engine are a JSON value in an event,** which nothing else looks into. Keys are sorted when it is
  made, because the log needs one form. The limit is 320 KiB: a grant and an intent of 64 KiB each, escaped. A
  line of the log can have 512 KiB for that, instead of 64. Whatever is larger is refused where it is made.
- **Left for later:** the calls that need asks (`observe` with its alarm, the change of a policy, the user's answer) come with
  the asks, where something can call and test them. The changed packages of a commit come with phase 5.
- `serde` is now named in `thrianta-policy`. It is no new code for the daemon, which has it from `thrianta-common`.

## 2026-12-30 E16 is explained: page tables of refused processes (closes the two entries of 2026-12-25)
It happened again, on Linux 7.0, and this time the report was there: "the agent exited; 6000 new processes refused at
the process limit; 6 processes killed at the memory limit". The sandbox had reached both limits, and both held.
- **What filled the memory** (`vm/experiments/fork_bomb.py`, eight runs of 6 s on Linux 7.0, 150 processes): the processes
  themselves have 23 MB. The kernel prepares a process completely, with its page tables, before it looks at the limit
  for processes. When it refuses, it frees them, but later. At about 13,000 refusals a second, 490 to 1000 MB waited to
  be freed, most of it page tables. All of it counts as memory of the sandbox.
- **So the limit for memory is what protects the machine from this,** and not the one for processes alone. Every sandbox has both.
- **It was a fault of the test.** It read a file of the sandbox after the sandbox had ended. "It was not the memory limit", in
  the first entry, was wrong: that was measured when the kernel kept up.
- **The test now has two bombs.** One at full speed, which only `kill` or the limit for memory may end, and the log has to say
  which. One that waits for half a second after each refusal, which has to stay at the limit until `kill`. The checks are
  those from before: never more than 150 processes, and others can start processes all the time.
- More memory for the test would not have helped: with 1000 MB, two of the eight runs reached the limit.

## 2026-12-30 Questions to the user (DMN-13 to DMN-16, PRX-03, E20, E21, E52 to E54) `decided-alone`
- **A yes is for a name, and for every kind of change of it.** Saving a file is more than one call: open, cut off, write,
  set the mode, or a new file moved over the old one. With one question for each call, people would stop reading them.
  Each kind can do what the others can: who may write a file can also empty it.
- **Moving a directory is an exception.** What is in it comes along without a question. With a yes to making the directory
  `x`, the agent could have moved a full one onto it. So the question says "with everything in it", and only a yes to
  that one counts.
- **Once means: until 10 seconds after it was first used.** For the same reason it cannot be one call. Not used at all, it ends
  after 10 minutes. The prompt says so. The kernel's program ends it itself, so a slow or dead daemon does not make it longer.
- **In the kernel, a yes is a number in the rules and a time in a second map.** New rules can then be written at any
  time without renewing a yes. Numbers are not used again. It is no part of the grant, so Cedar and the kernel still agree (POL-05).
- **A yes is saved before it holds, and the sandbox goes on after that.** If the daemon ends in between, the next one knows
  that there was a yes, and writes that down.
- **`tighten` ends what was approved for the same place.** That is also the way to take a yes back.
- **One place pauses a sandbox,** for all reasons. Before, a sandbox that was over its disk limit and had a question
  could have gone on after the answer.
- **Hosts that are in no list are asked about by default,** as PRX-03 says. Nothing gets out without a yes, and not even the
  name is looked up. `net.unlisted = "deny"` is for runs that nobody watches: a question there would stop the
  agent for two minutes each time.
- **An address is never asked about.** `93.184.215.14` tells nobody whom the agent wants to talk to.
- **The proxy asks, and the daemon decides,** after its log has come to the time of the request. The IBAC engine needs that: what
  the agent has read a moment before can matter. At most 10 hosts of a sandbox are thought about at once.
- **The launcher says that the agent is paused, and where to answer. It does not say what is asked.** The agent can
  write anything to that terminal, so a question there could be imitated. There is only one place where one is real.
- **`approve` takes whole words, has no default, and forgets what was typed before the question was there.**
- **The pause begins up to about 20 ms after the refusal,** when the daemon reads the event. Until then the agent goes on
  with what it is allowed anyway. What was refused stays refused, so nothing depends on this time.
- **The kernel asks about creating a file before it has looked whether there is one.** So the first event for an existing file can
  say "create". The question is corrected by the next event, as a user must not take overwriting for a new file.
- `thrianta-cli` uses `rustix` directly now, to discard what was typed too early. It is in the program already.
- **What this does not solve:** a program that does not try again after a refusal needs to be told to. And whoever says yes
  for the task to `package.json` has said yes to everything that the agent writes there later. The commit asks again (CMT-06).
- Answers "no, for the task" are forgotten when the daemon is restarted. Then it is asked again.

## 2026-12-31 Three faults in the tests (E22, TST-05; `decided-alone`)
- **No complete system started in CI.** Since they have a second disk, the firmware tried that one, which is empty, and no other. The disk with
  the system has `bootindex=1` now. Tried with a tiny boot sector and the same options: before, "No bootable device"; now it starts.
- **`e22_a_failed_upgrade_is_undone` failed on 6.1,** as it read the log while the daemon was writing, and the last line was half there. The tests
  read only complete lines now. A line that is broken anywhere else still fails them.
- **`e22_interrupted_upgrades` depended on luck:** in 24 tries, a fast machine may never be stopped while old and new programs are both
  attached. It still makes at least 24, and goes on, up to 120, until that has happened twice. A test that fails ends its agent now.

## 2026-12-31 The default preset (POL-02, D7)
**Decided by the owner:** the normal grant for Claude Code is the default. How, `decided-alone`:
- **Only for the command `claude`.** D7 stays for every other one: without a grant, it can only read. Otherwise `run -- npm install` would get
  the key for the API, and could change the copy.
- **Its program is shown, and nothing else.** The installer of Claude Code puts each version into one file below the home, which the sandbox did
  not show, so the shipped grant alone started nothing. `run` adds that one file to `extra_ro_binds`, which is checked like any other (LCH-05).
- **From other places, such as nvm, it does not start,** and says what to do. Such a program needs an interpreter and packages next to it. What
  of a home that would show is for the user to decide.
- **`thrianta-sandbox grant` prints the rules,** so that they can be changed without looking for a file.
- The branch `sandbox-v0.1` has its own version 0.18 of the spec, for named presets. It gets another number when it is merged.

## 2026-12-31 The disk limit without a limit for the speed (LCH-18, DMN-18, INI-03, E59; `decided-alone`)
The limit for the speed of writing (DMN-20) comes after the first release, as the owner decided. What the limit for the space needs is in now:
- **It is noticed sooner.** Ten times a second, the launcher looks at the free space, at `io.stat` and at `memory.stat` of the sandbox. Only
  if these say that the limit is passed, it counts the files at once.
- **A busy disk does not hide it.** On btrfs, an agent that kept a slow disk busy also held up whoever asked for the free space, and was
  paused 16 s late. Now only child processes ask the disk. If one gets no answer, the daemon is told that nobody can tell, and pauses.
- **`fallocate` is refused with "not supported",** and three `ioctl` calls that do the same. One call could take the whole disk before anybody
  has measured. Several file systems give that answer, so programs go on without; the C library writes into each block instead.
- **Measured** with a disk held at 20 MB/s, `upper_mb = 60` and `memory_mb = 300`, four ways of writing on ext4, btrfs and xfs, each with and
  without LUKS, on Fedora, Debian 12's 6.1 and Red Hat's kernel: 0 to 229 MB over the limit. Large files are paused after 4 s at most.
- **What is left, accepted by the owner for the first release:** up to `memory_mb` over the limit (4 GB by default). That is what waits in memory,
  which belongs to the sandbox and is written after the pause. What a fast disk takes until the pause was not measured.
- **Known, not explained:** on xfs, an agent that writes very many small files is sometimes paused late (up to 12.9 s). One look at the
  processes that measure: none is held up. They count 39 MB while the disk is full, so it is the check for 5 % of free space that
  ends it.
- **For v0.1:** a limit for what one sandbox may have waiting in memory; why the count is too low on xfs; the limit for the speed (DMN-20).
- `doctor` and the daemon need the cgroup controller `io` now. All supported systems have it.

## 2026-12-31 Review or change (LCH-19, IR-8)
**Decided by the owner:** `run` asks once at the start which of the two a task is, and has a flag for it. How, `decided-alone`:
- **It is enforced, and not only noted.** In a review, `write` and `ask` of the grant count as empty, so the kernel refuses every change. The
  agent can still write in its own home and in `/tmp`.
- **It stands in the grant** (`kind` in `[task]`), because the launcher, the daemon, the policy and the state on the disk all start from that
  text. It is optional, so grants that exist stay valid. The IBAC engine can read it there.
- **`run` adds the line to the text,** reads the result again, and goes on only if nothing but the kind has changed. A grant that is
  written in a way it does not know gives an error that says what to write.
- **Decided by the owner: without a terminal and without a kind, nothing starts,** also if the grant allows no changes. At a terminal, a grant
  that allows none makes the task a review without a question.
- **Decided by the owner: tests have to run in a review, and the project stays read-only.** Of the two ways, variables that send build
  output to `/tmp` or a writable place in the project's copy, it is the first: no rule has an exception. The price: tools without
  such a variable, such as `jest --coverage`, need an option from the agent (`--coverageDirectory=/tmp/...`), and `cargo` needs a
  `Cargo.lock`. `/tmp` is in memory, 1 GiB unless the grant says more (`limits.tmp_mb`), and counts for `memory_mb`.
- **Not with `--no-isolate`,** where nothing is refused.

## 2026-12-31 What the complete systems failed on after they started (DST-01, TST-05, E39, E50; `decided-alone`)
They start since the disk with the system has `bootindex=1`. That run was the first to get further, and five tests or preparations were wrong:
- **Fedora:** rpm installs nothing without the key of the signature. It is imported from the image itself now.
- **Ubuntu 24.04:** the kernel's package needs others since the last update. apt says which now, instead of a pattern for their names.
- **Ubuntu and Arch:** the shipped grant asks about `.git/config`, and nobody was there to answer. Such a question takes 120 s, as long as the
  test waits for an agent. The test uses the shipped grant with `ask_timeout_s = 1`. Debian passed only because the agent ended before it was paused.
- **Rocky and openSUSE:** auditd takes what SELinux refuses, and the journal does not have it. The tests read auditd's file where it runs.
  openSUSE's image is on xfs, so the test makes a btrfs for the home, as an installed system has.
- **Debian, E50:** a process could write to the memory of a program in `exec.jit`. It was its own memory: `posix_spawn` returns a moment before the
  child has another. Seen 4 times in 60,000 starts, without a sandbox. The kernel asks nobody about a process's own memory, and
  `process_vm_writev` does not write where the process itself could not. The test waits until the program runs.
- `system.py` compared the exit code of the wrong command for "a review changes nothing".
- **Also, one failed lookup of a server's name** ended the job before any system started. All downloads of the images are tried again now.

## 2026-12-31 The IBAC engine decides too (POL-11, DMN-21, IR-11)
**Decided by the owner:** for v0 the engine runs in the daemon and not in a process of its own, without `unsafe`, with a hard limit for the time of
a decision, a refusal on any error, and behind an interface that can move out of the process later. A process of its own is v0.1. The README
says that v0 is a preview and that the engine runs as root. How, `decided-alone`:
- **A crate of ours between the two,** `thrianta-engine`, so that the daemon knows only messages. No new dependency from outside.
- **A thread for each sandbox,** and not a call from where the question comes up. Only so can the daemon stop waiting. Rust cannot end a thread:
  one that hangs keeps its memory until the daemon ends. Its sandbox gets refusals from then on. A panic still ends the daemon (SEC-03).
- **Once it has lost track, it stays lost.** After a lost event or a decision that nobody waited for, its numbers and those in the log are not the
  same any more. Going on could hide a reason. The sandbox can still do what the grant allows, as the kernel decides that.
- **The log is not locked while the engine thinks,** or one sandbox could hold up the log of all. So a decision can stand a few events later than
  where it belongs. It says how many events it knew, so the order can be made again. A test in the VM does that, and gets the same
  decisions from the log.
- **After a restart, the engine starts again** with the task and the rules that are kept. What it had seen is gone. The `audit.gap` that the daemon
  writes then is a reason to ask about hosts that were not contacted since. A yes for the task is kept by the daemon.
- **A yes counts for the reasons that the user saw,** as before. The daemon still remembers it, also for the engine, and tells the engine each time that it uses it.
- **An alarm is a reason of its own to be paused.** `resume` ends it, unless a question is open.
- **The state on the disk has version 3.** Nothing was released with 2.

## 2026-12-31 One order for what the engine says (INV-4, IR-11, DMN-21; `decided-alone`)
The replay of the 109 logs of a whole run of the VM tests made 118 decisions and alarms again, and 15 not, in two logs. With several questions at
once, each thread wrote down its own decision, and not always in the order in which the engine had made them.
- **The engine hands out all that it says in one queue:** decisions, answers, stricter rules and alarms. Whoever needs something in the log writes
  down everything in the queue first. No sandbox waits for the decision of another, and the monitor waits for none.
- **An answer can stand in the log a moment after `ask.resolved`,** as the monitor writes it down.
- **Every test in the VM replays its log at its end now,** so this is tested with whatever the tests do.

## 2026-12-31 Q10: a slice unit cannot be delegated, and one of its own removes our limits (DMN-09, LCH-18; open for Neal)
Wanted: `thrianta.slice` as a unit with `Delegate=yes`. systemd does not have that. Its
documentation says that delegation is "expressly not available on slice units", and
systemd 262 says `Delegate= setting not supported for this unit type, ignoring`.

Tried with `vm/experiments/slice.sh`, on systemd 262 only: a sandbox with a limit for memory and
processes, then `daemon-reload`, `daemon-reexec`, other units that start, stop and get
properties, and a restart of the daemon where the layout depends on it.

| Layout | The limits of a running sandbox |
|---|---|
| `thrianta.slice` by hand, as today | stay, until someone sets a property of `thrianta.slice` with `systemctl` |
| a unit `thrianta.slice`, sandboxes by hand below it | **gone after the first `daemon-reload`** |
| the daemon has `Delegate=yes` and `KillMode=process` | **gone after a restart of the daemon** |
| **F.** a service in `thrianta.slice` that only holds the delegated part | stay in all of it. If the holder is killed, the sandboxes end with it |
| **H.** by hand, as `/sys/fs/cgroup/thrianta`, for which there can be no unit | stay in all of it |

"Gone" means that the agent goes on without a limit, and nobody is told. So neither of these
two can be used.
- **F (recommended).** What systemd supports, and closest to what was decided. It costs one
  more process that runs as root: `sleep infinity`, with no capabilities.
- H. No further process. But systemd's documentation says not to make cgroups below the root,
  so another version may treat them differently.

Both change the path of the sandbox cgroups (§5 of the spec, DMN-07). Until this is decided, the
layout is as before, and the README goes on saying not to install it.

## 2026-12-31 The complete systems: what was wrong after the start, second part (DST-01, LCH-05, DMN-21; `decided-alone`)
All seven start now, and 529 checks pass. Of the rest, one was a fault of the sandbox:
- **openSUSE: an agent had no certificates, so it could not check any TLS connection.** They are in `/var/lib/ca-certificates`, where
  `/etc/ssl/certs` leads to, and OpenSSL there reads that place itself. It is shown now, read-only. It holds public certificates only. Nothing else of `/var` is shown, and a test checks that.
- **After a restart of the daemon, a host with a yes for the task is a question again.** The test expected the old behaviour. Since IR-11,
  a yes is for the reasons that the user saw, and a new engine does not know what the agent has read. So this stays, and the test and the README say it.
- **Tests only.** Fedora: `findmnt` was asked for the file system of a home that is mounted over another. Ubuntu 24.04: sudo complained that it could not find
  its own machine with the name server of the test, and that was taken for output. Arch: Ctrl-C came before the test's program was ready for it.

## 2026-12-31 Q10 decided: one transient scope per sandbox, made by systemd (DMN-09, DMN-10, DMN-11; decided by Neal, details `decided-alone`)
Neal asked to try this before the holder service (F). It works, so F is not built.

The daemon calls `StartTransientUnit` on the system bus: `sbx-<id>.scope` in `thrianta.slice`,
`Delegate=yes`, and the limits as properties. Tried with systemd 255 (Ubuntu 24.04) and 257
(Debian 13, Rocky 10), each with the real daemon and its real unit (`vm/scopes`). The limits, a
paused state and the id of the cgroup stay through `daemon-reload`, `daemon-reexec`, properties of
other units and of the slice, a restart of the daemon, `SIGKILL` for it, a stop of it, and a
takeover by a version with other kernel programs. No sandbox ends with the daemon. The rights that the unit has are enough, also without polkit.

- **What ends sandboxes:** `systemctl stop thrianta.slice` ends all of them, `systemctl stop sbx-<id>.scope` one. If the slice
  is made again, our kernel programs are not attached to the new one. The daemon sees that within a second and starts again, and until then refuses new sandboxes.
- **One more process per sandbox,** `thrianta-sandbox hold`: root, no capabilities, waits for ever. Two reasons.
  systemd takes only a process that exists for a scope, and the kernel must know the cgroup before the agent is in it. And systemd
  removes a scope at once when it is empty, before the daemon has read how often a limit was reached, which DMN-11 demands. `pids.max` is one higher for it. If it is killed, only these numbers are lost.
- **The agent is in `run` in the scope.** So "the agent is gone" and "the scope is empty" are two things.
- **The daemon reads the limits back** from the kernel, and starts nothing if one differs.
- **No library for D-Bus.** `zbus` brings an async runtime and many crates into a program that runs as root. Two method calls need about 200 lines without `unsafe`; the bus is trusted, and answers have a limit.
- **Without systemd** (`/run/systemd/system` is missing: the small test VMs) the daemon makes the same layout itself. With systemd, there is no way back to that: if systemd does not answer, no sandbox starts.
- The warning in the README stays until the complete systems have passed with this.
- There is no unit file for the slice: systemd makes one from its name, and `Wants=` in the daemon's unit starts it.

## 2026-12-31 openSUSE: SELinux there refuses more than on Fedora, with or without a sandbox (DST-01, BPF-24, TST-05; `decided-alone`)
The step `programs` failed there: an executable stack and changed library code gave `EACCES`, also with a grant that allows
code in memory. The audit log has the refusals of SELinux, `execstack` and `execmod`, for `unconfined_t`: its policy refuses both to all programs
of a user. The sandbox cannot give more than the system does, and nothing is changed in the policy (DST-01).
So the test asks the system first, without a sandbox. What that refuses, the sandbox has to refuse as well. Everything
else is checked as before, and these two refusals are left out of "SELinux and AppArmor had nothing to refuse" in this step only, and only on such a system.
A program that needs one of the two, some of them older, does not work on openSUSE, in a sandbox or not.

## 2026-12-30 The commit gate (CMT-01 to CMT-11, E02, E05, E07, E21, E25, E55 to E57; `decided-alone`)
- **A command of its own, `commit ID`.** `run` never asks at its end: that is the agent's terminal, which can still have
  something typed or printed by the agent in it.
- **The user's client applies, the daemon judges.** The daemon runs as root and never touches the project (SEC-08). It gets names,
  kinds, sizes and modes, and says what the rules allow. No content reaches it.
- **It keeps the rules of ended sandboxes,** as they were at the end, for 256 of each user, in `ended/`. Without what the user approved while
  the agent worked: that was about the copy. If they are gone, nothing is applied, and the user is told where the changes are.
- **Undone as a whole.** CMT-09 asked for a list of what was applied before an error. Now everything is written first,
  then replaced by exchanging names, and any error puts all back. Tried by killing a commit at 40 moments.
- **After each exchange, the old file is looked at once more.** That closes the time between the check and the change: whoever
  saves a file in that moment gets it back, and the commit stops.
- **SEC-07 and CMT-09 disagree:** temporary files belong into a private directory, and beside the target, as a rename needs one file
  system. CMT-09 holds. They are made with `O_EXCL` under a name with the id of the sandbox, and an agent may use no such name.
- **Links are checked more strictly than CMT-05 says:** `a/../../x` is refused even if it stays inside by its text, as `a` can be a link.
- **Attributes of overlayfs that it never sets here are refused.** An agent cannot set them through its mount. If there is one,
  something else is wrong.
- **Build directories stay behind.** With `node_modules` in the changes, every commit would be over the limit of 500 files, and native
  programs from the sandbox would land on the host. They are named before the question, and go with the sandbox.
- **`max_files` and `max_bytes` cannot be raised at the commit,** as CMT-03 says that more is refused. A part can be applied by its path.
- **For a project without a copy (ext4), only times can be compared.** The time of the last change of a file (`ctime`) counts, which
  programs cannot set. 20 ms are taken off the start, as that clock runs in steps. A clock that was set back can still hide a change.
- **There, a moved file looks like one that the user removed.** overlayfs marks both as copied, and says which file it was only if root
  made the mount. So: nothing was added to or removed from the directory since the start (its `ctime`), then the file was never there and
  was moved. Or it looks like an original that the project still has: same size and time. Anything else is a conflict. What was
  found is kept beside the changes, as a commit of a part changes the directories.
- **Of `package.json`, `scripts`, `bin`, `husky`, `simple-git-hooks`, `lefthook`, `gitHooks` and `pre-commit` count.** With a name that is there
  twice, tools can disagree about which one holds, so such a file always needs an answer.
- **The hooks directory is looked up without git,** as git would obey those same settings: in the project, the user's home, `/etc/gitconfig`, the
  shared directory of a worktree, and the agent's versions, with all includes whatever their condition is.
- **Also in the list: `.devcontainer`,** as its `initializeCommand` runs on the host, and (IR-9) start files of shells, `.ssh`, `setup.py`
  and `.vscode/launch.json`.
- **New names in the list (IR-9, decided by the owner):** settings and instructions of agents, manifests and lock files. In the shipped
  grants, the settings are also `read_only`. Not `.claude/settings.local.json`: Claude Code writes it itself.
- **Secrets:** known formats, private keys, passwords in addresses, and random values under a name such as `password`. Only new lines
  count. A hash in a lock file is none, or the warning would be there every time. It finds slips, not somebody who hides a key.
- **`--yes` stops when something needs an answer.** Otherwise it would be the way around every question.
- **`discard` asks too, and is written down.** Both need the daemon.
- `thrianta-commit` uses `sha2`, `serde`, `serde_json`, `toml`, `rustix` and `thiserror`. All are in the program already. It runs without
  privileges.
- **What this does not do:** judge whether code is good. Names of new packages in the question come later (IR-10).

**Open for the owner:** should `commit` have a way to go over `max_files` once, for example `--max-files 2000`? Now the way is to commit parts.

## 2026-12-31 A commit that is killed is completed by the next command (CMT-09, CMT-11; decided by Neal, details `decided-alone`)
Asked for: log the yes before applying, and a kill never leaves the project half changed. The first is the event class `commit.approved`.

For the second, there is no way to change many files of a directory in one step. After a kill, a part is in the project until the
next command of `thrianta-sandbox`, which completes it. A reboot is the same. An agent does not start in such a project.
- **Forwards and not back.** The user has said yes, and what is missing is in the sandbox's directory. To go back would need copies of all old files.
- **Nobody is asked again,** so only what was seen may come: each change must have a hash that was written down with the yes. A place that someone changed meanwhile stops it before
  anything is written. Then the user decides, with `commit` or `discard`.
- Without a copy of the project (ext4), the changes that are in the project already are no changes any more. So there is one hash for each, and not only one for all.
- `discard` completes an interrupted commit too. The yes came first, and half of it is what nobody wants.

## 2026-12-31 The diff masks secrets, and little else (CMT-10, SEC-12; asked for by Neal, details `decided-alone`)
Removed lines and those around a change are shown as well, so they are masked as well. Only the value goes (`***`), so the user sees that there is one and where.
What is masked is what an agent could use to hide something. So a value with `$`, brackets, backticks, spaces, `:` or `|` in it stays, and so does a path
or an address. In a block that looks like a private key, only lines of base64 go. Limits: a password in an unusual place, or one with such a character, is shown.

## 2026-12-31 Manifests: what is harmless is listed, and not what is dangerous (CMT-06, IR-10; `decided-alone`)
The list of dangerous parts of `package.json` had no `packageManager` (corepack downloads and runs it) and no `lint-staged`, and that of `pyproject.toml`
nothing of `[tool]`, where build hooks and tasks are. The IBAC session found it by reading. Until now the engine asked about both files anyway,
which IR-10 ends. Now only parts that run nothing by themselves can change without this question: names, versions, texts, entry points of the
code, and the lists of packages, which the engine compares. A part that nobody knows asks. It is stricter, and costs
a question for a change of, for example, `eslintConfig` or `[tool.ruff]`.

## 2026-12-31 One start of the daemon in 70 failed on Linux 6.1: "Resource busy" (DMN-01, DMN-03; found in CI, asked for by Neal)
**Cause.** Nothing was held: no socket, lock, cgroup or pinned program. `fork` in `thrianta-sys` refuses in a process with several threads, and said `EBUSY`.
The daemon reads its policy in a thread with a large stack, joins it, and then forked the process of the self test. After the join, the kernel
can still list that thread in `/proc/self/task` for a moment. Fedora: 0 of 1258 starts. Debian's 6.1: 14 of about 950.
**What it meant for users.** The daemon ended with an error, and systemd started it again after a second. Rules of running sandboxes stayed in force. Questions and the
proxy waited for that long.
**Fix.** That process is forked first, before there is any thread, and before the lock, which it would have held as well. It waits until the programs are attached. No retry.
The error says now how many threads there are. The launcher forks before it has threads, so it was right.
**Tests.** `dmn03_a_hundred_starts`; 1000 of 1000 on 6.1. The test that failed, `e22_a_failed_upgrade_is_undone`: 50 of 50 on Fedora, 52 of 52 on 6.1. That loop
found a fault in a helper of the tests: it read the `.torn` file, into which the daemon puts a record that its end cut in two, as if it were the log. `--part 'NAME*50'` runs a VM test 50 times.

## 2026-12-31 The tests for VMs: four parts, and a label for a file (TST-02, TST-05; `decided-alone`)
- `vm/test` starts four VMs for each kernel, and no longer two. Those of 6.1 needed 545 to 600 s, which is the limit.
- On the complete Fedora, chronyd was refused the `resolv.conf` of the test network. That file has the label of the real one now (`net_conf_t`). SELinux stays enforcing, without an exception.

## 2026-12-31 Standing decisions for v0 (decided by Neal)
Written down in one place, as some of them were only said and others stood in other files.
- **v0 is for Linux only,** and is planned for 2 January 2027 at the latest.
- **Its scope is frozen.** Until the release: faults, tests, documents, and what the checklist in `RELEASING.md` names. Everything new is v0.1.
- **Q10:** one transient scope per sandbox (built, see above). If it turns out not to work, layout F, the holder service. Never H, cgroups made by hand below the root.
- **The desktop UI is v0.1.**
- **The real signing key is created just before the first tag.** Until then, tests use keys that they make and throw away.
- **Git history is not rewritten without asking first,** also not for commits that are not pushed.
- **Commits have no attribution to Claude,** as author, co-author or in the message.

## 2026-12-31 A complete system that hangs says where (TST-05; asked for by Neal)
Ubuntu 24.04 gave no output for 600 s in CI, once. `vm/system-boot.sh` now has stages: each start, the kernel, the copy of the tests, and each step. Each says when
it begins and has a limit of its own. At the limit, a process beside the script names the stage, asks the VM over ssh for its jobs and processes, shows the end of the serial
console, and ends it. The console is also shown if a step fails. Tried with a VM and an ssh that were made up, as complete systems do not run on the laptop.
**Possible cause, not proven:** if a VM restarts without closing the connection, `ssh` waited for ever. Only Ubuntu 24.04 restarts. ssh asks every 10 s now if the other side is there.

## 2026-12-31 "No cgroup is left" failed once on Debian 13 (DMN-09, DMN-11, TST-05) `decided-alone`
CI run 52967277665, step `after`: 15 s after a `kill` that had succeeded, something named `sbx-` was in `thrianta.slice`. The test did not say what. It does now: the processes in it, and the state of the unit.

**Not seen again,** in small VMs with the systemd of Debian 13 (257). In each round: start, `daemon-reload`, `daemon-reexec`, a changed property, a restart of the daemon, kill.

| Sandboxes | Kernel | Rounds | Left over | A process still there when `kill` returned |
|---|---|---|---|---|
| isolated, with a proxy | Debian's 6.12.123 | 120, and 15 before | 0 | 0 |
| isolated, with a proxy | Fedora's 7.3 | 150, and 10 before | 0 | not recorded |
| not isolated | Fedora's 7.3 | 120, and 40 before | 0 | not recorded |

Also none in 100 rounds with `daemon-reload` and changes of the slice all the time, and in 100 with two other sandboxes that start and end all the time, on 6.12.

**What follows from the code.** `kill` succeeds only when the daemon has taken the sandbox off its list, and it does that only after it has removed the cgroup. The kernel does not remove a cgroup with a process in it. In CI, `kill` had succeeded. So no process of that sandbox can have survived in it, and what was there must have been made again, without a process. Only systemd does that. This is a conclusion, not an observation: **the cause is not proven.** If it happens again, the test shows it. `vm/scopes debian=100` repeats the rounds.

## 2026-12-31 The warning in the README is gone (Q10; decided by Neal)
"Do not install it" stood there until the complete systems had passed with the scopes. All seven did, on `48c2a66` and `ea3c8c2`, and no process was left after a kill in the loops on Debian 13. "v0 is a preview" and the text
about the engine that runs as root stay.

## 2026-12-31 Every merge into `main` is one commit (decided by Neal)
- **One new commit with the files of `ibac`,** and not its history. 64 commits of 24 to 30 December name Claude as a co-author, and are public on `sandbox` and `ibac`. They stay as they are there, and do not get into `main`.
- **No attribution to Claude** in it, nor in any new commit on any branch.
- **`Co-authored-by` only for people whose work is in it,** with the noreply address of their GitHub account. No other trailers.
- `main` is pushed when `V0_CHECKLIST.md` is done and the commit gate has passed on the complete systems. How: `RELEASING.md`.

## 2026-12-31 The licences of others are in the package (PKG-01) `decided-alone`
A release had only our own `LICENSE`. The program is static, so it has 98 crates in it, and libelf, libbpf, zlib, zstd and musl. The MIT and BSD licences ask that their text comes with a program.
- **`packaging/third-party` writes `packaging/THIRD-PARTY`** from `Cargo.lock` and the sources: what is linked, without build scripts and macros. A crate without a licence text is an error, unless it is under Apache 2.0, whose text we have. CI fails if the file is not up to date.
- The texts of musl (from its release 1.2.6), zstd, the standard library of Rust, and the GPL 3, which the LGPL of libelf refers to, are in `packaging/licenses`, as no crate has them.
- It is in the release, and stays in `/usr/lib/thrianta/packaging` after the installation.
- **This is no legal advice.** For libelf, the way chosen is the LGPL 3 with a public source, so that anybody can link the program again.

## 2026-12-30 The log is signed (AUD-03 to AUD-05), by anorak1709, merged 2026-12-31
- **A checkpoint is an ordinary record** with the class `audit.checkpoint`. Its signature covers the number and the
  line hash of the record before it, and so everything before.
- **A log without its signatures is broken, not old.** Each file starts with a checkpoint, and at most 1,000
  records follow without one. Otherwise anyone could remove all of them, compute the hashes anew, and it would
  look like a log from before this step. The price: **a log from before this step has to be moved away**, or the
  daemon does not start.
- The first record of a file used to be believed about the file before. Now a signature says it, so one file can
  be checked by itself.
- The key is made by the daemon, `keys/audit.ed25519`, root, 0400, like `argv.key`. If it is lost, the daemon
  does not go on with the old log. `audit verify` needs only the public key.
- **What a signature cannot show**: records missing at the end, and a new log signed by somebody who is root and
  read the key. So the public key and once a minute the last signed record go to stderr, which is the journal.
  Better would be a key that the machine cannot read (a TPM), or a second machine. **v0.1: send the
  signatures off the machine.**
- When the daemon ends, up to a minute of records has no signature until it runs again.
- **Clock jumps** (AUD-04): recorded from one second on, compared with the last jump, so that many small steps add
  up. A machine that slept looks the same as a clock that was set ahead, and the record says so.
- Found on the way: if the clock was set back before a restart, the daemon opened a file with an older date, and
  the chain broke with the next record. It stays with the newest file now.
- **New dependency: `ed25519-dalek` 3.0** (SEC-04), confirmed on 2026-12-24, without its default features. It brings
  `curve25519-dalek`, `subtle`, `ed25519`, `signature` and `fiat-crypto`, and `rustc_version` for building. The first
  two and it itself are BSD-3-Clause, which `deny.toml` now allows for these three only. BSD-3-Clause wants its text
  and copyright notice to come with the program, so they belong into the package (phase 6).

Tested: every kind of change, a chain computed anew without the key, another key, a removed checkpoint, one file,
half a line. The test after a real sandbox (`aud03_to_05_the_log_is_signed`) and the one on complete systems need
`make vm-test` and `make system-test`.

### What the merge changed
- **An old log without signatures** (decided by Neal): the daemon does not start, and its message names one
  command, `thrianta-sandbox audit archive`. Nothing is archived by itself. The command works only as root,
  while no daemon runs, and only for a log in which no file starts with a signature. It writes a new log, whose
  first records say where the old one is, how many files and records it has, and the SHA-256 of all its files.
  Then the two directories change places in one step, so a crash leaves either the old state or the new one.
- The message also says that somebody may have removed the signatures, as the two look the same.
- **The log is opened before the kernel programs are touched.** If the daemon refuses its log, everything in the
  kernel stays as it was.
- **`ed25519-dalek` is pinned to 3.0.0 exactly.** An update is a decision, not something that `cargo update` does.
- `aud03_the_clock_can_go_back_while_the_daemon_is_down` stays as the regression test for the clock.

## 2026-12-31 A commit never deletes what the user saved meanwhile (CMT-08, CMT-09)
Found while comparing the gate with that of pull request 2 (anorak1709), whose undo looks before it deletes. Ours
did not, and two cases lost data:

- **Undoing a failed commit** deleted a new file, or the new version of one, also if the user had saved over it.
- **The next command after a kill** deleted all files with our temporary names. If the commit was killed between
  the exchange and the look at the old file, one of them could be what the user had just saved.

Now:

- While undoing, each file is moved away first and compared after that. What is not ours goes back to its place, is
  named, and what was there before stays beside it under its temporary name.
- `commit.json` holds inode, mode, size and time of every file that the commit may remove (without the number
  of the file system, which can change with a restart). After a kill only those are deleted, and new files whose
  content is the beginning of what was to be written. Everything else stays, and the user is told its name.
- The old file is looked at once more right before it is deleted. An editor may have had it open.
- A `commit.json` from before this change has no such list. Then old files stay as well, which is harmless.

Regression tests: `cmt09_undoing_keeps_what_the_user_saved_meanwhile`,
`cmt09_recovery_keeps_what_the_user_saved_before_the_kill`, `cmt08_a_change_after_the_last_look_is_kept`.

## 2026-12-31 What the gate takes from pull request 2 (anorak1709)
Decided by Neal, feature by feature, after a comparison of both versions. The rest of that pull request had the
same as ours, or less.

**Git's settings are read by its parser** (CMT-06). Ours went by lines and missed `core.hooksPath` after a comment
that ends in a backslash, with `:(optional)` (git 2.52), in an `include` right after a byte-order mark, and
behind a section with `]` in quotes. Then a hook was shown without its warning. Where the settings are looked for
stays ours: links, `$XDG_CONFIG_HOME`, and the agent's version of each file. Known gap: `~name/`.

**A grant in the project is asked about** (CMT-06). `run` refuses a grant that lies in the project, so the agent
cannot change its own. But the user may keep one there and copy it. So each change of a file that is or was a
valid grant needs an answer, and `--yes` is not enough. In pull request 2, only the very grant of the sandbox
counted, by its content. That does not work here: `run` writes the kind of the task into its copy.

**Another value of `user.overlay.opaque` than `y` refuses everything** (CMT-02). It was taken for a directory that
hides nothing. Newer kernels give `x` a meaning.

**`name := value`** counts as an assignment when secrets are looked for and masked (CMT-07, CMT-10, EVT-05).

**Its tests** (CMT-02, CMT-03, CMT-09), on our code. The largest makes 300 rounds of random work in a real overlay and
compares list, commit and undo with what differs. It needs the right to mount, so it is one of the VM tests and
takes 10 s. In its first round it found two faults of ours, both fixed:

- A directory in the place of a link was a conflict, so nothing of that sandbox could be applied.
- A link in the place of a directory failed at the very end, and all was undone.

Not taken: its test that the check needs little stack. Cedar is not used in the launcher any more, and the daemon
gives it a thread with 8 MiB.

## 2026-12-31 The complete systems get a git of ours if they have none (TST-05, CMT-06)
Five of the seven cloud images have no git, and the tests have no network. One static git 2.98.0 for all of them,
built from the release whose checksum is pinned, goes to `/usr/local`, as a user would install one. The two
Ubuntus keep their own. Packages of each distribution would need five more base images, with everything that git
depends on there.

## 2026-12-31 A new log is signed when the daemon starts (AUD-03, AUD-05)
Until something was recorded, the log was empty, and `audit verify` failed on a fresh installation. It should fail
on an empty log, as somebody may have emptied it. So the daemon writes the first signature at once.

## 2026-12-31 The log is deleted or replaced while the daemon runs (AUD-07)
Asked for by Neal. Until now, the daemon went on writing into a file that was gone, and nobody was told.

- **A new chain, not the old one continued.** `audit verify` has to pass on the new log alone. The number and hash of the
  last record of the old one stand in the first record of the new, so a copy of the old log can still be matched.
- **The first record is number 2.** Number 1 is the signature that opens every file (AUD-03).
- **What is left is moved aside, never deleted.** That directory is also the warning: it survives a restart, and ends
  when root has looked and removes it. So there is no other state, and no command that makes it go away.
- **Told to every client,** also about sandboxes of others. The event names no sandbox and nobody's files.
- **Also when the daemon starts** and finds a key but no log. Otherwise, deleting it and killing the daemon within that
  second would go unnoticed.
- **Compared are** file, size and time of the last write, once a second. Records of that second go to the old file. If it
  was deleted, they are lost. Root can set the time back and hide a change; `audit verify` finds that.
- **Open:** a log that was changed while the daemon was stopped still keeps it from starting, and `audit archive`
  does not take a log with signatures. It has to be moved by hand.
- After that, `policy replay` cannot make decisions again that rest on records in the old log.

## 2027-01-01 The engine decides about hosts of the grant too (IR-13, PRX-03, PRX-06, POL-11)
- **Asked before the connection is made,** with the message that exists for other hosts, not with a field in `Recorded`. That
  comes when the server is connected already.
- **Each new connection is asked about.** Those to the same host at the same time share one answer. At most 64 hosts are thought
  about at once, as many as the proxy has connections.
- **`decided-alone`: too many events to decide in time is a no** for listed hosts as well, as for the others.

## 2027-01-01 Metadata services and other ports (NET-03, NET-09, PRX-03, PRX-04)
Decided by Neal in the policy design; this is how.
- In three places: the proxy refuses at once, the policy of the daemon says no, and its second form checks that (POL-05).
- **A grant that names a metadata service is still read,** and the entry does nothing. Refusing the grant would keep a daemon
  from starting after an upgrade if a sandbox with such a grant runs.
- `decided-alone`: also the addresses for the credentials of containers on AWS, and those of Azure, Alibaba and Oracle.

## 2027-01-01 `run --task`, answers for one time, and `.npmrc` (IR-8, IR-15, IR-16, LCH-19, DMN-13, NET-06)
- **The client makes the grant from the task,** as the user. The daemon checks it like any other, so an error in it gives an
  agent no more than a grant that the user writes.
- `decided-alone`: **the yes for one time goes to the connection that waited first.** The others wait up to 10 s for it to be
  in the log. Otherwise each of ten connections of `npm` would be a question, and eleven are too many (DMN-15).
- `decided-alone`: `deny --task` is still taken for such a question, as it only makes things stricter. The prompt offers yes and
  no.
- `decided-alone`: **without `--task`, only the `.npmrc` at the top is read,** so that a start does not walk through the project.
  Others count as secrets then.
- `thrianta-ibac` is a direct dependency of the command line now. It was in the program already.

## 2027-01-01 What a commit's contents say (IR-10, IR-17, CMT-07, CMT-10, SEC-08, SEC-12)
- **The launcher compares, the daemon decides.** The daemon runs as root and does not read what an agent wrote. The launcher is
  the user's, and so is the project: whoever controls it could write there without a commit. A result that does not fit its
  type is a refusal, and a missing one about packages is a question.
- **At most 16 MiB of all contents are kept at the same time.** The rules look at 8 MiB. What comes after that is reported as
  not looked at, which is a question (`content/hidden`), and not left out.
- `decided-alone`: a link in the place of a file about packages is a question, as nobody knows what it will lead to.
- `decided-alone`: what the rules only note is a list called "Also". It does not repeat what is outside of the scope.
- `thrianta-run` depends on `thrianta-ibac`, without its default features. It was in the program already.

## 2027-01-01 Help texts, README, and a clean machine (V0_CHECKLIST 15 to 17) `decided-alone`
- **`--help` is one page,** and `COMMAND --help` has the details, as `help COMMAND` does. Wrong usage shows only how that command is called, no more 150 lines. `--help` counts only right after the command: what follows `--` is the agent's.
- **The README is short.** What it had about using the sandbox is in `GUIDE.md`, and about building it in `DEVELOPING.md`.
- **The clean machine is a step of `tests/install/vm` on Ubuntu,** in CI: BPF LSM turned on as `install.sh check` says, installed from a signed release, then the real Claude Code where its own installer puts it, `diff`, `commit`, `discard`. The model is a fake one (`vm/fake_api.py`), so there is no key. The real key for releases is checked before the tag.
- Found with it on the first try, in the small VM of `vm/agent --fake`: Claude Code 2.1.358 runs `env` when it prepares its first shell. Item 20 of the checklist.

## 2027-01-01 A real `npm install` as a test (LCH-04, PRX-01, PRX-03, CMT-10)
- **The registry is in the VM**, under the name and port of the real one, with TLS and two packages made by the test. One has an
  install script that also tries what it may not do. Nothing comes from the internet. The key is made in the VM.
- `decided-alone`: `openssl` in the Fedora image, for that certificate. It is not part of what is shipped. Images without npm
  say so and do not run this test.
- **Found with it, and left as it is:** a program that reads any `*.pem` has read a secret for the rules, also if it is a public
  certificate. npm with `cafile=ca.pem` in the project is then refused at every host that the grant does not name, without a
  question (`flow/unlisted-host`). With the registry in `net.allow_hosts` it is a question.

## 2027-01-01 `doctor` and BPF LSM (DOC-03)
- It prints the way of Fedora and Red Hat, Debian and Ubuntu, openSUSE by its boot loader, and Arch with all three that are
  usual there, as only root can see which it is. Any other system gets the option alone. It still changes nothing.

## 2027-01-01 A refused connection explains itself (PRX-07, IBAC-81, SEC-14, SEC-19)
Asked for by Neal for v0: a 403 without a reason is not acceptable.
- **The number is that of the record in the audit log,** not of a decision of the engine. Those count from 1 in each sandbox, and
  there is none for what the grant alone refuses. `policy explain N` finds the engine's decision from the record.
- **`sudo`, as the log is for root only.** The line says so. Letting users read parts of it through the daemon would be a new
  way into it.
- **The daemon gives the reason.** The launcher fetches it with the message `TakeRefused`, about twice a second and once after the end, as
  many programs end right after a refusal. Only the user of the sandbox gets an answer (DMN-08).
- **The record names the rule that led to the no,** for example `flow/unlisted-host`, where it said `engine` or `net.unlisted` before.
- `decided-alone`: the rule is in the first line of the answer too. npm and others show that line and not the body.
- `decided-alone`: the agent reads the same reason as the user. It is about what the agent did itself, and holds no content.
- `policy explain` is in v0 with this. The other commands of `policy` stay in v0.1.

## 2027-01-01 Tests that cannot run are skipped, not passed (TST-04)
Asked for by Neal. `SKIP name: why`, and `SKIP a part of name` if only a part could not run. They are counted, and `vm/test`
lists them at the end. The Ubuntu image has npm now, so the npm test runs there.

## 2027-01-01 npm 9 failed in the sandbox on Ubuntu (LCH-05, LCH-06)
Found as soon as the npm test ran there. npm 9.2, which Ubuntu 26.04 has, runs as many install scripts at once as `os.cpus()` lists.
With `subset=pid` there is no `/proc/stat`, so that is 0: npm started none, and ended with "Exit handler never called". npm 10.9 in the
Fedora image asks in another way and works.
- `decided-alone`: the launcher sets `npm_config_foreground_scripts=true`. npm then runs one script at a time and shows what it
  prints. `/proc` stays as it is. The price: packages with slow install scripts are built one after the other.
- **Not fixed by this:** npm 9 with a `package-lock.json` of version 1, which npm 6 and older wrote. npm takes the same number there, and has no
  setting for it. A newer npm works, or a new lock file made outside of the sandbox.

## 2027-01-01 Open for Neal
1. **Should `/proc/stat` and `/proc/cpuinfo` be there?** Programs that count CPUs with them get 0 (npm 9 with an old lock file, and
   others that use `os.cpus().length`). It takes a whole `/proc` in which everything else is hidden one by one, so a new
   file of a later kernel would show. That weakens LCH-05. Leaning towards no for v0.

## 2027-01-01 `policy explain` without root (PRX-07, DMN-08, SEC-19)
**Decided by the owner:** users get the explanation for their own sandboxes from the daemon, and the log stays for root only. This replaces
"`sudo`, as the log is for root only" above; the line in the terminal now names the command without `sudo`.
- `decided-alone`: **from memory, not from the log.** The daemon keeps the last 256 refusals of each user, with the whole reason and why
  it was a question. So no user can make it read or parse files. After a restart of the daemon, or for older ones, the command says that root finds them
  in the log.
- `decided-alone`: a number of another user gives the same answer as one that does not exist.
- An agent can push out older ones with many refusals. They stay in the log.

## 2027-01-01 Correction (TST-01)
"Tests that cannot run are skipped" above names TST-04, which does not exist. It is about TST-01.

## 2027-01-01 Why many small files on xfs were noticed late (LCH-18, DMN-18, E59)
Explains what was "known, not explained" on 31 December. CI failed with it on Red Hat's kernel: the disk was full before the pause, so the agent
ended first. A trace of the launcher's measuring process showed two causes:
- **xfs sets space aside for new files and gives most of it back a moment later.** The free space of the test disk went from 264 MB to 14 MB and up again within a
  second. A measurement that began in such a moment remembered 19 MB as free, so nothing that was written later looked like a
  disk that fills up, and the next measurement was 36 s away. Now the most that was free since then counts.
- **The other two signs (`io.stat`, `memory.stat`) were always 0 in the small test VMs.** Without systemd, the daemon makes the cgroup itself, and its umask hid
  it from the user. It has mode 0755 now, as systemd makes it. E59 checks that the user can read both files, and so does the test on complete systems.
- Also: an almost full disk is reported at once, not with the next report, and a measurement that is out of date no longer starts the
  second of patience again. An agent can therefore be paused for a moment near its limit although it is below; it goes on by itself.
- **Measured** on Red Hat's kernel, xfs with and without LUKS, a disk held at 20 MB/s, `upper_mb = 60`. Before: 10 runs, paused after 7.7 s at most, up to
  121 MB over the limit, the disk full in 6. Now, with the final build: 12 runs, 3.2 s and 62 MB at most, never full. The count itself still takes long on xfs while files are made.
- The first version of this kept the alarm on when the count itself was above the limit, and a resume with a higher limit was refused (E36). The signs
  count only while the last measurement is below the limit; above it, the launcher reports the number at once.

## 2027-01-01 Seen once, not explained: an error message that was cut off (LCH-19)
`lch19_review_or_change` failed once on Red Hat's kernel: of "thrianta-sandbox: the grant says another `kind` ...", the terminal showed only the first word.
Not seen again in 40 runs of this test. A pseudo terminal that loses the end of what a program writes was not seen either, in 10,000 runs. The test shows the exit status
now, which it did not. No retry was added.

## 2027-01-01 `/proc/stat` and `/proc/cpuinfo`: v0 default, revisit in v0.1 (LCH-05)
Answers "Open for Neal" above. **Decided by the owner:** the conservative default. The files of the host are not shown.
- `subset=pid` stays, so there is nothing of the host's processors in the sandbox. Programs that ask the kernel get what the sandbox may use
  (`nproc`, `os.availableParallelism()`); those that count lines in these two files get 0.
- Files that say what the cgroup allows, as lxcfs makes them, would be right, but they need a whole `/proc` with the rest hidden file by file. That is
  not for v0.

## 2027-01-01 Less memory for tests on a laptop
Asked for by Neal. Measured with a limit of 1800 MB for all containers together: a first build of the program in release mode, `vm/build`,
clippy, all unit tests, and the real Claude Code in a VM of 2 GB. All passed, and the kernel ended nothing.
- **Tests start with 1800 MB for them, and not only with 2500.** So 4.8 GB have to be free, of which 3 GB stay for the user's programs, as
  before. Nothing below 1800 was tried. CI has no limit and did not change.
- **As many compilers as fit,** one for each 1200 MB. With more, they end each other at the limit.
- **Not with this little:** building the fuzz targets, where one compiler took 2 GB. CI does that. Not measured: the whole suite in the VMs.

## 2027-01-01 What the first run on a clean machine showed (V0_CHECKLIST 17) `decided-alone`
- **Claude Code works there from installation to `commit`.** Three checks failed because of the test: it gave `run --task` no `--class` in a script, and it expected `--yes` to be enough for a commit.
- **The question `history/rewritten` stays as it is, as a known issue.** The kernel reports 16 arguments, and Claude Code puts more options than that before the name of the git command. What is not seen counts as a rewrite. To
  ask less would mean trusting what is not seen.
- The tests of `install.sh` use Rocky's own server, as its list of mirrors was empty for a while.

## 2027-01-01 CI on c54eb00: two causes, neither in the product (AUD-04, IBAC-51, TST-05; `decided-alone`)
- **"The network survives when the daemon is restarted" failed on all seven systems.** After a restart there is an `audit.gap`, and since IR-13 the engine
  decides about hosts of the grant too. So `flow/new-host-after-gap` asks before the next connection, as written here on 31 December. The test
  expected an answer without one. No run since then had come this far, as an earlier stage had failed first. The rule stays, and the test answers the
  question like a user.
- **The image with Red Hat's kernel could not be built,** as Rocky Linux' list of mirrors was empty. Then the packages come from the server that is in
  Rocky's own configuration. Signatures are checked in both cases.

## 2027-01-01 256 arguments of a command instead of 16 (EVT-01, IBAC-51; `decided-alone`)
Replaces "The question `history/rewritten` stays as it is" above. Every commit after Claude Code had worked had this question, also if nothing but plain reads such as `git ls-files` had run: Claude Code puts up to
90 arguments before the name of a git command, and what is not seen counts as a rewrite.
- **The kernel reported enough already,** 4096 bytes. Only the daemon stopped at 16 arguments. It takes 256 now (64 were not enough), still within these 4096 bytes, so a record can hardly become longer.
- **No rule became weaker:** it sees more, and what is cut off still counts.

## 2027-01-01 The first release is 0.0.0
Decided by Neal. The tag is `sandbox-v0.0.0`; 0.1 is the name of the release with the local judge. It contains `thrianta-sandbox` only: the daemon, the
proxy and the engine are parts of this one program. The discovery tool `thrianta` (Go) is built from source, as the README says.

## 2027-01-01 `run --task` waits until its helper thread is gone (LCH-01, IBAC-10; `decided-alone`)
CI on aa6f763: "cannot fork: this process has 2 threads". The task is worked out in a thread with a larger stack, and the kernel can count a thread for a moment after
it was joined: 160 of 20000 times in a test, and 0 with the wait. So some starts with `--task` failed, without an agent having run. The start waits for it, at most a
second. The check before the fork did not change.

## 2027-01-01 A helper thread that does not end: no start (LCH-01)
Asked for by Neal. Completes the entry above.
- **The thread was joined before already.** That is not enough: the kernel wakes the one that joins before it stops counting the other. So the wait stays.
- **After a second, `run` refuses by itself** and says that the agent was not started. Before, only the fork refused. Its own check is as it was, and counts for everybody.
- `crates/thrianta-sys/tests/alone.rs` holds a thread alive past the wait: no start, no fork. It has no main of the test harness, as that has threads of its own.

## 2027-01-01 For the release 0.0.0
Decided by Neal.
- **256 arguments of a command stay** (EVT-01). 19 of 27 git commands of Claude Code were longer than 64.
- **A release is made from `main` only.** The build for a tag fails if its commit is not on `main`.
- **Discovery ships in v0.0.1.** README, GUIDE and the release notes say so.
- **The key of the releases** was made by Neal, and checked with the minisign of Ubuntu 24.04 and 26.04 and of Debian. CI checks it on all of Tier 1.
- **Claude Code on a clean machine: on Fedora too,** and not only on Ubuntu. Its API is the fake one on both, so CI needs no key.

## 2027-01-01 Tool calls in the log, on the commit gate for v0 (ADP-01, ADP-02, ADP-05)
From pull request 4, which was made on another commit gate.
- **The engine gets them now.** It had a place for them already (`Session::observe`), and nobody sent any. It keeps the last 64 as
  claims. No rule believes them, and the judge does not see them yet.
- **The socket is made in the sandbox**, and its listener goes to the daemon, as with the proxy (LCH-15). So
  BPF-10 needs no exception: the kernel still refuses every Unix socket that the sandbox did not make. A bind
  mount of a socket of the daemon, as the specification had it, would have needed one.
- **It is what the agent says**, `source = agent_reported`. Every program in the sandbox can write there, leave a
  call out, or make one up. What it really did is what the kernel saw, and nothing said here changes that.
- One thread and one connection at a time for each sandbox, 500 ms for each connection, 100 messages a second.
  An agent that floods it delays its own reports only.
- The hook gets an answer once the message is on its way to the disk. It must not wait long for it, or stop the
  agent if none comes.
- Names of tools may have 128 bytes instead of 64: those of MCP servers are often longer than 64.
- systemd keeps the listener while the daemon restarts, as `intent-<sandbox_id>`. Without it (a daemon started by
  hand) the log says that tool calls are not recorded any more.
- Not built: cgroups for tool calls, the shim, and matching kernel events to calls (ADP-03, ADP-04).

## 2027-01-01 A sandbox that the daemon was killed over keeps its rules (CMT-07, CMT-11)
- The daemon lets go of a sandbox in steps, and keeps its rules at the end of them. Killed in between, it found a sandbox at the next
  start that nobody observes, ended it, and forgot the rules. Then its changes could not be applied, and `discard` left no record.
- Now they are kept there too, as for a sandbox that ended while the daemon was down.
- Found by `cmt11_discard_and_the_log`, which failed once in 14 runs. `cmt07_the_rules_after_a_crash_at_the_end` does it every time.

## 2027-01-02 What is masked already is no finding (EVT-05)
- `mask_argv` replaced the `***` in `KEY=***` by `***`, and said that it had masked something. No secret was shown; the log could
  say "masked" about a command that was recorded as it was. Found by fuzzing (`redact`).
