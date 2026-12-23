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
