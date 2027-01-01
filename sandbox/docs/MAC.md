# The sandbox on a Mac

Draft, 1 Jan 2027. An addendum to `SANDBOX_SPEC.md` (§11, phase 6). Not agreed with Neal yet.

macOS has no BPF LSM, namespaces or overlayfs. So the engine is not rewritten: it runs unchanged in a small
Linux VM, and the agent runs there too. The VM is a second wall: whoever breaks out of the sandbox is root in a VM
that can still only read the project.

    Mac:  app / command line ── thrianta-vm (Apple's Virtualization framework)
                                     │ project: read-only │ console │ line
    VM:                         thriantad ── sandbox ── agent

| Part | Decision | Why |
|---|---|---|
| VM | Apple's framework, `mac/vm.swift` | It is in macOS. Lima would be a large program to ship, with SSH and a config of its own. |
| System | One read-only disk image, `mac/image.py` | The agent cannot change what it runs on. An update replaces one file. |
| Project | Shared read-only | The Mac refuses writes, not Linux. |
| Commit | The app on the Mac writes the changes itself, exactly those that it has shown | The VM can never write to the project, also not as root. The second share (`apply`) stays closed. |
| Network | Off unless asked for | With it, the proxy in the VM decides as on Linux. |
| Ports | None on the Mac | |
| Questions and answers | A serial line of its own, to `thrianta-sandbox channel` in the VM | Only the program that started the VM has the end on the Mac, by a pipe. In the VM, only root can open the device. No socket or port that an agent could reach. |

## Measured (Apple M5, macOS 27, Linux 6.12, `mac/test/run.py`)
Up in 0.2 s, 23 checks pass: BPF LSM, BTF and cgroup v2 are there; root in the VM cannot write to the project, not after
a remount either; links and `..` do not lead to other files of the Mac; an overlay over the project works for an
ordinary user in namespaces; after `apply off`, nothing is written, not even through a file that was open.
Reading 256 MB takes 0.06 to 0.09 s, 3000 small files 0.25 s.

**Programs in a share do not start** unless it is mounted `nosuid`: Apple's server answers EINVAL when Linux asks for
file capabilities. Whatever mounts the project has to set it.

## Steps
1. **Done:** the VM, the image, the shares, their checks. With the kernel of Docker Desktop, for development only.
2. **Done:** the engine for ARM (`mac/engine.sh`). One system call number was missing for musl on aarch64. In the VM
   (`mac/test/engine`), `doctor` finds nothing missing, the kernel takes all programs, the daemon runs with its three
   capabilities, and an attacker in a sandbox over the shared project is refused 10 times out of 10. 8 of those attacks
   work without the sandbox. The other two prove nothing yet: a mount, which an ordinary user cannot do anyway, and the
   network, as the test system cannot bring up `lo`. The kernel tests of `tests/vm`
   run on ARM too (`mac/test/suite.py`, ext4, btrfs and xfs in files): 131 of 134 pass
   with the commit gate and the signed log. The other three need `cryptsetup`, which the test system does not have.
3. A kernel and system of our own that we may ship: pinned, with checksums.
4. The line between the Mac and the daemon. **Done:** questions, answers, all requests of the daemon, and any
   command of `thrianta-sandbox` (`crates/thrianta-cli/src/channel.rs`, `mac/test/channel.py`). Each line is one question in
   JSON with a number, and answers come in any order. Questions are put into words in the VM, so names are escaped in one
   place. An answer takes about 20 ms. **Done:** showing, applying and discarding changes in the app
   (`web/src-tauri/src/vm.rs` and `apply.rs`). The gate in the VM decides what may be applied and what needs a look. The app gets
   the contents first, shows them, and writes those and no others: no link is followed, a file that was changed on the Mac
   since the start is never overwritten, and if one change fails, all are undone. The yes is in the log before the first write.
   **Done too:** whether anybody changed the audit log (`VerifyLog`), once a minute and when asked. The daemon checks it with the
   key that it has in memory, and knows how it has to end. The app remembers the key and the last record, so a log that was cut or
   written and signed anew is noticed even if the daemon started again. Tested by root in the VM who changes a word, or cuts the end.
   The daemon sets such a log aside within a second (AUD-07), and the answer goes on saying so.
5. Claude Code in it, with its login. Then into the Mac package.

## Open
- What the VM says is believed: root in the VM could make up questions, or say that nothing is asked. It cannot get
  more on the Mac that way: only what the app has shown is written.
- `live` (`crates/thrianta-cli/src/live.rs`) tells the app what an agent does while it works: what it says, and what the kernel
  saw. It keeps the last 2000 entries of a sandbox and counts the rest. All of it is only in the audit log. The kernel does not know
  of tool calls, so the app puts both side by side by time, which is no proof that a call did something.
- The device in the VM reads as empty now and then in the middle of a line. `channel` waits for half a second then.
- **A flood hides refusals from the log.** At most 100,000 events a second are kept for each sandbox (SEC-19). An agent on a
  fast machine can use that up, and what it is refused in the rest of that second is only counted ("696327 kernel events
  were lost"). It is still refused. Better: count refusals apart from what is allowed. Same on Linux, so for `thrianta-bpf`.
- The share cannot make instant copies, so the agent sees the project itself, and changes on the Mac while it works can
  reach it half done. A copy on the VM's disk, or an APFS clone made by the Mac and shared instead, would solve that.
- Root in the VM could hide why a change needs a closer look. The Mac still shows the real content, but does not mark it. Better:
  the app checks the names again itself.
- Root in the VM could replace the daemon itself, and say that the log is good. Only a copy of the log on the Mac, checked there,
  would show that.
- A log is checked at about 240,000 records a second (Apple M5, in Docker), and the answer has to come in 20 s. So with more than about
  4.7 million records the app says that it could not be checked. Better: go on from the last check.
- What the app remembers of the log is gone when it ends, like the log. As soon as the VM has a disk, it has to be kept in a file.
- If the app is killed while it applies, the old files are in `.thrianta-…` in the project, and nobody puts them back.
- Not possible in the app yet: a file over 8 MB, a file in the place of a folder or the other way round, and only some of the changes.
- Changes that wait are gone when the VM ends: it has no disk of its own yet.
- `Readme` and `README` are one file on most Macs and two in Linux. The app refuses such changes, and the names of sensitive
  files are compared without upper and lower case.
- Owners of files and sleep of the Mac are not tested.
- One VM for all sandboxes, or one for each? One each is the stronger wall, and 0.2 s allows it. Memory is not measured.
- Programs for macOS (Xcode, Swift) cannot run in it.
