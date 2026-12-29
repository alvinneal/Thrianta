# Thrianta: architecture outline

As of 31 December 2026, for v0 (Linux only, a preview).

**Purpose:** let an AI coding agent work on a project without giving it the machine. The main threats are an agent
that was hijacked by something it read, and malicious packages that it installs.

Details: [how discovery works](DISCOVERY.md), [the sandbox](../sandbox/docs/SANDBOX_SPEC.md) and
[its decisions](../sandbox/docs/DECISIONS.md). What is left for v0: [the checklist](../sandbox/docs/V0_CHECKLIST.md).

## How it works

| Layer | Job | Status |
|---|---|---|
| Discovery (Go) | Finds installed agents, their tools and settings; read-only | Built |
| Launcher | Gives the agent a private view: one project, no home directory, no keys | Built |
| Kernel rules (BPF LSM) | Allow or refuse files, programs and connections | Built |
| Proxy | The only way to the network, by host name | Built |
| Daemon (root) | Loads the rules, asks the user, keeps the log | Built |
| Decision engine (IBAC) | Makes a decision stricter because of what the agent did before | Built; runs inside the daemon in v0 |
| Commit gate | Shows the changes; nothing reaches the project without a yes | Built |
| Signed log | Signatures over the log: changes by users who are not root, and offline ones without the key, show | Built. The key is on the same machine, so root can forge the log unless the signatures are also kept elsewhere (v0.1) |
| Local model | A second opinion that can only make things stricter | v0.1, not in v0 |
| macOS, desktop UI | | After v0 |

One task: run, the agent works on a copy, risky steps ask, the user looks at the changes, then commit or discard.

## Decisions and their impact

The scores are a judgement, not a measurement. 5: without it, the product fails its purpose. 1: marginal.

| Decision | Why | Price | Impact |
|---|---|---|---|
| The agent's writes go to a separate layer, and need a yes | Stops planted git hooks, CI edits and mass deletion | One review per task | **5** |
| Home directory and keys are not visible | What the agent cannot see, it cannot leak | Tools in the home directory have to be allowed by name | **5** |
| Rules are enforced in the kernel | The agent cannot talk its way past them | Linux 6.1 or later with BPF LSM turned on | **5** |
| Network only through a proxy, by host | Cuts off most ways to send data out | An allowed host can still receive data; no git over ssh | **4** |
| Fixed rules decide; a model may only tighten (v0.1) | A model that was fooled cannot open anything | Some harmless steps still ask | **4** |
| Stricter after a secret was read | Catches "read a key, then upload it" | More questions | **4** |
| An error is a no | A crash does not open the door | Faults show up as refusals | **4** |
| One systemd scope per sandbox | Limits hold, and agents survive a restart of the daemon | Needs systemd; one small process more for each | **3** |
| No container runtime and no gVisor | Decides per file and program, at low cost | Shares the kernel with the machine | **3** |
| Rust, one static program | Fewer memory faults; one file for all distributions | Slower to develop | **3** |
| Log with a hash chain and signatures | Shows what happened, and damage by accident | Signed every minute, which shows changes by anybody without the key. Root has the key and can forge it, until signatures are sent off the machine (v0.1) | **3** |
| Cedar as policy language | Proven, can be analysed, no parser of our own | One large dependency | **2** |

## ext4

btrfs and xfs give the agent an instant copy of the project. ext4 cannot do that. There the agent **reads the live
project**, and its writes go to the separate layer like everywhere else. They never reach the live project before a commit.

Two tests show it, in `sandbox/tests/vm/src/copies.rs`. Both compare content, mode, size and both times of every file:

- `lch08_a_project_on_ext4`: an agent that may write everything changes, moves and deletes files in some 25 ways.
- `e60_past_the_overlay_on_ext4`: it tries to get past the layer, also with a user namespace of its own.

The price: if the user edits the project meanwhile, the agent sees that at once, and might see half of a change.

## What it does in practice

- **Speed**, measured on 25 December 2026, before the engine: `cargo build` about 4 % slower, `npm ci` about 13 %. The second misses
  our limit of 10 %.
- **Attacks:** the engine notices 58 of 61 attacks in our own scenarios. We wrote both the attacks and the rules, so
  this guards against regressions and does not prove protection.
- **Questions:** 0.3 to 2.2 per task, depending on the set of scenarios.
- **Systems:** CI runs the kernels of four distributions and seven complete systems: Fedora, Ubuntu 26.04 and 24.04, Debian, Arch, Rocky Linux and
  openSUSE.

## What it does not protect against

- A serious bug in the Linux kernel.
- Data sent to an allowed host, or to the provider of the model.
- Theft of the agent's own API key, which is inside the sandbox if a grant passes it in.
- Bad or backdoored code that the user approves.
- A fault in the engine, which runs as root in v0. A process of its own without rights is planned for v0.1.

## Assessment

The first three decisions carry most of the value. The weakest points today: the engine runs as root, `npm ci` is
slow, root can forge the log, and all of this has only run in test VMs, never on the machine of a user.
