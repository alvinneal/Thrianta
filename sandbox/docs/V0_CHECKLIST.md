# What is left for v0

As of 1 January 2027, 14:00 IST. Nothing leaves this list without Neal's yes, except by being done. The steps of the release
itself are in [RELEASING.md](RELEASING.md).

| | Item | State | Work left |
|---|---|---|---|
| 1 | Commit gate, with interrupted commits and masked secrets | done | none planned |
| 2 | **Signed log** (AUD-03 to AUD-05, pull request 3) | done, with `audit archive` for logs from before | none planned |
| 3 | The commit question: changes outside of the task, packages, content checks (IR-10, IR-17) | done, not yet on the complete systems | none |
| 4 | Content checks on hosts that a grant allows (IR-13) | done | none |
| 5 | Once-only answers (IR-15) | done | none |
| 6 | Metadata addresses always refused; unlisted hosts only on ports 80 and 443 (NET-03, NET-09) | done | none |
| 7 | `run --task` (IR-8) | done, not yet on the complete systems | none |
| 8 | `.npmrc` read at launch (IR-16) | done | none |
| 9 | A real `npm install` in a VM, with a registry in the VM | done: `npm install` with a question, the commit, and `npm ci` with the registry in the grant | none |
| 10 | Debian: "no cgroup is left" failed once after a kill (DMN-11) | not seen again in 120 rounds on Debian's kernel, and no process was left in any; cause not proven, the test records it now | none planned |
| 11 | Ubuntu 24.04: once no output for 600 s in CI | cause not proven; passed since. A hang now says in which stage, and shows the console | none planned |
| 12 | Complete systems green with the scopes; then the warning in the README goes (Q10) | done: green on all seven, last at 20e41af; the warning is gone | none |
| 13 | Full run on Fedora, then the last CI run | Fedora: 134 of 134 with row 14a, on the branch `sandbox`. CI on 84e9000: the VM tests passed on all kernels; two tests were out of date (`deps/new`, a fuzz target), both corrected | about 90 min in CI |
| 14 | Smaller ones: tests for programs that make root, secret stores and own files; `doctor` says how to turn on BPF LSM on each system | done; the commands of `doctor` were not run on each system | none |
| 14a | Refused connections say why, in the answer and in the terminal, with `policy explain N` (PRX-07); tests that cannot run count as skipped | done | none |

Items 3 to 8 have passed on Fedora, and partly on Linux 6.1. CI has not run them yet.

Added by Neal on 31 December, for the release itself, in this order:

| | Item | State |
|---|---|---|
| 15 | A pass over the help texts of all commands | done: one page with all commands, and `COMMAND --help` for each |
| 16 | A short README | done; the details are in [GUIDE.md](GUIDE.md) and [DEVELOPING.md](DEVELOPING.md) |
| 17 | A clean machine: a fresh Ubuntu VM, installed from a draft release, with Claude Code | the test is written (`tests/install/vm`, with a throwaway key) and CI has to run it. Nobody without an account can download a draft, so the VM gets the same files from a server of its own |
| 18 | The real signing key ([The key](RELEASING.md#the-key)) | open, just before the tag |
| 19 | The tag | open, after everything above |
| 20 | Claude Code runs `env` before its first command, which counted as reading a secret (IBAC-41) | done as decided by Neal: its own credential is an exception, see [GUIDE.md](GUIDE.md) |

## For v0.1

Not a complete list. What was moved there earlier stands in [DECISIONS.md](DECISIONS.md).

- Send the signatures of the log off the machine. Until then, root can forge it.
- Tool calls of the agent as events of the log (pull request 4 by anorak1709).
- The proxy holds the key for the model, and the agent sees a placeholder. Until then the agent can read its own key, and it can go to any host that is allowed.
- Show a number of processors that matches the limit of the sandbox, as lxcfs does. Today `/proc/stat` and `/proc/cpuinfo` are not there, and programs that count with them find none.
- Certificates are no secrets: today every `*.pem` in the project is one, and a grant cannot say otherwise.
