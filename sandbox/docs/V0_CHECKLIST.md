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
| 11 | Ubuntu 24.04: once no output for 600 s in CI | cause not known | none planned |
| 12 | Complete systems green with the scopes; then the warning in the README goes (Q10) | green on all seven at 20e41af | the text in the README |
| 13 | Full run on Fedora, then the last CI run | Fedora: 134 of 134 with row 14a. CI on ec03580: the complete systems failed in one check, whose text was out of date, and E59 failed on xfs with Red Hat's kernel; both fixed, needs one more push | about 90 min in CI |
| 14 | Smaller ones: tests for programs that make root, secret stores and own files; `doctor` says how to turn on BPF LSM on each system | done; the commands of `doctor` were not run on each system | none |
| 14a | Refused connections say why, in the answer and in the terminal, with `policy explain N`, without root for one's own sandboxes (PRX-07); tests that cannot run count as skipped | done | none |

## For v0.1

Not a complete list. What was moved there earlier stands in [DECISIONS.md](DECISIONS.md).

- Send the signatures of the log off the machine. Until then, root can forge it.
- Tool calls of the agent as events of the log (pull request 4 by anorak1709).
