# What is left for v0

As of 31 December 2026. Nothing leaves this list without Neal's yes, except by being done. The steps of the release
itself are in [RELEASING.md](RELEASING.md).

| | Item | State |
|---|---|---|
| 1 | Commit gate, with interrupted commits and masked secrets | done on `feat/commit-gate-v0`; full test run, then merge |
| 2 | **Signed log** (AUD-03 to AUD-05, pull request 3) | **open, not merged.** It is built on the gate of pull request 2, and has to be moved onto the one of item 1 |
| 3 | The commit question: changes outside of the task, packages, content checks (IR-10, IR-17) | open |
| 4 | Content checks on hosts that a grant allows (IR-13) | prepared |
| 5 | Once-only answers (IR-15) | open |
| 6 | Metadata addresses always refused; unlisted hosts only on ports 80 and 443 (NET-03, NET-09) | open |
| 7 | `run --task` (IR-8) | prepared |
| 8 | `.npmrc` read at launch (IR-16) | open |
| 9 | A real `npm install` in a VM | open, after 4 and 8 |
| 10 | Debian: "no cgroup is left" failed once after a kill (DMN-11) | not seen again in 120 rounds on Debian's kernel, and no process was left in any; cause not proven, the test records it now |
| 11 | Ubuntu 24.04: once no output for 600 s in CI | cause not known |
| 12 | Complete systems green with the scopes; then the warning in the README goes (Q10) | open |
| 13 | Full run on Fedora, then the last CI run | open |
