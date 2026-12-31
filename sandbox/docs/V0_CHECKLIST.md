# What is left for v0

As of 31 December 2026. Nothing leaves this list without Neal's yes, except by being done. The steps of the release
itself are in [RELEASING.md](RELEASING.md).

| | Item | State |
|---|---|---|
| 1 | Commit gate, with interrupted commits and masked secrets | done; the first run on the complete systems failed by two faults of the tests, both fixed, not yet run again |
| 2 | **Signed log** (AUD-03 to AUD-05, pull request 3) | done, with `audit archive` for logs from before |
| 3 | The commit question: changes outside of the task, packages, content checks (IR-10, IR-17) | open |
| 4 | Content checks on hosts that a grant allows (IR-13) | prepared |
| 5 | Once-only answers (IR-15) | open |
| 6 | Metadata addresses always refused; unlisted hosts only on ports 80 and 443 (NET-03, NET-09) | open |
| 7 | `run --task` (IR-8) | prepared |
| 8 | `.npmrc` read at launch (IR-16) | open |
| 9 | A real `npm install` in a VM | open, after 4 and 8 |
| 10 | Debian: "no cgroup is left" failed once after a kill (DMN-11) | not seen again in 120 rounds on Debian's kernel, and no process was left in any; cause not proven, the test records it now |
| 11 | Ubuntu 24.04: once no output for 600 s in CI | cause not proven; passed since. A hang now says in which stage, and shows the console |
| 12 | Complete systems green with the scopes; then the warning in the README goes (Q10) | done: all seven passed on `48c2a66` and `ea3c8c2`; the warning is gone |
| 13 | Full run on Fedora, then the last CI run | open |

Added by Neal on 31 December, for the release itself, in this order:

| | Item | State |
|---|---|---|
| 14 | A pass over the help texts of all commands | open |
| 15 | A short README (`sandbox/README.md` has 389 lines) | open |
| 16 | A clean machine: a fresh Ubuntu VM, installed from a draft release, with Claude Code | open. A draft can only be checked by `install.sh` with a key: a throwaway one, or after 17 |
| 17 | The real signing key ([The key](RELEASING.md#the-key)) | open, just before the tag |
| 18 | The tag | open, after everything above |

## For v0.1

Not a complete list. What was moved there earlier stands in [DECISIONS.md](DECISIONS.md).

- Send the signatures of the log off the machine. Until then, root can forge it.
- Tool calls of the agent as events of the log (pull request 4 by anorak1709).
