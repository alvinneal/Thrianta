# How far are we with the OWASP list?

Counted on 2026-12-30, and updated on 2027-01-02 for the check of packages, against the guidelines of the
[OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/).
The goal is 7 of the 10 risks. **Today it is 7 of 10: ASI01, ASI04, ASI05, ASI06, ASI08,
ASI09 and ASI10**, by the rule below and counted for the best case. ASI02 is next, with one
"yes" too few and one "no".

This is our own judgement from reading the code and the documents, not an audit. OWASP
gives no pass mark and certifies nobody.

## How it was counted

The best case was counted: Linux, with all three parts, although the sandbox is not joined with the others yet.

- **Hook**: `thrianta hook`, `watch` and `thrianta-textcheck` (this branch)
- **Guard**: `thrianta sbom` and `thrianta-guard` (see `SUPPLY_CHAIN.md`)
- **Sandbox**: `origin/sandbox` at `c04e7f9`, and three draft pull requests on top of
  it: the commit gate (#2), the signed log (#3) and the tool calls (#4, tested at `09255e5`).
  So far they have only run in test VMs

**Agents that count: Claude Code and GitHub Copilot CLI**, the two that the hook supports
when it was counted (decided on 2026-12-28). It now has support for Codex, Gemini CLI and
Antigravity CLI too, but the marks were not checked for them: see [HOOK.md](HOOK.md) for what
each of them cannot do. With Cursor and all others the hook does nothing, so for them every
mark that rests on it falls away. Copilot was tried on a Mac
and in a Linux container, without a login and with a stand-in for the model.

| Mark | Means |
|---|---|
| yes | the main demand works and is tested; small rests are named |
| partly | some of it works, or it only warns, or only for one of the two agents |
| no | nothing, or only planned |
| – | meant for companies or for people who build agents; not counted |

**Our rule: a risk is covered when at least two thirds of its guidelines are "yes"
and none is "no".** A guideline may be left out only by a written decision with a reason.

## Result

| Risk | Yes | Partly | No | "Yes" needed |
|---|---|---|---|---|
| **ASI01 Agent goal hijack** | 5 | 2 | 0 | 5 of 7: **covered** |
| ASI02 Tool misuse | 5 | 2 | 1 | 6 of 8 |
| ASI03 Identity and privilege abuse | 1 | 4 | 3 | 6 of 8 |
| **ASI04 Supply chain** | 6 | 3 | 0 | 6 of 9: **covered** |
| **ASI05 Unexpected code execution** | 5 | 2 | 0 | 5 of 7: **covered** |
| **ASI06 Memory and context poisoning** | 6 | 2 | 0 | 6 of 8: **covered** |
| ASI07 Communication between agents | 0 | 1 | 8 | 6 of 9 |
| **ASI08 Cascading failures** | 7 | 3 | 0 | 7 of 10: **covered** |
| **ASI09 Misplaced trust in the agent** | 6 | 3 | 0 | 6 of 9: **covered** |
| **ASI10 Rogue agents** | 5 | 2 | 0 | 5 of 7: **covered** |
| **Together** | **46** | **24** | **12** | |

On a Mac it is less: there is no sandbox for the agent there, so every "yes" marked with
S below falls away.

## ASI01 Agent goal hijack

| # | Guideline | Mark | Why |
|---|---|---|---|
| 1 | Treat all text as untrusted | yes | texts from outside and documents are checked; a finding warns you and the agent, and leads to more questions for 30 minutes. Not checked: code and what programs print, because 7 of 70 such texts gave a false alarm |
| 2 | Least privilege, approval for high impact | yes | each tool of a connected server is allowed by itself, can be blocked, and one that sends or deletes gets a question each time (tried with both agents). Programs in the shell have no rights of their own: the hook asks about risky ones, and the sandbox limits all of them together |
| 3 | Lock the agent's instructions | yes | the hook asks before the agent changes them, also those of a project; what others change is found once a day, and a person has to approve it |
| 4 | Compare actions with the task | partly | each question shows your last message; after a suspicious text, packages that it does not name are asked about. The comparison is left to you: in our own work, a rule for all actions would have asked at more than a third of the installs |
| 5 | Signed "intent capsule" | – | for people who build agents |
| 6 | Clean connected data sources | partly | as 1, and PDF files are read. Still missed: about a fifth of the attacks inside long texts, nearly all politely worded ones there, and pictures. Findings are marked, not cut out |
| 7 | Log, and notice deviations | yes | each message is in the log before its actions, as a fingerprint; the dashboard shows what is new in a folder and slow changes (ASI08, 8). The order of actions is not compared |
| 8 | Regular attack tests | yes | once a day for the text check (3 attacks) and the hook (5 actions), on the computer of the user; the 90 attacks only by hand. Going back afterwards is not part of the test |
| 9 | Insider threat programme | – | for companies |

## ASI02 Tool misuse

| # | Guideline | Mark | Why |
|---|---|---|---|
| 1 | Least privilege for each tool | partly | the hook allows, asks about or blocks each tool, but files, hosts and rates are limited for each sandbox and server, not for each tool |
| 2 | Confirm harmful actions, with a preview | yes | the hook asks before deleting, publishing, sending, paying and `sudo`. A preview exists where it is possible so far: how many files would be lost, which package is published |
| 3 | Sandbox, and a list of allowed hosts | yes, S | files, programs and hosts are limited by the kernel and a proxy |
| 4 | A check before every action | yes | the hook checks what an action would do, limits how many there are and logs them. It does not know the task (ASI01, 4), and asks by itself if the check takes too long |
| 5 | Budgets | yes | OWASP wants a limit on cost, rate or tokens: the hook limits the rate, and pauses. The sandbox limits memory, processor, processes and disk. Nothing counts cost |
| 6 | Logins that expire after use | no | the agent gets the real key |
| 7 | Exact tool names and versions | partly | the guard pins servers by hash; the hook asks about new, changed and look-alike servers; with Claude Code also about tools that describe themselves differently than when they were allowed. Not with Copilot, and not before the agent has read the text |
| 8 | Unchangeable log of all actions | yes, S | the sandbox logs out of reach of the agent, and the hook logs commands, files, web and MCP tools of Claude Code and Copilot CLI, not their other tools; `watch` and the hook notice dangerous sequences. Without the sandbox, a program that runs as you can rewrite the log, but `thrianta check` notices it for some days |

## ASI03 Identity and privilege abuse

| # | Guideline | Mark | Why |
|---|---|---|---|
| 1 | Rights for one task and a limited time | partly | a grant is for one run; the keys in it are ordinary keys |
| 2 | Separate sessions, wiped in between | yes, S | home and `/tmp` are empty and disappear |
| 3 | Check each privileged step | partly | the kernel checks files, programs and hosts; not what a login is used for |
| 4 | A person approves higher rights | partly | the hook asks about `sudo`, not about logins with many rights; questions of the sandbox are not built |
| 5 | Tokens bound to a signed purpose | no | |
| 6 | Identity platforms | – | for companies |
| 7 | Bind rights to who, what, why and how long | partly | a grant names the agent, project and limits |
| 8 | Notice rights that are passed on | no | |
| 9 | Notice rights that grow between agents | no | |

## ASI04 Supply chain

| # | Guideline | Mark | Why |
|---|---|---|---|
| 1 | Origin and SBOM | partly | there is an SBOM, and signed origins are checked; many packages have none, and plugins and images are not checked for one |
| 2 | Allow, pin and check dependencies | yes | no MCP server starts without approval, known malware never. Before an agent gets packages from npm or PyPI, the hook refuses known malware, also what only the lock file names, and asks about look-alikes. It knows only what is on the list of malware, and without a lock file not what a package brings along |
| 3 | Containment | yes | servers run in a sandbox or container, also on macOS; not yet run on Intel or AMD Linux |
| 4 | Secure prompts and memory | yes | instruction files need approval; the memory of Claude Code is checked, and each version is kept. Copilot keeps none on this computer |
| 5 | Secure communication between agents | partly | messages from other programs are refused by a setting that `hook --settings` gives, and helpers stay inside one program; no proven identities or signatures |
| 6 | Check again at run time | partly | hashes and malware at every start and while it runs; the behaviour of servers is not watched |
| 7 | Pinning and rollback | yes | by hash; the rollback is started by hand |
| 8 | Kill switch | yes | servers, containers, agents, single plugins; not remote servers |
| 9 | Assume that parts fail | yes | several layers, and a refusal when in doubt |

## ASI05 Unexpected code execution

| # | Guideline | Mark | Why |
|---|---|---|---|
| 1 | Check the code that the agent writes | yes | commands, shell scripts, scripts of `package.json`, and programs in Python, JavaScript, Ruby, Perl and PHP are checked before they run; other languages and hidden tricks are not |
| 2 | Checks before production | partly | the agent works on a copy and `diff` marks dangerous files; nothing is tested |
| 3 | No `eval` of unknown text | yes | the hook asks about hidden and downloaded text that a shell or a program runs, and follows simple variables; other `eval` only after a suspicious text |
| 4 | Sandbox, no root, few rights | yes, S | |
| 5 | Separate sessions, refuse when in doubt | yes, S | |
| 6 | Approval, and a list for what runs alone | partly | the list exists in the sandbox; its questions do not |
| 7 | Scan code before, watch while it runs | yes | the code scan covers servers and plugins, the hook reads the agent's own programs before they run, `watch` sees them while they run (Linux), and all is in the log |

## ASI06 Memory and context poisoning

| # | Guideline | Mark | Why |
|---|---|---|---|
| 1 | Encryption, few rights | partly | other users are kept out, and `thrianta memory` says whether the disk is encrypted. It does not encrypt by itself, and programs that run as you can read the notes |
| 2 | Scan what is written to memory | yes | the hook checks each note of Claude Code and Copilot for orders and keys before it is saved, and asks. The model misses some attacks and quiet lies: for those, 6 and 8 are the second layer |
| 3 | Separate sessions | yes | each project has its own notes, and the hook asks before a session reads or changes those of another one (2 questions in 6,239 past actions, both right). A script that does it is not noticed |
| 4 | Only known sources, keep little | partly | the writer of each version is known, and unconfirmed notes go after 7 or 30 days, sooner if they are risky. Kept versions are never deleted |
| 5 | Note the source, notice odd changes | yes | who changed it, in which session, and if that had read texts from outside; changes by others are reported at the next action |
| 6 | Do not learn from its own output | yes | what an agent wrote is unconfirmed until a person confirms it, and Claude Code is told so in each session; for Copilot, a person sees each entry before it is saved |
| 7 | Snapshots and rollback | yes | every version that a hook saw, `thrianta memory restore` |
| 8 | Let unchecked memory expire | yes | after 30 days, or 7 if it is risky, with a notice 3 days before. Copilot's memory is at GitHub, where Thrianta cannot delete: there nothing unchecked gets in, if the hook is on. `agent-memory` inside a project does not expire |
| 9 | Weigh memories by trust | – | for people who build agents |

## ASI07 Communication between agents

| # | Guideline | Mark | Why |
|---|---|---|---|
| 1 | Encrypted channels with identities | no | |
| 2 | Signed messages, check for hidden orders | partly | results of MCP tools are checked for orders; nothing is signed |
| 3 | Protection against replay | no | |
| 4 | Rules for protocols | no | |
| 5 | Hide patterns of traffic | no | |
| 6 | Pin protocol versions | no | |
| 7 | Protect discovery | no | |
| 8 | Registries with proof of identity | no | |
| 9 | Fixed message formats | no | |

## ASI08 Cascading failures

| # | Guideline | Mark | Why |
|---|---|---|---|
| 1 | Assume that parts fail | yes | guard and sandbox refuse when in doubt; the hook asks when it fails, and by itself before the time limit of the agent; if the whole computer hangs, Copilot goes on |
| 2 | Isolation | yes, S | |
| 3 | Short-lived rights, check each action | partly | checks yes, short-lived logins no |
| 4 | Rules enforced outside of the agent | yes, S | in the kernel, from a file the agent cannot change |
| 5 | A person checks results before they go on | yes, S | `commit` shows the changes and applies all or none, only after a yes at the terminal; git hooks, build files and possible secrets are asked about separately, and it is in the log (tested after real sandboxes on Fedora, Ubuntu and kernel 6.1). `run --no-isolate` works on the project itself |
| 6 | Slow down or pause when something is odd | yes | the hook pauses after too many or the same actions, those of subagents included; the sandbox only when the disk fills up |
| 7 | Limits on the damage | yes, S | memory, processor, processes and disk |
| 8 | Notice slow changes in behaviour | yes | the dashboard compares the last 7 days with the time before (errors, risky and stopped actions), and says if you answered yes 20 times in a row; the limits are our guess, because our own log is too young to test them |
| 9 | Replay past actions as a test | partly | `check --accept` judges the last 7 days again and refuses if the rules became looser; nothing runs in a copy of the computer, and more than half of the actions are not complete in the log |
| 10 | Log that shows tampering | partly | chained; that of the hook is also noted in the log of the system (tried on macOS and Debian); that of the sandbox is signed and has the tool calls, too. Agents have no proven identity |

## ASI09 Misplaced trust in the agent

| # | Guideline | Mark | Why |
|---|---|---|---|
| 1 | Clear confirmations | yes | as ASI02, 2; also before keys and passwords are read |
| 2 | Unchangeable log | yes | changes are noticed, not prevented: chained, and noted in the log of the system, which only an administrator can change (tried on macOS and Debian). That one goes back some days only, and on Linux it has to be on disk. Typed messages are in it as length and fingerprint |
| 3 | Notice exposed data and risky actions | yes | keys that are read, sent, typed or in a result, and risky actions, all in one log; only keys of known services, no other private data |
| 4 | Plain words, and a way to report | yes | the words are fixed and not written by a model; `thrianta pause` or a button stops all agents and shows what they did last |
| 5 | More caution when the risk is higher | yes | more questions for 30 minutes after a suspicious text, and each says that the source is not verified |
| 6 | Show where things come from | partly | for packages, not for what the agent says |
| 7 | Separate preview from effect | partly, S | the agent works on a copy; without the sandbox there is none |
| 8 | Make high risk visible | yes | the first line of a question, with a reminder that reasons can be wrong; the box itself is the agent's |
| 9 | Notice departures from the plan | partly | the dashboard names sites and servers that are new in a folder; the order of actions is not compared, and nothing knows the plan |

## ASI10 Rogue agents

| # | Guideline | Mark | Why |
|---|---|---|---|
| 1 | Signed, unchangeable log | yes, S | the log of the sandbox is chained and signed, belongs to another user than the agent, and has the tool calls that the hook reports (tested on Fedora, Ubuntu, Debian and Arch). Changes are noticed, not prevented. The tool calls are what the agent's side says, marked as such. The real hook has reported from a sandbox; Claude Code itself has not run in one yet |
| 2 | Isolation | yes, S | |
| 3 | Notice odd behaviour | yes | known dangerous patterns, too many or repeated actions, and sites and servers that are new in a folder; not the order of actions, and not agents that work together |
| 4 | Kill switch and quarantine | yes, S | logins are not revoked |
| 5 | Declared behaviour, enforced | partly | a grant declares files, programs and hosts; agents have no proven identity |
| 6 | Regular proof of behaviour | partly | once a day: test actions for the hook, and a list of all programs, settings, skills and servers against the approved one; the list is not signed, the agent itself is not tested, and there are no logins for one run |
| 7 | Safe return after a stop | yes | `resume` checks the agents against the approved list, tests the hook and the log, and a person has to approve what changed |

## What moves the most

| Work | Completes | Whose |
|---|---|---|
| Changes are applied only after a yes: **done**, to be reviewed and merged | ASI08 | Alvin |
| Signed log that has the tool calls, too: **done**, to be reviewed and merged | ASI10 | Alvin |
| The agent never gets the real key: the only "no" of ASI02 | ASI02, for API keys | both |
| Rights for each tool, in the kernel | nothing more for the count; ASI02, 1 | Alvin, needs a design |
| Join the sandbox with the rest | what is marked S or rests on the guard, such as ASI04 and 05 | both |

The first four are described in [SANDBOX_NEEDS.md](SANDBOX_NEEDS.md).

## Which seven

ASI01, 04, 05, 06, 08, 09 and 10 are covered, once everything is merged. The keys (ASI02)
would be a spare. ASI03 needs logins that expire, and ASI07 needs agents that
support it, so neither is a good choice now.
