# After v0

What comes next, and what it needs. Details of the sandbox: [V0.1.md](../sandbox/docs/V0.1.md).
Much exists already on branches: the desktop app (`feat/app`), the supply-chain part (`feat/supply-chain`) and macOS
(`feat/mac-sandbox-v01`). Take it over feature by feature, each with its tests, and not as one merge.

## 1. First: the Qwen judge in the daemon

`thrianta-judge` (talks to the model, as its own user) and the `Judge` interface with its deadline exist. The daemon does not ask it yet (IR-14).
- **Only tighter:** the rules decide first. The judge can turn allow into ask, and ask into deny. Its text is never read as a rule.
- **Deadline:** a few seconds for each question, one budget for each sandbox. Nothing else waits for it.
- **No model, too slow, or an answer that cannot be read:** the decision of the rules stands as it is, and the log says that the judge was missing.
- Done when tests show: a judge that always says "fine" changes no decision, and with the judge killed, v0 behaves as today.

## 2. Desktop app

The app is a client like the CLI, over `/run/thrianta/thriantad.sock`. It gets no rights of its own.

| Pop-up | Event | Has today | Missing |
|---|---|---|---|
| Blocked | a refusal: rule, reason, number | `ExplainRefused`; `TakeRefused` is used up by the launcher | refusals as events, also for files |
| Review action | a question is open | `ListAsks`, `ResolveAsk` | a push, or the app has to poll |
| Completed | a sandbox ended and has changes | `Subscribe` for one sandbox | an event of the user for start and end; number of changes |

**One new request covers all three:** `SubscribeUser`, for all sandboxes of the caller, with `started`, `asked`, `answered`, `refused`, `paused`
and `ended`, each with a number, so a client that was away can go on from there. Review and apply stay in the commit gate; the app calls it.
An answer in the app is a yes of the user, so an agent outside of a sandbox must not be able to give it. Decide how before the app can approve.

## 3. Supply chain and discovery

- Discovery finds agents and MCP servers and gives each a stable ID. The supply-chain part takes these as its input, with secrets already hidden.
- It adds to the same ID: files and hashes (SBOM), findings (known malware, OSV, look-alike names), and whether this version is approved.
- Every result says `observed`, `inferred` or `declared`, and what could not be checked. A change of the hash is drift and ends the approval.
- `thrianta sbom` only reads. Starting and blocking is another program. Later, the sandbox refuses a server without an approval.

## 4. Policies that users edit

- **`policy`**: id, name, scope (everywhere, a project, an agent), enabled, current version. **`policy_version`**: number, content, hash, author, time, note.
  Versions are never changed; going back makes a new one.
- **Content** is the grant of today plus switches for the built-in rules. What a user cannot switch off (own files of Thrianta, metadata services) is not in it.
- **Strictest wins** between built-in, user, project and task. A project's file can only make it stricter.
- Every sandbox and every log record names the hash of its version. A change counts for new sandboxes; running ones only get stricter.
- Before saving: compile it, and show with `policy replay` what it would have decided about the last logs.

## 5. v0.1, by impact

Effort: **S** connects parts that exist, **M** new code with tests in the VMs, **L** needs a design and new escape tests first.

| | What | Why | Effort |
|---|---|---|---|
| 1 | Judge in the daemon | sees what fixed rules miss, and cannot loosen anything | M |
| 2 | Proxy holds the model's key | today the agent can read its own key | M |
| 3 | `SubscribeUser`, then the app's pop-ups | people answer where they work | M |
| 4 | Supply chain on discovery's IDs | says what an agent runs before it runs | M |
| 5 | macOS | most users of agents | L |
| 6 | Editable policies | rules that fit, without editing files | L |
| 7 | "This file is no secret" in a grant | fewer needless questions (`*.pem`) | S |
| 8 | Tool calls in the log | says what the agent meant to do | S |
| 9 | Engine in a process of its own | a fault in it is not one in a root process | M |
| 10 | Log signatures off the machine | until then, root can forge the log | M |
| 11 | `/proc/stat` and `/proc/cpuinfo` of the cgroup | npm 9 and tools that count processors | M |
| 12 | Disk image of a fixed size | a hard limit instead of a fast pause | L |
| 13 | Packages of the distributions, aarch64 | easier to install | M |
