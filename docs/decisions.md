# Decisions

Non-obvious decisions, newest last. Each entry: date, decision, why.

## 2026-12-19 Go module path
`github.com/alvinneal/Thrianta`, matching the GitHub remote exactly. `go 1.25.0` is the minimum so CI and contributors are not forced onto the newest toolchain.

## 2026-12-19 No free-form maps in contracts
`Entity.Attributes` is a closed, typed struct and not `map[string]any`. A free-form map is the easiest way for env values or headers to leak into storage. `TestNoFreeFormFields` fails the build if any contract type gains a map or interface field. Adding an attribute means adding a reviewed field.

## 2026-12-19 Redaction happens in the parser, and it is conservative
Config files are decoded into a transient generic tree inside one parse function and immediately converted into typed, redacted results. Values of env maps and header maps are never copied out: only key names plus `value_present`. Args are passed through `redact.Args`, which drops values after secret-named flags, `KEY=VALUE` assignments, `-e`/`-H` values, URL userinfo, query and fragment values, and token-shaped strings (known prefixes or long high-entropy strings). When unsure, we redact. Process command lines go through the same function, and process environments are never read.

## 2026-12-19 Audit log is a separate JSONL file
User decision. The log is `<datadir>/audit.jsonl`, opened with O_APPEND and mode 0600, with fsync after every record. Each line carries `prev_hash` and `hash`. The hash is SHA-256 over the canonical JSON of the record with `hash` empty. The chain head (count and hash) is mirrored into SQLite (`meta` table). `audit verify` checks the chain and the head. A consistent rewrite of the whole file therefore still fails against the database head, and so does truncation of the tail.
- If a crash happens between the file fsync and the head update, the file is one record ahead of the database. On the next open, a log that verifies catches the database head up. A file that is *behind* the database is reported as truncation.
- `Open` refuses to extend a log that does not verify, so tampering cannot be buried under new records.
- Unknown fields are rejected during verification.

## 2026-12-19 `vendor_installer` install origin
User approved, and the schema is unreleased. It is inferred from vendor-specific install directories listed in the registry (data, not code), with basis `inferred` and the path as evidence. The fallback is `unknown`.

## 2026-12-19 Go 1.26 minimum
gopsutil v4.26 requires Go 1.26. We accept that rather than pin an old gopsutil.

## 2026-12-19 Dependencies
- `modernc.org/sqlite`: pure-Go SQLite, so no cgo. This keeps cross-compiling for macOS and Windows trivial.
- `github.com/shirou/gopsutil/v4`: process table and sockets on Linux, macOS and Windows without executing `ps`/`lsof`/`netstat`. This upholds the no-exec principle.
- `go.yaml.in/yaml/v3`: the registry and manual-entry YAML. It is the maintained successor of the archived `gopkg.in/yaml.v3`.
- `github.com/pelletier/go-toml/v2`: Codex CLI `config.toml`.
- The CLI uses stdlib `flag`, and JSONC is a ~60-line in-tree stripper. Neither justified a dependency.

## 2026-12-19 Data dir must be outside the project
`DataDir()` refuses a data dir inside the current git work tree (or cwd). This upholds principle 5: the control plane's store and audit log are never inside a project or workspace. Since 2026-12-28 the home folder and those above it do not count as a project: the default data dir is in it, so every command failed in a new terminal.

## 2026-12-19 Logical paths and rooted filesystem
Scanners see paths as slash-separated logical paths (`/home/a/...`, `C:/Users/a/...`) through `fsview.FS`. The host view maps them to OS paths. `fsview.Rooted` maps them under a fixture dir, and supports virtual symlinks and simulated permission-denied paths. As a result, Linux, macOS and Windows fixture tests run identically on any CI host. Real symlinks in fixtures would not survive a git checkout on Windows, and permission bits cannot be tested as root.

## 2026-12-19 PathResolver is pure, keyed by target OS
Per-OS layout logic (config dirs, data dirs, PATH separator, PATHEXT, extension dirs, known bin dirs) is pure Go keyed by a target GOOS. Only host wiring (`HostOS`, the live process lister) sits behind `_linux/_darwin/_windows` build tags. This is what lets the Windows layout be tested on Linux.

## 2026-12-19 Registry verification results
Checked against vendor docs on 2026-12-19. Each file's `source` field records what was confirmed and where.
- **Cursor:** cursor.com doc pages redirect to docs.grok.com. We did not follow a redirect to a different product domain, so every Cursor path is `verified: false` and `supports_hooks: unknown`.
- **Gemini CLI:** the docs carry a banner saying Gemini CLI was replaced by Antigravity CLI on 2026-06-18. The Gemini entry stays because installed copies still exist. Antigravity CLI is in the registry since 2027-01-02.
- **VS Code:** only workspace `.vscode/mcp.json` (the deprecated Local harness) is confirmed. The user-level `mcp.json` path is not stated on the pages, so it is marked unverified.
- **OpenCode:** the docs describe the V2 schema (`mcp.servers.<name>`). The parser also accepts V1 (`mcp.<name>`). Only the Linux `~/.config/opencode` path is confirmed.
- **Claude Code `.credentials.json`:** observed on this Fedora host, not in the docs pages checked, so `verified: false`.
- **Claude Code vendor install dir:** `~/.local/share/claude/versions` was observed on this host. It drives the `vendor_installer` inference.

## 2026-12-19 Coverage is honest about unverified paths
An agent whose registry entry has unverified path templates gets `partial` coverage, with the count in the reason. This applies even when something was found, because we may be looking in the wrong place. Things we deliberately do not parse (plugins, desktop extensions, keychains, MCP tool lists) are listed as `unavailable` coverage entries, from `coverage_notes` in the registry.

## 2026-12-19 Two secret-name rules
`IsSecretName` is broad and is used where a value sits next to a name: env maps, headers, CLI flags. `IsStrongSecretName` is used when walking arbitrary config documents, where camelCase keys like `impressionKey` in `~/.claude.json` are not credentials. Both are only ever used to decide what to *name* as a credential reference. Values are never stored either way.

## 2026-12-19 Package-spec vs token heuristic
Long strings are considered token-like only if some separator-delimited segment mixes letters and digits or is 16 or more characters long. Package specs like `mcp-server-postgres==0.3.1` and `@scope/pkg@2025.4.25` survive. Random tokens do not.

## 2026-12-19 MCP server identity
`mcp|<agent>|<scope>|<config file>|<key path>`. The same server name in two agents' configs, or in two scopes, is two entities, because each is a separate trust decision. Credential refs found in a server definition are keyed by file and key path. Environment-variable refs are keyed by `env:<NAME>`, so every server that reads `GITHUB_TOKEN` points at one entity.

## 2026-12-19 Scanner order and the prior result
Scanners run in a fixed order: config, extension, executable, credential, process. Each receives the merged result of the scanners before it. A scanner is still pure over (Input, prior), which keeps it fixture-testable. The process scanner needs the prior result to match running processes to configured MCP servers and to known executables. A scanner that errors or panics becomes an `unavailable` coverage entry and never aborts the scan.

## 2026-12-19 Running binary vs installed binary
When an agent process runs an executable that is not the one on the search path, it becomes its own executable entity with its own hash and version. The typical case is an auto-updating CLI (Claude Code here was running 2.1.346 while 2.1.353 was installed). The link is an *observed* launches edge, and the agent gets evidence that the running version differs. A replaced executable (`(deleted)` on Linux) is noted.

## 2026-12-19 First scan is a baseline; runtime changes are separated
The first scan records no change events, because everything would read as "added". Process start/stop (status running<->present) is recorded as field `running`, and edge configured<->both flips as `edge_state`. `thrianta changes` hides these unless `--all` is given, so installs and reconfiguration are not buried under process churn. Both are still written to the audit log.

## 2026-12-19 Probed versions carry over while the hash is unchanged
A version learned with `--probe-versions` (basis observed) is kept on later non-probing scans while the binary's SHA-256 is unchanged. This is recorded as inferred evidence. Without this, every scan after a probe would report version removals.

## 2026-12-19 Process matching rules
- **Agents** are matched by process name, executable basename or argv[0]. For interpreter processes (node, python, bun, deno), argv[1] is used, so `node /usr/bin/codex` is Codex. An executable path known to `launch` an agent is also a match.
- **Configured stdio servers** match a descendant (depth ≤ 5) by launcher package name or by command plus first positional argument.
- **HTTP/SSE servers** match a loopback listener on the port in their URL. An agent's established loopback connection to that port gives an observed `connects_to` edge.
- **Unconfigured MCP-like processes** (an argv basename containing "mcp") under an agent, or listening on loopback, are reported as observed-only `mcp_server` entities with inferred evidence.

## 2026-12-19 Extensions: AI-related only, including built-ins
Only extensions that are known AI extensions (`registry/extensions.yaml`), or that contribute chat participants, language model tools or providers, chat sessions or MCP server definition providers, become entities. Application (built-in) extension dirs are scanned too, because VS Code now ships Copilot Chat built in (`/usr/share/code/resources/app/extensions/copilot` on this host). VS Code's `.obsolete` list is honored, so uninstalled-but-not-yet-deleted extensions are not reported. MCP servers registered through `mcpServerDefinitionProviders` are known only by provider id, and that gap is reported as unavailable coverage.

## 2026-12-19 Environment credentials
The credential scanner records names of credential-like variables (`IsStrongSecretName`, plus every `env_credentials` name in the registry) from the scanning environment, with `value_present`. It never records values. Coverage is `partial` because agents started by services, IDEs or other shells may have different environments. OS credential stores are `unavailable`.

## 2026-12-19 Agent version inheritance
After reconcile, an agent without a version takes the version of the executable on the search path that launches it (configured edge), with inferred evidence. Observed edges from a different running binary are not used, because the installed version is what the inventory reports. The running version is recorded on its own executable entity.

## 2026-12-19 Manual identity and merge
A manual entry's identity key is `Slug(name)` (or an explicit `identity_key` in YAML). Registry ids use the same slug form, so `inventory add --name "Claude Code"` merges with the detected Claude Code. The merged entity has origin `manual` and `attributes.detected: true`. It keeps the manual name, tags and notes, adds every detection fact as evidence, and takes observed facts (version, status, path) from detection. Renames keep the ID. Manual entries that declare config paths or an executable are fed to the scanners, so their MCP servers, binaries and processes are discovered like a registry agent's.

## 2026-12-19 Edit rules
- `edit` and `remove` apply to manual entries only. A detected fact cannot be edited, because the next scan would contradict it. Removing a detected entity is refused with a pointer to `disable`, because it would reappear.
- `tag` and `disable` work on any entity. For detected entities they are stored as annotations keyed by entity ID, which re-attach on every rescan.
- Removing a manual entry that was merged leaves the detected entity in place.

## 2026-12-19 Free text is scrubbed
Notes, tags and launch commands are user-authored but still pass through the redactor (token-looking words, secret flags). A pasted key cannot end up in the database or audit log.

## 2026-12-19 Materialize after every manual change
Manual edits rebuild the current inventory immediately from the latest scan's detected-only snapshot (stored per scan) plus manual entries and annotations. Declared paths are checked read-only, and a declared executable or config file that does not exist sets status `missing` with observed evidence.

## 2026-12-19 No hidden execution through gopsutil
gopsutil shells out on some platforms. On macOS, `net.Connections` runs `lsof`, and some process fields (status, foreground) run `ps`. Thrianta calls only exec-free gopsutil functions: process name, ppid, exe and cmdline (sysctl/libproc on macOS, procfs on Linux, Win32 on Windows), and TCP sockets on Linux (procfs) and Windows (iphlpapi) only. On macOS, socket inspection is skipped and reported as a coverage gap. Any new gopsutil call must be checked for `invoke.Command` in its platform file before use.

## 2026-12-19 Repository secret hygiene
`internal/repocheck` scans every file in the working tree (tracked or not, excluding .git and build output) for real credential shapes, forbidden file names (.env, keys, Thrianta databases and audit logs) and the developer's home path. It runs in `go test ./...`, so CI and local runs fail before a leak is committed. Fixture secrets must use the `tcanary_` prefix. Test values that must look like real tokens are assembled at runtime (`"gh" + "p_" + ...`), so no token-shaped literal exists in the tree for secret scanners or GitHub push protection to flag. The test never prints a matched value.

## 2026-12-21 Behavioural identification of unknown agents
Registry and name matching cannot find custom agents (scripts, framework apps). The process scanner now also infers an agent from three process-table signals: it starts an MCP server (nearest ancestor of an MCP-looking process, skipping shells and package runners and excluding terminals and service managers), its command line runs a known agent framework (checked only on interpreter and runner command lines and package paths, to avoid matching editors), or it holds a connection to a local model runtime's port. Evidence for these is `inferred`, the category is `unrecognized` or `framework:<name>`, and the identity key is executable plus script path, so the ID is stable across restarts. Agents listed only in tools.yaml are now matched as running too (previously found on disk only). A coverage entry states the blind spot: a program that calls a remote model API directly is not identified. Versioned interpreter names (python3.12) are recognized.

## 2026-12-21 Hardening pass
- File reads: non-blocking open, regular files only (FIFOs and devices refused), checked on the open descriptor.
- Data dir: must be owned by the current user (Unix); tightened to 0700/0600 on every open; symlinked db/log refused; `?`, `#` and NUL rejected in the path (the path is part of the SQLite DSN).
- Version probes: binary and its directory must be owned by root or the user and not group/world-writable; private temp working dir; process group killed on timeout.
- Terminal output: every CLI writer escapes C0/C1 controls, DEL and bidi/separator characters as `\uXXXX` text. Inside JSON this is the standard escape for the same character, so machine output keeps its meaning.
- Redaction: program-specific password flags (mysql family `-pX`, `sshpass -p`, `redis-cli -a`), shell command strings split and redacted in two passes (shell-aware, then whitespace), strings containing whitespace are never URL-parsed, implausible query keys are redacted. Fuzz-found inputs are committed under `internal/discovery/testdata/fuzz` as regression seeds.
- `inventory add --file` is size-capped and its YAML errors never echo values.
- CI: actions pinned to commit SHAs, `persist-credentials: false`, latest stable Go (`go.mod` states the minimum only), govulncheck, short fuzz runs, generated-file freshness.

## 2026-12-21 Schemas generated from the Go types
`thrianta schema` and `docs/SCHEMA.md` / `docs/schema/*.json` are generated by reflection over the contract types, with descriptions from `doc:"..."` struct tags (no effect on JSON encoding, so no schema version change). Tests fail when a field lacks a doc tag, when the generated files are stale, or when real scan output (all three OS goldens) does not validate against the published schemas.

## 2026-12-21 Readable output, extension roles and running extensions
- `inventory list` groups entries (agents, MCP servers, integrations, credentials) and hides supporting entries (programs, config files, tool-only extensions) unless `--all` or `--kind`. JSON output is unchanged and complete.
- Text output says seen / stated / deduced instead of observed / declared / inferred, with a legend; the stored and JSON values are unchanged (no schema change).
- `coverage` shows readable area names, the most serious gaps first, and hides complete checks unless `--all`. Reasons were reworded at the source in plain language.
- Extensions get a role in `attributes.category`: `ai_agent` (known AI extension, or adds a chat participant, chat agent, chat session or model provider) or `ai_tools` (only gives tools or MCP providers to agents). Previously the category held the editor name, which the uses edge already records.
- An extension is marked running when, below a running editor process, a process runs from its directory or carries a helper name listed in `registry/extensions.yaml` (Copilot: `copilot-runtime`, observed on this machine, and `copilot-language-server`). Extensions without their own process cannot be distinguished from idle ones; coverage says so.
- Shells and OS package managers are no longer recorded: every machine has them and they carried no signal. The remaining programs are the runtimes MCP servers launch through and tools that reach code hosting, containers, cloud and databases.
- Versions are also inferred from a `releases/<version>` or `versions/<version>` directory in the install path.

## 2026-12-21 Fewer false positives: confirm identities, stricter behaviour rules
- A program or process with an agent's name is checked against `registry/identities.yaml` before it is listed: npm package path (or `.cmd` shim), Python venv or launch-script import, Go build info (parsed from the binary's bytes, never executed), install or config directory. A different package or module means it is not the agent; for names other software also uses (goose, copilot, llm, mods, ...) an unconfirmable program is not listed. Both cases are named in coverage, so nothing disappears silently. Package names were checked against npm, PyPI wheel entry points and the Go module proxy.
- A script run by an interpreter counts as an agent only if it comes from the agent's package (a person's `claude.py` is not Claude Code).
- VS Code's `copilot-shim` is a launcher that installs Copilot CLI on first use; it is recorded as a launcher, not as the agent (observed on Linux).
- An agent known only from its config folder is not listed (folders outlive uninstalls and can be shared: VS Code's Copilot writes `~/.copilot`); coverage names it.
- MCP-server and framework detection look only at what a process runs (program, script or module, runner package, container image), not at every argument. Word-based matching (`mcp` as a word, `*mcp`, `@modelcontextprotocol/server-*`), and the MCP Inspector is excluded.
- The MCP-client walk stops at an interactive shell: a server a person starts in any terminal (including an IDE's) is standalone, and the terminal or IDE is not an agent. Dev tools (nodemon, make, pytest, ...) are walked through.
- Local-model clients exclude browsers, network tools, proxies and dev tools.
- VS Code gets `role: editor`: it is shown as an editor hosting AI extensions, the extensions are the agents.
- Text output groups results with a one-line description per group and uses installed / configured / not found for the stored present / missing.

## 2026-12-22 macOS: sockets through libproc, applications by folder
- TCP sockets are read with `proc_pidinfo`/`proc_pidfdinfo`, the interface `lsof` uses, so nothing is executed. This replaces the coverage gap from 2026-12-19. `github.com/ebitengine/purego` becomes a direct dependency for it; gopsutil already needed it on macOS, so nothing new is downloaded. The `socket_fdinfo` decoder has no build tag and is tested on every OS; a live test reads the test's own sockets on each CI runner.
- Desktop applications are matched by exact folder name (`mac_apps`). Program names are compared without case, so Claude Desktop (`Claude`) used to count as Claude Code (`claude`).
- `/usr/bin/git` and `/usr/bin/python3` are not probed when the Xcode command line tools are missing: they are placeholders that open an install dialog.
- Applications are identified by bundle identifier first. Cursor 3.35.11 is downloaded as `Grok Build.app`, with the program, name and identifier unchanged, so matching the folder name alone missed it.
- Installer layouts were checked with the vendors' macOS builds (npm, curl installers, zip downloads) on 2026-12-22. `amp` moved to the npm package `@ampcode/cli`; `jules` installs a Go program with main module `jules-cli`; the curl installer of `droid` leaves nothing that identifies it, so it is confirmed by `~/.factory`, which exists after its first run.
- Versions of pipx, uv and Homebrew programs are read from the name of the package's metadata or version folder, so `--probe-versions` is not needed for them.

## 2026-12-24 The sandbox is a Rust workspace with its own specification
Managed workspaces are built in `sandbox/` following `sandbox/docs/SANDBOX_SPEC.md`: Rust and BPF LSM instead of Go and gVisor (gVisor moves to that spec's last phase). The root daemon parses untrusted input and BPF tooling is best supported there. The Go module is unaffected, and the sandbox command is named `thrianta-sandbox` to avoid a clash with this CLI. Sandbox decisions are recorded in `sandbox/docs/DECISIONS.md`.

## 2026-12-24 Warnings from the sandbox's event log are rules in Go, and only advise
`thrianta watch` reads the events as text instead of being part of the root daemon: it needs no privileges, a mistake in it cannot weaken the sandbox, and it can read the log of another system later. It has no way to allow anything (compare POL-09 of the sandbox specification). Rules come before a model because they are exact, free and explain themselves; a small model for text that an agent reads can be added beside them. `docs/WATCH.md` lists the rules and what they miss.

## 2026-12-25 The text check is a separate program with a small local model
`thrianta-textcheck` cleans a text (invisible characters, encodings, look-alike letters) and scores it with Prompt Injection Guard small of Horizon Labs (268 MB, Apache 2.0). The smaller Wolf Defender Edge was dropped: its strong compression made the results depend on the processor (60 of 65 attacks found on an M5, 47 on Linux). It calls ONNX Runtime through `purego`, which was already a dependency, so no Python and no C compiler are needed. It is a program of its own because native code must not run inside the command that keeps the inventory and the audit log, and because `thrianta` stays a static file on Linux. It downloads nothing by itself, accepts only the known model files (SHA-256), and only advises: half of the politely worded attacks and of those inside long files pass it, which is why the rules of `thrianta watch` exist beside it.

## 2026-12-25 A hook asks before risky actions, with the rules of `thrianta watch`
`thrianta hook` is started by Claude Code before each tool call. It turns the call into the programs and files that would be used and applies the existing rules, so there is one list of rules. It can only ask, never allow; it asks when it cannot understand a command, and the printed settings make Claude Code block if the hook fails. The shell reader is our own (standard library, compared with the real bash in a test) because a dependency that decides about security would have to be followed closely. If it proves too weak, `mvdan.cc/sh` is the one to look at. `thrianta` does not edit the settings of Claude Code itself: it prints what to add.

## 2026-12-26 The hook remembers earlier steps of a session
A download that is run later and a secret that is sent later were not noticed, because each action was judged alone. Each session now has a file to which the hooks only add lines, since several can run at the same time; there is no lock and no database. The hook before an action writes what the action would do, and the hook after it that it ran, so a refused read of a key does not count. A secret that is only named in program text is not remembered: on our own sessions that gave most of the needless questions. If the memory cannot be used, the hook asks.

## 2026-12-27 What the agent reads from outside is checked, and only warned about
After an action that returns text from outside, the hook gives it to `thrianta-textcheck`. A finding gives a warning to the person and a fixed note to the agent, and stops nothing: on our own sessions 14 of 455 such texts gave a warning, all of them harmless, and a question that is wrong that often would be clicked away. The note has no words of the text, so it cannot carry an order itself. Files of the project are not checked: a check takes about a second. The model stays in its own program, which is only searched beside `thrianta`, gets no environment beyond the folders it needs, and runs once at a time (800 MB).

## 2026-12-27 The hook asks about more
Counting the OWASP guidelines showed that it was silent about `rm -rf ~/Documents`, publishing, `sudo`, new MCP servers and `CLAUDE.md`. It now asks about them, and about MCP tools whose name says that they delete, send, publish or pay. Of 5,119 past actions 14 more would have given a question, 12 of them for tools that publish. Tools are judged by name only, which helps against mistakes and not against a malicious server. `sudo` and instruction files stay `low` in `thrianta watch`, as they are only lines in a log there.

## 2026-12-27 The hook keeps a log
`actions.jsonl` has every action the hook sees, before and after, as `event` records in the chain format of `audit.jsonl`. It is a file of its own: `audit.jsonl` is read completely each time it is opened, which is too slow for a program that runs twice per action. A second file has the length and the last hash, so that adding a record needs only the last line. A changed end is reported at once and the log is set aside, so that one damaged line does not stop the log for good. It is not signed: a key that the hook can use, every program of the user can use. If the log fails, actions go on, because it protects nothing by itself.

## 2026-12-27 The hook asks when an agent does too much
Four fixed limits per session, two to three times the most in 16 of our own sessions. It asks and does not refuse, because a big task can be wanted. The counts are lines in a file beside the memory of the session, not in it, because the memory is read completely each time. Counting uses the last 64 KB of that file. The commands of a skill count but are never refused by a limit: nobody can be asked there, and their number is fixed.

## 2026-12-27 The question says how much would be deleted
The hook counts the files itself and runs nothing: `git clean -n` or a dry run of a tool could start programs named in the project. It counts for at most one second, because macOS can hold a program that opens another app's folder until the person answers, and Claude Code blocks the action if the hook takes too long. The whole home folder is not counted. The log gets the numbers and no names of files.

## 2026-12-27 The hook asks once for each connected server
At the first use, and again if its settings are others or its name looks like a known one. The settings are read at each use, because a project can change them; the hash leaves out headers and variables that hold secrets. The answer belongs to what was asked, so a change between question and answer is not allowed with it. Changed tool descriptions are not noticed: a hook gets only the name and the input of a tool, and starting the server to ask it is ruled out. That needs a program between agent and server, which fits the guard.

## 2026-12-28 The second agent is Copilot CLI
Of the hooks of Codex, Gemini CLI, Cursor and Copilot CLI, only those of Copilot can ask the person before any tool. A refusal instead of a question would make the hook unusable, because some of its questions are answered with yes. With event names in the form of Claude Code, Copilot sends nearly the same input, so the rules are shared. An input of an unknown form gives a question, for both agents: a field with another name must not mean that nothing is checked.

## 2026-12-28 The hook looks inside scripts before they run
An agent can put a dangerous command into a file and start that. The hook now reads shell scripts and the scripts of `package.json` with the same reader as commands. Errors in them are ignored and not asked about: `configure` and the like cannot be understood completely, and a question for each would make people click yes. Only 200 scripts of 256 KB are read for one command, so that nobody can make the hook too slow. A script that changes between the question and the start is not noticed.

## 2026-12-28 What the real Copilot CLI does differently
The hook was written from the documentation and then tried with version 1.0.129, offline, with a stand-in for the model. Four things were wrong. Copilot ignores the whole answer after a line of the type "progress" if the hook is started without a shell; before an action that would have lost the question, so the hook writes one JSON object only and shows the person its warning with status 2, after successful actions only. Searches name their folders in `paths`. Every subagent has a session of its own, so the hook looks up the first one (`sessions/*.root`). Copilot's own tools were taken for unknown servers.

## 2026-12-28 The OWASP count covers Claude Code and Copilot CLI
A mark was "partly" if some agent was left out, which no work could ever change. Now the two agents that the hook supports count, and `OWASP.md` names them. Seven marks gave the agents as a reason. Five became "yes" by OWASP's own text: ASI02 2, 4 and 5 (which asks for a limit on cost, rate or tokens), ASI08 6 and ASI09 1. ASI01 2 and ASI02 7 stay "partly" for other reasons.

## 2026-12-28 The dashboard explains each problem
The first version listed the words of the log beside the raw command, which told nobody what to do. Each problem now says what happened, the exact file or address, why it matters and what to do. The texts are in `dashboardhelp.go`, one for each rule, and a test fails if a rule has none. For this the hook writes into its log also the part that a warning is about, redacted in the same way as the command beside it; before, that part was left out. Only a warning that points to an attack is "look now". The page does not say that all is well, only that nothing is urgent.

## 2026-12-28 The dashboard is a live app on this computer
Three versions as a single file were hard to read, and a file goes stale while agents work. `thrianta dashboard` now serves a page made with React, TypeScript and Recharts (`web/`), dark and dense like the usual monitoring tools, with one subject per page. It opens with the "disturbance" picture: lines that bend around the agents that were found, and red where something needs a look.

A local server is one more thing that a website or a program could reach. So it listens on 127.0.0.1 only, refuses every other Host (a website can point its own name at 127.0.0.1), and gives data only for a token. The page gets the token once, for a key that comes through a file only the user can read, because every user can see the arguments of a program. The server only answers questions and changes nothing, and it ends 15 minutes after the last question. A program that runs as the same user can read the logs anyway, so the key does not protect against that.

Names and commands on the page were written by others. React shows them as text only, a test refuses the ways around that, characters that turn a text around are written out, and the policy of the page allows only our own files. The page loads nothing from elsewhere, also no fonts.

The built page is in the repository, so `go build` needs no Node, and CI builds it again and compares. The price is npm packages at build time: they are pinned with checksums, were at least two weeks old when chosen, and their install scripts are not run. There is no score for safety: it would hide what was not checked, which has its own page. The programs of a command are a guess from the shortened text in the log. Findings of the supply chain checks and of the sandbox are missing until those parts are joined.


## 2026-12-28 A group with only you in it may write
Many Linux systems give each user a group of their own and make new files writable by it (umask 002). The check before Thrianta starts a program took that for "writable by other users", so the text check and the version probes did not run there. A group may now write if it is the main group of the user, has the same name, lists nobody else and is nobody else's main group, by `/etc/passwd` and `/etc/group`. Whatever is unclear is refused. Members that only a directory service such as LDAP knows are not seen. Also, the sticky bit now excuses only a folder that everyone can write to, never a file.

## 2026-12-28 Watch what an agent remembers
Claude Code writes notes that it reads again in later sessions, so one planted line works for weeks. Asking about every note would be too much, so the hook works out the complete text that a write or an edit leads to, checks it, and asks only if it looks like orders, has the key of a known service in it, or could not be checked. It also asks about every note once a session has read a text that seemed to give orders, because the check misses quiet lies (2 of 7 in our test). Commands that change notes always ask. A write is announced by its hash first; at every hook all notes are compared with their last version, and what nobody announced is reported as a change by others. That needs no program in the background and costs about half a millisecond. Contents are kept as files named by their hash, not in the log. Looking for random-looking words gave questions about 6 of our 14 harmless notes, because of session IDs and names with dashes, so only the known forms of keys count.

## 2026-12-28 Refuse messages from other sessions
Claude Code lets sessions write to each other through a socket. On macOS and Linux every program of the user can use it, and in our test one could send in the name of another session. The first plan was a fingerprint of each message, noted by the hook of the sender and checked by the hook of the receiver. But a message without a label reaches the hook like a text that the user typed, so a forger only has to leave the label out. Claude Code can refuse all of them itself, and a project cannot undo that, so `hook --settings` now gives this setting and the dashboard says if it is missing. Who wants sessions that talk to each other has to accept the risk. For ASI04 5 this is "partly": the open way is closed, but nothing is signed.

## 2026-12-28 Help a person not to trust too much
Four of OWASP's guidelines for ASI09 were in reach on one computer. Stopping is one file that the hook looks at first; while it is there, everything is refused, so an agent cannot let itself go on. The page of the dashboard can now change this one thing, with the same token as before. After a suspicious text there are more questions, but only for 30 minutes and once for each computer, because all warnings in our own work were false. A typed key is held back once and not for good: a person can want to send it. The hook for typed messages has no "block on failure", or a broken Thrianta would keep a person from typing. What is unusual is a list of new names in a folder and gives no question, because new names are normal in new work.

## 2026-12-28 Check the agents each day, and before they go on after a stop
One fingerprint for each part (a skill, a plugin, a setting), so that the answer names what changed and fits in one file. The daily look runs after an action, where the hook has more time, and only its result is read before one. It asks once for each set of changes: updates are normal, and a question each day would be clicked away. Only for people who approved once, so nobody gets questions about a list they never saw. Claude Code on a Mac counts by the signature of its maker, because it updates itself every few days. The list is not signed: a key on the same computer, for the same user, would protect it only from programs that do not look for the key.

## 2026-12-28 A search can name a secret without its name
For `find`, Thrianta works out which of the known secrets the tests would select, and judges the program that gets them. Only known places in the home folder count, or a name that is clear by itself such as `id_rsa`: `config.json` in a project is no secret. In 228 real commands with `find` this gave no new question. Not followed: `fd`, `locate`, parentheses and `-prune` in detail, and lists that go through a file.

## 2026-12-28 Read programs before they run, without a parser
An agent could put into a Python file what it would be asked about as a command, and in our own past work it did: changes to settings and memory went through unnoticed. The hook now splits programs in five languages into words and texts, follows simple variables, and gives what they would do to the rules for commands. No parser: one for each language would be a large dependency, and nobody needs the full meaning to see `os.system("curl … | sh")`. All work is under one budget, because a program can be built to take long; what is beyond it is not judged. Of 2,739 past commands with programs, 25 got another answer, and one of them was wrong (fixed). 2,209 installed Python and Node files gave no question. An ordinary `eval` is no question by itself, only after a suspicious text.

## 2026-12-28 Notes in the log of the system, instead of a signature
A key on the same computer, for the same user, protects a log only from programs that do not look for the key. The log of the operating system takes lines from everyone and lets only an administrator change them, so the hook writes the number and hash of each record there (4 ms). Each record has the hash of the one before, so the newest note speaks for all. Who writes a new log cannot take the notes back; false notes only give a false alarm. The price: the system keeps them for some days only. The list of approved parts is tied to the log in the same way.

## 2026-12-28 Look for slow changes, and judge the past again
Slow changes are shares of actions, compared for each agent between the last 7 days and before, and only from 100 actions on both sides. They are shown, not asked about. Twenty times "yes" in a row is shown as well: it means that nobody reads the questions, or that a rule asks too much. A new version of Thrianta is a new policy, so `check --accept` first judges the past actions again and refuses if it would ask less. OWASP wants the actions run again in a copy of the computer. That needs the sandbox.

## 2026-12-28 Show the task, instead of judging it
Nothing on the computer can tell for sure whether an action fits to a task. We tried a rule on our past sessions: ask if a package or computer is named in a text from outside and never by the person. It would have asked at 149 of 417 installs, nearly all harmless. So each question shows the last message of the person, who can compare, and only in the 30 minutes after a suspicious text are packages asked about that this message does not name. The price is that the start of the message is in the memory of the session, on this computer.

## 2026-12-28 Check documents, but not code
Of what the agent read before, the text check warned about 2 of 37 files and 7 of 70 outputs of programs, all harmless and mostly code. So it looks at documents, and at all files in folders that others fill, once for each version in a session. Orders in a comment of the project's own code are missed.

## 2026-12-28 A second look at long texts, and PDF files without a library
A planted sentence is thinned out by its neighbours. Scoring each sentence alone found every attack of the tuning half, but also warned about 45 of 60 harmless documents. So the sentence also has to have words that fit: a list of our own, which an attacker can read and avoid. On texts that were not used for tuning, this found 50 of 64 instead of 46, with 4 instead of 3 false alarms in 70. That is a small gain, and more rules would only fit our own attacks better. For PDF files, a small reader with the standard library is enough, because it only has to find sentences, not draw pages; it runs in the separate program, under one budget, and is tested with random files.

## 2026-12-28 Read what tools say from the history of the session
A server can change what its tools say about themselves after a person allowed it, and the agent believes it. The hook gets only the name and the input of a tool. Asking the server means starting it, which the hook must not do. Claude Code writes the texts into the history of the session before the tool can be used: in our sessions for 665 of 682 uses, and the other 17 were a part of the app. The format is not documented, so if a text is missing the hook says so instead of staying quiet. In a week, 3 of 44 tools changed, all parts of the app, so a question for each change is bearable. Stopping such a text before the agent reads it needs the guard, which sits between the agent and the server.

## 2026-12-28 Bring the supply-chain work into Thrianta
The history of the old repository is part of this one, so each line still has its author. What only reads became `thrianta sbom`; what starts programs of strangers and uses the network stays apart as `thrianta-guard`. The test for "no network, starts nothing" now covers the library `internal/sbom` and no longer the whole program, because `thrianta` also has a dashboard and a hook. That is weaker, and accepted. The guard's files moved to `thrianta/guard` in the folders for settings, state and `/etc`. Nobody used the old names yet, so nothing is moved over. The hook now also asks before an agent changes the grants of the sandbox, which are next to them. On Windows nothing could contain a server, so the guard refuses there. Decided with it: no more commits to the old repository, and both authors are named in `LICENSE`.

## 2026-12-28 Notes of an agent expire unless a person confirms them
Claude Code writes its memory itself and believes it later, so one wrong or planted line would last forever. Checking the text finds orders, but no quiet lies. So a note counts as a hint until the person confirms it, and goes after 30 days, or 7 if the session had read texts from outside. Alternatives: only a notice (nobody reads the hundredth), or a question for each note (Claude Code writes them too often). Nothing goes without a notice 3 days before, and every version can be put back. The periods are our guess.

## 2026-12-28 Each tool has a right of its own, in the hook
One yes to a server allowed all of its tools, also those that it got later. Now each tool gets a question at its first use: in about five months of our own work that would have been 41 questions for 579 uses. A person can allow, block or be asked each time, and block a server except for some tools. A whole server cannot be allowed, because that is what this is against. The hook enforces it, as it sees each call of both agents before it runs. Rights in the kernel for each tool are better, but need a design in the sandbox, because a call through the shell does not say which tool it belongs to.

## 2026-12-28 What a person can change on the dashboard
A list of problems that never gets shorter is soon ignored. So a problem can be marked as checked. It moves to its own list, is written into the log, and comes back if it happens again; one without actions comes back after 30 days. What has to be repaired, such as a changed log or a hook that is switched off, cannot be marked.

The dashboard also shows the tools with their rights, and the notes of Claude Code with their text. It can ask about a tool each time or block it, but not allow more and not confirm a note: that stays in the terminal, so that a page that somebody took over cannot give an agent more rights. An agent could start the dashboard itself and use its address, so the hook asks about that, too.

## 2026-12-28 Changes are sorted by what they mean
On our own computer 44 changes were in one list, and a new server looked like an update. Now each change that can give an agent more power, or that hides who made a program, comes first and says why. The rest is folded and grouped by thing. A program whose content changed without its version is in the first group: an update normally changes both. The sorting is a guess from the kind of change, so nothing is left out.

## 2026-12-28 The Overview is a 3D picture of the computer
The dashboard gets a new look, page by page, and starts with the frame and the Overview. The picture shows only what is in the data: agents as blocks, bars for the work they did, and lines between them. three.js draws it (MIT, one package, pinned). It is in a file of its own that is loaded after the page, and the security policy of the page did not have to change. The gate in the middle stands for the hook, which looked at each action that is shown. It draws only when something moves. Each block and bar is also a button, and the panel beside it says the same in words, so that the page also works without 3D.

Activity has a second picture: time, kind of work, and how much. A flat chart of the same is one click away, because heights are easier to compare there, and phones start with it.

Agents has a third one: an arc from each program to what it can use. It shows only connections that a scan found. A program that may run commands can reach more than that, such as a login of another program, and the picture does not say so.

Tools, Memory, Changes and Not checked share a fourth one: rows of blocks, sheets or boxes. The height of a tool is the square root of its uses, because one tool has most of them and all others would look unused. The height of a note is the time that it has left. In Changes, a block is one thing in one scan, and its height is how much changed about it. In Not checked, a box is one place, and it is open if Thrianta looked at all of it. A full board shows only the name of the chosen thing. It has room for seven lines; the page says how many are only in the list. What a person can change there is the same as before.

## 2026-12-31 The app shows the data of the dashboard, without a server
Home, Discover, Evidence, Policies and System use the pages and the data of the dashboard, so there is one place that decides what is a problem. The app starts `thrianta dashboard --app` and talks to it through a pipe: nothing listens on a port, and no key has to be kept from other programs. For an agent, that command is as serious as `thrianta resume`, because it can let stopped agents go on. The app only looks for `thrianta` beside itself and in `~/.local/bin`, because a program from the Dock has another PATH. System says what does not protect this computer, also that the sandbox is not here. New task, Live session and Review wait for it, instead of showing made-up data.

## 2026-12-31 One package for the Mac
The disk image has the app, `thrianta` and `thrianta-textcheck`, so they always fit together. The model is not in it: it has 300 MB and changes rarely. `~/.local/bin/thrianta` becomes a link into the app, so the settings of Claude Code stay as they are when a new version comes. System says if the hook uses another copy. The app starts with the login only if the person turns it on, through a file for launchd, without a window, and only from a folder for applications, because a copy elsewhere can go away. The hardened runtime is off, because it refuses the ONNX library, which has another signer. It comes back with a certificate of Apple. An agent that changes the installed programs now needs a yes, as for the other files of Thrianta.
