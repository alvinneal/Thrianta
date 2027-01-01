# Thrianta architecture (Phase 1: discovery and inventory)

This document explains exactly how Thrianta finds AI agents on a machine, what it reads to do so, what it refuses to do, and how the results are stored. It describes the code as it is; where a behaviour is a heuristic or has a known blind spot, it says so. What is specific to macOS is in [MACOS.md](MACOS.md).

- [Tech stack](#tech-stack)
- [Code map](#code-map)
- [What one `thrianta scan` does](#what-one-thrianta-scan-does)
- [The five scanners](#the-five-scanners)
- [How an agent is recognized](#how-an-agent-is-recognized)
- [Identity, merging and evidence](#identity-merging-and-evidence)
- [Secret handling](#secret-handling)
- [Storage, change detection and the audit log](#storage-change-detection-and-the-audit-log)
- [Security model](#security-model)
- [Known limits](#known-limits)

## Tech stack

| Layer | Choice | Why |
|---|---|---|
| Language | Go 1.26+, `CGO_ENABLED=0` | One static binary per OS, no C toolchain, memory-safe, easy cross-compilation. |
| Database | SQLite via `modernc.org/sqlite` (pure Go) | Local, single-file, transactional; WAL mode, `synchronous=FULL`, foreign keys on. Schema changes only through numbered migrations (`internal/store/migrations`). |
| Audit log | Append-only JSONL file, SHA-256 hash chain | Tamper-evident and readable with any text tool; chain head also stored in SQLite so truncation is detected. |
| Process table | `github.com/shirou/gopsutil/v4` | Cross-platform process and socket listing. Only functions that do not execute anything are used (see [Security model](#security-model)). |
| Config parsing | stdlib `encoding/json`, in-tree JSONC comment stripper, `go.yaml.in/yaml/v3`, `github.com/pelletier/go-toml/v2` | The formats agent configs actually use. |
| CLI | stdlib `flag` | No framework needed. |
| Schemas | JSON Schema 2020-12, generated from the Go types (`internal/schema`) | Published schemas cannot drift from the code. |
| macOS system calls | `github.com/ebitengine/purego` | Calls libproc without cgo, to read TCP sockets. Already required by gopsutil on macOS. |

Indirect dependencies come from those five (`go.sum` pins every hash). Each direct dependency is justified in `docs/decisions.md`. CI runs `govulncheck` on every push.

## Code map

```
cmd/thrianta/                 main(): builds the App and runs it
internal/cli/                 commands, output (terminal-safe writer), data-dir checks
internal/discovery/           the scanners and the orchestrator (Run)
internal/discovery/registry/  loads and validates registry/*.yaml (embedded in the binary)
registry/                     DATA: where each known agent keeps its configs, binaries, process names
internal/inventory/           reconcile (merge manual entries), diff (changes), graph rendering
internal/redact/              every secret-removal rule
internal/fsview/              read-only filesystem view (host, or a fixture root for tests)
internal/platform/            per-OS paths, process lister, extension dirs; later-phase interfaces
internal/runner/              Deny runner (default) and the opt-in --version Probe
internal/store/               SQLite persistence and migrations
internal/audit/               hash-chained audit log and verifier
internal/contracts/           the data types (Entity, Edge, Evidence, Coverage, Change, Event)
internal/schema/              JSON Schema generation for the contracts
internal/watch/               warnings from the sandbox's event log (docs/WATCH.md), and before an action of Claude Code (docs/HOOK.md)
cmd/thrianta-textcheck/       separate program: is a text giving orders to the agent (docs/TEXTCHECK.md)
internal/textcheck/           its text cleaning, tokenizer and model
internal/sbom/                what servers, plugins and skills consist of (docs/SUPPLY_CHAIN.md); reads files only
cmd/thrianta-guard/           separate program: starts servers and agents only as they were approved
internal/dialog/, internal/provenance/   its approvals, and signed records of npm and PyPI
internal/repocheck/           tests that keep secrets and personal paths out of the repository
testdata/home/{linux,darwin,windows}/   fake home directories used by every test
```

## What one `thrianta scan` does

```mermaid
flowchart TD
    A[thrianta scan] --> B[Data dir check<br/>owned by you, 0700, outside any project]
    B --> C[Open SQLite + audit log<br/>refuse if the log's hash chain is broken]
    C --> D[audit: scan.started]
    D --> E[Build Input<br/>read-only FS view, env map, registry, process lister, Deny runner]
    E --> S1[1 Config scanner]
    S1 --> S2[2 Extension scanner]
    S2 --> S3[3 Executable scanner]
    S3 --> S4[4 Credential scanner]
    S4 --> S5[5 Process scanner]
    S5 --> L[link: server --uses--> executable]
    L --> F[finalize: drop edges to missing entities]
    F --> R[Reconcile with manual entries,<br/>user annotations, previous scan]
    R --> DF[Diff against previous scan]
    DF --> ST[Store snapshot + changes in one transaction]
    ST --> AU[audit: one record per change,<br/>scan.finished; update chain head in SQLite]
```

Details:

1. **Data dir.** Default `~/.local/share/thrianta` (Linux), `~/Library/Application Support/Thrianta` (macOS), `%LOCALAPPDATA%\Thrianta` (Windows), or `$THRIANTA_HOME` / `--data-dir`. It must be outside the current git project (the control plane never lives inside a workspace). On Unix it must be owned by you; group/world permissions are removed (dir 0700, files 0600), and a database or audit file that is a symlink is refused.
2. **Scanners run in a fixed order**, each receiving the merged result of the ones before it (`Scan(ctx, input, prior)`). Order matters: the process scanner needs the configured servers and the executables to match running processes against.
3. **A scanner that fails or panics** does not stop the scan. It is recovered and recorded as an `unavailable` coverage entry with the reason.
4. **Reconcile** merges hand-registered entries into detected ones (same identity key, so "Claude Code" registered by hand merges with the detected Claude Code), re-applies your tags/notes/disabled flags, keeps `first_seen` from earlier scans, and carries a probed version forward while the binary's hash is unchanged.
5. **Diff** compares with the previous scan: entities and edges added/removed, version, hash, status, MCP server config, pinning, credential presence, hook events. Process start/stop (`running`) is recorded but hidden by `thrianta changes` unless `--all`. The first scan is a baseline with no changes.

## The five scanners

All scanners read through `fsview.FS`, a read-only interface (`Stat`, `Lstat`, `ReadDir`, `Open`, `EvalSymlinks` and nothing else). Every file is opened non-blocking and must be a regular file (FIFOs, devices and sockets are refused, so a planted named pipe cannot hang a scan), and every read is size-capped.

### 1. Config scanner (`internal/discovery/config.go`, `parse.go`)

- **Source of truth:** `registry/*.yaml`. Each agent entry lists its config files per OS and scope (user, project, managed, system), the format, and whether the location was **verified** against vendor documentation (`verified: true/false` plus a `source` note). Paths are templates (`~`, `${XDG_CONFIG_HOME:-~/.config}`, `%APPDATA%`, `{project}`) expanded for the target OS.
- **Pass 1** reads user, managed and system configs. It also learns project directories from agent state (Claude Code's `~/.claude.json` lists them) and from `--project DIR`.
- **Pass 2** reads project-scoped configs (`.mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json`, ...) in every known project.
- **Parsing:** JSON, JSONC (comments and trailing commas), TOML, YAML, decoded into a generic tree; a per-format extractor walks the tree to find MCP server definitions (`mcpServers`, `servers`, `mcp_servers`, `mcp.servers`, ...), hooks, and credential-bearing keys.
- **Produces:** the agent (status `present`), one `config_source` per file (with SHA-256), one `mcp_server` per server (transport, command, redacted args, redacted URL, env and header *names*, launcher analysis), `credential_ref` entities for secrets in config (name, file, key path, `value_present`), and `configures`/`uses` edges.
- **Launcher analysis:** `npx`, `bunx`, `pnpx`, `pnpm dlx`, `yarn dlx`, `uvx`, `uv tool run`, `pipx run`, `docker|podman|nerdctl run` (including Windows `cmd /c npx ...`) are parsed for the package and its pin: `exact` (fixed version), `digest` (image digest), `tag` (mutable), `none` (latest). Anything not exact or digest is flagged **unpinned**: it runs whatever is newest at launch time.
- **Coverage:** an unreadable or malformed file, or a location the registry marks unverified, makes that agent's coverage `partial` with the reason.

### 2. Extension scanner (`ext.go`)

Reads `package.json` of every extension in VS Code, VS Code Insiders, VSCodium and Cursor (user dirs and the built-in dir), honouring the `.obsolete` list. An extension is reported when it is a known AI extension (`registry/extensions.yaml`) or its manifest declares AI contribution points. It gets one of two roles (`attributes.category`):

- `ai_agent`: a known AI extension, or one that adds a chat participant, chat agent, chat session or model provider. It is listed with the agents.
- `ai_tools`: it only gives tools to agents (`languageModelTools`, MCP server providers), e.g. VS Code's built-in Mermaid extension. Listed only with `--all`.

MCP server providers become `mcp_server` entities with an `exposes` edge. Whether an extension is **running** is decided later by the process scanner (step 3 below), because extensions run inside the editor's processes.

### 3. Executable scanner (`exec.go`)

Looks for the binaries named in the registry and `registry/tools.yaml` on `PATH` and known bin dirs, honouring `PATHEXT` on Windows. For each: path, symlink target, SHA-256, install origin inferred from the path (`vendor_installer`, `npm`, `pip`, `cargo`, `brew`, `system_package`), and version from the install path or package manifest. On macOS it also looks for the registry's applications in `/Applications` and `~/Applications` and reads their bundle identifier and version from `Info.plist`. With `--probe-versions` only, allowlisted programs are run as `<absolute path> --version` (see [Security model](#security-model)).

Besides agent CLIs, it records the programs that decide what an agent with shell access can reach: code hosting (`git`, `gh`, `glab`), containers (`docker`, `podman`, `kubectl`, `helm`), cloud CLIs, database clients, and the runtimes MCP servers launch through (`node`, `npx`, `python`, `uv`, `uvx`, `pipx`, ...), which is how an unpinned `npx` server is linked to the `npx` it runs. Shells and OS package managers are deliberately not recorded: every machine has them. These programs are hidden from the default `inventory list`.

### 4. Credential scanner (`creds.go`)

Checks the scanning user's environment for credential-named variables (`*_API_KEY`, `*_TOKEN`, `*_SECRET`, ...) and records **name and presence only**. Values are compared against empty and immediately discarded. (Credential *files* listed in the registry, for example `~/.claude/.credentials.json` or `~/.config/gh/hosts.yml`, are read by the config scanner and recorded the same way: path, key paths, presence.)

### 5. Process scanner (`proc.go`, `proc_heuristic.go`)

Takes one snapshot of the process table: PID, parent PID, name, executable path, command line (redacted immediately), user; plus TCP listeners and localhost connections (Linux: `/proc`; Windows: iphlpapi; macOS: libproc). It never reads process environments or memory. Then:

1. **Known agents:** a process whose name, executable or script (`node .../codex.js`, `python -m aider`) matches a registry entry, a manual entry or a `tools.yaml` agent name marks that agent `running`, with its PIDs. A running binary that differs from the one on `PATH` (e.g. an old version still running after an auto-update) becomes its own executable entity.
   On macOS a desktop application is recognized by its bundle identifier (`mac_bundle_ids` in the registry), or else by its folder name (`mac_apps`), compared exactly. `Claude.app` is Claude Desktop even though its program is called `Claude`; any other application that differs from an agent's program name only in case (`Codex.app` runs `Codex`) is not counted as that agent and is named in coverage.
2. **Editor extensions:** below a running editor process, a process that runs code from an extension's directory, or that has a helper name listed for the extension in `registry/extensions.yaml` (GitHub Copilot: `copilot-runtime`, `copilot-language-server`), marks that extension `running`. The same helper name outside the editor does not count.
3. **Unknown agents:** see the next section.
4. **MCP servers:** descendants of each agent process (up to depth 5) are matched against that agent's configured stdio servers (by package name, command and first argument). A match marks the server `running` and adds an `observed` launches edge. An MCP-looking descendant with no config entry becomes an observed-only `mcp_server`.
5. **HTTP MCP servers:** configured servers with a localhost URL are marked running when something listens on that port; agents with an established connection to it get a `connects_to` edge. Unknown MCP-looking listeners are reported too.
6. **Edge states:** every edge is `configured` (a config file says so), `observed` (the process table shows it) or `both`.

## How an agent is recognized

Thrianta uses four independent signals. The first is exact; the others are behavioural and their evidence is labelled `inferred` ("deduced" in the CLI).

| Signal | How | Example |
|---|---|---|
| **Known name, confirmed** | Registry entry (configs, binaries, process names), manual entry, or agent name in `tools.yaml`, then checked against `registry/identities.yaml` (see below). | `claude`, `codex`, `aider` |
| **MCP client** | Walk up from an MCP-server process past launchers (`sh -c`, `npx`, `uvx`, `docker`), dev tools (`nodemon`, `make`, `pytest`) and the server's own helpers. The first other process is its client, so it is an agent. If the walk reaches an **interactive shell** (a terminal you type into, including an IDE's terminal), a terminal, multiplexer or service manager, a person started the server: it is reported as a standalone server and nobody becomes an agent. | `python3 triage.py` that started `mcp-server-github` |
| **Agent framework** | What the process *runs* names an agent framework: the program, the script or `-m` module an interpreter runs, the package `npx`/`uvx`/`pipx run` start, or a script inside the framework's installed package. Frameworks: Claude Agent SDK, LangGraph, LangChain, CrewAI, AutoGen, OpenAI Agents SDK, smolagents, Pydantic AI, LlamaIndex, Mastra, Semantic Kernel, Strands Agents, Google ADK, Letta, Agno, mcp-agent, fast-agent. | `python -m crewai run`, `node .../node_modules/@mastra/core/...` |
| **Local model client** | An established connection to the listening port of a known local model runtime (Ollama), from a process that is not a browser (or inside one), a network tool (`curl`, `ssh`), a proxy or a dev tool. | a script talking to `localhost:11434` |

**What counts as an MCP server process.** The same "what it runs" rule: the program name, or the script, module, package or container image an interpreter, package runner or `docker run` starts, contains the word `mcp` (`mcp-server-time`, `weather_mcp`, `fastmcp`, `github-mcp-server`), or is an `@modelcontextprotocol/server-*` package. Other arguments never count, so `vim mcp-notes.txt`, `tail -f mcp.log`, `grep mcp`, `npm install mcp-x` or `mcpelauncher` are not servers. The MCP Inspector is a client tool, not a server. A launcher (`npx`) whose server runs as its own child is not reported separately.

### Confirming a program really is the agent (`identify.go`, `registry/identities.yaml`)

A name match alone causes false positives: `goose` is also a database migration tool, `copilot` is also AWS's CLI, and a person's own `claude.py` is not Claude Code. Before a program or process with an agent's name is listed, Thrianta reads (never runs) where it comes from:

| Check | Reads | Example |
|---|---|---|
| npm package | the `node_modules/<package>` path the program resolves to, or the path inside a Windows `.cmd` shim | `@openai/codex` |
| Python package | the pipx/uv tool venv name, or the module a Python launch script imports | `aider-chat`, `from llm.cli import cli` |
| Go module | the build info every Go 1.18+ binary embeds (streamed, a few KB parsed) | `github.com/pressly/goose/v3` |
| Install directory | a directory only this agent uses | `~/.local/share/claude/` |
| Config directory | a documented config folder only this agent creates | `~/.config/goose` |
| Launcher | a launcher that installs the agent on first use is not the agent | VS Code's `copilot-shim` |

The outcome:

- **Confirmed** (evidence `observed`): listed.
- **A different package or Go module**: not listed. The program is named in `thrianta coverage` under "Programs named like agents".
- **Nothing to check:** a distinctive name (`claude`, `aichat`) is listed as "identified by its name". A name other software uses (`goose`, `copilot`, `llm`, `mods`, `interpreter`, `amp`, `droid`, `jules`, `kimi`) is not listed and is reported in coverage instead, so nothing is hidden.
- **A script run by an interpreter** must come from the agent's package, so `python3 claude.py` in your project is never Claude Code.

Package names in `identities.yaml` were checked against the npm and PyPI registries (bin maps and wheel entry points) and the Go module proxy.

**Config folders alone.** An agent whose only trace is its config folder (no program, no process, nothing read from the folder) is not listed. A folder outlives an uninstall, and some folders are shared: VS Code's built-in Copilot writes `~/.copilot`, the Copilot CLI's folder. Such agents are named in coverage under "Agent config folders without the agent".

An agent found by behaviour is named after its script or program (`triage (python3.12)`), gets category `unrecognized` or `framework:<name>`, and is keyed by executable plus script path, so it keeps the same ID across restarts. To give it a proper name and have its configs parsed, register it: `thrianta inventory add --name "Triage bot" --exec /home/you/bots/triage.py --config ...`.

## Identity, merging and evidence

- **Stable IDs:** `id = first 32 hex of sha256(kind + NUL + identity_key)`. Identity keys are natural keys: the registry id for an agent, `exe:<path>` for an executable, `mcp|<agent>|<scope>|<file>|<key path>` for a configured server, the file path for a config. Rescans therefore update entities instead of duplicating them.
- **Merging:** scanners can describe the same entity (the config scanner sees Claude Code's settings, the executable scanner its binary, the process scanner that it runs). The builder merges by ID: the strongest status wins (`running` > `disabled` > `present` > `missing`, so a server disabled in its config stays disabled even though its file is present), lists are unioned, and evidence from every scanner is kept.
- **Evidence:** every entity and edge carries `evidence[]`: which scanner, what fact, its basis, and where (file + key path, or PID). The basis is one of three words; the CLI prints the plain form:

  | JSON | CLI | Meaning |
  |---|---|---|
  | `observed` | seen | Thrianta saw it directly: the file exists, the process runs. |
  | `declared` | stated | A config file, manifest or you say so; Thrianta did not see it happen. |
  | `inferred` | deduced | Concluded by a rule (a path pattern, a process that starts MCP servers). Usually right, can be wrong. |

  `thrianta inventory show <name>` prints all of it.
- **Coverage:** every gap is a `coverage` entry (`complete`, `partial`, `unavailable`) with a reason, e.g. unreadable directories, unverified registry paths, processes whose executable could not be read, and things never inspected (process environments, OS keychains, remote MCP traffic).

## Secret handling

The rule: no secret value may exist in any struct, log, event, database row or test output.

1. **By construction:** `contracts.Attributes` is a closed, typed struct (a test fails if anyone adds a free-form map). Env vars and HTTP headers are stored as **names** only; credentials as name + location + `value_present`.
2. **At parse time:** every command, argument and URL taken from a config file or a process command line goes through `internal/redact` before it is stored anywhere:
   - flags with secret names (`--api-key`, `--token`, `--password`, ...) in `--flag value` and `--flag=value` form;
   - env assignments (`-e NAME=value`, `NAME=value`);
   - HTTP headers (`-H "Authorization: ..."`);
   - URLs: userinfo removed, query **values** and fragments removed, token-like path segments replaced;
   - program-specific password flags (`mysql -p...`, `sshpass -p`, `redis-cli -a`, `mongosh -p`, `docker login -p`) and `user:password` (`curl -u`);
   - secrets inside a longer argument: JSON, connection strings (`Password=...;`), `user:password@host`, code, `Bearer ...`, `echo ... | login`;
   - shell strings (`sh -c "..."`, `cmd /c "..."`) split into words and redacted twice, shell-aware and whitespace-split;
   - any value that looks like a token (known prefixes such as `sk-`, `ghp_`, `AKIA`, `xox`, 32 or more hex digits, a UUID, or high entropy).
   What no rule can recognize: a short secret with nothing around it that says so, such as `server hunter2` or `https://host/s/hunter2`. Names (servers, files, models) are not redacted.
3. **Process environments are never read.**
4. **Errors never quote file content:** parser errors are reduced to line/column and type.
5. **Tests prove it:** fixture homes for all three OSes contain planted fake secrets (`tcanary_...`) in configs, env vars and process command lines; tests assert none appears in any scanner output, CLI output, database file or audit log, and that every file holding a planted secret was actually read. Fuzz tests throw millions of generated inputs at the redactor and the config parsers; every leak they found is kept as a permanent regression input in `internal/discovery/testdata/fuzz/`.

## Storage, change detection and the audit log

- **SQLite tables:** `scans`, `scan_entities`/`scan_edges` (each scan's snapshot), `entities`/`edges` (current inventory), `coverage`, `changes`, `manual_entries`, `annotations`, `meta` (audit head), `schema_migrations`. A scan's snapshot, changes and current inventory are written in one transaction.
- **Audit log** (`audit.jsonl`): one JSON record per line: `v, seq, time, actor, type, payload, prev_hash, hash`. `hash = sha256(canonical JSON of the record with hash="")`, `prev_hash` is the previous record's hash (64 zeros for the first). Each append is fsync'ed; the file is 0600. The latest `seq` and `hash` are also stored in SQLite. `thrianta audit verify` recomputes the whole chain and compares it with the stored head, which detects edits, reordering, deletion and truncation. Thrianta refuses to append to a log that does not verify.
- **Schemas:** `thrianta schema` lists every data contract; `thrianta schema entity` shows its fields; `--json` prints the JSON Schema. The same is in [SCHEMA.md](SCHEMA.md) and [docs/schema/](schema/).

## Security model

What Thrianta assumes: it runs as you, on your machine. Config files, extension manifests and process command lines on that machine may have been written by other software, including malicious software. Thrianta treats all of them as untrusted input.

| Threat | Defense |
|---|---|
| Discovery executes something it found | Scanners have no exec path: the default `Runner` denies everything and counts attempts; a test fails if a scan makes one. gopsutil functions that shell out (on macOS, `net.Connections` runs `lsof`) are not used; macOS sockets are read through libproc instead. |
| `--probe-versions` runs a planted binary | Opt-in only. Allowlisted names, absolute path, argument exactly `--version`, no `.cmd`/`.bat`; the binary and its directory must be owned by root or you and not writable by others (a group with only you in it is fine); empty environment, private empty working dir, 3 s timeout, whole process group killed on timeout, 4 KB output cap, output redacted. |
| A secret ends up in the inventory | See [Secret handling](#secret-handling). |
| A planted FIFO, device or huge file hangs or exhausts the scan | Non-blocking open, regular files only, per-file size limits, JSON nesting limits from the decoders. |
| A config or process name rewrites your terminal (ANSI escapes, bidi overrides) | All CLI output passes through a writer that turns control characters and bidi overrides into visible `\uXXXX` text (identical meaning inside JSON). |
| Tampering with the history | Hash-chained audit log plus the head stored in SQLite; `audit verify`; append refused on a broken chain. |
| Another user reads or swaps the data | Data dir must be yours; 0700/0600; symlinked data files refused; data dir path cannot inject SQLite options. |
| The data store sits where an agent can reach it | Data dir is refused inside the current project/workspace. |
| A malicious YAML/JSON/TOML file | Strict decoders, size caps, errors never echo content; YAML decoding rejects excessive aliasing. |
| Dependency or CI compromise | Five direct dependencies, hashes pinned in `go.sum`, `govulncheck` in CI, GitHub Actions pinned to commit SHAs, read-only workflow token. |
| Secrets committed to this repository | `internal/repocheck` fails the build on real-looking tokens, key files, databases, audit logs or a developer home path anywhere in the tree. |

## Known limits

Honest coverage means stating these; each also appears in `thrianta coverage`.

- **Behavioural detection sees the process table only.** A custom program that calls a remote model API directly, without MCP, a known framework on its command line, or a local model runtime, is not identified as an agent. Register it by hand.
- **Behaviour rules assume honest software.** They find agents that behave normally. A program built to hide can still avoid being *deduced*: it can name itself `curl` or `make`, start its MCP servers through an interactive shell, or call a remote model API directly. Its MCP server processes are still reported (as standalone servers), and agents identified by name, package or config are not affected. Stopping a hostile agent is the job of the enforcement points planned for later phases (MCP gateway, egress proxy, sandbox), not of discovery.
- **Native agents with a shared name:** a natively installed `goose`, `droid` or similar, with no config folder yet, cannot be told apart from other programs of that name without running it. It is reported in coverage, not listed. Register it by hand if it is yours.
- **Extensions without their own process:** an editor extension is marked running only when it has a process of its own (Copilot does). One that runs entirely inside the editor's shared extension host (Cline, for example) shows as `present` even while in use.
- **Remote traffic is not attributed** (which process talks to which remote MCP server or model API). That needs the egress proxy (Phase 3).
- **macOS sockets:** macOS shows a process's connections only to its own user and to root, so servers run by other users are not seen; the number of such processes is reported.
- **macOS applications:** they are recognized by bundle identifier or folder name; see [MACOS.md](MACOS.md#known-limits).
- **Other users' processes:** without privileges, their executable paths and command lines are unreadable; this is counted and reported.
- **Not parsed yet:** OS keychains, Claude Code plugins, Claude Desktop extensions, Gemini CLI extensions, Antigravity plugins, and the tools each MCP server exposes (which would require starting the server).
- **Registry accuracy:** locations marked `verified: false` (Cursor, some VS Code and OpenCode paths) are checked but may be incomplete.
- **Windows:** ownership checks for probed binaries are not implemented (probing stays opt-in and allowlisted).
