# Thrianta

Local-first security control plane for AI agents.

**Phase 1 (this code): discovery and inventory.** Thrianta finds the AI agents on a machine: coding agents, agent frameworks, custom scripts that drive MCP servers, editor AI extensions, local model runtimes. It also finds the MCP servers they use, the programs those launch, and the credentials they reference (references only, never values). It records how everything is connected, what changed since the last scan, and what it could *not* see.

- **Read-only.** Discovery reads files and the process table. It never executes discovered software unless you pass `--probe-versions`.
- **No secret values, ever.** Credentials appear as name, location and `value_present`. Arguments, URLs and command lines are redacted before they are stored.
- **Honest.** Every fact says how it is known (seen directly, stated in a config, or deduced by a rule), and every blind spot is listed by `thrianta coverage` with a reason.

How discovery works, step by step: **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**. The data formats: **[docs/SCHEMA.md](docs/SCHEMA.md)**.

To see it at work on a made-up computer: `go run ./cmd/thrianta-demo`, see [docs/DEMO.md](docs/DEMO.md).

To install it with the questions for Claude Code and the desktop app: [docs/INSTALL.md](docs/INSTALL.md).

## Quick start

```sh
go build -o thrianta ./cmd/thrianta    # Go 1.26+, no C compiler needed

./thrianta scan                         # first scan = baseline
./thrianta inventory list               # agents, MCP servers, credentials
./thrianta inventory list --all         # also the supporting programs and config files
./thrianta inventory show "Claude Code" # every fact, with its evidence
./thrianta coverage                     # what could not be inspected, and why
```

Example on a developer machine (home directory shortened to `/home/you`):

```
$ thrianta scan
Scan scan-000001 finished in 3.946s

AGENTS (4): AI programs that act on their own: run commands, edit files, call tools
  Claude Code          running  v2.1.353  ~/.local/bin/claude
  Codex CLI            running  v0.179.0  ~/.local/bin/codex
  GitHub Copilot Chat  running  v0.79.0   extension in Visual Studio Code
  mybot (python3.15)   running            deduced: starts MCP servers

EDITORS WITH AI (1): editors that host the AI extensions above and their MCP servers
  Visual Studio Code  running    /usr/bin/code

MCP SERVERS (2): plug-ins that give agents tools: files, GitHub, databases, web, ...
  mcp-server-demo  running       used by mybot (python3.15)
  github           configured    used by GitHub Copilot Chat

INTEGRATIONS (1): services agents use: local model runtimes, the GitHub CLI login
  GitHub CLI  installed    /usr/bin/gh

CREDENTIALS (4): logins and API keys agents can use; names and locations only, values are never read. See 'thrianta inventory list'.

Also recorded: 1 AI tool extension, 10 programs, 4 config files ('thrianta inventory list --all')
Blind spots: 10 areas not inspected, 14 only partly (see 'thrianta coverage')
Changes: first scan, recorded as the baseline
```

```
$ thrianta inventory list
Inventory from scan-000001

AGENTS (4): AI programs that act on their own: run commands, edit files, call tools
  ID            NAME                 STATUS   VERSION  HOW FOUND                                 WHERE
  f65cab5d742e  Claude Code          running  2.1.353  running process                           ~/.local/bin/claude
  597b3c3de574  Codex CLI            running  0.179.0  running process                           ~/.local/bin/codex
  13b1900e3a21  GitHub Copilot Chat  running  0.79.0   editor extension, its process is running  in Visual Studio Code
  c838eb97cbcf  mybot (python3.15)   running  -        deduced: starts MCP servers               /usr/bin/python3.15

EDITORS WITH AI (1): editors that host the AI extensions above and their MCP servers
  ID            NAME                STATUS   WHERE
  6581e085cd54  Visual Studio Code  running  /usr/bin/code

MCP SERVERS (2): plug-ins that give agents tools: files, GitHub, databases, web, ...
  ID            NAME             STATUS      USED BY              RUNS                                 NOTE
  6b2af9e6f8e7  mcp-server-demo  running     mybot (python3.15)   mcp-server-demo 90
  b357def69bae  github           configured  GitHub Copilot Chat  provided by an extension at runtime

INTEGRATIONS (1): services agents use: local model runtimes, the GitHub CLI login
  ID            NAME        STATUS     WHERE
  327c6b84078f  GitHub CLI  installed  /usr/bin/gh

CREDENTIALS (4): logins and API keys agents can use; names and locations only, values are never read
  ID            NAME                         USED BY                            WHERE
  102bfb0324d0  .credentials.json            Claude Code                        ~/.claude/.credentials.json (claudeAiOauth.accessToken, claudeAiOauth.refreshToken)
  83fe802fa48d  auth.json                    Codex CLI                          ~/.codex/auth.json (tokens.access_token, tokens.id_token, tokens.refresh_token)
  df148789bc94  CLAUDE_CODE_MESSAGING_TOKEN  any agent started from this shell  environment variable
  89092d3ed654  hosts.yml                    GitHub CLI                         ~/.config/gh/hosts.yml

Also recorded, not shown: 1 AI tool extension, 10 programs, 4 config files. Show them with --all.
STATUS: running = in the process list now; installed / configured = on this machine but not running; disabled = turned off in its config or by you; not found = registered by you but not on this machine.
Details and evidence for one entry: thrianta inventory show <ID or name>
```

`mybot` is a custom Python script with no registry entry: Thrianta identified it as an agent because it started an MCP server. GitHub Copilot Chat is marked running because its helper process (`copilot-runtime`) runs inside VS Code. See [How an agent is recognized](docs/ARCHITECTURE.md#how-an-agent-is-recognized).

## Reading the output

Results are grouped, and each group says what it holds:

| Group | What it is |
|---|---|
| **Agents** | AI programs that act on their own: Claude Code, Codex, Copilot Chat inside VS Code, or a custom script that starts MCP servers. |
| **Editors with AI** | Editors such as VS Code that host AI extensions. The extensions are the agents; the editor is where they run. |
| **MCP servers** | Plug-ins that give agents tools (files, GitHub, databases, ...), with the agent that uses each. |
| **Integrations** | Services agents use: a local model runtime (Ollama), the GitHub CLI login. |
| **Credentials** | Logins and API keys agents can reach. Names and locations only; values are never read. |


| Word | Meaning |
|---|---|
| **running** | Seen in the process list right now. |
| **installed** / **configured** | On this machine (a program, or an MCP server in a config file), but not running at scan time. (`present` in JSON.) |
| **disabled** | Turned off in its config, or by you (`inventory disable`). |
| **not found** | You registered it by hand, but the scan did not find it. (`missing` in JSON.) |
| **seen** | Evidence observed directly: a file that exists, a process that runs. (`observed` in JSON.) |
| **stated** | Written in a config file or manifest, or entered by you. Thrianta did not see it happen. (`declared` in JSON.) |
| **deduced** | Concluded by a rule, e.g. "this process started an MCP server, so it is an agent". Usually right, can be wrong. (`inferred` in JSON.) |
| **UNPINNED** | The MCP server is started with `npx`/`uvx`/`docker run` without a fixed version, so whatever is newest gets downloaded and run on every start. |

**Why are programs like git and docker recorded at all?** Not because they are agents. An agent with shell access can use every program on the machine, so the inventory records the ones that decide how much damage it can do: code hosting (`git`, `gh`), containers (`docker`, `kubectl`), cloud CLIs (`aws`, `gcloud`, `az`), database clients, and the runtimes MCP servers start through (`node`, `npx`, `python`, `uvx`). Shells and OS package managers are not recorded, because every machine has them. These programs are hidden from the default list; `inventory list --all` shows them.

## Commands

| Command | What it does |
|---|---|
| `scan [--probe-versions] [--project DIR]...` | Discover and record a new scan. `--project` adds project dirs whose `.mcp.json` / `.vscode/mcp.json` should be read. |
| `inventory list [--all] [--kind K]` | Agents, MCP servers, integrations and credentials. `--all` adds programs, config files and tool-only extensions. Kinds: `agent`, `mcp_server`, `executable`, `extension`, `integration`, `credential_ref`, `config_source`. `--json` always returns every entry. |
| `inventory show <id\|name>` | One entity with all attributes and evidence. Accepts an ID, ID prefix, name or unique part of a name. |
| `inventory add --name N [--exec PATH] [--config PATH]... [--tag T]` or `--file agent.yaml` | Register an agent by hand. Its declared configs are parsed on every scan. |
| `inventory edit \| tag \| disable \| remove <id\|name>` | Manage entries. Tags and disable also work on detected entities. |
| `inventory export` | The full inventory as schema-versioned JSON. |
| `sbom [DIR...] [--addons]` | What MCP servers, plugins and skills consist of, with known malware, look-alike names and suspicious code. `--approve` and `--check` notice changes. See [docs/SUPPLY_CHAIN.md](docs/SUPPLY_CHAIN.md). |
| `graph [--format text\|json\|dot]` | Relationships. `dot` renders with Graphviz: configured edges dashed, observed solid, both bold. |
| `changes [--since <scan-id>] [--all]` | Differences between scans. `--all` includes process start/stop. |
| `coverage [--all] [--scan <scan-id>]` | What the scan could not see, most serious first. `--all` also lists the checks that were complete. |
| `watch [FILE]` | Warn about risky actions in the event log of the [sandbox](sandbox/README.md). Only advises, blocks nothing. See [docs/WATCH.md](docs/WATCH.md). |
| `hook` | For Claude Code, Copilot CLI, Codex CLI, Gemini CLI and Antigravity CLI: pause and ask you before a risky action, and warn if a web page gives orders to the agent. `hook --settings` prints how to set it up. See [docs/HOOK.md](docs/HOOK.md). |
| `check` | Are the agents still as you approved them, and does the hook still ask? `--accept` approves them. |
| `pause`, `resume` | Something looks suspicious: stop all agents that use the hook at once, or let them go on. |
| `tools [allow\|ask\|block\|reset NAME...]` | What each tool of a connected server may do without a question. See [docs/HOOK.md](docs/HOOK.md#connected-servers-mcp). |
| `memory` | What Claude Code remembers between sessions, who changed it, and earlier versions to put back. Notes that you do not confirm with `memory confirm` expire. See [docs/HOOK.md](docs/HOOK.md#what-the-agent-remembers). |
| `actions [--all]` | What the hook asked about, and what happened then. Also checks that its log was not changed. |
| `dashboard [--no-open]` | All of this live in your browser: a landing picture of your agents, then what to check and why, what agents did over time, what each of them can reach, which tools it may use, what it noted for itself, what changed, and what could not be checked. Only this computer can open it, with a key that works once. In it you can stop all agents, mark a problem as checked, and make the right of a tool stricter. It uploads nothing. Ctrl-C stops it, and it stops by itself 15 minutes after the page is closed. |
| `thrianta-textcheck [FILE]` | A separate program: warn if a text gives orders to an agent, with a small model on this computer. See [docs/TEXTCHECK.md](docs/TEXTCHECK.md). |
| `thrianta-guard` | A separate program for Linux and macOS: start MCP servers only as you approved them, in a sandbox, and agents only with approved plugins. It can stop them, and go back to earlier versions. See [docs/SUPPLY_CHAIN.md](docs/SUPPLY_CHAIN.md#start-only-what-you-approved-in-a-sandbox). |
| `schema [<name>]` | The data contracts: list, field table, or JSON Schema with `--json`. |
| `audit verify` | Recompute the audit log's hash chain and compare it with the database. |

Every command accepts `--json` (machine-readable output) and `--data-dir DIR`.

**On a Mac:** [docs/MACOS.md](docs/MACOS.md) covers setup, what is searched, permissions and troubleshooting.

**Data location:** `~/.local/share/thrianta` (Linux), `~/Library/Application Support/Thrianta` (macOS), `%LOCALAPPDATA%\Thrianta` (Windows), or `$THRIANTA_HOME`. It must be outside any project directory. It contains `thrianta.db` (SQLite), `audit.jsonl` (hash-chained log) and, with the hook, `actions.jsonl` (the log of the agent's actions) and `sessions/`. All are readable by you only.

## Tech stack

| | |
|---|---|
| Language | Go 1.26+, pure Go (`CGO_ENABLED=0`), one static binary for Linux, macOS and Windows (amd64, arm64) |
| Storage | SQLite (`modernc.org/sqlite`, pure Go, WAL), numbered migrations |
| Audit | Append-only JSONL with a SHA-256 hash chain; chain head mirrored in SQLite |
| Process table | `gopsutil/v4`, limited to calls that execute nothing |
| Config formats | JSON, JSONC, YAML (`go.yaml.in/yaml/v3`), TOML (`pelletier/go-toml/v2`) |
| Schemas | JSON Schema 2020-12 generated from the Go types |
| CI | GitHub Actions on Linux, macOS, Windows: build, vet, tests, race detector, gofmt, staticcheck, govulncheck, fuzzing, cross-compilation |

Five direct dependencies, each justified in [docs/decisions.md](docs/decisions.md).

## What it recognizes

- **Agents with a registry entry**, whose config files, MCP servers, hooks and credentials are parsed: Claude Code, Claude Desktop, Codex CLI, GitHub Copilot CLI, Cursor, Gemini CLI, Antigravity CLI, OpenCode, VS Code, plus Ollama and the GitHub CLI as integrations.
- **AI extensions inside editors** (VS Code, Cursor, VSCodium): GitHub Copilot, Claude Code, Codex, Gemini Code Assist, Cline, Roo Code, Continue and others, or any extension that adds a chat participant or model provider. An extension is marked running when its helper process runs inside the editor. Locations come from `registry/*.yaml` and are marked `verified` only when checked against vendor documentation.
- **Agents known by program name:** aider, goose, amp, crush, qwen, cline, auggie, droid, jules, kiro-cli, kimi, openhands, plandex, codebuff, Open Interpreter, llm, aichat, sgpt, mods.
- **Any other running agent, by behaviour:** a process that starts MCP servers, runs an agent framework (Claude Agent SDK, LangGraph, LangChain, CrewAI, AutoGen, OpenAI Agents SDK, smolagents, Pydantic AI, LlamaIndex, Mastra, Semantic Kernel, Strands, Google ADK, Letta, Agno, mcp-agent, fast-agent), or talks to a local model runtime.
- **MCP servers:** configured (stdio and HTTP), running (matched to processes and ports), and unconfigured ones seen running; unpinned `npx`/`uvx`/`pipx run`/`docker run` launchers are flagged.
- **Anything else:** register it with `thrianta inventory add`.

The limits are listed in [ARCHITECTURE.md § Known limits](docs/ARCHITECTURE.md#known-limits) and reported by `thrianta coverage`.

## Development

```sh
go build ./...
go vet ./...
go test ./...                              # includes secret-leak, no-exec and repository hygiene tests
go test -race ./...
gofmt -l .                                 # must print nothing
go test ./internal/discovery -update       # regenerate golden output, then review the diff
go test ./internal/schema -update          # regenerate docs/schema and docs/SCHEMA.md
go test ./internal/discovery -run '^$' -fuzz FuzzRedactArgs -fuzztime 60s
```

Tests run against fake home directories for Linux, macOS and Windows (`testdata/home/<os>/`), so all three platforms are tested on any machine. Those fixtures contain planted fake secrets (`tcanary_...`); tests assert they never appear in any output, database or log. Real-looking secrets anywhere in the repository fail the build (`internal/repocheck`).

Design decisions are recorded in [docs/decisions.md](docs/decisions.md); the architecture is described in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
