# Thrianta

Local-first security control plane for AI agents.

**Phase 1 (this code): discovery and inventory.** Thrianta finds the AI agents on a machine: coding agents, agent frameworks, custom scripts that drive MCP servers, editor AI extensions, local model runtimes. It also finds the MCP servers they use, the programs those launch, and the credentials they reference (references only, never values). It records how everything is connected, what changed since the last scan, and what it could *not* see.

- **Read-only.** Discovery reads files and the process table. It never executes discovered software unless you pass `--probe-versions`.
- **No secret values, ever.** Credentials appear as name, location and `value_present`. Arguments, URLs and command lines are redacted before they are stored.
- **Honest.** Every fact says how it is known (seen directly, stated in a config, or deduced by a rule), and every blind spot is listed by `thrianta coverage` with a reason.

How discovery works, step by step: **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**. The data formats: **[docs/SCHEMA.md](docs/SCHEMA.md)**.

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
Scan scan-000002 complete (3.767s)

Agents and integrations:
  Claude Code              running, v2.1.353
  Codex CLI                running, v0.179.0
  GitHub CLI               present
  GitHub Copilot Chat      running, v0.79.0, editor extension
  GitHub Copilot CLI       present
  mybot (python3.15)       running, deduced: starts MCP servers, 1 MCP server
  Visual Studio Code       running

Found: 6 agents (5 running), 2 MCP servers, 1 integration, 4 credential references; plus 15 supporting entries (AI tool extensions, programs, config files), see 'thrianta inventory list --all'
Blind spots: 10 areas not inspected, 12 only partly (see 'thrianta coverage')
Changes since previous scan: 3 (+0 runtime start/stop)
  + added agent "mybot (python3.15)" (c838eb97cbcf)
  + added mcp_server "mcp-server-demo" (6b2af9e6f8e7)
  + new edge mybot (python3.15) --launches--> mcp-server-demo (observed)
```

```
$ thrianta inventory list
Inventory from scan-000002

AGENTS (6)
  ID            NAME                 STATUS   VERSION  HOW FOUND                                 WHERE
  f65cab5d742e  Claude Code          running  2.1.353  running process                           /home/you/.local/bin/claude
  597b3c3de574  Codex CLI            running  0.179.0  running process                           /home/you/.local/bin/codex
  13b1900e3a21  GitHub Copilot Chat  running  0.79.0   editor extension, its process is running  in Visual Studio Code
  c838eb97cbcf  mybot (python3.15)   running  -        deduced: starts MCP servers               /usr/bin/python3.15
  6581e085cd54  Visual Studio Code   running  -        running process                           /usr/bin/code
  81d02d0302b2  GitHub Copilot CLI   present  -        program installed                         /usr/bin/copilot

MCP SERVERS (2)
  ID            NAME             STATUS   USED BY              RUNS                                 NOTE
  6b2af9e6f8e7  mcp-server-demo  running  mybot (python3.15)   mcp-server-demo 90
  b357def69bae  github           present  GitHub Copilot Chat  provided by an extension at runtime

MODEL RUNTIMES AND INTEGRATIONS (1)
  ID            NAME        STATUS   WHERE
  327c6b84078f  GitHub CLI  present  /usr/bin/gh

CREDENTIALS (4)  names and locations only; values are never read
  ID            NAME                         USED BY      WHERE
  102bfb0324d0  .credentials.json            Claude Code  /home/you/.claude/.credentials.json (claudeAiOauth.accessToken, claudeAiOauth.refreshToken)
  83fe802fa48d  auth.json                    Codex CLI    /home/you/.codex/auth.json (tokens.access_token, tokens.id_token, tokens.refresh_token)
  df148789bc94  CLAUDE_CODE_MESSAGING_TOKEN  -            environment variable
  89092d3ed654  hosts.yml                    GitHub CLI   /home/you/.config/gh/hosts.yml

Also recorded, not shown: 1 AI tool extension, 10 programs, 4 config files. Show them with --all.
STATUS: running = seen in the process list; present = installed or configured, not running; disabled = turned off in config or by you; missing = registered by you but not found.
Details and evidence for one entry: thrianta inventory show <ID or name>
```

`mybot` is a custom Python script with no registry entry: Thrianta identified it as an agent because it started an MCP server. GitHub Copilot Chat is marked running because its helper process (`copilot-runtime`) runs inside VS Code. See [How an agent is recognized](docs/ARCHITECTURE.md#how-an-agent-is-recognized).

## Reading the output

| Word | Meaning |
|---|---|
| **running** | Seen in the process list right now. |
| **present** | Installed or configured, but not running at scan time. |
| **disabled** | Turned off in its config, or by you (`inventory disable`). |
| **missing** | You registered it by hand, but the scan did not find it. |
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
| `graph [--format text\|json\|dot]` | Relationships. `dot` renders with Graphviz: configured edges dashed, observed solid, both bold. |
| `changes [--since <scan-id>] [--all]` | Differences between scans. `--all` includes process start/stop. |
| `coverage [--all] [--scan <scan-id>]` | What the scan could not see, most serious first. `--all` also lists the checks that were complete. |
| `schema [<name>]` | The data contracts: list, field table, or JSON Schema with `--json`. |
| `audit verify` | Recompute the audit log's hash chain and compare it with the database. |

Every command accepts `--json` (machine-readable output) and `--data-dir DIR`.

**Data location:** `~/.local/share/thrianta` (Linux), `~/Library/Application Support/Thrianta` (macOS), `%LOCALAPPDATA%\Thrianta` (Windows), or `$THRIANTA_HOME`. It must be outside any project directory. It contains `thrianta.db` (SQLite) and `audit.jsonl` (hash-chained log), both readable by you only.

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

Four direct dependencies, each justified in [docs/decisions.md](docs/decisions.md).

## What it recognizes

- **Agents with a registry entry**, whose config files, MCP servers, hooks and credentials are parsed: Claude Code, Claude Desktop, Codex CLI, GitHub Copilot CLI, Cursor, Gemini CLI, OpenCode, VS Code, plus Ollama and the GitHub CLI as integrations.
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

Project rules for contributors and coding agents are in [CLAUDE.md](CLAUDE.md); design decisions in [docs/decisions.md](docs/decisions.md).
