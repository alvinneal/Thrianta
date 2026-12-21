# Thrianta

Local-first security control plane for AI agents.

**Phase 1 (this code): discovery and inventory.** Thrianta finds the AI agents on a machine: coding agents, agent frameworks, custom scripts that drive MCP servers, editor AI extensions, local model runtimes. It also finds the MCP servers they use, the programs those launch, and the credentials they reference (references only, never values). It records how everything is connected, what changed since the last scan, and what it could *not* see.

- **Read-only.** Discovery reads files and the process table. It never executes discovered software unless you pass `--probe-versions`.
- **No secret values, ever.** Credentials appear as name, location and `value_present`. Arguments, URLs and command lines are redacted before they are stored.
- **Honest.** Every fact carries evidence labelled `observed`, `inferred` or `declared`; every blind spot is a coverage entry with a reason.

How discovery works, step by step: **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**. The data formats: **[docs/SCHEMA.md](docs/SCHEMA.md)**.

## Quick start

```sh
go build -o thrianta ./cmd/thrianta    # Go 1.26+, no C compiler needed

./thrianta scan                         # first scan = baseline
./thrianta inventory list               # everything found
./thrianta inventory list --kind agent
./thrianta inventory show "Claude Code" # every fact, with its evidence
./thrianta coverage                     # what could not be inspected, and why
```

Example on a developer machine:

```
$ thrianta scan
Scan scan-000002 complete (607ms)

Agents and integrations:
  Claude Code              running, v2.1.353
  Codex CLI                present
  GitHub CLI               present
  GitHub Copilot CLI       present
  mybot (python3.15)       running, 1 MCP server
  Visual Studio Code       present

Entities: agent 5, config_source 4, credential_ref 4, executable 13, extension 2, integration 1, mcp_server 2 (6 running)
Coverage: 6 complete, 12 partial, 10 unavailable (see 'thrianta coverage')
Changes since previous scan: 3 (+0 runtime start/stop)
  + added agent "mybot (python3.15)" (c838eb97cbcf)
  + added mcp_server "mcp-server-demo" (6b2af9e6f8e7)
  + new edge mybot (python3.15) --launches--> mcp-server-demo (observed)
```

`mybot` above is a custom Python script with no registry entry. Thrianta identified it as an agent because it started an MCP server. See [How an agent is recognized](docs/ARCHITECTURE.md#how-an-agent-is-recognized).

## Commands

| Command | What it does |
|---|---|
| `scan [--probe-versions] [--project DIR]...` | Discover and record a new scan. `--project` adds project dirs whose `.mcp.json` / `.vscode/mcp.json` should be read. |
| `inventory list [--kind K]` | Current inventory. Kinds: `agent`, `mcp_server`, `executable`, `extension`, `integration`, `credential_ref`, `config_source`. |
| `inventory show <id\|name>` | One entity with all attributes and evidence. Accepts an ID, ID prefix, name or unique part of a name. |
| `inventory add --name N [--exec PATH] [--config PATH]... [--tag T]` or `--file agent.yaml` | Register an agent by hand. Its declared configs are parsed on every scan. |
| `inventory edit \| tag \| disable \| remove <id\|name>` | Manage entries. Tags and disable also work on detected entities. |
| `inventory export` | The full inventory as schema-versioned JSON. |
| `graph [--format text\|json\|dot]` | Relationships. `dot` renders with Graphviz: configured edges dashed, observed solid, both bold. |
| `changes [--since <scan-id>] [--all]` | Differences between scans. `--all` includes process start/stop. |
| `coverage [--scan <scan-id>]` | What each scanner could and could not inspect. |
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

- **Agents with a registry entry**, whose config files, MCP servers, hooks and credentials are parsed: Claude Code, Claude Desktop, Codex CLI, GitHub Copilot CLI, Cursor, Gemini CLI, OpenCode, VS Code (Copilot Chat and other AI extensions), plus Ollama and the GitHub CLI as integrations. Locations come from `registry/*.yaml` and are marked `verified` only when checked against vendor documentation.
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
