# Thrianta on macOS

How Thrianta finds AI agents on a Mac: how to run it, where it looks, how it decides, and what it cannot see. What is the same on every system (evidence, storage, audit log, redaction) is in [ARCHITECTURE.md](ARCHITECTURE.md).

- [Run it](#run-it)
- [Architecture](#architecture)
- [Where it looks](#where-it-looks)
- [How an agent is recognized](#how-an-agent-is-recognized)
- [Running processes and connections](#running-processes-and-connections)
- [Permissions and prompts](#permissions-and-prompts)
- [Known limits](#known-limits)
- [What has been tested](#what-has-been-tested)
- [Checking a real Mac](#checking-a-real-mac)
- [Working on the macOS code](#working-on-the-macos-code)

## Run it

Go 1.26 or newer is needed to build. The result is one program for Apple silicon (`arm64`) or Intel (`amd64`); Xcode is not needed.

```bash
CGO_ENABLED=0 go build -o ~/.local/bin/thrianta ./cmd/thrianta
```

Then, from any folder:

```bash
thrianta scan
thrianta inventory list
thrianta coverage
thrianta inventory export > export.json
```

`export.json` follows [schema/inventory.json](schema/inventory.json). Results are kept in `~/Library/Application Support/Thrianta`, readable by you only.

A program that was downloaded instead of built is blocked by Gatekeeper, because it is not signed or notarized. If you trust where it came from, remove the download mark:

```bash
xattr -d com.apple.quarantine ./thrianta
```

## Architecture

```mermaid
flowchart LR
    subgraph Mac["The Mac (read only)"]
        APPS["Applications<br/>Info.plist"]
        BIN["PATH and known<br/>program folders"]
        CONF["Config files in the home folder<br/>and /Library/Application Support"]
        EXT["Editor extensions<br/>package.json"]
        KERN["Kernel<br/>sysctl, libproc"]
    end
    subgraph Platform["internal/platform"]
        LAY["layout.go, resolver.go<br/>macOS folders"]
        PROC["process_host.go<br/>processes"]
        SOCK["sockets_darwin.go, sockinfo.go<br/>TCP sockets"]
    end
    subgraph Discovery["internal/discovery"]
        CFG["config and credential scanners"]
        EXTS["extension scanner"]
        EXEC["executable scanner<br/>exec.go, macapp.go"]
        PRS["process scanner<br/>proc.go, macapp.go"]
    end
    REG["registry/*.yaml<br/>names, bundle identifiers,<br/>install folders"]
    CONF --> CFG
    EXT --> EXTS
    APPS --> EXEC
    BIN --> EXEC
    KERN --> PROC --> PRS
    KERN --> SOCK --> PRS
    LAY --> CFG & EXTS & EXEC
    REG --> CFG & EXEC & PRS
    CFG & EXTS & EXEC & PRS --> INV["Inventory<br/>SQLite, audit log, JSON export"]
```

Only `sockets_darwin.go` and `host_darwin.go` are compiled for macOS alone. Everything else takes the target system as a value, so the macOS rules are tested on any computer.

## Where it looks

| What | Where |
|---|---|
| Applications | `/Applications`, `~/Applications` (top level only) |
| Programs | Your `PATH`, then `~/.local/bin`, `~/bin`, `~/.cargo/bin`, `~/go/bin`, `~/.npm-global/bin`, `~/.bun/bin`, `~/.deno/bin`, `~/Library/pnpm`, `~/.docker/bin`, `~/.opencode/bin`, `/opt/homebrew/bin`, `/opt/local/bin` (MacPorts), `/usr/local/bin`, `/usr/bin`, `/bin`, `/usr/sbin` |
| Editor extensions | `~/.vscode`, `~/.vscode-insiders`, `~/.vscode-oss` and `~/.cursor` (`extensions`), and the built-in extensions inside the applications, such as Copilot |
| Claude Code | `~/.claude`, `~/.claude.json`, and managed settings in `/Library/Application Support/ClaudeCode` |
| Claude Desktop | `~/Library/Application Support/Claude/claude_desktop_config.json` |
| VS Code | `~/Library/Application Support/Code/User` |
| Gemini CLI, OpenCode (system-wide) | `/Library/Application Support/GeminiCli`, `/Library/Application Support/opencode` |

The known program folders matter on a Mac: an installer changes `PATH` only for terminals opened afterwards. The full list of config files is in [`registry/`](../registry/).

## How an agent is recognized

Nothing that is found is run. A name alone is never enough when other software uses the same one.

**Applications** (`macapp.go`)
1. The bundle identifier in `Contents/Info.plist` decides first. Vendors rename the folder: Cursor 3.35.11 is downloaded as `Grok Build.app`, but its identifier is still Cursor's.
2. Otherwise the folder name must match exactly. `Claude.app` is Claude Desktop, while a `claude` program elsewhere is Claude Code.
3. An application whose program differs from an agent's only in upper or lower case, such as `Codex.app`, is not counted as that agent. Coverage names it.

**Command-line programs** (`exec.go`, `identify.go`) are confirmed by where they come from:

| Installed with | Layout | Version from |
|---|---|---|
| npm | `<prefix>/lib/node_modules/<package>` | `package.json` |
| pipx, uv | `pipx/venvs/<package>`, `uv/tools/<package>` | name of the `.dist-info` folder |
| Homebrew | `Cellar/<formula>/<version>`, `Caskroom/<cask>/<version>` | folder name |
| Claude Code installer | `~/.local/share/claude/versions/<version>` | file name |
| Codex installer | `~/.codex/packages/standalone/releases/<version>` | folder name |
| Cursor installer | `~/.local/share/cursor-agent/versions/<version>` | folder name |
| OpenCode installer | `~/.opencode/bin` | not available |
| Amp installer | `~/.amp/bin` | not available |
| Droid installer | `~/.local/bin/droid`, confirmed by `~/.factory` | not available |

An application's main program (`<name>.app/Contents/MacOS/...`) takes its version from the application's `Info.plist`. This is how the copy of Claude Code that Claude Desktop keeps in `~/Library/Application Support/Claude` gets its version. If the running copy is not the installed one, both versions are shown: `2.1.335 (running: 2.1.354)`.

Credentials are recorded as something an agent uses, by name and place, never by value. They do not prove that an agent is installed.

## Running processes and connections

- **Processes** are read with `sysctl` and `libproc`: program path, command line (secrets removed at once), parent and user. Environments and memory are never read.
- **TCP sockets** are read with `proc_pidinfo` and `proc_pidfdinfo`, the calls `lsof` itself uses. `lsof` is not run. This is how a local MCP server or a client of a local model is found.
- **Applications** are matched on their main program (`Contents/MacOS/...`). Helper processes do not count as further agents.

## Permissions and prompts

- Administrator rights are not needed. Do not use `sudo`: it scans root's home folder instead of yours.
- Without them, macOS hides the connections of other users' processes. Coverage gives the number.
- The Keychain is never opened, so no Keychain prompt appears. Claude Code keeps its login there on a Mac, and coverage says that it was not inspected.
- Scanning a project in Desktop, Documents or Downloads with `--project` can make macOS ask whether your terminal may read that folder. If you refuse, the files are missing from the results.
- `--probe-versions` is off by default. When on, it runs a short list of known programs with `--version`. It skips the placeholder `git` and `python3` that macOS ships before the Xcode command line tools are installed, because running them opens an install dialog.

## Known limits

- Applications outside the two Applications folders, or in a subfolder of them, are not listed as installed. A copy running from elsewhere is still recognized.
- If `Info.plist` is in the binary format, the bundle identifier and version are not read, and only the folder name is used.
- Droid from its own installer is not listed until it has been started once, because nothing identifies it before that. Coverage names the program.
- A login file left behind by a removed agent, such as `~/.codex/auth.json`, still makes that agent appear as "installed / configured, program not found".
- The copy of Claude Code inside Claude Desktop is listed only while it runs.
- Dia is recognized as an application; its agent settings, MCP servers and the copy of Claude Code inside it are not read.
- Docker Desktop's AI programs (`docker-ai`, `docker-agent`, `docker-mcp`, `docker-model`, in `~/.docker/cli-plugins`) are not recognized. Docker starts them as plug-ins, so they are not on `PATH`.
- The identifier of VS Code Insiders is the commonly documented one and was not compared with an installation.

## What has been tested

On 2026-12-22, macOS (arm64) builds were downloaded from the vendors and laid out as on a Mac. The macOS rules were then run against them **on Linux**. Processes were simulated.

| Source | Found |
|---|---|
| npm (12) | Amp, Auggie, Claude Code, Cline, Codebuff, Codex, Copilot CLI, Crush, Droid, Gemini CLI, OpenCode, Qwen Code |
| Vendor installers (6) | Amp, Claude Code, Codex, Cursor, Droid (with `~/.factory` present), OpenCode |
| Applications (2) | Cursor (`Grok Build.app`), Ollama |
| uv (5) | Aider, Kimi, LLM, Open Interpreter, ShellGPT (Linux packages in the same layout) |

**On a real Mac** (Apple silicon, Darwin 27.0.0, 2026-12-22, without `sudo`): all tests, a full scan and `coverage --all`.

| Checked | Result |
|---|---|
| Claude Desktop 19.39161.7, VS Code 1.148.0, Dia 1.62.2 | `running`, right version; bundle identifiers match the registry |
| Claude Code | Installed 2.1.335 and the running copy inside Claude Desktop, 2.1.354 |
| Copilot Chat 0.76.0 (built into VS Code) | `running` |
| A PDF MCP server started by Claude Desktop and by Claude Code | Both found, each under its agent |
| Sockets | Own sockets read; 179 processes of other users refused, and coverage gives the number |

**Not yet tested on a real Mac:** Intel, Gatekeeper, folder prompts, and a local model client over a live connection.

## Checking a real Mac

1. Run the tests. All packages should pass, including the socket test.

   ```bash
   go test -count=1 ./...
   ```
2. Start an agent and an editor, then scan. Both should be `running`, with the right version.

   ```bash
   thrianta scan
   ```
3. Read what was not covered. A program under "named like agents" that really is an agent is a missing rule.

   ```bash
   thrianta coverage --all
   ```
4. Compare a running application with the registry. The identifier should be listed under `mac_bundle_ids`.

   ```bash
   defaults read "/Applications/Claude.app/Contents/Info" CFBundleIdentifier
   ```

| Problem | Reason |
|---|---|
| "cannot be opened because the developer cannot be verified" | The download mark; see [Run it](#run-it) |
| An application is missing | It is outside the Applications folders, or its identifier is not in the registry |
| An agent is listed but not `running` | It was not running at the time of the scan, or it belongs to another user |
| The data folder is refused | It is inside a project; use the default or set `THRIANTA_HOME` |

## Working on the macOS code

- **New application:** add `mac_apps`, `mac_bundle_ids` and `mac_apps_source` to its file in `registry/`; see [registry/README.md](../registry/README.md).
- **New command-line agent:** add its package or install folder to `registry/identities.yaml`.
- **Test data:** `testdata/home/darwin/` is a made-up Mac home folder. After a change, update the expected results and read the difference:

  ```bash
  go test ./internal/discovery -update
  git diff testdata/golden/darwin
  ```
- **Shared code:** a change to the registry or to `internal/discovery` can affect Linux and Windows. `testdata/golden/linux` should not change because of macOS work.
- **Check that it compiles for macOS** from another system:

  ```bash
  GOOS=darwin GOARCH=arm64 go vet ./...
  ```
