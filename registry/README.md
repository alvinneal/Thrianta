# Agent registry

One YAML file per agent or integration, plus `tools.yaml` for related executables, `extensions.yaml` for AI editor extensions, and `identities.yaml`, which says how to confirm that a program with an agent's name really is that agent (npm or Python package, Go module, install or config directory) without running it. The files are embedded into the binary at build time. They are data, not code.

Rules:
- **Never invent a path.** Each config entry carries `verified: true` only when the path was confirmed against current vendor documentation. The `source` field names the page and the date it was checked. Anything else is `verified: false`, with a note saying where the path came from (for example, "observed on host").
- Path templates support `~`, `${VAR}`, `${VAR:-default}`, `%VAR%` and `{project}` (project-scoped files). A path whose variable is unset and has no default does not apply.
- `mac_apps` lists the macOS application folders of an entry (`Claude.app`), looked up in `/Applications` and `~/Applications`, and `mac_bundle_ids` their bundle identifiers. The identifier decides first, because it survives a renamed folder; the folder name is compared exactly, so Claude Desktop (`Claude.app`) is never taken for Claude Code (`claude`). `mac_apps_source` is required.
- `role: editor` on an entry marks an editor that hosts AI extensions (VS Code); its extensions are listed as the agents.
- In `identities.yaml`, set `collides: true` (with `collides_with`) for a name other well-known software also uses; such a program is listed only when a check confirms it.
- Per-OS keys are `linux`, `darwin`, `windows`, or `all`.
- `role`: `mcp` (MCP server definitions), `settings` (hooks and other settings, also parsed for MCP), `hooks` (hook files or a directory of them), `presence` (existence only), `credentials` (key names only, values never read into memory beyond the parser), `models` (Ollama models directory).
- `format`: `claude_json`, `mcp_json`, `gemini_settings`, `vscode_mcp`, `vscode_settings`, `opencode`, `codex_toml`, `hooks_json`, `json`, `yaml`, `toml`, `dir`.
