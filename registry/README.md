# Agent registry

One YAML file per agent or integration, plus `tools.yaml` for related executables. The files are embedded into the binary at build time. They are data, not code.

Rules:
- **Never invent a path.** Each config entry carries `verified: true` only when the path was confirmed against current vendor documentation. The `source` field names the page and the date it was checked. Anything else is `verified: false`, with a note saying where the path came from (for example, "observed on host").
- Path templates support `~`, `${VAR}`, `${VAR:-default}`, `%VAR%` and `{project}` (project-scoped files). A path whose variable is unset and has no default does not apply.
- Per-OS keys are `linux`, `darwin`, `windows`, or `all`.
- `role`: `mcp` (MCP server definitions), `settings` (hooks and other settings, also parsed for MCP), `hooks` (hook files or a directory of them), `presence` (existence only), `credentials` (key names only, values never read into memory beyond the parser), `models` (Ollama models directory).
- `format`: `claude_json`, `mcp_json`, `gemini_settings`, `vscode_mcp`, `vscode_settings`, `opencode`, `codex_toml`, `hooks_json`, `json`, `yaml`, `toml`, `dir`.
