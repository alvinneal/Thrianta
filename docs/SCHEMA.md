# Thrianta data contracts

Generated from the Go types by `go test ./internal/schema -update`; do not edit by hand. The same content is available from the CLI: `thrianta schema` lists the schemas, `thrianta schema <name>` shows the fields and `thrianta schema <name> --json` prints the JSON Schema (draft 2020-12). Machine-readable copies are in [docs/schema/](schema/).

No field can hold a secret value: credentials appear only as names, locations and `value_present`, and every string that comes from a config file or command line is redacted before it reaches these structures.

## Inventory export (`inventory`, v1)

The document 'thrianta inventory export' writes: every entity, edge and coverage entry of the latest scan.

| Field | Type | Required | Description |
|---|---|---|---|
| `schema_version` | string | yes | Inventory schema version. |
| `scan_id` | string |  | Scan the inventory reflects. |
| `entities` | list of objects | yes | All entities: detected, manual and merged. |
| `entities[].id` | string | yes | Stable ID: first 32 hex chars of sha256(kind + NUL + identity_key). The same thing gets the same ID on every scan. |
| `entities[].kind` | enum | yes | What the entity is. Values: agent, mcp_server, tool, executable, extension, integration, credential_ref, config_source. |
| `entities[].identity_key` | string | yes | Natural key the ID is derived from, e.g. a registry id, "exe:/usr/bin/git" or "mcp\|claude-code\|user\|<file>\|<key>". |
| `entities[].name` | string | yes | Display name. |
| `entities[].version` | string |  | Version, from the install path, a package manifest or (with --probe-versions) the program itself. |
| `entities[].status` | enum | yes | present (installed or configured), running (seen in the process table), disabled (disabled in config or by the user), missing (declared but not found). Values: present, running, disabled, missing. |
| `entities[].origin` | enum | yes | detected by a scanner, or manual (registered by hand; survives rescans). Values: detected, manual. |
| `entities[].install_origin` | enum |  | How the program was installed, inferred from its path. Values: system_package, npm, pip, cargo, brew, vendor_installer, manual, unknown. |
| `entities[].path` | string |  | Main file of the entity: executable, config file or extension directory. |
| `entities[].sha256` | string |  | SHA-256 of the file at Path. |
| `entities[].first_seen` | timestamp |  | First scan that saw this entity. |
| `entities[].last_seen` | timestamp |  | Latest scan that saw this entity. |
| `entities[].tags` | list of string |  | User tags. |
| `entities[].notes` | string |  | User notes (scrubbed of secret-looking values on input). |
| `entities[].attributes` | object | yes | Typed, non-secret details. Which fields are set depends on kind. |
| `entities[].attributes.registry_id` | string |  | Registry entry that identified this entity (registry/*.yaml). |
| `entities[].attributes.registry_verified` | bool |  | Whether the registry entry was verified against vendor documentation. |
| `entities[].attributes.category` | string |  | Agents: editor for an editor that hosts AI extensions (they are the agents). Programs: agent, editor, launcher, mcp_runtime, code_hosting, container, cloud_cli, database_client, model_runtime, llm_cli. Extensions: ai_agent (is an agent) or ai_tools (only gives tools to agents). Agents found by behaviour: unrecognized or framework:<name>. |
| `entities[].attributes.scope` | string |  | Config scope: user, project, managed (admin-enforced), local, system. |
| `entities[].attributes.project_path` | string |  | Project directory for project-scoped configs. |
| `entities[].attributes.config_format` | string |  | Parser used for a config file: mcp_json, claude_json, vscode_mcp, codex_toml, opencode, ... |
| `entities[].attributes.config_role` | string |  | What the config file is for: mcp, settings, hooks, credentials, models. |
| `entities[].attributes.volatile` | bool |  | File rewritten by its agent during normal use; hash changes are not reported as drift. |
| `entities[].attributes.transport` | string |  | MCP transport: stdio, http, sse. |
| `entities[].attributes.command` | string |  | Program an MCP server or agent is started with (redacted). |
| `entities[].attributes.args` | list of string |  | Arguments (redacted: secret flags, URL credentials and token-like values replaced with <redacted>). |
| `entities[].attributes.url` | string |  | Server URL with userinfo, query values, fragment and token-like path segments removed. |
| `entities[].attributes.cwd` | string |  | Working directory the server is started in. |
| `entities[].attributes.env_keys` | list of string |  | Names of environment variables the config sets for the server. Values are never read. |
| `entities[].attributes.header_keys` | list of string |  | Names of HTTP headers the config sends. Values are never read. |
| `entities[].attributes.launcher` | object |  | Package-runner details when the command is npx, uvx, pipx run, docker run, ... |
| `entities[].attributes.launcher.kind` | string | yes | Package runner: npx, bunx, pnpx, pnpm dlx, yarn dlx, uvx, uv tool run, pipx, docker, podman, nerdctl. |
| `entities[].attributes.launcher.package` | string |  | Package spec or image reference with the version, tag or digest removed. |
| `entities[].attributes.launcher.version` | string |  | Pinned version, tag or digest, if any. |
| `entities[].attributes.launcher.pin_kind` | string | yes | exact (fixed version), digest (content hash), tag (mutable image tag), none (latest). |
| `entities[].attributes.launcher.pinned` | bool | yes | True for exact and digest pins. Unpinned launchers fetch whatever is newest at run time. |
| `entities[].attributes.unpinned` | bool |  | The launcher runs a package or image without a fixed version or digest. |
| `entities[].attributes.supports_hooks` | string |  | Whether the agent offers hooks Thrianta can use later: true, false, unknown. |
| `entities[].attributes.hook_mechanism` | string |  | How the agent exposes hooks. |
| `entities[].attributes.hook_events` | list of string |  | Hook events configured on this machine (event names only). |
| `entities[].attributes.resolved_path` | string |  | Target after resolving symlinks. |
| `entities[].attributes.value_present` | bool |  | For credential references: whether a non-empty value exists. The value itself is never stored. |
| `entities[].attributes.value_ref` | string |  | Name of the env var or input the credential value is read from, when the config references one. |
| `entities[].attributes.credential_source` | string |  | Where a credential reference lives: config, env, file. |
| `entities[].attributes.key_paths` | list of string |  | Key paths in the file that hold credentials (names only). |
| `entities[].attributes.publisher` | string |  | Extension publisher. |
| `entities[].attributes.contributes` | list of string |  | AI-related contribution points an extension declares (chatParticipants, languageModelTools, mcpServerDefinitionProviders, ...). |
| `entities[].attributes.ports` | list of integer |  | Local TCP ports the process listens on. |
| `entities[].attributes.pids` | list of integer |  | Process IDs seen running in this scan. |
| `entities[].attributes.models_dir` | string |  | Local model directory (model runtimes). |
| `entities[].attributes.models` | list of string |  | Model names found in the models directory. |
| `entities[].attributes.launch_command` | string |  | Declared launch command of a manual entry (redacted). |
| `entities[].attributes.config_paths` | list of string |  | Config files declared for a manual entry. |
| `entities[].attributes.mcp_format` | string |  | Format of the declared config files of a manual entry. |
| `entities[].attributes.detected` | bool |  | A manual entry that a scan also detected (the two were merged). |
| `entities[].evidence` | list of objects | yes | Every fact behind this entity, with its basis and source. |
| `entities[].evidence[].scanner` | string | yes | Scanner that recorded the fact: config, executable, process, extension, credential, manual; or hook. |
| `entities[].evidence[].fact` | string | yes | Human-readable statement of what was seen. Never contains file content or secret values. |
| `entities[].evidence[].basis` | enum | yes | How the fact is known: observed (seen directly), inferred (derived by a rule), declared (stated by a user or config). Values: observed, inferred, declared. |
| `entities[].evidence[].ref` | object | yes | Where the fact came from. |
| `entities[].evidence[].ref.file` | string |  | Logical path of the file the fact came from (slash-separated; "C:/..." on Windows). |
| `entities[].evidence[].ref.key` | string |  | Key path inside the file, e.g. "mcpServers.github". Never the value. |
| `entities[].evidence[].ref.pid` | integer |  | Process ID the fact was observed on. |
| `edges` | list of objects | yes | Relationships between entities. |
| `edges[].id` | string | yes | Stable ID derived from from, relation and to. |
| `edges[].from` | string | yes | Source entity ID. |
| `edges[].to` | string | yes | Target entity ID. |
| `edges[].relation` | enum | yes | configures (config -> agent/server), launches (agent -> server, executable -> agent), exposes (extension -> server), uses (server -> credential/executable), connects_to (agent -> HTTP server). Values: configures, launches, exposes, uses, connects_to. |
| `edges[].state` | enum | yes | configured (stated in a config file), observed (seen in the process table), both. Values: configured, observed, both. |
| `edges[].evidence` | list of objects | yes | Facts behind the edge. |
| `edges[].evidence[].scanner` | string | yes | Scanner that recorded the fact: config, executable, process, extension, credential, manual; or hook. |
| `edges[].evidence[].fact` | string | yes | Human-readable statement of what was seen. Never contains file content or secret values. |
| `edges[].evidence[].basis` | enum | yes | How the fact is known: observed (seen directly), inferred (derived by a rule), declared (stated by a user or config). Values: observed, inferred, declared. |
| `edges[].evidence[].ref` | object | yes | Where the fact came from. |
| `edges[].evidence[].ref.file` | string |  | Logical path of the file the fact came from (slash-separated; "C:/..." on Windows). |
| `edges[].evidence[].ref.key` | string |  | Key path inside the file, e.g. "mcpServers.github". Never the value. |
| `edges[].evidence[].ref.pid` | integer |  | Process ID the fact was observed on. |
| `coverage` | list of objects | yes | Coverage of the latest scan. |
| `coverage[].scanner` | string | yes | Scanner reporting the coverage. |
| `coverage[].scope` | string | yes | What was or was not inspected, e.g. "agent:cursor", "processes", "process-environment". |
| `coverage[].status` | enum | yes | complete, partial (some locations unreadable or unverified), unavailable (not inspected at all). Values: complete, partial, unavailable. |
| `coverage[].reason` | string |  | Why coverage is not complete, or what was inspected. |

## Entity (`entity`, v1)

One discovered or registered thing: agent, MCP server, executable, extension, integration, credential reference or config file.

| Field | Type | Required | Description |
|---|---|---|---|
| `id` | string | yes | Stable ID: first 32 hex chars of sha256(kind + NUL + identity_key). The same thing gets the same ID on every scan. |
| `kind` | enum | yes | What the entity is. Values: agent, mcp_server, tool, executable, extension, integration, credential_ref, config_source. |
| `identity_key` | string | yes | Natural key the ID is derived from, e.g. a registry id, "exe:/usr/bin/git" or "mcp\|claude-code\|user\|<file>\|<key>". |
| `name` | string | yes | Display name. |
| `version` | string |  | Version, from the install path, a package manifest or (with --probe-versions) the program itself. |
| `status` | enum | yes | present (installed or configured), running (seen in the process table), disabled (disabled in config or by the user), missing (declared but not found). Values: present, running, disabled, missing. |
| `origin` | enum | yes | detected by a scanner, or manual (registered by hand; survives rescans). Values: detected, manual. |
| `install_origin` | enum |  | How the program was installed, inferred from its path. Values: system_package, npm, pip, cargo, brew, vendor_installer, manual, unknown. |
| `path` | string |  | Main file of the entity: executable, config file or extension directory. |
| `sha256` | string |  | SHA-256 of the file at Path. |
| `first_seen` | timestamp |  | First scan that saw this entity. |
| `last_seen` | timestamp |  | Latest scan that saw this entity. |
| `tags` | list of string |  | User tags. |
| `notes` | string |  | User notes (scrubbed of secret-looking values on input). |
| `attributes` | object | yes | Typed, non-secret details. Which fields are set depends on kind. |
| `attributes.registry_id` | string |  | Registry entry that identified this entity (registry/*.yaml). |
| `attributes.registry_verified` | bool |  | Whether the registry entry was verified against vendor documentation. |
| `attributes.category` | string |  | Agents: editor for an editor that hosts AI extensions (they are the agents). Programs: agent, editor, launcher, mcp_runtime, code_hosting, container, cloud_cli, database_client, model_runtime, llm_cli. Extensions: ai_agent (is an agent) or ai_tools (only gives tools to agents). Agents found by behaviour: unrecognized or framework:<name>. |
| `attributes.scope` | string |  | Config scope: user, project, managed (admin-enforced), local, system. |
| `attributes.project_path` | string |  | Project directory for project-scoped configs. |
| `attributes.config_format` | string |  | Parser used for a config file: mcp_json, claude_json, vscode_mcp, codex_toml, opencode, ... |
| `attributes.config_role` | string |  | What the config file is for: mcp, settings, hooks, credentials, models. |
| `attributes.volatile` | bool |  | File rewritten by its agent during normal use; hash changes are not reported as drift. |
| `attributes.transport` | string |  | MCP transport: stdio, http, sse. |
| `attributes.command` | string |  | Program an MCP server or agent is started with (redacted). |
| `attributes.args` | list of string |  | Arguments (redacted: secret flags, URL credentials and token-like values replaced with <redacted>). |
| `attributes.url` | string |  | Server URL with userinfo, query values, fragment and token-like path segments removed. |
| `attributes.cwd` | string |  | Working directory the server is started in. |
| `attributes.env_keys` | list of string |  | Names of environment variables the config sets for the server. Values are never read. |
| `attributes.header_keys` | list of string |  | Names of HTTP headers the config sends. Values are never read. |
| `attributes.launcher` | object |  | Package-runner details when the command is npx, uvx, pipx run, docker run, ... |
| `attributes.launcher.kind` | string | yes | Package runner: npx, bunx, pnpx, pnpm dlx, yarn dlx, uvx, uv tool run, pipx, docker, podman, nerdctl. |
| `attributes.launcher.package` | string |  | Package spec or image reference with the version, tag or digest removed. |
| `attributes.launcher.version` | string |  | Pinned version, tag or digest, if any. |
| `attributes.launcher.pin_kind` | string | yes | exact (fixed version), digest (content hash), tag (mutable image tag), none (latest). |
| `attributes.launcher.pinned` | bool | yes | True for exact and digest pins. Unpinned launchers fetch whatever is newest at run time. |
| `attributes.unpinned` | bool |  | The launcher runs a package or image without a fixed version or digest. |
| `attributes.supports_hooks` | string |  | Whether the agent offers hooks Thrianta can use later: true, false, unknown. |
| `attributes.hook_mechanism` | string |  | How the agent exposes hooks. |
| `attributes.hook_events` | list of string |  | Hook events configured on this machine (event names only). |
| `attributes.resolved_path` | string |  | Target after resolving symlinks. |
| `attributes.value_present` | bool |  | For credential references: whether a non-empty value exists. The value itself is never stored. |
| `attributes.value_ref` | string |  | Name of the env var or input the credential value is read from, when the config references one. |
| `attributes.credential_source` | string |  | Where a credential reference lives: config, env, file. |
| `attributes.key_paths` | list of string |  | Key paths in the file that hold credentials (names only). |
| `attributes.publisher` | string |  | Extension publisher. |
| `attributes.contributes` | list of string |  | AI-related contribution points an extension declares (chatParticipants, languageModelTools, mcpServerDefinitionProviders, ...). |
| `attributes.ports` | list of integer |  | Local TCP ports the process listens on. |
| `attributes.pids` | list of integer |  | Process IDs seen running in this scan. |
| `attributes.models_dir` | string |  | Local model directory (model runtimes). |
| `attributes.models` | list of string |  | Model names found in the models directory. |
| `attributes.launch_command` | string |  | Declared launch command of a manual entry (redacted). |
| `attributes.config_paths` | list of string |  | Config files declared for a manual entry. |
| `attributes.mcp_format` | string |  | Format of the declared config files of a manual entry. |
| `attributes.detected` | bool |  | A manual entry that a scan also detected (the two were merged). |
| `evidence` | list of objects | yes | Every fact behind this entity, with its basis and source. |
| `evidence[].scanner` | string | yes | Scanner that recorded the fact: config, executable, process, extension, credential, manual; or hook. |
| `evidence[].fact` | string | yes | Human-readable statement of what was seen. Never contains file content or secret values. |
| `evidence[].basis` | enum | yes | How the fact is known: observed (seen directly), inferred (derived by a rule), declared (stated by a user or config). Values: observed, inferred, declared. |
| `evidence[].ref` | object | yes | Where the fact came from. |
| `evidence[].ref.file` | string |  | Logical path of the file the fact came from (slash-separated; "C:/..." on Windows). |
| `evidence[].ref.key` | string |  | Key path inside the file, e.g. "mcpServers.github". Never the value. |
| `evidence[].ref.pid` | integer |  | Process ID the fact was observed on. |

## Edge (`edge`, v1)

A relationship between two entities, configured (from a config file), observed (from the process table) or both.

| Field | Type | Required | Description |
|---|---|---|---|
| `id` | string | yes | Stable ID derived from from, relation and to. |
| `from` | string | yes | Source entity ID. |
| `to` | string | yes | Target entity ID. |
| `relation` | enum | yes | configures (config -> agent/server), launches (agent -> server, executable -> agent), exposes (extension -> server), uses (server -> credential/executable), connects_to (agent -> HTTP server). Values: configures, launches, exposes, uses, connects_to. |
| `state` | enum | yes | configured (stated in a config file), observed (seen in the process table), both. Values: configured, observed, both. |
| `evidence` | list of objects | yes | Facts behind the edge. |
| `evidence[].scanner` | string | yes | Scanner that recorded the fact: config, executable, process, extension, credential, manual; or hook. |
| `evidence[].fact` | string | yes | Human-readable statement of what was seen. Never contains file content or secret values. |
| `evidence[].basis` | enum | yes | How the fact is known: observed (seen directly), inferred (derived by a rule), declared (stated by a user or config). Values: observed, inferred, declared. |
| `evidence[].ref` | object | yes | Where the fact came from. |
| `evidence[].ref.file` | string |  | Logical path of the file the fact came from (slash-separated; "C:/..." on Windows). |
| `evidence[].ref.key` | string |  | Key path inside the file, e.g. "mcpServers.github". Never the value. |
| `evidence[].ref.pid` | integer |  | Process ID the fact was observed on. |

## Coverage entry (`coverage`, v1)

What a scanner could and could not inspect. Gaps are reported, never hidden.

| Field | Type | Required | Description |
|---|---|---|---|
| `scanner` | string | yes | Scanner reporting the coverage. |
| `scope` | string | yes | What was or was not inspected, e.g. "agent:cursor", "processes", "process-environment". |
| `status` | enum | yes | complete, partial (some locations unreadable or unverified), unavailable (not inspected at all). Values: complete, partial, unavailable. |
| `reason` | string |  | Why coverage is not complete, or what was inspected. |

## Change event (`change`, v1)

A difference between two consecutive scans ('thrianta changes').

| Field | Type | Required | Description |
|---|---|---|---|
| `type` | enum | yes | added, removed or changed. Values: added, removed, changed. |
| `entity_id` | string | yes | Entity (or edge) the change is about. |
| `name` | string |  | Entity name at the time of the change. |
| `kind` | enum |  | Entity kind. Values: agent, mcp_server, tool, executable, extension, integration, credential_ref, config_source. |
| `field` | string |  | Changed field for type "changed": version, sha256, status, config, unpinned, value_present, hook_events, running, edge_state, ... |
| `before` | string |  | Previous value (non-secret by construction). |
| `after` | string |  | New value. |
| `scan_id` | string | yes | Scan that detected the change. |

## Scan (`scan`, v1)

Metadata of one scan run.

| Field | Type | Required | Description |
|---|---|---|---|
| `id` | string | yes | Scan ID, e.g. "scan-000003". |
| `schema_version` | string | yes | Inventory schema version the scan was recorded with. |
| `started` | timestamp | yes | Start time (UTC). |
| `finished` | timestamp |  | Finish time (UTC). |
| `os` | string | yes | Operating system scanned: linux, darwin, windows. |
| `actor` | string | yes | Who ran the scan: user@host. |
| `probe_versions` | bool | yes | Whether --probe-versions was used. |
| `coverage` | list of objects |  | What the scan could and could not see. |
| `coverage[].scanner` | string | yes | Scanner reporting the coverage. |
| `coverage[].scope` | string | yes | What was or was not inspected, e.g. "agent:cursor", "processes", "process-environment". |
| `coverage[].status` | enum | yes | complete, partial (some locations unreadable or unverified), unavailable (not inspected at all). Values: complete, partial, unavailable. |
| `coverage[].reason` | string |  | Why coverage is not complete, or what was inspected. |

## Manual entry (`manual-entry`, v1)

A hand-registered entity ('thrianta inventory add'). Survives rescans.

| Field | Type | Required | Description |
|---|---|---|---|
| `id` | string | yes | Entity ID (derived from kind and identity key). |
| `identity_key` | string | yes | Slug of the name; matches a registry id when the names agree, so the entry merges with the detected agent. |
| `name` | string | yes | Display name. |
| `kind` | enum | yes | Entity kind (default agent). Values: agent, mcp_server, tool, executable, extension, integration, credential_ref, config_source. |
| `version` | string |  | Declared version. |
| `executable` | string |  | Declared executable path; checked on each scan (status missing when absent). |
| `launch_command` | list of string |  | Declared launch command (redacted on input). |
| `config_paths` | list of string |  | Config files to parse for MCP servers on each scan. |
| `mcp_format` | string |  | Format of those config files (default mcp_json). |
| `tags` | list of string |  | User tags. |
| `notes` | string |  | User notes (scrubbed). |
| `disabled` | bool |  | Disabled by the user. |
| `created_at` | timestamp |  | When the entry was registered. |
| `updated_at` | timestamp |  | Last edit. |

## Annotation (`annotation`, v1)

User tags, notes and disabled flag attached to a detected entity.

| Field | Type | Required | Description |
|---|---|---|---|
| `entity_id` | string | yes | Detected entity the annotation applies to. |
| `tags` | list of string |  | User tags. |
| `notes` | string |  | User notes (scrubbed). |
| `disabled` | bool |  | Disabled by the user. |

## Audit record (`audit-record`, v1)

One line of audit.jsonl or actions.jsonl: an append-only, SHA-256 hash-chained record. hash = sha256 of the canonical JSON of the record with hash empty; prev_hash links to the previous record.

| Field | Type | Required | Description |
|---|---|---|---|
| `v` | integer | yes | Record format version. |
| `seq` | integer | yes | Sequence number, starting at 1, with no gaps. |
| `time` | timestamp | yes | Time the record was written (UTC). |
| `actor` | string | yes | Who caused the record: user@host, or a component. |
| `type` | string | yes | Record type: scan.started, scan.finished, scan.failed, inventory.change, inventory.annotate, manual.add, manual.edit, manual.remove; in actions.jsonl hook.action (the payload is an event), log.restarted, log.continued. |
| `payload` | json | yes | Type-specific details. Never contains secret values. |
| `prev_hash` | string | yes | hash of the previous record (64 zeros for the first record). |
| `hash` | string | yes | sha256 (hex) of the canonical JSON of this record with hash set to "". |

## Runtime event (`event`, v1)

Normalized runtime event shared by later phases (gateways, policy, telemetry). Phase 1 defines it and provides a writer only.

| Field | Type | Required | Description |
|---|---|---|---|
| `schema_version` | string | yes | Event schema version. |
| `id` | string | yes | Event ID. |
| `time` | timestamp | yes | Event time (UTC). |
| `tenant` | string | yes | Tenant (always "local" in the personal edition). |
| `workspace` | string |  | Managed workspace the event happened in. |
| `agent` | string |  | Agent entity ID. |
| `actor` | string | yes | User or component that caused the event. |
| `action` | string | yes | What happened, e.g. "mcp.tool_call". |
| `resource` | string |  | What it happened to. |
| `decision` | enum | yes | Policy decision: allow, ask, deny, none (observe-only). Values: allow, ask, deny, none. |
| `evidence` | list of objects |  | Facts behind the event. |
| `evidence[].scanner` | string | yes | Scanner that recorded the fact: config, executable, process, extension, credential, manual; or hook. |
| `evidence[].fact` | string | yes | Human-readable statement of what was seen. Never contains file content or secret values. |
| `evidence[].basis` | enum | yes | How the fact is known: observed (seen directly), inferred (derived by a rule), declared (stated by a user or config). Values: observed, inferred, declared. |
| `evidence[].ref` | object | yes | Where the fact came from. |
| `evidence[].ref.file` | string |  | Logical path of the file the fact came from (slash-separated; "C:/..." on Windows). |
| `evidence[].ref.key` | string |  | Key path inside the file, e.g. "mcpServers.github". Never the value. |
| `evidence[].ref.pid` | integer |  | Process ID the fact was observed on. |
| `basis` | enum | yes | How the event is known. Values: observed, inferred, declared. |
