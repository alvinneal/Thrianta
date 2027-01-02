// Package contracts defines the versioned inventory, audit and event schemas.
//
// Rule: no type in this package has a field that can hold a secret value.
// There are no free-form maps or interface{} fields; credentials are
// represented only by names, locations and a value_present flag. A
// reflection test (TestNoFreeFormFields) enforces this.
package contracts

import (
	"crypto/sha256"
	"encoding/hex"
	"time"
)

// SchemaVersion is the version of the inventory schema. Bump it (with a store
// migration) when a released contract changes shape.
const SchemaVersion = "1"

type Kind string

const (
	KindAgent         Kind = "agent"
	KindMCPServer     Kind = "mcp_server"
	KindTool          Kind = "tool"
	KindExecutable    Kind = "executable"
	KindExtension     Kind = "extension"
	KindIntegration   Kind = "integration"
	KindCredentialRef Kind = "credential_ref"
	KindConfigSource  Kind = "config_source"
)

var Kinds = []Kind{KindAgent, KindMCPServer, KindTool, KindExecutable, KindExtension, KindIntegration, KindCredentialRef, KindConfigSource}

func (k Kind) Valid() bool {
	for _, v := range Kinds {
		if k == v {
			return true
		}
	}
	return false
}

type Status string

const (
	StatusPresent  Status = "present"
	StatusRunning  Status = "running"
	StatusDisabled Status = "disabled"
	StatusMissing  Status = "missing"
)

// Rank orders statuses when merging facts about one entity: observation of a
// running process beats a declared disabled flag, which beats mere presence.
func (s Status) Rank() int {
	switch s {
	case StatusRunning:
		return 4
	case StatusDisabled:
		return 3
	case StatusPresent:
		return 2
	case StatusMissing:
		return 1
	}
	return 0
}

type Origin string

const (
	OriginDetected Origin = "detected"
	OriginManual   Origin = "manual"
)

type InstallOrigin string

const (
	InstallSystemPackage   InstallOrigin = "system_package"
	InstallNPM             InstallOrigin = "npm"
	InstallPip             InstallOrigin = "pip"
	InstallCargo           InstallOrigin = "cargo"
	InstallBrew            InstallOrigin = "brew"
	InstallVendorInstaller InstallOrigin = "vendor_installer"
	InstallManual          InstallOrigin = "manual"
	InstallUnknown         InstallOrigin = "unknown"
)

type Basis string

const (
	BasisObserved Basis = "observed"
	BasisInferred Basis = "inferred"
	BasisDeclared Basis = "declared"
)

func (b Basis) Valid() bool { return b == BasisObserved || b == BasisInferred || b == BasisDeclared }

// Ref points at where a fact came from: a file plus key path, or a PID.
type Ref struct {
	File string `json:"file,omitempty" doc:"Logical path of the file the fact came from (slash-separated; \"C:/...\" on Windows)."`
	Key  string `json:"key,omitempty" doc:"Key path inside the file, e.g. \"mcpServers.github\". Never the value."`
	PID  int32  `json:"pid,omitempty" doc:"Process ID the fact was observed on."`
}

type Evidence struct {
	Scanner string `json:"scanner" doc:"Scanner that recorded the fact: config, executable, process, extension, credential, manual; or hook."`
	Fact    string `json:"fact" doc:"Human-readable statement of what was seen. Never contains file content or secret values."`
	Basis   Basis  `json:"basis" doc:"How the fact is known: observed (seen directly), inferred (derived by a rule), declared (stated by a user or config)."`
	Ref     Ref    `json:"ref" doc:"Where the fact came from."`
}

// Launcher describes a package-runner launch (npx, uvx, pipx run, docker run).
type Launcher struct {
	Kind    string `json:"kind" doc:"Package runner: npx, bunx, pnpx, pnpm dlx, yarn dlx, uvx, uv tool run, pipx, docker, podman, nerdctl."`
	Package string `json:"package,omitempty" doc:"Package spec or image reference with the version, tag or digest removed."`
	Version string `json:"version,omitempty" doc:"Pinned version, tag or digest, if any."`
	PinKind string `json:"pin_kind" doc:"exact (fixed version), digest (content hash), tag (mutable image tag), none (latest)."`
	Pinned  bool   `json:"pinned" doc:"True for exact and digest pins. Unpinned launchers fetch whatever is newest at run time."`
}

// Attributes is a closed set of typed, non-secret attributes. Free-form maps
// are deliberately not allowed: every field here has been reviewed to never
// carry a credential value. Strings that originate in config files (args,
// URLs, commands) pass through package redact before they get here.
type Attributes struct {
	RegistryID       string    `json:"registry_id,omitempty" doc:"Registry entry that identified this entity (registry/*.yaml)."`
	RegistryVerified *bool     `json:"registry_verified,omitempty" doc:"Whether the registry entry was verified against vendor documentation."`
	Category         string    `json:"category,omitempty" doc:"Agents: editor for an editor that hosts AI extensions (they are the agents). Programs: agent, editor, launcher, mcp_runtime, code_hosting, container, cloud_cli, database_client, model_runtime, llm_cli. Extensions: ai_agent (is an agent) or ai_tools (only gives tools to agents). Agents found by behaviour: unrecognized or framework:<name>."`
	Scope            string    `json:"scope,omitempty" doc:"Config scope: user, project, managed (admin-enforced), local, system."`
	ProjectPath      string    `json:"project_path,omitempty" doc:"Project directory for project-scoped configs."`
	ConfigFormat     string    `json:"config_format,omitempty" doc:"Parser used for a config file: mcp_json, claude_json, vscode_mcp, codex_toml, opencode, ..."`
	ConfigRole       string    `json:"config_role,omitempty" doc:"What the config file is for: mcp, settings, hooks, credentials, models."`
	Volatile         bool      `json:"volatile,omitempty" doc:"File rewritten by its agent during normal use; hash changes are not reported as drift."`
	Transport        string    `json:"transport,omitempty" doc:"MCP transport: stdio, http, sse."`
	Command          string    `json:"command,omitempty" doc:"Program an MCP server or agent is started with (redacted)."`
	Args             []string  `json:"args,omitempty" doc:"Arguments (redacted: secret flags, URL credentials and token-like values replaced with <redacted>)."`
	URL              string    `json:"url,omitempty" doc:"Server URL with userinfo, query values, fragment and token-like path segments removed."`
	Cwd              string    `json:"cwd,omitempty" doc:"Working directory the server is started in."`
	EnvKeys          []string  `json:"env_keys,omitempty" doc:"Names of environment variables the config sets for the server. Values are never read."`
	HeaderKeys       []string  `json:"header_keys,omitempty" doc:"Names of HTTP headers the config sends. Values are never read."`
	Launcher         *Launcher `json:"launcher,omitempty" doc:"Package-runner details when the command is npx, uvx, pipx run, docker run, ..."`
	Unpinned         bool      `json:"unpinned,omitempty" doc:"The launcher runs a package or image without a fixed version or digest."`
	SupportsHooks    string    `json:"supports_hooks,omitempty" doc:"Whether the agent offers hooks Thrianta can use later: true, false, unknown."`
	HookMechanism    string    `json:"hook_mechanism,omitempty" doc:"How the agent exposes hooks."`
	HookEvents       []string  `json:"hook_events,omitempty" doc:"Hook events configured on this machine (event names only)."`
	ResolvedPath     string    `json:"resolved_path,omitempty" doc:"Target after resolving symlinks."`
	ValuePresent     *bool     `json:"value_present,omitempty" doc:"For credential references: whether a non-empty value exists. The value itself is never stored."`
	ValueRef         string    `json:"value_ref,omitempty" doc:"Name of the env var or input the credential value is read from, when the config references one."`
	CredentialSource string    `json:"credential_source,omitempty" doc:"Where a credential reference lives: config, env, file."`
	KeyPaths         []string  `json:"key_paths,omitempty" doc:"Key paths in the file that hold credentials (names only)."`
	Publisher        string    `json:"publisher,omitempty" doc:"Extension publisher."`
	Contributes      []string  `json:"contributes,omitempty" doc:"AI-related contribution points an extension declares (chatParticipants, languageModelTools, mcpServerDefinitionProviders, ...)."`
	Ports            []int     `json:"ports,omitempty" doc:"Local TCP ports the process listens on."`
	PIDs             []int32   `json:"pids,omitempty" doc:"Process IDs seen running in this scan."`
	ModelsDir        string    `json:"models_dir,omitempty" doc:"Local model directory (model runtimes)."`
	Models           []string  `json:"models,omitempty" doc:"Model names found in the models directory."`
	LaunchCommand    string    `json:"launch_command,omitempty" doc:"Declared launch command of a manual entry (redacted)."`
	ConfigPaths      []string  `json:"config_paths,omitempty" doc:"Config files declared for a manual entry."`
	MCPFormat        string    `json:"mcp_format,omitempty" doc:"Format of the declared config files of a manual entry."`
	Detected         bool      `json:"detected,omitempty" doc:"A manual entry that a scan also detected (the two were merged)."`
}

type Entity struct {
	ID            string        `json:"id" doc:"Stable ID: first 32 hex chars of sha256(kind + NUL + identity_key). The same thing gets the same ID on every scan."`
	Kind          Kind          `json:"kind" doc:"What the entity is."`
	IdentityKey   string        `json:"identity_key" doc:"Natural key the ID is derived from, e.g. a registry id, \"exe:/usr/bin/git\" or \"mcp|claude-code|user|<file>|<key>\"."`
	Name          string        `json:"name" doc:"Display name."`
	Version       string        `json:"version,omitempty" doc:"Version, from the install path, a package manifest or (with --probe-versions) the program itself."`
	Status        Status        `json:"status" doc:"present (installed or configured), running (seen in the process table), disabled (disabled in config or by the user), missing (declared but not found)."`
	Origin        Origin        `json:"origin" doc:"detected by a scanner, or manual (registered by hand; survives rescans)."`
	InstallOrigin InstallOrigin `json:"install_origin,omitempty" doc:"How the program was installed, inferred from its path."`
	Path          string        `json:"path,omitempty" doc:"Main file of the entity: executable, config file or extension directory."`
	SHA256        string        `json:"sha256,omitempty" doc:"SHA-256 of the file at Path."`
	FirstSeen     time.Time     `json:"first_seen,omitzero" doc:"First scan that saw this entity."`
	LastSeen      time.Time     `json:"last_seen,omitzero" doc:"Latest scan that saw this entity."`
	Tags          []string      `json:"tags,omitempty" doc:"User tags."`
	Notes         string        `json:"notes,omitempty" doc:"User notes (scrubbed of secret-looking values on input)."`
	Attributes    Attributes    `json:"attributes" doc:"Typed, non-secret details. Which fields are set depends on kind."`
	Evidence      []Evidence    `json:"evidence" doc:"Every fact behind this entity, with its basis and source."`
}

type Relation string

const (
	RelConfigures Relation = "configures"
	RelLaunches   Relation = "launches"
	RelExposes    Relation = "exposes"
	RelUses       Relation = "uses"
	RelConnectsTo Relation = "connects_to"
)

type EdgeState string

const (
	EdgeConfigured EdgeState = "configured"
	EdgeObserved   EdgeState = "observed"
	EdgeBoth       EdgeState = "both"
)

// MergeState combines two states for the same edge.
func MergeState(a, b EdgeState) EdgeState {
	if a == "" {
		return b
	}
	if b == "" || a == b {
		return a
	}
	return EdgeBoth
}

type Edge struct {
	ID       string     `json:"id" doc:"Stable ID derived from from, relation and to."`
	From     string     `json:"from" doc:"Source entity ID."`
	To       string     `json:"to" doc:"Target entity ID."`
	Relation Relation   `json:"relation" doc:"configures (config -> agent/server), launches (agent -> server, executable -> agent), exposes (extension -> server), uses (server -> credential/executable), connects_to (agent -> HTTP server)."`
	State    EdgeState  `json:"state" doc:"configured (stated in a config file), observed (seen in the process table), both."`
	Evidence []Evidence `json:"evidence" doc:"Facts behind the edge."`
}

type CoverageStatus string

const (
	CoverageComplete    CoverageStatus = "complete"
	CoveragePartial     CoverageStatus = "partial"
	CoverageUnavailable CoverageStatus = "unavailable"
)

type CoverageEntry struct {
	Scanner string         `json:"scanner" doc:"Scanner reporting the coverage."`
	Scope   string         `json:"scope" doc:"What was or was not inspected, e.g. \"agent:cursor\", \"processes\", \"process-environment\"."`
	Status  CoverageStatus `json:"status" doc:"complete, partial (some locations unreadable or unverified), unavailable (not inspected at all)."`
	Reason  string         `json:"reason,omitempty" doc:"Why coverage is not complete, or what was inspected."`
}

type ChangeType string

const (
	ChangeAdded   ChangeType = "added"
	ChangeRemoved ChangeType = "removed"
	ChangeChanged ChangeType = "changed"
)

type ChangeEvent struct {
	Type     ChangeType `json:"type" doc:"added, removed or changed."`
	EntityID string     `json:"entity_id" doc:"Entity (or edge) the change is about."`
	Name     string     `json:"name,omitempty" doc:"Entity name at the time of the change."`
	Kind     Kind       `json:"kind,omitempty" doc:"Entity kind."`
	Field    string     `json:"field,omitempty" doc:"Changed field for type \"changed\": version, sha256, status, config, unpinned, value_present, hook_events, running, edge_state, ..."`
	Before   string     `json:"before,omitempty" doc:"Previous value (non-secret by construction)."`
	After    string     `json:"after,omitempty" doc:"New value."`
	ScanID   string     `json:"scan_id" doc:"Scan that detected the change."`
}

type Scan struct {
	ID            string          `json:"id" doc:"Scan ID, e.g. \"scan-000003\"."`
	SchemaVersion string          `json:"schema_version" doc:"Inventory schema version the scan was recorded with."`
	Started       time.Time       `json:"started" doc:"Start time (UTC)."`
	Finished      time.Time       `json:"finished,omitzero" doc:"Finish time (UTC)."`
	OS            string          `json:"os" doc:"Operating system scanned: linux, darwin, windows."`
	Actor         string          `json:"actor" doc:"Who ran the scan: user@host."`
	ProbeVersions bool            `json:"probe_versions" doc:"Whether --probe-versions was used."`
	Coverage      []CoverageEntry `json:"coverage,omitempty" doc:"What the scan could and could not see."`
}

// Inventory is the exported document: a schema-versioned snapshot.
type Inventory struct {
	SchemaVersion string          `json:"schema_version" doc:"Inventory schema version."`
	ScanID        string          `json:"scan_id,omitempty" doc:"Scan the inventory reflects."`
	Entities      []Entity        `json:"entities" doc:"All entities: detected, manual and merged."`
	Edges         []Edge          `json:"edges" doc:"Relationships between entities."`
	Coverage      []CoverageEntry `json:"coverage" doc:"Coverage of the latest scan."`
}

func hash32(parts ...string) string {
	h := sha256.New()
	for i, p := range parts {
		if i > 0 {
			h.Write([]byte{0})
		}
		h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}

// EntityID is the stable ID of an entity: a hash of kind plus identity key.
func EntityID(kind Kind, identityKey string) string { return hash32(string(kind), identityKey) }

// EdgeID is the stable ID of an edge.
func EdgeID(from string, rel Relation, to string) string {
	return hash32("edge", from, string(rel), to)
}

// NewEntity builds an entity with its ID derived from kind and key.
func NewEntity(kind Kind, key, name string) Entity {
	return Entity{ID: EntityID(kind, key), Kind: kind, IdentityKey: key, Name: name, Status: StatusPresent, Origin: OriginDetected}
}

func NewEdge(from string, rel Relation, to string, state EdgeState, ev ...Evidence) Edge {
	return Edge{ID: EdgeID(from, rel, to), From: from, To: to, Relation: rel, State: state, Evidence: ev}
}

func BoolPtr(b bool) *bool { return &b }
