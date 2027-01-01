package contracts

import "time"

// ManualEntry is a hand-registered entity. It survives rescans and is only
// deleted by an explicit remove. Free-text fields are user-authored; the
// launch command is redacted on input like any discovered command line.
type ManualEntry struct {
	ID            string    `json:"id" yaml:"-" doc:"Entity ID (derived from kind and identity key)."`
	IdentityKey   string    `json:"identity_key" yaml:"-" doc:"Slug of the name; matches a registry id when the names agree, so the entry merges with the detected agent."`
	Name          string    `json:"name" yaml:"name" doc:"Display name."`
	Kind          Kind      `json:"kind" yaml:"kind" doc:"Entity kind (default agent)."`
	Version       string    `json:"version,omitempty" yaml:"version,omitempty" doc:"Declared version."`
	Executable    string    `json:"executable,omitempty" yaml:"executable,omitempty" doc:"Declared executable path; checked on each scan (status missing when absent)."`
	LaunchCommand []string  `json:"launch_command,omitempty" yaml:"-" doc:"Declared launch command (redacted on input)."`
	ConfigPaths   []string  `json:"config_paths,omitempty" yaml:"config_paths,omitempty" doc:"Config files to parse for MCP servers on each scan."`
	MCPFormat     string    `json:"mcp_format,omitempty" yaml:"mcp_format,omitempty" doc:"Format of those config files (default mcp_json)."`
	Tags          []string  `json:"tags,omitempty" yaml:"tags,omitempty" doc:"User tags."`
	Notes         string    `json:"notes,omitempty" yaml:"notes,omitempty" doc:"User notes (scrubbed)."`
	Disabled      bool      `json:"disabled,omitempty" yaml:"disabled,omitempty" doc:"Disabled by the user."`
	CreatedAt     time.Time `json:"created_at,omitzero" yaml:"-" doc:"When the entry was registered."`
	UpdatedAt     time.Time `json:"updated_at,omitzero" yaml:"-" doc:"Last edit."`
}

// Annotation holds user tags, notes and the disabled flag for a detected
// entity. It is keyed by entity ID, so it re-attaches on every rescan.
type Annotation struct {
	EntityID string   `json:"entity_id" doc:"Detected entity the annotation applies to."`
	Tags     []string `json:"tags,omitempty" doc:"User tags."`
	Notes    string   `json:"notes,omitempty" doc:"User notes (scrubbed)."`
	Disabled bool     `json:"disabled,omitempty" doc:"Disabled by the user."`
}

// Slug normalizes a name into an identity key: lower case, runs of
// non-alphanumerics collapsed to '-'. "Claude Code" -> "claude-code", which
// is also the registry id, so a manual entry and a detected agent with the
// same name merge into one entity.
func Slug(name string) string {
	var b []rune
	dash := false
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b = append(b, r)
			dash = false
		case r >= 'A' && r <= 'Z':
			b = append(b, r+'a'-'A')
			dash = false
		default:
			if len(b) > 0 && !dash {
				b = append(b, '-')
				dash = true
			}
		}
	}
	s := string(b)
	for len(s) > 0 && s[len(s)-1] == '-' {
		s = s[:len(s)-1]
	}
	return s
}
