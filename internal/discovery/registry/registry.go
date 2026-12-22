// Package registry loads and validates the agent registry (registry/*.yaml).
package registry

import (
	"bytes"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	regdata "github.com/alvinneal/Thrianta/registry"
)

// PerOS maps "linux" | "darwin" | "windows" | "all" to path templates.
type PerOS map[string][]string

// For returns the templates that apply to goos ("all" first).
func (p PerOS) For(goos string) []string {
	return append(append([]string{}, p["all"]...), p[goos]...)
}

type Config struct {
	Role     string `yaml:"role"`
	Format   string `yaml:"format"`
	Scope    string `yaml:"scope"`
	Paths    PerOS  `yaml:"paths"`
	Volatile bool   `yaml:"volatile"`
	Verified *bool  `yaml:"verified"`
	Source   string `yaml:"source"`
}

type CoverageNote struct {
	Scope  string   `yaml:"scope"`
	Status string   `yaml:"status"`
	Reason string   `yaml:"reason"`
	OS     []string `yaml:"os"`
}

type Entry struct {
	ID                  string         `yaml:"id"`
	Name                string         `yaml:"name"`
	Kind                string         `yaml:"kind"`
	Role                string         `yaml:"role"` // "editor": hosts AI extensions rather than being an agent
	Binaries            []string       `yaml:"binaries"`
	ProcessNames        []string       `yaml:"process_names"`
	ExtensionIDs        []string       `yaml:"extension_ids"`
	MacApps             []string       `yaml:"mac_apps"`       // macOS application folder names, e.g. Claude.app
	MacBundleIDs        []string       `yaml:"mac_bundle_ids"` // CFBundleIdentifier of those applications
	MacAppsSource       string         `yaml:"mac_apps_source"`
	SupportsHooks       string         `yaml:"supports_hooks"`
	HookMechanism       string         `yaml:"hook_mechanism"`
	Verified            *bool          `yaml:"verified"`
	Source              string         `yaml:"source"`
	EnvCredentials      []string       `yaml:"env_credentials"`
	VendorInstallDirs   PerOS          `yaml:"vendor_install_dirs"`
	VendorInstallSource string         `yaml:"vendor_install_source"`
	Configs             []Config       `yaml:"configs"`
	CoverageNotes       []CoverageNote `yaml:"coverage_notes"`

	// Manual is set for entries synthesized from manual registrations.
	Manual bool `yaml:"-"`
	// EntityKind/IdentityKey override the agent entity identity (manual entries).
	EntityKind  string `yaml:"-"`
	IdentityKey string `yaml:"-"`
}

type Tool struct {
	Category string   `yaml:"category"`
	Names    []string `yaml:"names"`
	Agent    bool     `yaml:"agent"`
	Probe    bool     `yaml:"probe"`
}

// Extension is a known AI editor extension.
type Extension struct {
	ID    string `yaml:"id"`
	Agent string `yaml:"agent"`
	Name  string `yaml:"name"`
	// ProcessNames are helper processes the extension starts under the
	// editor; seeing one marks the extension running. Source says where
	// the names come from.
	ProcessNames []string `yaml:"process_names"`
	Source       string   `yaml:"source"`
}

// Identity says how to confirm, without running it, that a program with an
// agent's name is that agent (registry/identities.yaml).
type Identity struct {
	Name         string   `yaml:"name"`
	NPM          []string `yaml:"npm"`
	Python       []string `yaml:"python"`
	Go           []string `yaml:"go"`
	Paths        []string `yaml:"paths"`
	ConfirmDirs  PerOS    `yaml:"confirm_dirs"`
	ShimPaths    []string `yaml:"shim_paths"`
	Collides     bool     `yaml:"collides"`
	CollidesWith string   `yaml:"collides_with"`
	Verified     *bool    `yaml:"verified"`
	Source       string   `yaml:"source"`
}

type Registry struct {
	Entries    []Entry
	Tools      []Tool
	Extensions []Extension
	Identities map[string]Identity // by lower-case program name
}

// ExtensionByID finds a known extension (case-insensitive id).
func (r *Registry) ExtensionByID(id string) (Extension, bool) {
	for _, e := range r.Extensions {
		if strings.EqualFold(e.ID, id) {
			return e, true
		}
	}
	return Extension{}, false
}

var (
	Roles   = map[string]bool{"mcp": true, "settings": true, "hooks": true, "presence": true, "credentials": true, "models": true}
	Formats = map[string]bool{"claude_json": true, "mcp_json": true, "gemini_settings": true, "vscode_mcp": true, "vscode_settings": true,
		"opencode": true, "codex_toml": true, "hooks_json": true, "json": true, "yaml": true, "toml": true, "dir": true}
	Scopes  = map[string]bool{"user": true, "project": true, "managed": true, "system": true}
	oses    = map[string]bool{"all": true, "linux": true, "darwin": true, "windows": true}
	idRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9\-]*$`)
	hookVal = map[string]bool{"true": true, "false": true, "unknown": true}
)

// ValidationError lists every problem in the registry.
type ValidationError struct{ Problems []string }

func (v *ValidationError) Error() string {
	return "registry invalid:\n  " + strings.Join(v.Problems, "\n  ")
}

// Load reads the embedded registry.
func Load() (*Registry, error) { return LoadFS(regdata.FS) }

// LoadFS reads every *.yaml in the root of fsys.
func LoadFS(fsys fs.FS) (*Registry, error) {
	files, err := fs.Glob(fsys, "*.yaml")
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	r := &Registry{}
	var problems []string
	for _, f := range files {
		b, err := fs.ReadFile(fsys, f)
		if err != nil {
			return nil, err
		}
		if f == "extensions.yaml" {
			var doc struct {
				Source     string      `yaml:"source"`
				Extensions []Extension `yaml:"extensions"`
			}
			if err := strictUnmarshal(b, &doc); err != nil {
				problems = append(problems, fmt.Sprintf("%s: %v", f, err))
				continue
			}
			r.Extensions = append(r.Extensions, doc.Extensions...)
			continue
		}
		if f == "identities.yaml" {
			var doc struct {
				Identities []Identity `yaml:"identities"`
			}
			if err := strictUnmarshal(b, &doc); err != nil {
				problems = append(problems, fmt.Sprintf("%s: %v", f, err))
				continue
			}
			r.Identities = map[string]Identity{}
			for _, id := range doc.Identities {
				k := strings.ToLower(id.Name)
				switch {
				case k == "":
					problems = append(problems, "identities.yaml: entry without name")
				case id.Verified == nil || id.Source == "":
					problems = append(problems, fmt.Sprintf("identities.yaml: %s needs verified and source", id.Name))
				case id.Collides && id.CollidesWith == "":
					problems = append(problems, fmt.Sprintf("identities.yaml: %s collides: say with what (collides_with)", id.Name))
				}
				if _, dup := r.Identities[k]; dup {
					problems = append(problems, fmt.Sprintf("identities.yaml: duplicate %s", id.Name))
				}
				for osk := range id.ConfirmDirs {
					if !oses[osk] {
						problems = append(problems, fmt.Sprintf("identities.yaml: %s: unknown os key %q", id.Name, osk))
					}
				}
				r.Identities[k] = id
			}
			continue
		}
		if f == "tools.yaml" {
			var doc struct {
				Tools []Tool `yaml:"tools"`
			}
			if err := strictUnmarshal(b, &doc); err != nil {
				problems = append(problems, fmt.Sprintf("%s: %v", f, err))
				continue
			}
			r.Tools = append(r.Tools, doc.Tools...)
			continue
		}
		var e Entry
		if err := strictUnmarshal(b, &e); err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", f, err))
			continue
		}
		problems = append(problems, validate(f, &e)...)
		r.Entries = append(r.Entries, e)
	}
	seen := map[string]string{}
	for _, e := range r.Entries {
		if prev, ok := seen[e.ID]; ok {
			problems = append(problems, fmt.Sprintf("duplicate id %q (also %s)", e.ID, prev))
		}
		seen[e.ID] = e.Name
	}
	for _, x := range r.Extensions {
		if x.Agent != "" {
			if _, ok := seen[x.Agent]; !ok {
				problems = append(problems, fmt.Sprintf("extensions.yaml: %s refers to unknown agent %q", x.ID, x.Agent))
			}
		}
	}
	for i, t := range r.Tools {
		if t.Category == "" || len(t.Names) == 0 {
			problems = append(problems, fmt.Sprintf("tools.yaml: entry %d needs category and names", i))
		}
	}
	if len(problems) > 0 {
		return nil, &ValidationError{problems}
	}
	return r, nil
}

func strictUnmarshal(b []byte, v any) error {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	return dec.Decode(v)
}

func validate(file string, e *Entry) []string {
	var p []string
	add := func(f string, a ...any) { p = append(p, file+": "+fmt.Sprintf(f, a...)) }
	if !idRE.MatchString(e.ID) {
		add("id %q must be lower-case kebab", e.ID)
	}
	if e.Name == "" {
		add("name required")
	}
	if e.Kind != "agent" && e.Kind != "integration" {
		add("kind must be agent or integration, got %q", e.Kind)
	}
	if e.Role != "" && e.Role != "editor" {
		add("role must be empty or editor, got %q", e.Role)
	}
	if !hookVal[e.SupportsHooks] {
		add("supports_hooks must be true, false or unknown (quoted), got %q", e.SupportsHooks)
	}
	if e.Verified == nil {
		add("verified is required")
	}
	if e.Source == "" {
		add("source note is required")
	}
	for i, c := range e.Configs {
		at := fmt.Sprintf("configs[%d]", i)
		if !Roles[c.Role] {
			add("%s: unknown role %q", at, c.Role)
		}
		if !Formats[c.Format] {
			add("%s: unknown format %q", at, c.Format)
		}
		if !Scopes[c.Scope] {
			add("%s: unknown scope %q", at, c.Scope)
		}
		if c.Verified == nil {
			add("%s: verified is required", at)
		}
		if c.Source == "" {
			add("%s: source note is required", at)
		}
		if len(c.Paths) == 0 {
			add("%s: no paths", at)
		}
		for osk, list := range c.Paths {
			if !oses[osk] {
				add("%s: unknown os key %q", at, osk)
			}
			for _, t := range list {
				proj := strings.HasPrefix(t, "{project}/")
				if (c.Scope == "project") != proj {
					add("%s: project-scoped paths must start with {project}/ (and only they): %q", at, t)
				}
			}
		}
	}
	for osk := range e.VendorInstallDirs {
		if !oses[osk] {
			add("vendor_install_dirs: unknown os key %q", osk)
		}
	}
	if len(e.VendorInstallDirs) > 0 && e.VendorInstallSource == "" {
		add("vendor_install_source is required when vendor_install_dirs is set")
	}
	for _, a := range e.MacApps {
		if !strings.HasSuffix(a, ".app") || strings.Contains(a, "/") {
			add("mac_apps: %q must be an application folder name ending in .app", a)
		}
	}
	if len(e.MacApps)+len(e.MacBundleIDs) > 0 && e.MacAppsSource == "" {
		add("mac_apps_source is required when mac_apps or mac_bundle_ids is set")
	}
	for _, n := range e.CoverageNotes {
		if n.Status != "partial" && n.Status != "unavailable" && n.Status != "complete" {
			add("coverage note %q: bad status %q", n.Scope, n.Status)
		}
	}
	return p
}

// IsVerified reports a config's effective verification flag.
func (c Config) IsVerified(e Entry) bool {
	if c.Verified != nil {
		return *c.Verified
	}
	return e.Verified != nil && *e.Verified
}

// ByID returns the entry with the given id.
func (r *Registry) ByID(id string) (Entry, bool) {
	for _, e := range r.Entries {
		if e.ID == id {
			return e, true
		}
	}
	return Entry{}, false
}

// AgentForBinary maps a binary basename to a registry entry id.
func (r *Registry) AgentForBinary(name string) (string, bool) {
	for _, e := range r.Entries {
		for _, b := range e.Binaries {
			if strings.EqualFold(b, name) {
				return e.ID, true
			}
		}
	}
	return "", false
}

// ProbeAllowlist returns binaries allowed for --probe-versions.
func (r *Registry) ProbeAllowlist() []string {
	var out []string
	for _, t := range r.Tools {
		if t.Probe {
			out = append(out, t.Names...)
		}
	}
	return out
}
