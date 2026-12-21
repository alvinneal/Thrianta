package cli

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/alvinneal/Thrianta/internal/audit"
	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/discovery"
	"github.com/alvinneal/Thrianta/internal/fsview"
	"github.com/alvinneal/Thrianta/internal/inventory"
	"github.com/alvinneal/Thrianta/internal/redact"
	"github.com/alvinneal/Thrianta/internal/store"
)

// manualFile is the YAML accepted by 'inventory add --file'.
// maxManualFile bounds 'inventory add --file' input.
const maxManualFile = 256 << 10

var quotedValue = regexp.MustCompile("`[^`]*`")

type manualFile struct {
	Name          string    `yaml:"name"`
	Kind          string    `yaml:"kind"`
	IdentityKey   string    `yaml:"identity_key"`
	Version       string    `yaml:"version"`
	Executable    string    `yaml:"executable"`
	LaunchCommand yaml.Node `yaml:"launch_command"`
	ConfigPaths   []string  `yaml:"config_paths"`
	MCPFormat     string    `yaml:"mcp_format"`
	Tags          []string  `yaml:"tags"`
	Notes         string    `yaml:"notes"`
	Disabled      bool      `yaml:"disabled"`
}

var manualFormats = map[string]bool{"mcp_json": true, "claude_json": true, "gemini_settings": true, "vscode_mcp": true, "vscode_settings": true, "opencode": true, "codex_toml": true}

// splitCommand splits a command line like a POSIX shell would for quoting
// purposes only. Nothing is ever executed.
func splitCommand(s string) ([]string, error) {
	var out []string
	var cur strings.Builder
	inSingle, inDouble, esc, have := false, false, false, false
	for _, r := range s {
		switch {
		case esc:
			cur.WriteRune(r)
			esc = false
		case r == '\\' && !inSingle:
			esc, have = true, true
		case r == '\'' && !inDouble:
			inSingle, have = !inSingle, true
		case r == '"' && !inSingle:
			inDouble, have = !inDouble, true
		case (r == ' ' || r == '\t' || r == '\n') && !inSingle && !inDouble:
			if have {
				out = append(out, cur.String())
				cur.Reset()
				have = false
			}
		default:
			cur.WriteRune(r)
			have = true
		}
	}
	if inSingle || inDouble {
		return nil, errors.New("unterminated quote in launch command")
	}
	if have {
		out = append(out, cur.String())
	}
	return out, nil
}

// scrubText redacts token-looking words in user-authored free text.
func scrubText(s string) string {
	words := strings.Fields(s)
	changed := false
	for i, w := range words {
		if v := redact.Value(w); v != w {
			words[i], changed = v, true
		}
	}
	if !changed {
		return strings.TrimSpace(s)
	}
	return strings.Join(words, " ")
}

func (a *App) normalizeManual(m *contracts.ManualEntry, launch string, launchSet bool) error {
	m.Name = strings.TrimSpace(m.Name)
	if m.Name == "" {
		return usageError{"name is required"}
	}
	if m.Kind == "" {
		m.Kind = contracts.KindAgent
	}
	if !m.Kind.Valid() {
		return usageError{fmt.Sprintf("unknown kind %q", m.Kind)}
	}
	if m.IdentityKey == "" {
		m.IdentityKey = contracts.Slug(m.Name)
	}
	if m.IdentityKey == "" {
		return usageError{"name must contain letters or digits"}
	}
	m.ID = contracts.EntityID(m.Kind, m.IdentityKey)
	r := a.resolver()
	expand := func(p string) (string, error) {
		if p == "" {
			return "", nil
		}
		if x, ok := r.Expand(p); ok {
			return x, nil
		}
		ap, err := absPath(a.Cwd, p)
		if err != nil {
			return "", err
		}
		return ap, nil
	}
	var err error
	if m.Executable, err = expand(m.Executable); err != nil {
		return err
	}
	for i, c := range m.ConfigPaths {
		if m.ConfigPaths[i], err = expand(c); err != nil {
			return err
		}
	}
	if m.MCPFormat != "" && !manualFormats[m.MCPFormat] {
		return usageError{fmt.Sprintf("unknown mcp format %q (one of mcp_json, claude_json, gemini_settings, vscode_mcp, vscode_settings, opencode, codex_toml)", m.MCPFormat)}
	}
	if len(m.ConfigPaths) > 0 && m.MCPFormat == "" {
		m.MCPFormat = "mcp_json"
	}
	if launchSet {
		args, err := splitCommand(launch)
		if err != nil {
			return usageError{err.Error()}
		}
		if len(args) > 0 {
			red, _ := redact.Args(args[1:])
			m.LaunchCommand = append([]string{redact.Value(args[0])}, red...)
		} else {
			m.LaunchCommand = nil
		}
	}
	m.Notes = scrubText(m.Notes)
	for i, t := range m.Tags {
		m.Tags[i] = scrubText(t)
	}
	m.Version = redact.Value(strings.TrimSpace(m.Version))
	return nil
}

func (a *App) invAdd(args []string) error {
	fs := a.flags("inventory add")
	file := fs.String("file", "", "YAML file describing the entry")
	name := fs.String("name", "", "display name (also the identity: 'Claude Code' merges with the detected Claude Code)")
	kind := fs.String("kind", "agent", "entity kind")
	exe := fs.String("exec", "", "executable path")
	launch := fs.String("launch", "", "launch command line (never executed)")
	format := fs.String("mcp-format", "", "MCP config format of --config files")
	notes := fs.String("notes", "", "free-text notes")
	version := fs.String("version", "", "version")
	var configs, tags multiFlag
	fs.Var(&configs, "config", "config file path (repeatable)")
	fs.Var(&tags, "tag", "tag (repeatable)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError{"inventory add: unexpected arguments " + strings.Join(pos, " ")}
	}
	var m contracts.ManualEntry
	launchStr, launchSet := *launch, *launch != ""
	if *file != "" {
		if *name != "" || *exe != "" || len(configs) > 0 {
			return usageError{"use either --file or flags, not both"}
		}
		raw, err := fsview.ReadFile(fsview.Host(), filepath.ToSlash(*file), maxManualFile)
		if err != nil {
			return err
		}
		var mf manualFile
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		dec.KnownFields(true)
		if err := dec.Decode(&mf); err != nil {
			// yaml errors can quote values from the file; never echo them
			return fmt.Errorf("%s: invalid manual entry: %s", *file, quotedValue.ReplaceAllString(err.Error(), "`<value>`"))
		}
		m = contracts.ManualEntry{Name: mf.Name, Kind: contracts.Kind(mf.Kind), IdentityKey: mf.IdentityKey, Version: mf.Version, Executable: mf.Executable,
			ConfigPaths: mf.ConfigPaths, MCPFormat: mf.MCPFormat, Tags: mf.Tags, Notes: mf.Notes, Disabled: mf.Disabled}
		switch mf.LaunchCommand.Kind {
		case yaml.ScalarNode:
			launchStr, launchSet = mf.LaunchCommand.Value, true
		case yaml.SequenceNode:
			var list []string
			if err := mf.LaunchCommand.Decode(&list); err != nil {
				return err
			}
			red, _ := redact.Args(list)
			m.LaunchCommand = red
		}
	} else {
		m = contracts.ManualEntry{Name: *name, Kind: contracts.Kind(*kind), Version: *version, Executable: *exe, ConfigPaths: configs, MCPFormat: *format, Tags: tags, Notes: *notes}
	}
	if err := a.normalizeManual(&m, launchStr, launchSet); err != nil {
		return err
	}
	if err := a.open(); err != nil {
		return err
	}
	if _, err := a.st.GetManual(m.ID); err == nil {
		return fmt.Errorf("%q is already registered (id %s); use 'thrianta inventory edit'", m.Name, m.ID[:12])
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	now := time.Now().UTC()
	m.CreatedAt, m.UpdatedAt = now, now
	actor := a.Actor()
	if err := a.st.PutManual(m, actor); err != nil {
		return err
	}
	if _, err := a.log.Append(actor, audit.TypeManualAdd, m); err != nil {
		return err
	}
	inv, err := a.materialize()
	if err != nil {
		return err
	}
	e, _ := resolve(inv, m.ID)
	if a.json {
		return a.printJSON(map[string]any{"added": m, "entity": e})
	}
	merged := ""
	if e.Attributes.Detected {
		merged = " (merged with the detected entity of the same identity)"
	}
	fmt.Fprintf(a.Out, "Registered %s %q as %s%s\n", m.Kind, m.Name, m.ID[:12], merged)
	if len(m.ConfigPaths) > 0 || m.Executable != "" {
		fmt.Fprintln(a.Out, "Its declared executable and config files are inspected on the next 'thrianta scan'.")
	}
	return nil
}

// materialize rebuilds the current inventory from the latest scan's
// detected results plus manual entries and annotations.
func (a *App) materialize() (contracts.Inventory, error) {
	var detected contracts.Inventory
	seen := time.Now().UTC()
	if sc, err := a.st.LatestCompleteScan(); err == nil {
		if detected, err = a.st.Detected(sc.ID); err != nil {
			return detected, err
		}
		detected.ScanID = sc.ID
		seen = sc.Finished
	} else if !errors.Is(err, store.ErrNotFound) {
		return detected, err
	}
	cur, err := a.st.Current()
	if err != nil {
		return cur, err
	}
	manual, err := a.st.ManualEntries()
	if err != nil {
		return cur, err
	}
	ann, err := a.st.Annotations()
	if err != nil {
		return cur, err
	}
	final := inventory.Reconcile(inventory.ReconcileInput{Detected: detected, Manual: manual, Annotations: ann, Previous: cur, SeenAt: seen, FS: a.viewFS()})
	return final, a.st.ReplaceCurrent(final)
}

// viewFS is the filesystem used to check declared manual paths: the host,
// or whatever a test's ScanHook substitutes.
func (a *App) viewFS() fsview.FS {
	in := &discovery.Input{FS: fsview.Host()}
	if a.ScanHook != nil {
		a.ScanHook(&ScanSetup{Input: in})
	}
	return in.FS
}

// target resolves a reference and returns the entity and, if any, its
// manual entry.
func (a *App) target(ref string) (contracts.Entity, *contracts.ManualEntry, error) {
	inv, err := a.st.Current()
	if err != nil {
		return contracts.Entity{}, nil, err
	}
	e, err := resolve(inv, ref)
	if err != nil {
		return e, nil, err
	}
	m, err := a.st.GetManual(e.ID)
	if errors.Is(err, store.ErrNotFound) {
		return e, nil, nil
	}
	if err != nil {
		return e, nil, err
	}
	return e, &m, nil
}

func (a *App) invEdit(args []string) error {
	fs := a.flags("inventory edit")
	name := fs.String("name", "", "display name (the id stays the same)")
	exe := fs.String("exec", "", "executable path")
	launch := fs.String("launch", "", "launch command line")
	format := fs.String("mcp-format", "", "MCP config format")
	notes := fs.String("notes", "", "notes")
	version := fs.String("version", "", "version")
	var configs multiFlag
	fs.Var(&configs, "config", "config file path (repeatable; replaces the list)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError{"inventory edit: exactly one id or name required"}
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	delete(set, "json")
	delete(set, "data-dir")
	if len(set) == 0 {
		return usageError{"inventory edit: nothing to change"}
	}
	if err := a.open(); err != nil {
		return err
	}
	e, m, err := a.target(pos[0])
	if err != nil {
		return err
	}
	if m == nil {
		return fmt.Errorf("%q (%s) was detected by a scan, not registered by hand; detected facts cannot be edited. Use 'inventory tag'/'disable', or 'inventory add --name %q' to attach a manual entry", e.Name, e.ID[:12], e.Name)
	}
	before := *m
	if set["name"] {
		m.Name = *name
	}
	if set["exec"] {
		m.Executable = *exe
	}
	if set["mcp-format"] {
		m.MCPFormat = *format
	}
	if set["notes"] {
		m.Notes = *notes
	}
	if set["version"] {
		m.Version = *version
	}
	if set["config"] {
		m.ConfigPaths = configs
	}
	id, key := m.ID, m.IdentityKey
	if err := a.normalizeManual(m, *launch, set["launch"]); err != nil {
		return err
	}
	m.ID, m.IdentityKey = id, key // identity is stable across renames
	m.UpdatedAt = time.Now().UTC()
	actor := a.Actor()
	if err := a.st.PutManual(*m, actor); err != nil {
		return err
	}
	if _, err := a.log.Append(actor, audit.TypeManualEdit, map[string]any{"id": m.ID, "before": before, "after": m}); err != nil {
		return err
	}
	if _, err := a.materialize(); err != nil {
		return err
	}
	if a.json {
		return a.printJSON(map[string]any{"edited": m})
	}
	fmt.Fprintf(a.Out, "Updated %q (%s)\n", m.Name, m.ID[:12])
	return nil
}

func (a *App) invTag(args []string) error {
	fs := a.flags("inventory tag")
	remove := fs.Bool("remove", false, "remove the tags instead of adding them")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) < 2 {
		return usageError{"inventory tag: an id or name and at least one tag are required"}
	}
	if err := a.open(); err != nil {
		return err
	}
	e, m, err := a.target(pos[0])
	if err != nil {
		return err
	}
	var tags []string
	for _, t := range pos[1:] {
		if t = scrubText(t); t != "" {
			tags = append(tags, t)
		}
	}
	apply := func(cur []string) []string {
		set := map[string]bool{}
		for _, t := range cur {
			set[t] = true
		}
		for _, t := range tags {
			set[t] = !*remove
		}
		var out []string
		for _, t := range sortedKeys(set) {
			if set[t] {
				out = append(out, t)
			}
		}
		return out
	}
	actor := a.Actor()
	var result []string
	if m != nil {
		m.Tags = apply(m.Tags)
		m.UpdatedAt = time.Now().UTC()
		result = m.Tags
		if err := a.st.PutManual(*m, actor); err != nil {
			return err
		}
		if _, err := a.log.Append(actor, audit.TypeManualEdit, map[string]any{"id": m.ID, "tags": m.Tags}); err != nil {
			return err
		}
	} else {
		anns, err := a.st.Annotations()
		if err != nil {
			return err
		}
		an := anns[e.ID]
		an.EntityID = e.ID
		an.Tags = apply(an.Tags)
		result = an.Tags
		if err := a.st.PutAnnotation(an, actor); err != nil {
			return err
		}
		if _, err := a.log.Append(actor, audit.TypeAnnotate, an); err != nil {
			return err
		}
	}
	if _, err := a.materialize(); err != nil {
		return err
	}
	if a.json {
		return a.printJSON(map[string]any{"id": e.ID, "tags": orEmpty(result)})
	}
	fmt.Fprintf(a.Out, "%s tags: %s\n", e.Name, orDash(strings.Join(result, ", ")))
	return nil
}

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (a *App) invDisable(args []string) error {
	fs := a.flags("inventory disable")
	enable := fs.Bool("enable", false, "re-enable instead")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError{"inventory disable: exactly one id or name required"}
	}
	if err := a.open(); err != nil {
		return err
	}
	e, m, err := a.target(pos[0])
	if err != nil {
		return err
	}
	actor := a.Actor()
	if m != nil {
		m.Disabled = !*enable
		m.UpdatedAt = time.Now().UTC()
		if err := a.st.PutManual(*m, actor); err != nil {
			return err
		}
		if _, err := a.log.Append(actor, audit.TypeManualEdit, map[string]any{"id": m.ID, "disabled": m.Disabled}); err != nil {
			return err
		}
	} else {
		anns, err := a.st.Annotations()
		if err != nil {
			return err
		}
		an := anns[e.ID]
		an.EntityID = e.ID
		an.Disabled = !*enable
		if err := a.st.PutAnnotation(an, actor); err != nil {
			return err
		}
		if _, err := a.log.Append(actor, audit.TypeAnnotate, an); err != nil {
			return err
		}
	}
	inv, err := a.materialize()
	if err != nil {
		return err
	}
	e2, _ := resolve(inv, e.ID)
	if a.json {
		return a.printJSON(map[string]any{"id": e.ID, "status": e2.Status})
	}
	verb := "Disabled"
	if *enable {
		verb = "Enabled"
	}
	fmt.Fprintf(a.Out, "%s %q (%s); status now %s\n", verb, e.Name, e.ID[:12], e2.Status)
	return nil
}

func (a *App) invRemove(args []string) error {
	fs := a.flags("inventory remove")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError{"inventory remove: exactly one id or name required"}
	}
	if err := a.open(); err != nil {
		return err
	}
	e, m, err := a.target(pos[0])
	if err != nil {
		return err
	}
	if m == nil {
		return fmt.Errorf("%q (%s) was detected by a scan and would reappear on the next scan; use 'thrianta inventory disable' instead", e.Name, e.ID[:12])
	}
	if err := a.st.DeleteManual(m.ID); err != nil {
		return err
	}
	actor := a.Actor()
	if _, err := a.log.Append(actor, audit.TypeManualRemove, map[string]string{"id": m.ID, "name": m.Name}); err != nil {
		return err
	}
	if _, err := a.materialize(); err != nil {
		return err
	}
	stays := ""
	if e.Attributes.Detected {
		stays = "; the detected entity remains"
	}
	if a.json {
		return a.printJSON(map[string]any{"removed": m.ID, "detected_entity_remains": e.Attributes.Detected})
	}
	fmt.Fprintf(a.Out, "Removed manual entry %q (%s)%s\n", m.Name, m.ID[:12], stays)
	return nil
}
