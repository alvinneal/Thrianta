package inventory

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/alvinneal/Thrianta/internal/contracts"
)

// configView is the part of an MCP server definition whose change counts
// as "config changed".
type configView struct {
	Transport  string              `json:"transport,omitempty"`
	Command    string              `json:"command,omitempty"`
	Args       []string            `json:"args,omitempty"`
	URL        string              `json:"url,omitempty"`
	Cwd        string              `json:"cwd,omitempty"`
	EnvKeys    []string            `json:"env_keys,omitempty"`
	HeaderKeys []string            `json:"header_keys,omitempty"`
	Launcher   *contracts.Launcher `json:"launcher,omitempty"`
}

func cfgJSON(e contracts.Entity) string {
	a := e.Attributes
	b, _ := json.Marshal(configView{a.Transport, a.Command, a.Args, a.URL, a.Cwd, a.EnvKeys, a.HeaderKeys, a.Launcher})
	return string(b)
}

func launcherDesc(l *contracts.Launcher) string {
	if l == nil {
		return ""
	}
	s := l.Kind + " " + l.Package
	if l.Version != "" {
		s += "@" + l.Version
	}
	return s + " (pin: " + l.PinKind + ")"
}

func ptrBool(b *bool) string {
	if b == nil {
		return ""
	}
	return fmt.Sprint(*b)
}

// Runtime change fields: process start/stop rather than install or config.
const (
	FieldRunning   = "running"
	FieldEdgeState = "edge_state"
)

// IsRuntime reports whether a change only reflects processes starting or
// stopping.
func IsRuntime(c contracts.ChangeEvent) bool {
	return c.Field == FieldRunning || c.Field == FieldEdgeState
}

func isRunFlip(a, b contracts.Status) bool {
	return (a == contracts.StatusRunning && b == contracts.StatusPresent) || (a == contracts.StatusPresent && b == contracts.StatusRunning)
}

// Diff compares two consecutive inventories. Entity changes: added,
// removed, version, sha256 (except volatile config files), status, path,
// install origin, MCP server config, new unpinned launcher, credential
// value presence. Edge changes: added, removed, state.
func Diff(prev, cur contracts.Inventory, scanID string) []contracts.ChangeEvent {
	var out []contracts.ChangeEvent
	pm := map[string]contracts.Entity{}
	for _, e := range prev.Entities {
		pm[e.ID] = e
	}
	cm := map[string]contracts.Entity{}
	for _, e := range cur.Entities {
		cm[e.ID] = e
	}
	ch := func(t contracts.ChangeType, e contracts.Entity, field, before, after string) {
		out = append(out, contracts.ChangeEvent{Type: t, EntityID: e.ID, Name: e.Name, Kind: e.Kind, Field: field, Before: before, After: after, ScanID: scanID})
	}
	for _, e := range cur.Entities {
		p, ok := pm[e.ID]
		if !ok {
			ch(contracts.ChangeAdded, e, "", "", "")
			if e.Kind == contracts.KindMCPServer && e.Attributes.Unpinned {
				ch(contracts.ChangeChanged, e, "unpinned", "", launcherDesc(e.Attributes.Launcher))
			}
			continue
		}
		if p.Version != e.Version {
			ch(contracts.ChangeChanged, e, "version", p.Version, e.Version)
		}
		if p.SHA256 != e.SHA256 && !(e.Kind == contracts.KindConfigSource && e.Attributes.Volatile) {
			ch(contracts.ChangeChanged, e, "sha256", p.SHA256, e.SHA256)
		}
		if p.Status != e.Status {
			if isRunFlip(p.Status, e.Status) {
				ch(contracts.ChangeChanged, e, FieldRunning, fmt.Sprint(p.Status == contracts.StatusRunning), fmt.Sprint(e.Status == contracts.StatusRunning))
			} else {
				ch(contracts.ChangeChanged, e, "status", string(p.Status), string(e.Status))
			}
		}
		if p.Path != e.Path {
			ch(contracts.ChangeChanged, e, "path", p.Path, e.Path)
		}
		if p.InstallOrigin != e.InstallOrigin {
			ch(contracts.ChangeChanged, e, "install_origin", string(p.InstallOrigin), string(e.InstallOrigin))
		}
		if e.Kind == contracts.KindMCPServer {
			if a, b := cfgJSON(p), cfgJSON(e); a != b {
				ch(contracts.ChangeChanged, e, "config", a, b)
			}
			if !p.Attributes.Unpinned && e.Attributes.Unpinned {
				ch(contracts.ChangeChanged, e, "unpinned", launcherDesc(p.Attributes.Launcher), launcherDesc(e.Attributes.Launcher))
			}
		}
		if e.Kind == contracts.KindCredentialRef && ptrBool(p.Attributes.ValuePresent) != ptrBool(e.Attributes.ValuePresent) {
			ch(contracts.ChangeChanged, e, "value_present", ptrBool(p.Attributes.ValuePresent), ptrBool(e.Attributes.ValuePresent))
		}
		if e.Kind == contracts.KindAgent && strings.Join(p.Attributes.HookEvents, ",") != strings.Join(e.Attributes.HookEvents, ",") {
			ch(contracts.ChangeChanged, e, "hook_events", strings.Join(p.Attributes.HookEvents, ","), strings.Join(e.Attributes.HookEvents, ","))
		}
	}
	for _, p := range prev.Entities {
		if _, ok := cm[p.ID]; !ok {
			ch(contracts.ChangeRemoved, p, "", "", "")
		}
	}
	// edges
	names := map[string]string{}
	for _, e := range prev.Entities {
		names[e.ID] = e.Name
	}
	for _, e := range cur.Entities {
		names[e.ID] = e.Name
	}
	desc := func(e contracts.Edge) string {
		return fmt.Sprintf("%s --%s--> %s (%s)", names[e.From], e.Relation, names[e.To], e.State)
	}
	pe := map[string]contracts.Edge{}
	for _, e := range prev.Edges {
		pe[e.ID] = e
	}
	ce := map[string]contracts.Edge{}
	for _, e := range cur.Edges {
		ce[e.ID] = e
	}
	edgeCh := func(t contracts.ChangeType, e contracts.Edge, field, before, after string) {
		out = append(out, contracts.ChangeEvent{Type: t, EntityID: e.ID, Name: names[e.From] + " -> " + names[e.To], Field: field, Before: before, After: after, ScanID: scanID})
	}
	for _, e := range cur.Edges {
		if p, ok := pe[e.ID]; !ok {
			edgeCh(contracts.ChangeAdded, e, "edge", "", desc(e))
		} else if p.State != e.State {
			edgeCh(contracts.ChangeChanged, e, FieldEdgeState, string(p.State), string(e.State))
		}
	}
	for _, p := range prev.Edges {
		if _, ok := ce[p.ID]; !ok {
			edgeCh(contracts.ChangeRemoved, p, "edge", desc(p), "")
		}
	}
	rank := map[contracts.ChangeType]int{contracts.ChangeAdded: 0, contracts.ChangeRemoved: 1, contracts.ChangeChanged: 2}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if (a.Field == "edge" || a.Field == FieldEdgeState) != (b.Field == "edge" || b.Field == FieldEdgeState) {
			return b.Field == "edge" || b.Field == FieldEdgeState
		}
		if rank[a.Type] != rank[b.Type] {
			return rank[a.Type] < rank[b.Type]
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Field < b.Field
	})
	return out
}
