// Package inventory merges detected results with manual entries and user
// annotations, computes changes between scans and renders the graph.
package inventory

import (
	"errors"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/fsview"
)

const scannerManual = "manual"

// ReconcileInput bundles what Reconcile needs.
type ReconcileInput struct {
	Detected    contracts.Inventory
	Manual      []contracts.ManualEntry
	Annotations map[string]contracts.Annotation
	Previous    contracts.Inventory // for first_seen
	SeenAt      time.Time           // scan time used for last_seen
	FS          fsview.FS           // to check declared manual paths (read-only)
}

// Reconcile produces the final inventory. Manual entries are never dropped:
// if a scan detects the same identity, the two merge into one entity that
// keeps the manual name, tags and notes and gains the detection evidence.
func Reconcile(in ReconcileInput) contracts.Inventory {
	ents := map[string]*contracts.Entity{}
	var order []string
	for _, e := range in.Detected.Entities {
		x := e
		ents[x.ID] = &x
		order = append(order, x.ID)
	}
	for _, m := range in.Manual {
		if cur, ok := ents[m.ID]; ok {
			mergeManual(cur, m)
			continue
		}
		e := manualEntity(m, in.FS)
		ents[e.ID] = &e
		order = append(order, e.ID)
	}
	for id, a := range in.Annotations {
		e, ok := ents[id]
		if !ok {
			continue
		}
		e.Tags = append(e.Tags, a.Tags...)
		if a.Notes != "" {
			e.Notes = a.Notes
		}
		if a.Disabled {
			e.Status = contracts.StatusDisabled
			e.Evidence = append(e.Evidence, contracts.Evidence{Scanner: scannerManual, Fact: "disabled by user", Basis: contracts.BasisDeclared})
		}
	}
	prev := map[string]contracts.Entity{}
	for _, e := range in.Previous.Entities {
		prev[e.ID] = e
	}
	out := contracts.Inventory{SchemaVersion: contracts.SchemaVersion, ScanID: in.Detected.ScanID, Entities: []contracts.Entity{}, Edges: []contracts.Edge{}, Coverage: in.Detected.Coverage}
	if out.Coverage == nil {
		out.Coverage = []contracts.CoverageEntry{}
	}
	sort.Strings(order)
	for _, id := range order {
		e := ents[id]
		e.Tags = uniqSorted(e.Tags)
		if p, ok := prev[id]; ok && !p.FirstSeen.IsZero() {
			e.FirstSeen = p.FirstSeen
		}
		if p, ok := prev[id]; ok && e.Version == "" && p.Version != "" && e.SHA256 != "" && p.SHA256 == e.SHA256 {
			// keep a version learned by an earlier --probe-versions while the
			// binary is byte-for-byte unchanged
			e.Version = p.Version
			e.Evidence = append(e.Evidence, contracts.Evidence{Scanner: "reconcile", Fact: "version " + p.Version + " carried over from an earlier scan (binary hash unchanged)", Basis: contracts.BasisInferred, Ref: contracts.Ref{File: e.Path}})
		}
		if e.FirstSeen.IsZero() {
			e.FirstSeen = in.SeenAt
		}
		e.LastSeen = in.SeenAt
		if e.LastSeen.Before(e.FirstSeen) {
			e.LastSeen = e.FirstSeen // manual entry registered after the last scan
		}
		out.Entities = append(out.Entities, *e)
	}
	for _, ed := range in.Detected.Edges {
		if ents[ed.From] != nil && ents[ed.To] != nil {
			out.Edges = append(out.Edges, ed)
		}
	}
	inheritVersions(&out)
	return out
}

// inheritVersions gives an agent without a version the version of the
// executable on the search path that launches it (configured edge).
func inheritVersions(inv *contracts.Inventory) {
	idx := map[string]int{}
	for i, e := range inv.Entities {
		idx[e.ID] = i
	}
	for _, ed := range inv.Edges {
		if ed.Relation != contracts.RelLaunches || ed.State == contracts.EdgeObserved {
			continue
		}
		fi, ok1 := idx[ed.From]
		ti, ok2 := idx[ed.To]
		if !ok1 || !ok2 {
			continue
		}
		from, to := inv.Entities[fi], &inv.Entities[ti]
		if from.Kind == contracts.KindExecutable && to.Version == "" && from.Version != "" {
			to.Version = from.Version
			to.Evidence = append(to.Evidence, contracts.Evidence{Scanner: "reconcile", Fact: "version taken from its executable " + from.Path, Basis: contracts.BasisInferred, Ref: contracts.Ref{File: from.Path}})
		}
	}
}

func mergeManual(e *contracts.Entity, m contracts.ManualEntry) {
	e.Origin = contracts.OriginManual
	e.Attributes.Detected = true
	if m.Name != "" {
		e.Name = m.Name
	}
	if e.Version == "" {
		e.Version = m.Version
	}
	e.Tags = append(e.Tags, m.Tags...)
	e.Notes = m.Notes
	if len(m.LaunchCommand) > 0 {
		e.Attributes.LaunchCommand = strings.Join(m.LaunchCommand, " ")
	}
	e.Attributes.ConfigPaths = append(e.Attributes.ConfigPaths, m.ConfigPaths...)
	e.Attributes.MCPFormat = m.MCPFormat
	e.Evidence = append(e.Evidence, contracts.Evidence{Scanner: scannerManual, Fact: "registered manually; also detected by scan", Basis: contracts.BasisDeclared})
	if m.Disabled {
		e.Status = contracts.StatusDisabled
		e.Evidence = append(e.Evidence, contracts.Evidence{Scanner: scannerManual, Fact: "disabled by user", Basis: contracts.BasisDeclared})
	}
}

func manualEntity(m contracts.ManualEntry, f fsview.FS) contracts.Entity {
	e := contracts.NewEntity(m.Kind, m.IdentityKey, m.Name)
	e.Origin = contracts.OriginManual
	e.InstallOrigin = contracts.InstallManual
	e.Version = m.Version
	e.Path = m.Executable
	e.Tags = append([]string{}, m.Tags...)
	e.Notes = m.Notes
	e.FirstSeen = m.CreatedAt
	if len(m.LaunchCommand) > 0 {
		e.Attributes.LaunchCommand = strings.Join(m.LaunchCommand, " ")
	}
	e.Attributes.ConfigPaths = append([]string{}, m.ConfigPaths...)
	e.Attributes.MCPFormat = m.MCPFormat
	e.Evidence = []contracts.Evidence{{Scanner: scannerManual, Fact: "registered manually", Basis: contracts.BasisDeclared}}
	missing := false
	check := func(p, what string) {
		if p == "" || f == nil {
			return
		}
		_, err := f.Stat(p)
		switch {
		case err == nil:
			e.Evidence = append(e.Evidence, contracts.Evidence{Scanner: scannerManual, Fact: "declared " + what + " exists", Basis: contracts.BasisObserved, Ref: contracts.Ref{File: p}})
		case errors.Is(err, fs.ErrNotExist):
			missing = true
			e.Evidence = append(e.Evidence, contracts.Evidence{Scanner: scannerManual, Fact: "declared " + what + " not found", Basis: contracts.BasisObserved, Ref: contracts.Ref{File: p}})
		default:
			e.Evidence = append(e.Evidence, contracts.Evidence{Scanner: scannerManual, Fact: "declared " + what + " could not be checked: permission denied or unreadable", Basis: contracts.BasisObserved, Ref: contracts.Ref{File: p}})
		}
	}
	check(m.Executable, "executable")
	for _, c := range m.ConfigPaths {
		check(c, "config file")
	}
	if missing {
		e.Status = contracts.StatusMissing
	}
	if m.Disabled {
		e.Status = contracts.StatusDisabled
	}
	return e
}

func uniqSorted(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	m := map[string]bool{}
	var out []string
	for _, x := range s {
		x = strings.TrimSpace(x)
		if x != "" && !m[x] {
			m[x] = true
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}
