// Package discovery implements the read-only scanners and the orchestrator
// that merges their results into one inventory.
//
// Every scanner implements Scanner, takes a rooted filesystem view and an
// environment map through Input, and is pure over its inputs (plus the
// results of scanners that ran before it), so it runs unchanged against
// fixtures.
package discovery

import (
	"context"
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/discovery/registry"
	"github.com/alvinneal/Thrianta/internal/fsview"
	"github.com/alvinneal/Thrianta/internal/platform"
	"github.com/alvinneal/Thrianta/internal/runner"
)

// Input is everything a scanner may look at.
type Input struct {
	OS       string
	FS       fsview.FS
	Env      map[string]string
	Paths    platform.PathResolver
	Registry *registry.Registry
	Manual   []contracts.ManualEntry
	Projects []string // extra project dirs whose project-scoped configs are checked
	Procs    platform.ProcessLister
	Exts     platform.ExtensionLocator
	Runner   runner.Runner
	// ProbeVersions enables allowlisted "<bin> --version" through Runner.
	ProbeVersions bool
	// RequireExecBit makes the executable scanner require a POSIX exec bit.
	// Fixture views disable it because git on Windows does not keep modes.
	RequireExecBit bool

	idents *identCache // identity verdicts, shared by the scanners of one scan
}

// Result is what a scanner returns.
type Result struct {
	Entities []contracts.Entity        `json:"entities"`
	Edges    []contracts.Edge          `json:"edges"`
	Coverage []contracts.CoverageEntry `json:"coverage"`
}

// Scanner is implemented by every scanner.
type Scanner interface {
	Name() string
	Scan(ctx context.Context, in *Input, prior *Result) (*Result, error)
}

// ---- builder: accumulates and merges facts ----

type builder struct {
	ents  map[string]*contracts.Entity
	edges map[string]*contracts.Edge
	cov   map[string]contracts.CoverageEntry
}

func newBuilder() *builder {
	return &builder{ents: map[string]*contracts.Entity{}, edges: map[string]*contracts.Edge{}, cov: map[string]contracts.CoverageEntry{}}
}

func (b *builder) entity(e contracts.Entity) *contracts.Entity {
	if cur, ok := b.ents[e.ID]; ok {
		mergeEntity(cur, e)
		return cur
	}
	c := e
	if c.Evidence == nil {
		c.Evidence = []contracts.Evidence{}
	}
	c.Evidence = dedupeEvidence(c.Evidence)
	b.ents[e.ID] = &c
	return &c
}

func (b *builder) get(id string) *contracts.Entity { return b.ents[id] }

func (b *builder) edge(from string, rel contracts.Relation, to string, state contracts.EdgeState, ev ...contracts.Evidence) {
	if from == "" || to == "" || from == to {
		return
	}
	id := contracts.EdgeID(from, rel, to)
	if cur, ok := b.edges[id]; ok {
		cur.State = contracts.MergeState(cur.State, state)
		cur.Evidence = dedupeEvidence(append(cur.Evidence, ev...))
		return
	}
	e := contracts.NewEdge(from, rel, to, state, dedupeEvidence(ev)...)
	if e.Evidence == nil {
		e.Evidence = []contracts.Evidence{}
	}
	b.edges[id] = &e
}

func (b *builder) addEdge(e contracts.Edge) { b.edge(e.From, e.Relation, e.To, e.State, e.Evidence...) }

func (b *builder) cover(scanner, scope string, st contracts.CoverageStatus, reason string) {
	k := scanner + "\x00" + scope
	if cur, ok := b.cov[k]; ok {
		// keep the worst status; join reasons
		if covRank(st) > covRank(cur.Status) {
			cur.Status = st
		}
		if reason != "" && reason != cur.Reason {
			if cur.Reason != "" {
				cur.Reason += "; "
			}
			cur.Reason += reason
		}
		b.cov[k] = cur
		return
	}
	b.cov[k] = contracts.CoverageEntry{Scanner: scanner, Scope: scope, Status: st, Reason: reason}
}

func covRank(s contracts.CoverageStatus) int {
	switch s {
	case contracts.CoverageUnavailable:
		return 3
	case contracts.CoveragePartial:
		return 2
	}
	return 1
}

func (b *builder) merge(r *Result) {
	if r == nil {
		return
	}
	for _, e := range r.Entities {
		b.entity(e)
	}
	for _, e := range r.Edges {
		b.addEdge(e)
	}
	for _, c := range r.Coverage {
		b.cover(c.Scanner, c.Scope, c.Status, c.Reason)
	}
}

// result returns a deterministic, sorted Result.
func (b *builder) result() *Result {
	r := &Result{Entities: []contracts.Entity{}, Edges: []contracts.Edge{}, Coverage: []contracts.CoverageEntry{}}
	for _, e := range b.ents {
		x := *e
		normalizeEntity(&x)
		r.Entities = append(r.Entities, x)
	}
	for _, e := range b.edges {
		x := *e
		sortEvidence(x.Evidence)
		r.Edges = append(r.Edges, x)
	}
	for _, c := range b.cov {
		r.Coverage = append(r.Coverage, c)
	}
	sort.Slice(r.Entities, func(i, j int) bool { return r.Entities[i].ID < r.Entities[j].ID })
	sort.Slice(r.Edges, func(i, j int) bool { return r.Edges[i].ID < r.Edges[j].ID })
	sort.Slice(r.Coverage, func(i, j int) bool {
		if r.Coverage[i].Scanner != r.Coverage[j].Scanner {
			return r.Coverage[i].Scanner < r.Coverage[j].Scanner
		}
		return r.Coverage[i].Scope < r.Coverage[j].Scope
	})
	return r
}

func normalizeEntity(e *contracts.Entity) {
	e.Tags = sortedUnique(e.Tags)
	a := &e.Attributes
	a.EnvKeys = sortedUnique(a.EnvKeys)
	a.HeaderKeys = sortedUnique(a.HeaderKeys)
	a.HookEvents = sortedUnique(a.HookEvents)
	a.Contributes = sortedUnique(a.Contributes)
	a.KeyPaths = sortedUnique(a.KeyPaths)
	a.Models = sortedUnique(a.Models)
	a.ConfigPaths = sortedUnique(a.ConfigPaths)
	sort.Ints(a.Ports)
	a.Ports = uniqInts(a.Ports)
	sort.Slice(a.PIDs, func(i, j int) bool { return a.PIDs[i] < a.PIDs[j] })
	sortEvidence(e.Evidence)
}

func sortEvidence(ev []contracts.Evidence) {
	sort.SliceStable(ev, func(i, j int) bool {
		a, b := ev[i], ev[j]
		if a.Scanner != b.Scanner {
			return a.Scanner < b.Scanner
		}
		if a.Ref.File != b.Ref.File {
			return a.Ref.File < b.Ref.File
		}
		if a.Ref.Key != b.Ref.Key {
			return a.Ref.Key < b.Ref.Key
		}
		if a.Ref.PID != b.Ref.PID {
			return a.Ref.PID < b.Ref.PID
		}
		return a.Fact < b.Fact
	})
}

func sortedUnique(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	m := map[string]bool{}
	out := make([]string, 0, len(s))
	for _, x := range s {
		if x != "" && !m[x] {
			m[x] = true
			out = append(out, x)
		}
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil
	}
	return out
}

func uniqInts(s []int) []int {
	var out []int
	for i, x := range s {
		if i == 0 || x != s[i-1] {
			out = append(out, x)
		}
	}
	return out
}

func dedupeEvidence(ev []contracts.Evidence) []contracts.Evidence {
	seen := map[contracts.Evidence]bool{}
	out := ev[:0:0]
	for _, e := range ev {
		if !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	return out
}

func mergeEntity(dst *contracts.Entity, src contracts.Entity) {
	if dst.Name == "" {
		dst.Name = src.Name
	}
	if dst.Version == "" {
		dst.Version = src.Version
	}
	if src.Status.Rank() > dst.Status.Rank() {
		dst.Status = src.Status
	}
	if dst.InstallOrigin == "" || dst.InstallOrigin == contracts.InstallUnknown {
		if src.InstallOrigin != "" {
			dst.InstallOrigin = src.InstallOrigin
		}
	}
	if dst.Path == "" {
		dst.Path = src.Path
	}
	if dst.SHA256 == "" {
		dst.SHA256 = src.SHA256
	}
	if dst.Notes == "" {
		dst.Notes = src.Notes
	}
	dst.Tags = append(dst.Tags, src.Tags...)
	mergeAttrs(&dst.Attributes, src.Attributes)
	dst.Evidence = dedupeEvidence(append(dst.Evidence, src.Evidence...))
}

// mergeAttrs fills zero fields of dst from src and unions slices.
func mergeAttrs(dst *contracts.Attributes, src contracts.Attributes) {
	dv, sv := reflect.ValueOf(dst).Elem(), reflect.ValueOf(src)
	for i := 0; i < dv.NumField(); i++ {
		d, s := dv.Field(i), sv.Field(i)
		if s.IsZero() {
			continue
		}
		if d.Kind() == reflect.Slice && !d.IsZero() {
			seen := map[any]bool{}
			for j := 0; j < d.Len(); j++ {
				seen[d.Index(j).Interface()] = true
			}
			for j := 0; j < s.Len(); j++ {
				if v := s.Index(j); !seen[v.Interface()] {
					seen[v.Interface()] = true
					d.Set(reflect.Append(d, v))
				}
			}
			continue
		}
		if d.Kind() == reflect.Bool {
			if s.Bool() {
				d.SetBool(true)
			}
			continue
		}
		if d.IsZero() {
			d.Set(s)
		}
	}
}

func ev(scanner, fact string, basis contracts.Basis, file, key string) contracts.Evidence {
	return contracts.Evidence{Scanner: scanner, Fact: fact, Basis: basis, Ref: contracts.Ref{File: file, Key: key}}
}

func pev(scanner, fact string, basis contracts.Basis, pid int32) contracts.Evidence {
	return contracts.Evidence{Scanner: scanner, Fact: fact, Basis: basis, Ref: contracts.Ref{PID: pid}}
}

// capList joins at most max sorted unique items and says how many more
// there were, so one coverage entry stays readable on a busy machine.
func capList(items []string, max int) string {
	u := sortedUnique(items)
	if len(u) <= max {
		return strings.Join(u, "; ")
	}
	return strings.Join(u[:max], "; ") + fmt.Sprintf("; and %d more", len(u)-max)
}
