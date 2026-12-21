package inventory

import (
	"testing"
	"time"

	"github.com/alvinneal/Thrianta/internal/contracts"
)

func TestDiffBasics(t *testing.T) {
	a := contracts.NewEntity(contracts.KindExecutable, "exe:/x", "x")
	a.Version, a.SHA256 = "1", "h1"
	b := a
	b.Version, b.SHA256 = "2", "h2"
	b.Status = contracts.StatusRunning
	vol := contracts.NewEntity(contracts.KindConfigSource, "/c", "c")
	vol.SHA256, vol.Attributes.Volatile = "1", true
	vol2 := vol
	vol2.SHA256 = "2"
	gone := contracts.NewEntity(contracts.KindAgent, "gone", "gone")
	prev := contracts.Inventory{Entities: []contracts.Entity{a, vol, gone}}
	cur := contracts.Inventory{Entities: []contracts.Entity{b, vol2}}
	ch := Diff(prev, cur, "s2")
	fields := map[string]bool{}
	for _, c := range ch {
		fields[string(c.Type)+":"+c.Field+":"+c.Name] = true
		if c.ScanID != "s2" {
			t.Fatal("scan id")
		}
	}
	for _, want := range []string{"changed:version:x", "changed:sha256:x", "changed:running:x", "removed::gone"} {
		if !fields[want] {
			t.Errorf("missing %s in %v", want, fields)
		}
	}
	if fields["changed:sha256:c"] {
		t.Error("volatile config hash reported")
	}
	if len(Diff(cur, cur, "s3")) != 0 {
		t.Error("identical inventories must not differ")
	}
}

func TestReconcileKeepsFirstSeenAndManual(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Hour)
	det := contracts.NewEntity(contracts.KindAgent, "claude-code", "Claude Code")
	m := contracts.ManualEntry{ID: det.ID, IdentityKey: "claude-code", Name: "Claude Code (corp)", Kind: contracts.KindAgent, Tags: []string{"approved"}, Notes: "n"}
	prev := contracts.Inventory{Entities: []contracts.Entity{{ID: det.ID, FirstSeen: t0}}}
	out := Reconcile(ReconcileInput{Detected: contracts.Inventory{Entities: []contracts.Entity{det}}, Manual: []contracts.ManualEntry{m}, Previous: prev, SeenAt: t1})
	if len(out.Entities) != 1 {
		t.Fatalf("%d entities", len(out.Entities))
	}
	e := out.Entities[0]
	if !e.FirstSeen.Equal(t0) || !e.LastSeen.Equal(t1) || e.Origin != contracts.OriginManual || !e.Attributes.Detected || e.Name != "Claude Code (corp)" || len(e.Tags) != 1 {
		t.Fatalf("%+v", e)
	}
	// manual-only entry is never dropped
	out = Reconcile(ReconcileInput{Manual: []contracts.ManualEntry{m}, SeenAt: t1})
	if len(out.Entities) != 1 || out.Entities[0].Origin != contracts.OriginManual {
		t.Fatal("manual entry dropped")
	}
}

func TestGraphSeparatesStates(t *testing.T) {
	a := contracts.NewEntity(contracts.KindAgent, "a", "A")
	s1 := contracts.NewEntity(contracts.KindMCPServer, "s1", "S1")
	s2 := contracts.NewEntity(contracts.KindMCPServer, "s2", "S2")
	s3 := contracts.NewEntity(contracts.KindMCPServer, "s3", "S3")
	inv := contracts.Inventory{Entities: []contracts.Entity{a, s1, s2, s3}, Edges: []contracts.Edge{
		contracts.NewEdge(a.ID, contracts.RelLaunches, s1.ID, contracts.EdgeConfigured),
		contracts.NewEdge(a.ID, contracts.RelLaunches, s2.ID, contracts.EdgeObserved),
		contracts.NewEdge(a.ID, contracts.RelLaunches, s3.ID, contracts.EdgeBoth),
		contracts.NewEdge(a.ID, contracts.RelLaunches, "dangling", contracts.EdgeBoth),
	}}
	g := BuildGraph(inv)
	if len(g.Edges.Configured) != 1 || len(g.Edges.Observed) != 1 || len(g.Edges.Both) != 1 {
		t.Fatalf("%+v", g.Edges)
	}
}
