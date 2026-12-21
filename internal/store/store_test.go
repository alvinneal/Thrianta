package store

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/alvinneal/Thrianta/internal/contracts"
)

func TestStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if v, _ := s.SchemaVersion(); v != 1 {
		t.Fatalf("schema %d", v)
	}
	var mode string
	s.db.QueryRow(`PRAGMA journal_mode`).Scan(&mode)
	if mode != "wal" {
		t.Fatalf("journal mode %s", mode)
	}
	sc, err := s.BeginScan(contracts.Scan{Started: time.Now(), OS: "linux", Actor: "user:t"})
	if err != nil || sc.ID != "scan-000001" {
		t.Fatal(sc.ID, err)
	}
	e := contracts.NewEntity(contracts.KindAgent, "a", "A")
	inv := contracts.Inventory{Entities: []contracts.Entity{e}, Coverage: []contracts.CoverageEntry{{Scanner: "x", Scope: "y", Status: contracts.CoverageComplete}}}
	ch := []contracts.ChangeEvent{{Type: contracts.ChangeAdded, EntityID: e.ID, ScanID: sc.ID}}
	sc.Finished = time.Now()
	if err := s.FinishScan(sc, inv, inv, ch); err != nil {
		t.Fatal(err)
	}
	cur, err := s.Current()
	if err != nil || len(cur.Entities) != 1 || cur.ScanID != sc.ID || len(cur.Coverage) != 1 {
		t.Fatalf("%+v %v", cur, err)
	}
	if c, _ := s.Changes(""); len(c) != 1 {
		t.Fatal(c)
	}
	if c, _ := s.Changes(sc.ID); len(c) != 0 {
		t.Fatal(c)
	}
	if _, err := s.Changes("scan-999"); err == nil {
		t.Fatal("expected not found")
	}
	if err := s.SetAuditHead(3, "abc"); err != nil {
		t.Fatal(err)
	}
	if n, h, _ := s.AuditHead(); n != 3 || h != "abc" {
		t.Fatal(n, h)
	}
	m := contracts.ManualEntry{ID: "m1", Name: "x", Kind: contracts.KindAgent}
	s.PutManual(m, "u")
	m.Notes = "n"
	s.PutManual(m, "u")
	if l, _ := s.ManualEntries(); len(l) != 1 || l[0].Notes != "n" {
		t.Fatal(l)
	}
	if err := s.DeleteManual("m1"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteManual("m1"); err != ErrNotFound {
		t.Fatal(err)
	}
	// reopen: migrations idempotent
	s.Close()
	s2, err := Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	s2.Close()
}
