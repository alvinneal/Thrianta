package cli

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/testfixture"
)

func TestPictureFromFixtures(t *testing.T) {
	for _, osName := range []string{"linux", "darwin", "windows"} {
		dd := t.TempDir()
		fx := testfixture.Load(t, osName)
		app := func() *App { return fixtureApp(t, dd, fx, nil) }
		if r := runCLI(t, app(), "picture"); r.code != 1 || !strings.Contains(r.err, "thrianta scan") {
			t.Fatalf("before any scan: %+v", r)
		}
		mustRun(t, app(), "scan")
		path := filepath.Join(dd, "picture.html")
		if runtime.GOOS != "windows" { // a planted symlink is replaced, not followed
			victim := filepath.Join(t.TempDir(), "victim")
			os.WriteFile(victim, []byte("keep"), 0o600)
			if err := os.Symlink(victim, path); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if b, _ := os.ReadFile(victim); string(b) != "keep" {
					t.Error("wrote through a symlink")
				}
			}()
		}
		mustRun(t, app(), "picture")
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi, _ := os.Lstat(path); runtime.GOOS != "windows" && fi.Mode() != 0o600 {
			t.Errorf("mode %v", fi.Mode())
		}
		s := string(b)
		if !strings.Contains(s, `"first":true`) || !strings.Contains(s, "Claude Code") || strings.Contains(s, "/*DATA*/") {
			t.Errorf("%s: data missing from the page", osName)
		}
		for _, bad := range []string{"http://", "https://", "/home/alice", "/Users/alice", `C:/`} {
			if strings.Contains(s, bad) {
				t.Errorf("%s: page contains %q", osName, bad)
			}
		}
		assertNoCanaryInDir(t, dd)
	}
}

func TestBuildPicture(t *testing.T) {
	ent := func(k contracts.Kind, name string) contracts.Entity { return contracts.NewEntity(k, name, name) }
	agent, srv, exe := ent(contracts.KindAgent, "A"), ent(contracts.KindMCPServer, "</script>\u202e"), ent(contracts.KindExecutable, "node")
	cfg, other, lost := ent(contracts.KindConfigSource, "a.json"), ent(contracts.KindTool, "other"), ent(contracts.KindAgent, "lost")
	lost.Status = contracts.StatusMissing
	edge := func(f contracts.Entity, r contracts.Relation, to contracts.Entity) contracts.Edge {
		return contracts.NewEdge(f.ID, r, to.ID, contracts.EdgeObserved)
	}
	launch := edge(agent, contracts.RelLaunches, srv)
	inv := contracts.Inventory{
		Entities: []contracts.Entity{agent, srv, exe, cfg, other, lost},
		Edges:    []contracts.Edge{launch, edge(srv, contracts.RelUses, exe), edge(exe, contracts.RelLaunches, other), edge(cfg, contracts.RelConfigures, agent)},
	}
	p := buildPicture(inv, []contracts.ChangeEvent{
		{Type: contracts.ChangeAdded, EntityID: srv.ID, Name: srv.Name, Kind: srv.Kind},
		{Type: contracts.ChangeChanged, EntityID: cfg.ID, Name: cfg.Name, Kind: cfg.Kind, Field: "sha256"},
		{Type: contracts.ChangeChanged, EntityID: other.ID, Name: other.Name, Kind: other.Kind, Field: "sha256"},
		{Type: contracts.ChangeChanged, EntityID: other.ID, Name: other.Name, Kind: other.Kind, Field: "version"},
		{Type: contracts.ChangeChanged, EntityID: agent.ID, Name: agent.Name, Kind: agent.Kind, Field: "running"},
		{Type: contracts.ChangeAdded, EntityID: launch.ID, Name: "A -> x", Field: "edge"}, // part of the new server's news
		{Type: contracts.ChangeRemoved, EntityID: "gone-edge", Name: "A -> y", Field: "edge"},
	})
	want := picture{
		Agents: []pictureAgent{{Name: "A", Reach: []int{0, 1}}},
		Things: []pictureThing{{"</script>", "a plug-in"}, {"node", "a program"}},
		Changes: []pictureChange{
			{"Connection gone: A to y.", -1},
			{"</script>, a plug-in, is new.", 0},
			{"a.json, a settings file, was edited.", 0},
			{"other, a program, was updated.", -1},
		},
	}
	if !reflect.DeepEqual(p, want) {
		t.Errorf("got  %+v\nwant %+v", p, want)
	}
	path := filepath.Join(t.TempDir(), "p.html")
	if err := writePicture(path, p); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); strings.Count(string(b), "</script>") != 1 {
		t.Error("a name closed the script element")
	}
}
