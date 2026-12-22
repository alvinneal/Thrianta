package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/testfixture"
)

type invDoc struct {
	Entities []contracts.Entity `json:"entities"`
}

func listInv(t *testing.T, a func() *App) map[string]contracts.Entity {
	t.Helper()
	r := runCLI(t, a(), "inventory", "list", "--json")
	if r.code != 0 {
		t.Fatalf("%+v", r)
	}
	var d invDoc
	if err := json.Unmarshal([]byte(r.out), &d); err != nil {
		t.Fatal(err)
	}
	out := map[string]contracts.Entity{}
	for _, e := range d.Entities {
		out[string(e.Kind)+"/"+e.Name] = e
	}
	return out
}

func mustRun(t *testing.T, a *App, args ...string) runResult {
	t.Helper()
	r := runCLI(t, a, args...)
	if r.code != 0 {
		t.Fatalf("%v: %+v", args, r)
	}
	assertNoCanaryCLI(t, strings.Join(args, " "), r.out+r.err)
	return r
}

func TestManualLifecycleAndMerge(t *testing.T) {
	dd := t.TempDir()
	fx := testfixture.Load(t, "linux")
	app := func() *App { return fixtureApp(t, dd, fx, nil) }

	// 1. made-up agent, registered before any scan
	mustRun(t, app(), "inventory", "add", "--name", "Acme Agent", "--exec", "/home/alice/acme/bin/acme",
		"--config", "/home/alice/acme/mcp.json", "--tag", "internal", "--notes", "owned by platform team, key tcanary_NOTES_24",
		"--launch", "/home/alice/acme/bin/acme --serve --token tcanary_LAUNCH_25")
	inv := listInv(t, app)
	acme, ok := inv["agent/Acme Agent"]
	if !ok || acme.Origin != contracts.OriginManual || acme.Status != contracts.StatusPresent {
		t.Fatalf("acme before scan: %+v", acme)
	}
	if strings.Contains(acme.Notes, "tcanary") || !strings.Contains(acme.Attributes.LaunchCommand, "<redacted>") {
		t.Fatalf("free text not scrubbed: %q / %q", acme.Notes, acme.Attributes.LaunchCommand)
	}
	// it is in the graph
	if r := mustRun(t, app(), "graph", "--format", "dot"); !strings.Contains(r.out, "Acme Agent") {
		t.Fatal("manual agent missing from graph")
	}

	// 2. a manual entry with the same identity as a detected agent
	mustRun(t, app(), "inventory", "add", "--name", "Claude Code", "--tag", "approved", "--notes", "company standard")

	// 3. scan twice: manual entries survive and merge with detections
	for i := 0; i < 2; i++ {
		mustRun(t, app(), "scan")
		inv = listInv(t, app)
		acme = inv["agent/Acme Agent"]
		if acme.Origin != contracts.OriginManual || acme.Status != contracts.StatusRunning || len(acme.Tags) != 1 {
			t.Fatalf("scan %d: acme %+v", i, acme)
		}
		srv, ok := inv["mcp_server/acme-db"]
		if !ok || !srv.Attributes.Unpinned || srv.Status != contracts.StatusRunning {
			t.Fatalf("scan %d: acme-db server from manual config: %+v", i, srv)
		}
		cc := inv["agent/Claude Code"]
		if cc.Origin != contracts.OriginManual || !cc.Attributes.Detected || cc.Notes != "company standard" || len(cc.Tags) != 1 || cc.Version != "2.1.300" {
			t.Fatalf("scan %d: merged claude code %+v", i, cc)
		}
		n := 0
		for _, e := range inv {
			if e.Kind == contracts.KindAgent && e.Name == "Claude Code" {
				n++
			}
		}
		if n != 1 {
			t.Fatal("merge produced duplicates")
		}
	}
	// the graph links the manual agent to its executable and server
	r := mustRun(t, app(), "graph", "--json")
	if !strings.Contains(r.out, acme.ID) {
		t.Fatal("graph json lacks manual agent")
	}
	r = mustRun(t, app(), "inventory", "show", "Acme Agent")
	for _, want := range []string{"acme-db", "launches", "registered manually"} {
		if !strings.Contains(r.out, want) {
			t.Errorf("show output lacks %q:\n%s", want, r.out)
		}
	}

	// 4. tag and disable a detected entity; both survive a rescan
	mustRun(t, app(), "inventory", "tag", "Codex CLI", "reviewed", "prod")
	mustRun(t, app(), "inventory", "disable", "Codex CLI")
	mustRun(t, app(), "scan")
	inv = listInv(t, app)
	if cx := inv["agent/Codex CLI"]; cx.Status != contracts.StatusDisabled || len(cx.Tags) != 2 {
		t.Fatalf("codex annotation lost: %+v", cx)
	}
	mustRun(t, app(), "inventory", "tag", "Codex CLI", "prod", "--remove")
	mustRun(t, app(), "inventory", "disable", "Codex CLI", "--enable")
	if cx := listInv(t, app)["agent/Codex CLI"]; cx.Status == contracts.StatusDisabled || len(cx.Tags) != 1 {
		t.Fatalf("codex re-enable: %+v", cx)
	}

	// 5. edit: rename keeps the id
	mustRun(t, app(), "inventory", "edit", "Acme Agent", "--name", "Acme Agent v2", "--version", "2.0")
	inv = listInv(t, app)
	if a2 := inv["agent/Acme Agent v2"]; a2.ID != acme.ID || a2.Version == "" {
		t.Fatalf("rename changed id or lost version: %+v", a2)
	}
	if r := runCLI(t, app(), "inventory", "edit", "Codex CLI", "--notes", "x"); r.code == 0 {
		t.Fatal("editing a detected entity must be refused")
	}

	// 6. remove
	if r := runCLI(t, app(), "inventory", "remove", "Codex CLI"); r.code == 0 || !strings.Contains(r.err, "disable") {
		t.Fatalf("removing a detected entity must be refused: %+v", r)
	}
	mustRun(t, app(), "inventory", "remove", "Claude Code")
	inv = listInv(t, app)
	if cc := inv["agent/Claude Code"]; cc.Origin != contracts.OriginDetected || len(cc.Tags) != 0 {
		t.Fatalf("detected Claude Code should remain without manual data: %+v", cc)
	}
	mustRun(t, app(), "inventory", "disable", "Acme Agent v2")
	mustRun(t, app(), "scan")
	if a2 := listInv(t, app)["agent/Acme Agent v2"]; a2.Status != contracts.StatusDisabled {
		t.Fatalf("disabled manual entry: %+v", a2)
	}
	mustRun(t, app(), "inventory", "remove", acme.ID[:10])
	mustRun(t, app(), "scan")
	if _, ok := listInv(t, app)["agent/Acme Agent v2"]; ok {
		t.Fatal("removed manual entry still listed")
	}

	// 7. YAML file; declared paths that do not exist make it "missing"
	mustRun(t, app(), "inventory", "add", "--file", filepath.Join(testfixture.RepoRoot(t), "testdata", "manual", "agent.yaml"))
	rb := listInv(t, app)["agent/Research Bot"]
	if rb.Status != contracts.StatusMissing || rb.Version != "0.3.0" || len(rb.Tags) != 2 || rb.Attributes.ConfigPaths[0] != "/home/alice/.research-bot/mcp.json" {
		t.Fatalf("yaml entry: %+v", rb)
	}
	if r := runCLI(t, app(), "inventory", "add", "--name", "Research Bot"); r.code == 0 {
		t.Fatal("duplicate add must fail")
	}
	if r := runCLI(t, app(), "inventory", "add", "--name", "X", "--kind", "robot"); r.code != 2 {
		t.Fatalf("bad kind: %+v", r)
	}

	// audit trail is intact and canary-free
	mustRun(t, app(), "audit", "verify")
	assertNoCanaryInDir(t, dd)
}

func TestManualFileErrorsDoNotEchoValues(t *testing.T) {
	dd := t.TempDir()
	fx := testfixture.Load(t, "linux")
	f := filepath.Join(t.TempDir(), "bad.yaml")
	os.WriteFile(f, []byte("name: [tcanary_YAMLERR_91]\n"), 0o600)
	r := runCLI(t, fixtureApp(t, dd, fx, nil), "inventory", "add", "--file", f)
	if r.code == 0 || strings.Contains(r.out+r.err, "tcanary_") {
		t.Fatalf("bad manual file: %+v", r)
	}
	os.WriteFile(f, bytes.Repeat([]byte("#"), 300<<10), 0o600)
	if r := runCLI(t, fixtureApp(t, dd, fx, nil), "inventory", "add", "--file", f); r.code == 0 || !strings.Contains(r.err, "too large") {
		t.Fatalf("oversized manual file accepted: %+v", r)
	}
}

func TestManualEntryRedactsWholeCommandAndNotes(t *testing.T) {
	dd := t.TempDir()
	fx := testfixture.Load(t, "darwin")
	mustRun(t, fixtureApp(t, dd, fx, nil), "inventory", "add", "--name", "Mine", "--launch", "API_TOKEN=hunter2 mysql -phunter2 db", "--notes", "the password: hunter2")
	out := mustRun(t, fixtureApp(t, dd, fx, nil), "inventory", "export").out
	log, err := os.ReadFile(filepath.Join(dd, "audit.jsonl"))
	if err != nil || !strings.Contains(out, "Mine") {
		t.Fatal(err, out)
	}
	if strings.Contains(out+string(log), "hunter2") {
		t.Errorf("secret kept: %s", out)
	}
}
