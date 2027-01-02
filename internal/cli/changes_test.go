package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/testfixture"
)

func writeFile(t *testing.T, root, logical, content string) {
	t.Helper()
	p := filepath.Join(root, "root", filepath.FromSlash(strings.TrimPrefix(logical, "/")))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestChangeDetectionAcrossFixtureStates(t *testing.T) {
	dd := t.TempDir()
	dir := testfixture.CopyTree(t, filepath.Join(testfixture.RepoRoot(t), "testdata", "home", "linux"))
	// state 1: OpenCode not installed at all
	os.RemoveAll(filepath.Join(dir, "root", "home", "alice", ".config", "opencode"))
	fx := testfixture.LoadDir(t, dir)
	mustRun(t, fixtureApp(t, dd, fx, nil), "scan")

	// --- mutate the machine ---
	// install: OpenCode binary appears on PATH
	writeFile(t, dir, "/home/alice/.local/bin/opencode", "fake opencode\n")
	// remove: Cursor's mcp.json and the Copilot CLI MCP config disappear
	os.Remove(filepath.Join(dir, "root", "home", "alice", ".copilot", "mcp-config.json"))
	// reconfigure: Claude Code's filesystem server gets a new root dir and an unpinned server is added
	cj := filepath.Join(dir, "root", "home", "alice", ".claude.json")
	b, _ := os.ReadFile(cj)
	var doc map[string]any
	json.Unmarshal(b, &doc)
	servers := doc["mcpServers"].(map[string]any)
	servers["filesystem"].(map[string]any)["args"] = []any{"-y", "@modelcontextprotocol/server-filesystem", "/home/alice"}
	servers["brave"] = map[string]any{"command": "npx", "args": []any{"-y", "@brave/brave-search-mcp-server"}, "env": map[string]any{"BRAVE_API_KEY": "tcanary_BRAVE_26"}}
	// pinned server becomes unpinned
	ctx7 := filepath.Join(dir, "root", "home", "alice", ".codex", "config.toml")
	cb, _ := os.ReadFile(ctx7)
	os.WriteFile(ctx7, []byte(strings.Replace(string(cb), "@upstash/context7-mcp@1.0.14", "@upstash/context7-mcp@latest", 1)), 0o644)
	nb, _ := json.MarshalIndent(doc, "", "  ")
	os.WriteFile(cj, nb, 0o644)
	// version + hash change: Claude auto-updates to a new versions dir
	writeFile(t, dir, "/home/alice/.local/share/claude/versions/2.1.301", "fake claude binary 2.1.301\n")
	fx2 := testfixture.LoadDir(t, dir)
	fx2.FS.Links["/home/alice/.local/bin/claude"] = "/home/alice/.local/share/claude/versions/2.1.301"
	// hash change only: git rebuilt in place
	writeFile(t, dir, "/usr/bin/git", "fake git, rebuilt\n")
	// new credential reference in the environment
	fx2.Env["OPENAI_API_KEY"] = "tcanary_ENV_27"

	r := mustRun(t, fixtureApp(t, dd, fx2, nil), "scan")
	if !strings.Contains(r.out, "Changes since previous scan:") {
		t.Fatal(r.out)
	}
	r = mustRun(t, fixtureApp(t, dd, fx2, nil), "changes", "--since", "scan-000001", "--json")
	var out struct {
		Changes []contracts.ChangeEvent `json:"changes"`
	}
	if err := json.Unmarshal([]byte(r.out), &out); err != nil {
		t.Fatal(err)
	}
	has := func(typ contracts.ChangeType, kind contracts.Kind, name, field string) bool {
		for _, c := range out.Changes {
			if c.Type == typ && (kind == "" || c.Kind == kind) && c.Name == name && c.Field == field {
				return true
			}
		}
		return false
	}
	checks := []struct {
		desc  string
		typ   contracts.ChangeType
		kind  contracts.Kind
		name  string
		field string
	}{
		{"install: new agent", contracts.ChangeAdded, contracts.KindAgent, "OpenCode", ""},
		{"install: new executable", contracts.ChangeAdded, contracts.KindExecutable, "opencode", ""},
		{"removed config", contracts.ChangeRemoved, contracts.KindConfigSource, "mcp-config.json", ""},
		{"removed server", contracts.ChangeRemoved, contracts.KindMCPServer, "azure", ""},
		{"config changed", contracts.ChangeChanged, contracts.KindMCPServer, "filesystem", "config"},
		{"new server", contracts.ChangeAdded, contracts.KindMCPServer, "brave", ""},
		{"new unpinned launcher", contracts.ChangeChanged, contracts.KindMCPServer, "brave", "unpinned"},
		{"pinned -> unpinned", contracts.ChangeChanged, contracts.KindMCPServer, "context7", "unpinned"},
		{"version changed", contracts.ChangeChanged, contracts.KindExecutable, "claude", "version"},
		{"agent version changed", contracts.ChangeChanged, contracts.KindAgent, "Claude Code", "version"},
		{"hash changed", contracts.ChangeChanged, contracts.KindExecutable, "git", "sha256"},
		{"config file hash changed", contracts.ChangeChanged, contracts.KindConfigSource, "config.toml", "sha256"},
		{"new credential ref (env)", contracts.ChangeAdded, contracts.KindCredentialRef, "OPENAI_API_KEY", ""},
		{"new credential ref (config)", contracts.ChangeAdded, contracts.KindCredentialRef, "BRAVE_API_KEY", ""},
	}
	for _, c := range checks {
		if !has(c.typ, c.kind, c.name, c.field) {
			t.Errorf("missing change: %s (%s %s %q field %q)", c.desc, c.typ, c.kind, c.name, c.field)
		}
	}
	// ~/.claude.json is volatile: its hash churn is not reported as a change
	if has(contracts.ChangeChanged, contracts.KindConfigSource, ".claude.json", "sha256") {
		t.Error("volatile ~/.claude.json hash change must not be reported")
	}
	// human output reads well
	r = mustRun(t, fixtureApp(t, dd, fx2, nil), "changes")
	for _, want := range []string{"new unpinned launcher", "new credential reference", "version changed", "hash changed", "+ added agent \"OpenCode\""} {
		if !strings.Contains(r.out, want) {
			t.Errorf("changes output lacks %q:\n%s", want, r.out)
		}
	}
	// --since the latest scan: nothing newer
	r = mustRun(t, fixtureApp(t, dd, fx2, nil), "changes", "--since", "scan-000002")
	if !strings.Contains(r.out, "No changes") {
		t.Errorf("expected no changes after the latest scan:\n%s", r.out)
	}
	if r := runCLI(t, fixtureApp(t, dd, fx2, nil), "changes", "--since", "scan-999999"); r.code == 0 {
		t.Error("unknown scan id must fail")
	}
	// every change is in the audit log
	logb, _ := os.ReadFile(filepath.Join(dd, "audit.jsonl"))
	if n := strings.Count(string(logb), `"type":"inventory.change"`); n < len(out.Changes) {
		t.Errorf("audit has %d change records, want >= %d", n, len(out.Changes))
	}
	mustRun(t, fixtureApp(t, dd, fx2, nil), "audit", "verify")
	assertNoCanaryInDir(t, dd)
}

func TestCoverageCommand(t *testing.T) {
	dd := t.TempDir()
	fx := testfixture.Load(t, "linux")
	mustRun(t, fixtureApp(t, dd, fx, nil), "scan")
	r := mustRun(t, fixtureApp(t, dd, fx, nil), "coverage")
	for _, want := range []string{"NOT INSPECTED", "PARTLY INSPECTED", "permission denied", "Tools inside each MCP server", "Environment of running programs",
		"not confirmed in vendor docs", "Cursor", "Claude Code plugins", "checks were complete"} {
		if !strings.Contains(r.out, want) {
			t.Errorf("coverage output lacks %q", want)
		}
	}
	for _, internal := range []string{"agent:", "process-environment", "mcp-tools", "Phase 1"} {
		if strings.Contains(r.out, internal) {
			t.Errorf("coverage output shows internal name %q:\n%s", internal, r.out)
		}
	}
	if r := mustRun(t, fixtureApp(t, dd, fx, nil), "coverage", "--all"); !strings.Contains(r.out, "FULLY INSPECTED") {
		t.Error("--all must include complete checks")
	}
	r = mustRun(t, fixtureApp(t, dd, fx, nil), "coverage", "--json")
	var doc struct {
		Coverage []contracts.CoverageEntry `json:"coverage"`
	}
	if json.Unmarshal([]byte(r.out), &doc) != nil || len(doc.Coverage) < 10 {
		t.Fatal(r.out)
	}
	for _, c := range doc.Coverage {
		if c.Status != contracts.CoverageComplete && c.Reason == "" {
			t.Errorf("non-complete coverage without a reason: %+v", c)
		}
	}
}

func TestInventoryListIsGroupedAndPlain(t *testing.T) {
	dd := t.TempDir()
	fx := testfixture.Load(t, "linux")
	mustRun(t, fixtureApp(t, dd, fx, nil), "scan")
	r := mustRun(t, fixtureApp(t, dd, fx, nil), "inventory", "list")
	for _, want := range []string{"AGENTS (", "MCP SERVERS (", "CREDENTIALS (", "values are never read", "HOW FOUND", "Show them with --all", "UNPINNED", "(running: 2.1.299)"} {
		if !strings.Contains(r.out, want) {
			t.Errorf("list lacks %q", want)
		}
	}
	if !regexp.MustCompile(`(?m)environment variable +empty$`).MatchString(r.out) {
		t.Error("a variable without a value must be marked empty")
	}
	for _, hidden := range []string{"PROGRAMS (", "CONFIG FILES (", "/usr/bin/git", "BASIS", "inferred"} {
		if strings.Contains(r.out, hidden) {
			t.Errorf("default list should not show %q", hidden)
		}
	}
	all := mustRun(t, fixtureApp(t, dd, fx, nil), "inventory", "list", "--all")
	for _, want := range []string{"PROGRAMS (", "CONFIG FILES ("} {
		if !strings.Contains(all.out, want) {
			t.Errorf("--all lacks %q", want)
		}
	}
	if k := mustRun(t, fixtureApp(t, dd, fx, nil), "inventory", "list", "--kind", "executable"); !strings.Contains(k.out, "PROGRAMS (") || strings.Contains(k.out, "AGENTS (") {
		t.Errorf("--kind executable: %s", k.out)
	}
	show := mustRun(t, fixtureApp(t, dd, fx, nil), "inventory", "show", "Claude Code")
	for _, want := range []string{"how found:", "[seen]", "seen = observed directly"} {
		if !strings.Contains(show.out, want) {
			t.Errorf("show lacks %q", want)
		}
	}
}
