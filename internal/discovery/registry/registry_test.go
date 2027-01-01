package registry

import (
	"testing"
	"testing/fstest"
)

func TestEmbeddedRegistryValid(t *testing.T) {
	r, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"claude-code", "claude-desktop", "codex", "opencode", "gemini-cli", "antigravity-cli", "cursor", "vscode", "ollama", "copilot-cli"}
	for _, id := range want {
		if _, ok := r.ByID(id); !ok {
			t.Errorf("missing seed entry %s", id)
		}
	}
	if len(r.Tools) == 0 || len(r.ProbeAllowlist()) == 0 {
		t.Fatal("tools not loaded")
	}
	if id, ok := r.AgentForBinary("claude"); !ok || id != "claude-code" {
		t.Fatal(id)
	}
	// unverified entries must say so honestly
	if c, _ := r.ByID("cursor"); *c.Verified {
		t.Error("cursor paths could not be verified and must be verified: false")
	}
}

func TestValidationCatchesProblems(t *testing.T) {
	bad := fstest.MapFS{
		"x.yaml": {Data: []byte("id: Bad_ID\nname: X\nkind: robot\nsupports_hooks: yes\nconfigs:\n  - role: mcp\n    format: weird\n    scope: project\n    paths: {all: [\"~/.x\"]}\n")},
		"y.yaml": {Data: []byte("id: y\nname: Y\nkind: agent\nsupports_hooks: \"true\"\nverified: true\nsource: s\nunknown_field: 1\n")},
	}
	_, err := LoadFS(bad)
	ve, ok := err.(*ValidationError)
	if !ok {
		t.Fatalf("expected validation error, got %v", err)
	}
	if len(ve.Problems) < 6 {
		t.Fatalf("too few problems: %v", ve.Problems)
	}
}
