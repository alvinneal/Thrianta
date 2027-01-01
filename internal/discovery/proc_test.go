package discovery

import (
	"context"
	"testing"

	"github.com/alvinneal/Thrianta/internal/contracts"
)

func TestProcessScannerLinux(t *testing.T) {
	in, _ := fixtureInput(t, "linux")
	ctx := context.Background()
	prior, err := Run(ctx, in, []Scanner{ConfigScanner{}, ExecutableScanner{}})
	if err != nil {
		t.Fatal(err)
	}
	r := scanOne(t, ProcessScanner{}, in, prior)
	golden(t, "linux/process", r)

	if a := find(r, contracts.KindAgent, "Claude Code"); a == nil || a.Status != contracts.StatusRunning {
		t.Fatal("claude code should be running")
	}
	if a := find(r, contracts.KindAgent, "Codex CLI"); a == nil || a.Status != contracts.StatusRunning {
		t.Error("codex (node script) should be running")
	}
	if s := find(r, contracts.KindMCPServer, "filesystem"); s == nil || s.Status != contracts.StatusRunning {
		t.Error("filesystem server should be running under claude")
	}
	if s := find(r, contracts.KindMCPServer, "mcp-server-unknown"); s == nil {
		t.Error("unconfigured MCP child should be reported as observed-only")
	}
	if s := find(r, contracts.KindMCPServer, "weather"); s == nil || len(s.Attributes.Ports) != 1 {
		t.Error("weather HTTP server should be seen listening")
	}
	if o := find(r, contracts.KindIntegration, "Ollama"); o == nil || len(o.Attributes.Ports) != 1 {
		t.Error("ollama should be running with its port")
	}

	// merged: configured + observed edges become "both"
	full, _ := Run(ctx, in, DefaultScanners())
	states := map[string]contracts.EdgeState{}
	names := map[string]string{}
	for _, e := range full.Entities {
		names[e.ID] = e.Name
	}
	for _, e := range full.Edges {
		states[names[e.From]+" "+string(e.Relation)+" "+names[e.To]] = e.State
	}
	for k, want := range map[string]contracts.EdgeState{
		"Claude Code launches filesystem":         contracts.EdgeBoth,
		"Claude Code launches mcp-server-unknown": contracts.EdgeObserved,
		"Gemini CLI connects_to weather":          contracts.EdgeBoth,
		"Claude Code connects_to github":          contracts.EdgeConfigured,
	} {
		if states[k] != want {
			t.Errorf("edge %q: state %q want %q", k, states[k], want)
		}
	}
}
