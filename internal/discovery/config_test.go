package discovery

import (
	"strings"
	"testing"

	"github.com/alvinneal/Thrianta/internal/contracts"
)

func find(r *Result, kind contracts.Kind, name string) *contracts.Entity {
	for i := range r.Entities {
		if r.Entities[i].Kind == kind && r.Entities[i].Name == name {
			return &r.Entities[i]
		}
	}
	return nil
}

func TestConfigScannerLinux(t *testing.T) {
	in, deny := fixtureInput(t, "linux")
	r := scanOne(t, ConfigScanner{}, in, &Result{})
	golden(t, "linux/config", r)
	if deny.Attempts() != 0 {
		t.Fatal("config scanner executed something")
	}
	for _, name := range []string{"github", "filesystem", "remote-with-token", "postgres", "context7", "figma", "docker-gh", "weather", "legacy-sse", "local-tool", "remote", "playwright", "azure", "memory", "sentry", "gh"} {
		if find(r, contracts.KindMCPServer, name) == nil {
			t.Errorf("mcp server %q not found", name)
		}
	}
	pg := find(r, contracts.KindMCPServer, "postgres")
	if pg.Attributes.Scope != "local" || pg.Attributes.ProjectPath != "/home/alice/projects/webapp" || pg.Attributes.Launcher == nil || !pg.Attributes.Launcher.Pinned {
		t.Errorf("postgres: %+v", pg.Attributes)
	}
	if fs := find(r, contracts.KindMCPServer, "filesystem"); !fs.Attributes.Unpinned {
		t.Error("filesystem npx launcher must be flagged unpinned")
	}
	if dg := find(r, contracts.KindMCPServer, "docker-gh"); dg.Status != contracts.StatusDisabled || !dg.Attributes.Unpinned {
		t.Errorf("docker-gh: %s %+v", dg.Status, dg.Attributes.Launcher)
	}
	if w := find(r, contracts.KindMCPServer, "weather"); w.Attributes.Transport != "http" {
		t.Error("gemini httpUrl is http")
	}
	if w := find(r, contracts.KindMCPServer, "legacy-sse"); w.Attributes.Transport != "sse" {
		t.Error("gemini url is sse")
	}
	cc := find(r, contracts.KindAgent, "Claude Code")
	if cc == nil || len(cc.Attributes.HookEvents) != 2 {
		t.Fatalf("claude code hooks: %+v", cc)
	}
	if find(r, contracts.KindIntegration, "Ollama") == nil || len(find(r, contracts.KindIntegration, "Ollama").Attributes.Models) != 2 {
		t.Error("ollama models")
	}
	for _, n := range []string{"PGPASSWORD", "Authorization", "ANTHROPIC_API_KEY", "FIGMA_TOKEN", "client_secret", "--password", "GITHUB_PERSONAL_ACCESS_TOKEN"} {
		if find(r, contracts.KindCredentialRef, n) == nil {
			t.Errorf("credential ref %q missing", n)
		}
	}
	// coverage: unreadable cursor dir and malformed project config are partial, not crashes
	cov := map[string]contracts.CoverageEntry{}
	for _, c := range r.Coverage {
		cov[c.Scope] = c
	}
	if cov["agent:cursor"].Status != contracts.CoveragePartial {
		t.Errorf("cursor coverage %+v", cov["agent:cursor"])
	}
	if cov["agent:gemini-cli"].Status != contracts.CoveragePartial {
		t.Errorf("gemini coverage %+v", cov["agent:gemini-cli"])
	}
	if cov["mcp-tools"].Status != contracts.CoverageUnavailable {
		t.Error("mcp tool enumeration must be reported unavailable")
	}
}

// The config scanner only knows about config files. An agent or integration
// can be installed without one, so its coverage must not say "not found".
func TestCoverageWithoutConfigNamesTheConfig(t *testing.T) {
	in, _ := fixtureInput(t, "darwin")
	r := scanOne(t, ConfigScanner{}, in, &Result{})
	for _, c := range r.Coverage {
		if c.Scope == "agent:github-cli" {
			if !strings.HasPrefix(c.Reason, "no config found") {
				t.Errorf("reason must be about the config, got %q", c.Reason)
			}
			return
		}
	}
	t.Error("no coverage entry for the GitHub CLI")
}
