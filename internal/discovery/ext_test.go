package discovery

import (
	"testing"

	"github.com/alvinneal/Thrianta/internal/contracts"
)

func TestExtensionScannerLinux(t *testing.T) {
	in, _ := fixtureInput(t, "linux")
	r := scanOne(t, ExtensionScanner{}, in, &Result{})
	golden(t, "linux/extension", r)
	for _, n := range []string{"Claude Code for VS Code", "GitHub Copilot Chat", "mcp-helper"} {
		if find(r, contracts.KindExtension, n) == nil && find(r, contracts.KindExtension, "acme.mcp-helper") == nil {
			t.Errorf("extension %q missing", n)
		}
	}
	if find(r, contracts.KindExtension, "catppuccin-vsc") != nil {
		t.Error("non-AI extension must not be reported")
	}
	if find(r, contracts.KindMCPServer, "github") == nil || find(r, contracts.KindMCPServer, "acmeProvider") == nil {
		t.Error("MCP server definition providers")
	}
	partial := false
	for _, c := range r.Coverage {
		if c.Scope == "extensions:/home/alice/.cursor/extensions" && c.Status == contracts.CoveragePartial {
			partial = true
		}
		if c.Scope == "extensions:/home/alice/.vscode/extensions" && c.Status != contracts.CoveragePartial {
			t.Errorf("broken manifest should make vscode coverage partial: %+v", c)
		}
	}
	if !partial {
		t.Error("unreadable cursor extensions dir must be a partial coverage entry")
	}
}

func TestCredentialScannerLinux(t *testing.T) {
	in, _ := fixtureInput(t, "linux")
	r := scanOne(t, CredentialScanner{}, in, &Result{})
	golden(t, "linux/credential", r)
	gh := find(r, contracts.KindCredentialRef, "GITHUB_TOKEN")
	if gh == nil || gh.Attributes.ValuePresent == nil || !*gh.Attributes.ValuePresent {
		t.Fatal("GITHUB_TOKEN ref")
	}
	if e := find(r, contracts.KindCredentialRef, "EMPTY_API_KEY"); e == nil || *e.Attributes.ValuePresent {
		t.Error("empty variable must be value_present=false")
	}
	if find(r, contracts.KindCredentialRef, "SSH_AUTH_SOCK") != nil || find(r, contracts.KindCredentialRef, "PATH") != nil {
		t.Error("non-credential variables reported")
	}
}
