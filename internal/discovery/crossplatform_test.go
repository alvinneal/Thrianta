package discovery

import (
	"context"
	"testing"

	"github.com/alvinneal/Thrianta/internal/contracts"
)

// TestFixturesAllOS runs every scanner against the Linux, macOS and Windows
// fixture homes on any host and compares golden output. Per-scanner Linux
// goldens are owned by the scanner-specific tests.
func TestFixturesAllOS(t *testing.T) {
	for _, osName := range []string{"linux", "darwin", "windows"} {
		t.Run(osName, func(t *testing.T) {
			in, deny := fixtureInput(t, osName)
			if osName != "linux" {
				golden(t, osName+"/config", scanOne(t, ConfigScanner{}, in, &Result{}))
				golden(t, osName+"/extension", scanOne(t, ExtensionScanner{}, in, &Result{}))
				golden(t, osName+"/executable", scanOne(t, ExecutableScanner{}, in, &Result{}))
				golden(t, osName+"/credential", scanOne(t, CredentialScanner{}, in, &Result{}))
				prior, err := Run(context.Background(), in, []Scanner{ConfigScanner{}, ExecutableScanner{}})
				if err != nil {
					t.Fatal(err)
				}
				golden(t, osName+"/process", scanOne(t, ProcessScanner{}, in, prior))
			}
			full, err := Run(context.Background(), in, DefaultScanners())
			if err != nil {
				t.Fatal(err)
			}
			golden(t, osName+"/full", full)
			if deny.Attempts() != 0 {
				t.Fatalf("%s: scan executed %d commands", osName, deny.Attempts())
			}
			for _, e := range full.Entities {
				if err := e.Validate(); err != nil {
					t.Errorf("%s: invalid entity %s: %v", osName, e.Name, err)
				}
				if len(e.Evidence) == 0 {
					t.Errorf("%s: entity %s %q has no evidence", osName, e.Kind, e.Name)
				}
			}
			ids := map[string]bool{}
			for _, e := range full.Entities {
				ids[e.ID] = true
			}
			for _, ed := range full.Edges {
				if !ids[ed.From] || !ids[ed.To] {
					t.Errorf("%s: dangling edge %+v", osName, ed)
				}
				if ed.State != contracts.EdgeConfigured && ed.State != contracts.EdgeObserved && ed.State != contracts.EdgeBoth {
					t.Errorf("bad edge state %q", ed.State)
				}
			}
		})
	}
}

func TestDarwinSpecifics(t *testing.T) {
	in, _ := fixtureInput(t, "darwin")
	r, _ := Run(context.Background(), in, DefaultScanners())
	if e := find(r, contracts.KindExecutable, "ollama"); e == nil || e.InstallOrigin != contracts.InstallBrew {
		t.Errorf("brew ollama: %+v", e)
	}
	if e := find(r, contracts.KindExecutable, "codex"); e == nil || e.InstallOrigin != contracts.InstallNPM || e.Version != "0.79.0" {
		t.Errorf("npm codex under homebrew: %+v", e)
	}
	if s := find(r, contracts.KindMCPServer, "pg"); s == nil || s.Attributes.Unpinned || s.Attributes.Launcher.PinKind != "digest" || s.Status != contracts.StatusRunning {
		t.Errorf("digest-pinned docker server: %+v", s)
	}
	if find(r, contracts.KindAgent, "Claude Desktop") == nil || find(r, contracts.KindMCPServer, "slack") == nil {
		t.Error("Claude Desktop config under ~/Library")
	}
	if a := find(r, contracts.KindAgent, "Claude Code"); a == nil || len(a.Attributes.HookEvents) == 0 {
		t.Error("managed settings hooks")
	}
	if find(r, contracts.KindExtension, "removed") != nil {
		t.Error(".obsolete extension reported")
	}
}

func TestWindowsSpecifics(t *testing.T) {
	in, _ := fixtureInput(t, "windows")
	r, _ := Run(context.Background(), in, DefaultScanners())
	if e := find(r, contracts.KindExecutable, "codex"); e == nil || e.InstallOrigin != contracts.InstallNPM || e.Path != "C:/Users/alice/AppData/Roaming/npm/codex.cmd" {
		t.Errorf("npm codex.cmd: %+v", e)
	}
	if e := find(r, contracts.KindExecutable, "claude"); e == nil || e.Status != contracts.StatusRunning {
		t.Errorf("claude.exe: %+v", e)
	}
	fsrv := find(r, contracts.KindMCPServer, "filesystem")
	if fsrv == nil || fsrv.Status != contracts.StatusRunning || !fsrv.Attributes.Unpinned {
		t.Errorf("cmd /c npx server: %+v", fsrv)
	}
	if a := find(r, contracts.KindAgent, "Codex CLI"); a == nil || a.Status != contracts.StatusRunning {
		t.Error("codex via node.exe")
	}
	if s := find(r, contracts.KindMCPServer, "corp-search"); s == nil || s.Attributes.Scope != "managed" {
		t.Error("managed-mcp.json under Program Files")
	}
	if find(r, contracts.KindAgent, "Claude Desktop") == nil {
		t.Error("Claude Desktop under %APPDATA%")
	}
	if find(r, contracts.KindExtension, "Cline") == nil {
		t.Error("known AI extension by id")
	}
	found := false
	for _, c := range r.Coverage {
		if c.Scope == "agent:gemini-cli" && c.Status == contracts.CoveragePartial {
			found = true
		}
	}
	if !found {
		t.Error("unreadable ProgramData dir must be partial coverage")
	}
}
