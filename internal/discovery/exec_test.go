package discovery

import (
	"context"
	"testing"

	"github.com/alvinneal/Thrianta/internal/contracts"
)

func TestExecutableScannerLinux(t *testing.T) {
	in, deny := fixtureInput(t, "linux")
	r := scanOne(t, ExecutableScanner{}, in, &Result{})
	golden(t, "linux/executable", r)
	if deny.Attempts() != 0 {
		t.Fatal("executable scanner executed something without --probe-versions")
	}
	want := map[string]contracts.InstallOrigin{
		"claude": contracts.InstallVendorInstaller, "codex": contracts.InstallNPM, "aider": contracts.InstallPip,
		"goose": contracts.InstallCargo, "git": contracts.InstallSystemPackage,
	}
	for name, origin := range want {
		e := find(r, contracts.KindExecutable, name)
		if e == nil {
			t.Errorf("%s not found", name)
			continue
		}
		if e.InstallOrigin != origin {
			t.Errorf("%s: origin %s want %s", name, e.InstallOrigin, origin)
		}
		if len(e.SHA256) != 64 {
			t.Errorf("%s: no hash", name)
		}
	}
	if c := find(r, contracts.KindExecutable, "claude"); c.Version != "2.1.300" {
		t.Errorf("claude version %q", c.Version)
	}
	if c := find(r, contracts.KindExecutable, "codex"); c.Version != "0.80.0" {
		t.Errorf("codex version %q", c.Version)
	}
	if find(r, contracts.KindAgent, "aider") == nil || find(r, contracts.KindAgent, "Claude Code") == nil {
		t.Error("agent entities from binaries")
	}
}

func TestProbeVersionsUsesRunner(t *testing.T) {
	in, deny := fixtureInput(t, "linux")
	in.ProbeVersions = true
	r := scanOne(t, ExecutableScanner{}, in, &Result{})
	if deny.Attempts() == 0 {
		t.Fatal("--probe-versions must go through the Runner")
	}
	// the deny runner refuses; the scan still succeeds and says so
	c := find(r, contracts.KindExecutable, "git")
	found := false
	for _, e := range c.Evidence {
		if e.Fact == "version probe failed: denied by runner" {
			found = true
		}
	}
	if !found {
		t.Errorf("probe failure not recorded: %+v", c.Evidence)
	}
}

func TestFullScanNoExec(t *testing.T) {
	in, deny := fixtureInput(t, "linux")
	r, err := Run(context.Background(), in, DefaultScanners())
	if err != nil {
		t.Fatal(err)
	}
	if deny.Attempts() != 0 {
		t.Fatalf("default scan attempted %d executions", deny.Attempts())
	}
	if len(r.Entities) == 0 {
		t.Fatal("empty scan")
	}
}
