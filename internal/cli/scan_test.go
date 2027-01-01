package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alvinneal/Thrianta/internal/runner"
	"github.com/alvinneal/Thrianta/internal/testfixture"
)

// fixtureApp returns an App whose scans see the named fixture instead of
// the host, with a deny runner that records any execution attempt.
func fixtureApp(t *testing.T, dataDir string, fx *testfixture.Fixture, deny *runner.Deny) *App {
	a := newTestApp(t, dataDir)
	a.GOOS = fx.OS
	env := map[string]string{"THRIANTA_HOME": dataDir}
	for k, v := range fx.Env {
		env[k] = v
	}
	a.Env = env
	a.ScanHook = func(s *ScanSetup) {
		s.Input.FS = fx.FS
		s.Input.Env = fx.Env
		s.Input.OS = fx.OS
		s.Input.Paths = nil
		s.Input.Procs = fx.Procs()
		s.Input.RequireExecBit = false
		if deny != nil {
			s.Input.Runner = deny
		}
		s.Input.Paths = resolverFor(fx)
	}
	return a
}

func TestScanFixtureEndToEnd(t *testing.T) {
	dd := t.TempDir()
	fx := testfixture.Load(t, "linux")
	deny := &runner.Deny{}
	r := runCLI(t, fixtureApp(t, dd, fx, deny), "scan", "--json")
	if r.code != 0 {
		t.Fatalf("%+v", r)
	}
	if deny.Attempts() != 0 {
		t.Fatalf("scan made %d execution attempts", deny.Attempts())
	}
	var sum struct {
		Baseline bool           `json:"baseline"`
		Counts   map[string]int `json:"counts"`
	}
	if err := json.Unmarshal([]byte(r.out), &sum); err != nil || !sum.Baseline || sum.Counts["mcp_server"] < 15 {
		t.Fatalf("%v %+v\n%s", err, sum, r.out)
	}
	// second scan of an unchanged machine: no non-runtime changes
	r = runCLI(t, fixtureApp(t, dd, fx, deny), "scan")
	if r.code != 0 || !strings.Contains(r.out, "Changes since previous scan: 0") {
		t.Fatalf("%+v", r)
	}
	for _, args := range [][]string{
		{"inventory", "list"}, {"inventory", "list", "--json"}, {"inventory", "show", "Claude Code"}, {"inventory", "show", "Claude Code", "--json"},
		{"inventory", "export"}, {"graph"}, {"graph", "--format", "dot"}, {"graph", "--format", "json"}, {"changes", "--all"}, {"changes", "--json"},
		{"coverage"}, {"coverage", "--json"}, {"audit", "verify"},
	} {
		r := runCLI(t, fixtureApp(t, dd, fx, nil), args...)
		if r.code != 0 {
			t.Fatalf("%v: %+v", args, r)
		}
		assertNoCanaryCLI(t, strings.Join(args, " "), r.out+r.err)
	}
	assertNoCanaryInDir(t, dd)
}

func assertNoCanaryCLI(t *testing.T, where, s string) {
	t.Helper()
	if i := strings.Index(s, testfixture.Canary); i >= 0 {
		t.Fatalf("canary leaked in %s output: %q", where, s[max(0, i-80):min(len(s), i+40)])
	}
}

// assertNoCanaryInDir greps every file in the data dir (database, WAL,
// audit log) byte-for-byte.
func assertNoCanaryInDir(t *testing.T, dir string) {
	t.Helper()
	n := 0
	filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		n++
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if i := strings.Index(string(b), testfixture.Canary); i >= 0 {
			t.Fatalf("canary leaked into %s at byte %d", p, i)
		}
		return nil
	})
	if n < 2 {
		t.Fatalf("expected database and audit files in %s, found %d files", dir, n)
	}
}

func TestScanAllOSFixturesViaCLI(t *testing.T) {
	for _, osName := range []string{"darwin", "windows"} {
		t.Run(osName, func(t *testing.T) {
			dd := t.TempDir()
			fx := testfixture.Load(t, osName)
			deny := &runner.Deny{}
			mustRun(t, fixtureApp(t, dd, fx, deny), "scan")
			mustRun(t, fixtureApp(t, dd, fx, deny), "scan")
			if deny.Attempts() != 0 {
				t.Fatal("execution attempted")
			}
			for _, args := range [][]string{{"inventory", "list"}, {"graph", "--format", "dot"}, {"coverage"}, {"inventory", "export"}, {"audit", "verify"}} {
				mustRun(t, fixtureApp(t, dd, fx, nil), args...)
			}
			if out := mustRun(t, fixtureApp(t, dd, fx, nil), "coverage").out; strings.Contains(out, ":darwin-keychain") || strings.Contains(out, "dia:") {
				t.Errorf("internal name in the coverage text:\n%s", out)
			}
			assertNoCanaryInDir(t, dd)
		})
	}
}
