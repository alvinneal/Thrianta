package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type runResult struct {
	code     int
	out, err string
}

func runCLI(t *testing.T, a *App, args ...string) runResult {
	t.Helper()
	var out, errb bytes.Buffer
	a.Out, a.Err = &out, &errb
	code := a.Run(args)
	return runResult{code, out.String(), errb.String()}
}

func newTestApp(t *testing.T, dataDir string) *App {
	a := New(nil, nil, map[string]string{"THRIANTA_HOME": dataDir, "HOME": t.TempDir(), "USER": "tester"})
	a.Cwd = t.TempDir()
	return a
}

func TestSkeleton(t *testing.T) {
	dd := t.TempDir()
	if r := runCLI(t, newTestApp(t, dd), "audit", "verify", "--json"); r.code != 0 || !strings.Contains(r.out, `"ok": true`) {
		t.Fatalf("%+v", r)
	}
	if r := runCLI(t, newTestApp(t, dd), "nope"); r.code != 2 {
		t.Fatalf("%+v", r)
	}
	r := runCLI(t, newTestApp(t, dd), "inventory", "list", "--json")
	var doc map[string]any
	if r.code != 0 || json.Unmarshal([]byte(r.out), &doc) != nil {
		t.Fatalf("%+v", r)
	}
	if r := runCLI(t, newTestApp(t, dd), "coverage", "--json"); r.code != 1 || !strings.Contains(r.err, `"error"`) {
		t.Fatalf("%+v", r)
	}
	// data dir inside the current project is refused
	a := newTestApp(t, dd)
	a.Cwd = dd
	if r := runCLI(t, a, "inventory", "list"); r.code != 1 || !strings.Contains(r.err, "outside any project") {
		t.Fatalf("%+v", r)
	}
}

func TestDataDirHardening(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes")
	}
	dd := filepath.Join(t.TempDir(), "data")
	os.MkdirAll(dd, 0o755)
	os.WriteFile(filepath.Join(dd, "audit.jsonl"), nil, 0o644)
	var errb bytes.Buffer
	a := &App{Out: io.Discard, Err: &errb, Env: map[string]string{"HOME": t.TempDir()}, GOOS: runtime.GOOS}
	if code := a.Run([]string{"audit", "verify", "--data-dir", dd}); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if st, _ := os.Stat(dd); st.Mode().Perm() != 0o700 {
		t.Errorf("data dir mode %v, want 0700", st.Mode().Perm())
	}
	for _, f := range []string{"audit.jsonl", "thrianta.db"} {
		if st, err := os.Stat(filepath.Join(dd, f)); err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %v (%v), want 0600", f, st.Mode().Perm(), err)
		}
	}
	// a symlinked database file is refused
	dd2 := filepath.Join(t.TempDir(), "d2")
	os.MkdirAll(dd2, 0o700)
	os.Symlink(filepath.Join(t.TempDir(), "elsewhere.db"), filepath.Join(dd2, "thrianta.db"))
	errb.Reset()
	if code := a.Run([]string{"audit", "verify", "--data-dir", dd2}); code == 0 || !strings.Contains(errb.String(), "symlink") {
		t.Errorf("symlinked db accepted: %d %s", code, errb.String())
	}
	errb.Reset()
	if code := a.Run([]string{"coverage", "--data-dir", "/tmp/x?_pragma=foo"}); code == 0 {
		t.Error("data dir with '?' accepted")
	}
}
