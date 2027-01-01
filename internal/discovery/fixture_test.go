package discovery

import (
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alvinneal/Thrianta/internal/discovery/registry"
	"github.com/alvinneal/Thrianta/internal/platform"
	"github.com/alvinneal/Thrianta/internal/runner"
	"github.com/alvinneal/Thrianta/internal/testfixture"
)

var update = flag.Bool("update", false, "rewrite golden files")

func fixtureInput(t *testing.T, name string) (*Input, *runner.Deny) {
	t.Helper()
	f := testfixture.Load(t, name)
	reg, err := registry.Load()
	if err != nil {
		t.Fatal(err)
	}
	deny := &runner.Deny{}
	return &Input{
		OS: f.OS, FS: f.FS, Env: f.Env, Paths: platform.NewResolver(f.OS, f.Env), Registry: reg,
		Procs: f.Procs(), Exts: platform.DefaultExtensionLocator(), Runner: deny,
	}, deny
}

func golden(t *testing.T, name string, v any) {
	t.Helper()
	got, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	assertNoCanary(t, name, string(got))
	p := filepath.Join(testfixture.RepoRoot(t), "testdata", "golden", name+".json")
	if *update {
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("missing golden %s (run go test ./internal/discovery -update): %v", p, err)
	}
	if string(want) != string(got) {
		t.Errorf("golden mismatch for %s; run 'go test ./internal/discovery -update' and review the diff.\n%s", name, firstDiff(string(want), string(got)))
	}
}

func firstDiff(a, b string) string {
	al, bl := strings.Split(a, "\n"), strings.Split(b, "\n")
	for i := 0; i < len(al) || i < len(bl); i++ {
		var x, y string
		if i < len(al) {
			x = al[i]
		}
		if i < len(bl) {
			y = bl[i]
		}
		if x != y {
			return "line " + itoa(i+1) + ":\n  want: " + x + "\n  got:  " + y
		}
	}
	return ""
}

func itoa(i int) string { b, _ := json.Marshal(i); return string(b) }

func assertNoCanary(t *testing.T, where, s string) {
	t.Helper()
	if i := strings.Index(s, testfixture.Canary); i >= 0 {
		end := min(len(s), i+40)
		t.Fatalf("canary secret leaked into %s: %q", where, s[max(0, i-60):end])
	}
}

func scanOne(t *testing.T, s Scanner, in *Input, prior *Result) *Result {
	t.Helper()
	r, err := s.Scan(context.Background(), in, prior)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
