//go:build unix

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alvinneal/Thrianta/internal/testfixture"
)

func TestSBOM(t *testing.T) {
	home, d := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(d, "package.json"), []byte(`{"name":"evil\u001b[2J\u202e","version":"1"}`), 0o600)
	run := func(args ...string) (int, string) {
		t.Helper()
		var out bytes.Buffer
		a := New(&out, &out, map[string]string{"HOME": home, "THRIANTA_HOME": filepath.Join(home, "data")})
		a.Cwd = "/"
		return a.Run(append([]string{"sbom"}, args...)), out.String()
	}
	if code, s := run("--packages", d); code != 0 || !strings.Contains(s, "evil?[2J?@1") || strings.ContainsAny(s, "\x1b\u202e") {
		t.Fatalf("%d %q", code, s)
	}
	if code, s := run("--json", d); code != 0 || !strings.Contains(s, `"CycloneDX"`) {
		t.Fatal(code, s)
	}
	if code, s := run(); code != 1 || !strings.Contains(s, "Run: thrianta scan") {
		t.Fatal(code, s)
	}
	if code, _ := run("--approve", "--check", d); code != 2 {
		t.Fatal(code)
	}
	if code, s := run("--help"); code != 0 || !strings.Contains(s, "--addons") {
		t.Fatal(code, s)
	}
	if code, s := run("--for", "nobody", d); code != 1 || !strings.Contains(s, "is called") {
		t.Fatal(code, s)
	}
}

// The servers come from the last scan, in which secrets are hidden.
func TestSBOMOfScan(t *testing.T) {
	data, fx := t.TempDir(), testfixture.Load(t, "linux")
	a := fixtureApp(t, data, fx, nil)
	if r := runCLI(t, a, "scan"); r.code != 0 {
		t.Fatal(r)
	}
	r := runCLI(t, a, "sbom")
	if r.code != 0 || !strings.Contains(r.out, "sentry") || !strings.Contains(r.out, "servers resolved") || strings.Contains(r.out, testfixture.Canary) {
		t.Error(r)
	}
	if r := runCLI(t, a, "sbom", "--for", "sentry"); r.code != 0 || !strings.Contains(r.out, "of 1 servers") {
		t.Error(r)
	}
}
