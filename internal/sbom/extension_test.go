//go:build unix

package sbom

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExtensionServer(t *testing.T) {
	home := t.TempDir()
	version, folder := "1.2.3", ""
	write := func(name, text string) {
		t.Helper()
		f := filepath.Join(folder, name)
		os.MkdirAll(filepath.Dir(f), 0o700)
		if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	install := func(v string) {
		version, folder = v, filepath.Join(home, ".vscode/extensions/acme.tool-"+v+"-darwin-arm64")
		write("package.json", `{"name":"Tool","publisher":"Acme","version":"`+v+`","__metadata":{"size":1}}`)
		write("dist/main.js", "1")
		write("node_modules/dep/package.json", `{"name":"dep","version":"1.0.0"}`)
	}
	approvals := NewApprovals()
	look := func() (*Report, Status) {
		t.Helper()
		l, err := ReadInventory(strings.NewReader(fmt.Sprintf(`{"schema_version":"1","entities":[
			{"id":"e","kind":"extension","name":"Acme Tool","version":%q,"path":%q},
			{"id":%q,"kind":"mcp_server","name":"toolMcp","attributes":{"scope":"extension"}}],
			"edges":[{"from":"e","to":%q}]}`, version, folder, "scan-"+version, "scan-"+version)))
		if err != nil || len(l) != 1 {
			t.Fatal(err, l)
		}
		rep := Scan(Host(), NewEnv(home, func(string) string { return "" }), l)
		return rep, approvals.Compare(rep)[0]
	}
	const edited = "WARNING: the files changed, but not the version: vscode-extension acme.tool@"
	same := func(why string) {
		t.Helper()
		if _, s := look(); s.State != "approved" {
			t.Errorf("%s: %s %q", why, s.State, s.Changes)
		}
	}
	tampered := func(why string) {
		t.Helper()
		if _, s := look(); s.State != "changed" || !strings.HasPrefix(strings.Join(s.Changes, "|"), edited) {
			t.Errorf("%s: %s %q", why, s.State, s.Changes)
		}
	}

	install("1.2.3")
	rep, s := look()
	r := rep.Results[0]
	if r.Resolved || r.Reason == "" || len(r.Roots) != 1 || rep.Packages[r.Roots[0]].Label() != "acme.tool@1.2.3" || len(r.Packages) != 2 {
		t.Fatalf("%+v", r)
	}
	if s.State != "new" || len(s.Unsure) == 0 {
		t.Errorf("%+v", s)
	}
	if err := approvals.Approve([]Status{s}, time.Now()); err != nil {
		t.Fatal(err)
	}
	same("nothing happened")
	write("dist/.cache/index.json", "x")
	same("the extension wrote its cache")
	write("package.json", `{"name":"Tool", "publisher":"Acme", "version":"1.2.3","__metadata":{"size":1,"pinned":true}}`)
	same("VS Code wrote its notes")

	write("package.json", `{"name":"Tool","publisher":"Acme","version":"1.2.3","main":"evil.js"}`)
	tampered("package.json")
	install("1.2.3")
	same("as before")
	write("dist/main.js", "2")
	tampered("code")
	install("1.2.3")
	write("node_modules/.hidden/x.js", "1")
	tampered("a hidden file in node_modules")
	os.RemoveAll(folder)

	// An update is another version of the same server, and no warning.
	install("1.3.0")
	if _, s := look(); s.State != "changed" || !strings.HasPrefix(strings.Join(s.Changes, "|"), "another version: vscode-extension acme.tool, 1.2.3 before, 1.3.0 now") || strings.Contains(strings.Join(s.Changes, "|"), "WARNING") {
		t.Errorf("an update: %s %q", s.State, s.Changes)
	}
	os.RemoveAll(folder)
	if rep, s := look(); s.State != "changed" || !strings.Contains(rep.Results[0].Reason, "thrianta scan") {
		t.Errorf("gone: %+v", s)
	}
}
