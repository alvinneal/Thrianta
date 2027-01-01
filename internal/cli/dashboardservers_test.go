//go:build unix

package cli

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alvinneal/Thrianta/internal/dialog"
	"github.com/alvinneal/Thrianta/internal/sbom"
)

func TestServersForTheApp(t *testing.T) {
	home, data := t.TempDir(), t.TempDir()
	os.Chmod(data, 0o700)
	write := func(name, text string) string {
		f := filepath.Join(home, name)
		os.MkdirAll(filepath.Dir(f), 0o700)
		if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return f
	}
	write("srv/package.json", `{"name":"srv","version":"1.0.0","dependencies":{"dep":"1"}}`)
	main := write("srv/index.js", "1")
	write("srv/node_modules/dep/package.json", `{"name":"dep","version":"1.2.3","scripts":{"postinstall":"x"}}`)
	dep := write("srv/node_modules/dep/index.js", "1")

	a := New(io.Discard, io.Discard, map[string]string{"HOME": home, "THRIANTA_HOME": data})
	if _, err := a.openStoreOnly(); err != nil {
		t.Fatal(err)
	}
	defer a.close()
	list := []sbom.Server{
		{ID: "1", Name: "plain", Agents: []string{"Claude Code"}, Command: "node", Args: []string{main}},
		{ID: "2", Name: "guarded", Command: "/x/thrianta-guard", Args: []string{"run", "g", "--", "node", main}},
		{ID: "3", Name: "far", URL: "https://example.com/mcp"},
		{ID: "4", Name: "ext", Extension: filepath.Dir(main)},
	}
	get := func() map[string]pageServer {
		t.Helper()
		p, err := a.serversOf(list)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]pageServer{}
		for _, s := range p.Servers {
			m[s.Name] = s
		}
		return m
	}

	m := get()
	if s := m["plain"]; s.State != "new" || s.Main != "srv@1.0.0" || len(s.Packages) != 2 || s.Guarded {
		t.Errorf("%+v", s)
	}
	if s := m["guarded"]; s.State != "new" || !s.Guarded || len(s.Packages) != 2 {
		t.Errorf("%+v", s)
	}
	if s := m["far"]; !s.Remote || s.Unknown == "" {
		t.Errorf("%+v", s)
	}

	if s := m["ext"]; !s.Extension || s.Unknown == "" || s.Main != ".srv@1.0.0" || len(s.Packages) != 2 {
		t.Errorf("%+v", s)
	}

	// Approved, as thrianta sbom and thrianta-guard do it.
	file := dialog.Path("", home)
	rep := sbom.Scan(sbom.Host(), sbom.NewEnv(home, func(string) string { return "" }), append(list, sbom.Server{ID: "launch/g", Name: "g"}))
	l, _ := dialog.Read(file)
	if err := l.Approve(l.Compare(rep), time.Now()); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	l.Write(&b)
	if err := dialog.Save(file, b.Bytes()); err != nil {
		t.Fatal(err)
	}
	m = get()
	if m["plain"].State != "approved" || m["plain"].Approved == 0 || m["guarded"].State != "approved" || m["guarded"].Approved == 0 {
		t.Errorf("%+v", m)
	}

	os.WriteFile(dep, []byte("2"), 0o600)
	if s := get()["plain"]; s.State != "changed" || len(s.Changes) == 0 {
		t.Errorf("an edited file: %+v", s)
	}

	// With a list of known malware, also an approved one is bad.
	if p, err := a.serversOf(list); err != nil || p.Checked != 0 {
		t.Error("nothing was checked", err)
	}
	b.Reset()
	z := zip.NewWriter(&b)
	w, _ := z.Create("MAL-2026-1.json")
	io.WriteString(w, `{"id":"MAL-2026-1","modified":"2026-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"dep"},"versions":["1.2.3"]}]}`)
	z.Close()
	zipped := write(".local/state/thrianta/guard/malware/npm.zip", b.String())
	p, err := a.serversOf(list)
	if err != nil || p.Checked == 0 {
		t.Fatal(err, p)
	}
	for _, s := range p.Servers[:2] {
		if s.State != "malware" || len(s.Malware) != 1 {
			t.Errorf("%+v", s)
		}
		for _, k := range s.Packages {
			if k.Bad != (k.Name == "dep") || (len(k.Scripts) > 0) != (k.Name == "dep") {
				t.Errorf("%+v", k)
			}
		}
	}
	os.WriteFile(zipped, []byte("x"), 0o600)
	if _, err := a.serversOf(list); err == nil {
		t.Error("a damaged list is not an all-clear")
	}
	os.Remove(zipped)
	os.WriteFile(file, []byte("x"), 0o600)
	if _, err := a.serversOf(list); err == nil {
		t.Error("damaged approvals are not the same as none")
	}
}

func TestOnlyTheAppAsksForServers(t *testing.T) {
	s := newDashboardServer("", func() ([]byte, string, error) { return []byte("{}"), "t", nil })
	if err := s.edit("servers", strings.NewReader("{}")); err != errEdit {
		t.Error(err)
	}
	s.servers = func() ([]byte, error) { return json.Marshal(&pageServers{Servers: []pageServer{}}) }
	var out bytes.Buffer
	if err := s.serveApp(strings.NewReader(`{"what":"servers"}`), &out); err != nil || !strings.HasSuffix(out.String(), "\n{\"guard\":\"\",\"checked\":0,\"servers\":[]}\n") {
		t.Error(err, out.String())
	}
}
