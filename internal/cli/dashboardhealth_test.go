package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDashboardForTheApp(t *testing.T) {
	home, data := t.TempDir(), filepath.Join(t.TempDir(), "data")
	ask := func(lines ...string) []string {
		t.Helper()
		var out bytes.Buffer
		a := New(&out, &out, map[string]string{"HOME": home, "THRIANTA_HOME": data})
		a.Cwd, a.In = "", strings.NewReader(strings.Join(lines, "\n")+"\n")
		if code := a.Run([]string{"dashboard", "--app"}); code != 0 {
			t.Fatal(code, out.String())
		}
		l := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
		if len(l) != 2*len(lines) {
			t.Fatalf("%d lines for %d questions: %s", len(l), len(lines), out.String())
		}
		return l
	}
	states := func() map[string]string {
		t.Helper()
		var p dashboard
		if err := json.Unmarshal([]byte(ask(`{"what":"data"}`)[1]), &p); err != nil {
			t.Fatal(err)
		}
		m := map[string]string{}
		for _, h := range p.Health {
			m[h.Name] = h.State
		}
		return m
	}
	if m := states(); m["Questions before risky actions"] != "fix" || m["Scan of this computer"] != "fix" || m["Logs"] != "good" || m["Sandbox"] != "off" {
		t.Error(m)
	}
	os.MkdirAll(filepath.Join(home, ".claude"), 0o700)
	bin := t.TempDir()
	touch := func(f string) {
		t.Helper()
		os.MkdirAll(filepath.Dir(f), 0o700)
		if err := os.WriteFile(f, nil, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	touch(filepath.Join(bin, "thrianta"))
	command, _ := json.Marshal(filepath.Join(bin, "thrianta"))
	settings := func(args string) {
		s := `{"hooks":{"PreToolUse":[{"hooks":[{"command":"/x/other","args":[]},{"command":` + string(command) + `,"args":[` + args + `]}]}]}}`
		if err := os.WriteFile(filepath.Join(home, ".claude", "settings.json"), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	settings(`"hook"`)
	if m := states(); m["Questions before risky actions"] != "good" || m["Questions in this app"] != "fix" {
		t.Error(m)
	}
	settings(`"hook","--app"`)
	if m := states(); m["Questions in this app"] != "good" {
		t.Error(m)
	}

	for _, f := range []string{filepath.Join(bin, "thrianta-textcheck"), filepath.Join(data, "textcheck", "model.onnx"), filepath.Join(data, "textcheck", "tokenizer.json")} {
		if m := states(); m["Text check"] != "fix" {
			t.Error("before", f, m)
		}
		touch(f)
	}
	if m := states(); m["Text check"] != "good" {
		t.Error(m)
	}

	var out bytes.Buffer
	same := newDashboardServer("", func() ([]byte, string, error) { return []byte("{}"), "t", nil })
	if err := same.serveApp(strings.NewReader(`{"what":"data"}`+"\n"+`{"what":"data","tag":"t"}`), &out); err != nil || out.String() != "{\"tag\":\"t\",\"error\":\"\"}\n{}\n{\"tag\":\"t\",\"error\":\"\"}\n\n" {
		t.Error(err, out.String())
	}
	l := ask(`{"what":"pause","on":true}`, `{"what":"data"}`, `{"what":"pause"}`, `{"what":"tool","name":"Bash","right":"allow"}`, `{"what":"other","on":true}`, `[`)
	if strings.Contains(l[0], "true or false") || !strings.Contains(l[3], "You stopped all agents") {
		t.Error(l[0])
	}
	for _, i := range []int{4, 6, 8} {
		if !strings.Contains(l[i], errEdit.Error()) {
			t.Error(i, l[i])
		}
	}
	if strings.Contains(l[10], `"error":""`) {
		t.Error(l[10])
	}
}
