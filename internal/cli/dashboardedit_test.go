package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alvinneal/Thrianta/internal/contracts"
)

func TestDashboardEdit(t *testing.T) {
	home, data := t.TempDir(), filepath.Join(t.TempDir(), "data")
	app := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		a := New(&out, &out, map[string]string{"HOME": home, "THRIANTA_HOME": data})
		a.Cwd = ""
		if code := a.Run(args); code != 0 {
			t.Fatal(args, code, out.String())
		}
		return out.String()
	}
	a := New(&bytes.Buffer{}, &bytes.Buffer{}, map[string]string{"HOME": home, "THRIANTA_HOME": data})
	page := func() *dashboard {
		t.Helper()
		p := &dashboard{}
		if err := json.Unmarshal([]byte(app("dashboard", "--json")), p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	find := func(p *dashboard, title string) problem {
		t.Helper()
		for _, x := range p.Problems {
			if strings.Contains(x.Title, title) {
				return x
			}
		}
		t.Fatalf("no problem %q", title)
		return problem{}
	}
	act := func(id, resource, why string) {
		t.Helper()
		e := contracts.Event{ID: id, Actor: "claude-code:1", Action: actionPlan, Resource: resource, Decision: contracts.DecisionNone}
		if why != "" {
			e.Decision = contracts.DecisionAsk
			because(&e, "destroys", why)
		}
		a.record(e)
		if note := a.record(contracts.Event{ID: id, Actor: e.Actor, Action: actionRan, Resource: resource, Decision: contracts.DecisionNone}); note != "" {
			t.Fatal(note)
		}
	}
	page()

	// A checked problem stays checked until it happens again.
	const title = "deleted a folder"
	act("1", "Bash: rm -rf x", "deletes a folder")
	p := page()
	x := find(p, title)
	if x.Key == "" || x.Checked {
		t.Fatalf("%+v", x)
	}
	if err := a.setChecked(data, p, x.Key, true); err != nil || !find(page(), title).Checked {
		t.Error("not checked", err)
	}
	// What the person does has words of its own in the list of actions.
	for _, action := range []string{"Checked: x", "Not checked: x", "Tool rights: ask x", "Stop agents", "Resume agents"} {
		if did, _ := said(action); strings.HasPrefix(did, "Used ") {
			t.Error(action, did)
		}
	}
	if err := a.setChecked(data, page(), x.Key, false); err != nil || find(page(), title).Checked {
		t.Error("still checked", err)
	}
	a.setChecked(data, page(), x.Key, true)
	act("2", "Bash: rm -rf x", "deletes a folder")
	if p = page(); find(p, title).Checked {
		t.Error("it happened again, and nobody hears of it")
	}
	if a.setChecked(data, p, x.Key, true) == nil || a.setChecked(data, p, "", true) == nil {
		t.Error("an old problem or none")
	}
	// What is without actions comes back after a while, and what needs a repair stays.
	q := &dashboard{Problems: []problem{{Label: "Set up", Title: "x"}, {Label: "Log", Title: "y", Urgent: true}, {Label: "Stopped", Actions: []int{1}}, {Label: "Changed agent"}}}
	now := time.Now()
	q.markChecked(data, now)
	if q.Problems[0].Key == "" || q.Problems[1].Key+q.Problems[2].Key+q.Problems[3].Key != "" {
		t.Errorf("%+v", q.Problems)
	}
	if err := a.setChecked(data, q, q.Problems[0].Key, true); err != nil {
		t.Fatal(err)
	}
	if q.markChecked(data, now); !q.Problems[0].Checked || q.Problems[1].Checked {
		t.Errorf("%+v", q.Problems)
	}
	if q.markChecked(data, now.Add(31*day)); q.Problems[0].Checked {
		t.Error("checked forever")
	}
	os.WriteFile(filepath.Join(data, checkedFile), []byte("null"), 0o600)
	if err := a.setChecked(data, q, q.Problems[0].Key, true); err != nil {
		t.Error(err)
	}

	// The rights of tools: the page makes them only stricter.
	act("3", "mcp__w__get: x", "")
	act("4", "mcp__w__get: x", "")
	act("5", "mcp__ccd_x__get: x", "")
	tool := func(name string) (r pageTool) {
		for _, x := range page().Tools {
			if x.Name == name {
				r = x
			}
		}
		return r
	}
	if g := tool("mcp__w__get"); g.Uses != 2 || g.Last == 0 || g.Server != "w" || g.Tool != "get" || g.Words != "a question at its next use" || !g.Asks {
		t.Errorf("%+v", g)
	}
	if tool("mcp__ccd_x__get").Name != "" || tool("Bash").Words != "the normal rules" || tool("Bash").Asks || tool("Bash").Uses != 2 {
		t.Error("tools", page().Tools)
	}
	for _, s := range []struct {
		name, right string
		ok          bool
	}{
		{"mcp__w__get", rightAsk, true}, {"mcp__w__get", rightAsk, false}, {"mcp__w__get", rightBlock, true}, {"mcp__w__get", rightAsk, false},
		{"mcp__w__get", rightAllow, false}, {"mcp__w__get", "reset", false}, {"mcp__w__get", "", false},
		{"mcp__other__get", rightBlock, false}, {"mcp__", rightBlock, false}, {"", rightBlock, false},
		{"mcp__w", rightBlock, true}, {"mcp__w", rightAsk, false}, {"WebFetch", rightAsk, true},
	} {
		if err := a.tighten(page(), s.name, s.right); (err == nil) != s.ok {
			t.Errorf("%+v: %v", s, err)
		}
	}
	if s := app("tools"); !strings.Contains(s, "w__get") || tool("mcp__w").Words != "the whole server: blocked" || tool("mcp__w__get").Right != rightBlock {
		t.Error(s)
	}
	app("tools", "allow", "w__get")
	if a.tighten(page(), "mcp__w__get", rightAsk) != nil {
		t.Error("from allowed to ask is stricter")
	}
	os.WriteFile(filepath.Join(data, rightsFile), []byte(`{"x":"y"}`), 0o600)
	find(page(), "rights of the tools cannot be read")

	// Notes: what is confirmed, what ends, and no key in the text.
	dir := filepath.Join(home, ".claude", "projects", "p", "memory")
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "old.md"), []byte("first"), 0o600)
	app("memory")
	os.WriteFile(filepath.Join(dir, "new.md"), []byte("key AKIA"+"IOSFODNN7EXAMPLQ here"), 0o600)
	app("memory")
	l := page().Notes
	if len(l) != 2 {
		t.Fatalf("%+v", l)
	}
	for _, n := range l {
		if n.Confirmed || n.Ends == 0 || n.Project != "p" || n.Text == "" || strings.Contains(n.Text, "AKIA") {
			t.Errorf("%+v", n)
		}
	}
	app("memory", "confirm", "1")
	os.Remove(filepath.Join(dir, "new.md"))
	app("memory")
	if l = page().Notes; len(l) != 1 || !l[0].Confirmed || l[0].Ends != 0 || l[0].Version != 1 {
		t.Errorf("%+v", l)
	}
}
