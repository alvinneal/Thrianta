//go:build unix

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alvinneal/Thrianta/internal/audit"
)

func TestDrift(t *testing.T) {
	now := time.Now()
	var l []*actionView
	add := func(n int, asked bool, result string, ago time.Duration) {
		for range n {
			l = append(l, &actionView{Time: now.Add(-ago), Agent: "claude-code", Action: "Bash: x", Asked: asked, Result: result})
		}
	}
	titles := func() (s string) {
		for _, p := range drift(l, now) {
			s += p.Title + "; "
		}
		return s
	}
	add(190, false, "ran", 9*24*time.Hour)
	add(10, false, "failed", 9*24*time.Hour)
	add(90, false, "ran", time.Hour)
	add(10, false, "failed", time.Hour)
	add(yesRow-1, true, "ran", time.Hour)
	if s := titles(); strings.Contains(s, "yes") || strings.Contains(s, "error") {
		t.Error(s)
	}
	add(1, true, "failed", time.Minute)
	if s := titles(); !strings.Contains(s, "You said yes to the last 20 questions") {
		t.Error(s)
	}
	add(1, true, "not run", time.Minute)
	add(40, false, "failed", time.Minute)
	if s := titles(); strings.Contains(s, "yes") || !strings.Contains(s, "end with an error than before") {
		t.Error(s)
	}
}

// fakeSystem is a log that only grows.
type fakeSystem struct{ lines []string }

func (f *fakeSystem) log() *outside {
	return &outside{func(s string) error { f.lines = append(f.lines, s); return nil }, func(p string) (l []string, err error) {
		for _, s := range f.lines {
			if strings.HasPrefix(s, p) {
				l = append(l, s)
			}
		}
		return l, nil
	}}
}

func TestOutside(t *testing.T) {
	home := t.TempDir()
	data := filepath.Join(home, "data")
	system := &fakeSystem{}
	n := 0
	run := func(code int, in string, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		a := New(&out, &out, map[string]string{"HOME": home, "THRIANTA_HOME": data})
		a.In, a.system = strings.NewReader(in), system.log()
		if got := a.Run(args); got != code {
			t.Errorf("%v: code %d, %s", args, got, out.String())
		}
		return out.String()
	}
	bash := func(command string) string {
		t.Helper()
		n++
		b, _ := json.Marshal(map[string]any{"session_id": "s", "tool_use_id": fmt.Sprint(n), "hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": "/p", "tool_input": map[string]string{"command": command}})
		return run(0, string(b), "hook")
	}
	bash("ls")
	bash("cat ~/.ssh/id_rsa")
	run(0, "", "check", "--accept")
	if s := run(0, "", "check"); !strings.Contains(s, "has 3 notes") {
		t.Error(s, system.lines)
	}

	// Somebody writes a new log, with fingerprints that fit.
	log := filepath.Join(data, actionsFile)
	old, _ := os.ReadFile(log)
	head, _ := os.ReadFile(log + ".head")
	os.Remove(log)
	os.Remove(log + ".head")
	for l := range bytes.Lines(old) {
		var r audit.Record
		json.Unmarshal(l, &r)
		if bytes.Contains(r.Payload, []byte("id_rsa")) {
			continue
		}
		if changed, err := audit.AppendShared(log, "hook", r.Type, r.Payload); changed != "" || err != nil {
			t.Fatal(changed, err)
		}
	}
	if _, _, broken, err := readActions(data); broken != nil || err != nil {
		t.Fatal("the new log does not even fit", broken, err)
	}
	if s := run(1, "", "check"); !strings.Contains(s, "changed: the log of actions") {
		t.Error(s)
	}
	// Who accepts that hears of the next time, too.
	run(0, "", "check", "--accept")
	run(0, "", "check")
	bash("pwd")
	run(0, "", "check")
	forged, _ := os.ReadFile(log)
	forgedHead, _ := os.ReadFile(log + ".head")
	bash("date")
	os.WriteFile(log, forged, 0o600)
	os.WriteFile(log+".head", forgedHead, 0o600)
	if s := run(1, "", "check"); !strings.Contains(s, "changed: the log of actions") {
		t.Error("the second time", s)
	}
	// All as it was before.
	system.lines = system.lines[:3]
	os.WriteFile(log, old, 0o600)
	os.WriteFile(log+".head", head, 0o600)
	run(0, "", "check", "--accept")
	run(0, "", "check")

	// The list of what was approved cannot be exchanged either.
	f := filepath.Join(data, checkFile)
	b, _ := os.ReadFile(f)
	var c checkState
	json.Unmarshal(b, &c)
	c.Parts["the program evil"] = "x"
	delete(c.Parts, "the program Thrianta")
	x, _ := json.Marshal(c)
	os.WriteFile(f, x, 0o600)
	if s := run(1, "", "check"); !strings.Contains(s, "the list of what you approved") {
		t.Error(s)
	}
	os.WriteFile(f, b, 0o600)

	// A message is in the log, but not its text.
	in, _ := json.Marshal(map[string]string{"session_id": "s", "hook_event_name": "UserPromptSubmit", "prompt": "a very private message"})
	run(0, string(in), "hook")
	run(0, string(in), "hook", "--agent", "copilot")
	b, _ = os.ReadFile(log)
	if bytes.Contains(b, []byte("very private")) || bytes.Count(b, []byte("22 characters, ")) != 2 {
		t.Errorf("%s", b)
	}
	if l, _, _, _ := readActions(data); len(l) != 4 {
		t.Error("messages count as actions", len(l))
	}
	if s := system.lines[len(system.lines)-1]; strings.Contains(s, data) || len(s) > 110 {
		t.Error(s)
	}
}

func TestSystemLines(t *testing.T) {
	got := systemLines([]byte(`{"eventMessage":"thrianta a 1 x"}
{"MESSAGE":"thrianta a 2 y","_UID":"1"}
{"MESSAGE":[116,104]}
{"eventMessage":"other"}
{"count":2,"finished":1}
no json`), "thrianta a ")
	if strings.Join(got, "|") != "thrianta a 1 x|thrianta a 2 y" {
		t.Error(got)
	}
}

func TestReplay(t *testing.T) {
	home := t.TempDir()
	data := filepath.Join(home, "data")
	os.MkdirAll(data, 0o700)
	add := func(id, what, decision, rule string) {
		t.Helper()
		e := map[string]any{"schema_version": "1", "id": id, "time": time.Now(), "actor": "claude-code:s", "action": actionPlan, "resource": what, "workspace": "/p", "decision": decision}
		if rule != "" {
			e["evidence"] = []map[string]string{{"scanner": "hook", "fact": rule + ": x"}}
		}
		if _, err := audit.AppendShared(filepath.Join(data, actionsFile), "hook", audit.TypeAction, e); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) (int, string) {
		var out bytes.Buffer
		a := New(&out, &out, map[string]string{"HOME": home, "THRIANTA_HOME": data})
		code := a.Run(args)
		return code, out.String()
	}
	add("1", "Bash: sudo ls", "ask", "admin-rights")
	add("2", "Bash: ls", "none", "")
	add("3", "Bash: curl https://x.example", "ask", "sends-secret") // because of an earlier step
	add("4", "Bash: long…", "ask", "destroys")
	if code, s := run("replay"); code != 0 || !strings.Contains(s, "3 actions") || !strings.Contains(s, "1 could not be judged") {
		t.Error(code, s)
	}
	add("5", "Bash: sudo id", "none", "")
	if code, s := run("replay"); code != 0 || !strings.Contains(s, "would ask about these now, and did not (1)") {
		t.Error(code, s)
	}
	add("6", "Bash: date", "ask", "destroys")
	if code, s := run("replay"); code != 1 || !strings.Contains(s, "would not now (1):\n  Bash: date") {
		t.Error(code, s)
	}
	if code, s := run("check", "--accept"); code != 1 || !strings.Contains(s, "nothing is approved") {
		t.Error(code, s)
	}
	if code, s := run("check", "--accept-looser"); code != 0 {
		t.Error(code, s)
	}
}

// A check that takes too long is a question, and not a yes.
func TestHookInTime(t *testing.T) {
	old := answerWithin
	answerWithin = 0
	defer func() { answerWithin = old }()
	home := t.TempDir()
	run := func(event string) string {
		var out bytes.Buffer
		a := New(&out, &out, map[string]string{"HOME": home, "THRIANTA_HOME": filepath.Join(home, "data")})
		b, _ := json.Marshal(map[string]any{"session_id": "s", "tool_use_id": "1", "hook_event_name": event, "tool_name": "Bash", "cwd": "/p", "tool_input": map[string]string{"command": strings.Repeat("ls;", 10_000)}})
		a.In = bytes.NewReader(b)
		if a.Run([]string{"hook"}) != 0 {
			t.Error(out.String())
		}
		time.Sleep(50 * time.Millisecond) // the check that nobody waits for
		return out.String()
	}
	if s := run("PreToolUse"); !strings.Contains(s, `"ask"`) || !strings.Contains(s, "could not check") {
		t.Error(s)
	}
	if s := run("UserPromptSubmit"); s != "" {
		t.Error(s)
	}
	if _, err := os.Stat(filepath.Join(home, "data", actionsFile)); errors.Is(err, os.ErrNotExist) {
		t.Error("nothing in the log")
	}
}
