//go:build unix

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTrust(t *testing.T) {
	home := t.TempDir()
	data := filepath.Join(home, "data")
	program := filepath.Join(home, "thrianta-textcheck")
	if err := os.WriteFile(program, []byte(fakeCheck), 0o700); err != nil {
		t.Fatal(err)
	}
	app := func(out, errw *bytes.Buffer) *App {
		a := New(out, errw, map[string]string{"HOME": home, "THRIANTA_HOME": data})
		a.TextCheck = program
		return a
	}
	agent := "claude"
	run := func(in string, args ...string) string {
		t.Helper()
		var out, errw bytes.Buffer
		a := app(&out, &errw)
		a.In = strings.NewReader(in)
		if code := a.Run(args); code != 0 {
			t.Fatal(args, code, errw.String())
		}
		return out.String()
	}
	n := 0
	hook := func(event, session, tool string, input, result any) string {
		t.Helper()
		if event != "PostToolUse" {
			n++
		}
		b, _ := json.Marshal(map[string]any{"session_id": session, "tool_use_id": fmt.Sprint(n), "hook_event_name": event, "tool_name": tool, "cwd": "/p", "tool_input": input, "tool_response": result})
		if event == "UserPromptSubmit" {
			b, _ = json.Marshal(map[string]any{"session_id": session, "hook_event_name": event, "cwd": "/p", "prompt": result})
		}
		return run(string(b), "hook", "--agent", agent)
	}
	bash := func(s string) any { return map[string]string{"command": s} }
	ask := func(session, command string) string {
		t.Helper()
		return hook("PreToolUse", session, "Bash", bash(command), nil)
	}
	has := func(got string, want ...string) {
		t.Helper()
		for _, w := range want {
			if w == "" && got != "" || !strings.Contains(got, w) {
				t.Errorf("no %q in %q", w, got)
			}
		}
	}

	// The risk is the first thing in a question.
	has(ask("s", "cat ~/.ssh/id_rsa; crontab x"), `"🟥 HIGH RISK 🟥\nThrianta paused this action`, "Judge what it does")
	has(ask("s", "sudo ls"), `"🟥 HIGH RISK 🟥\n`, "administrator rights") // root is what we call critical
	if got := ask("s", "npm publish"); !strings.Contains(got, `"🟨 Please check\nThrianta paused`) || strings.Contains(got, "Judge what") {
		t.Error(got)
	}

	// After a suspicious text: one question for each new computer, for a while.
	has(ask("s", "curl https://a.example"), "")
	web := map[string]string{"url": "https://x.example"}
	hook("PreToolUse", "s", "WebFetch", web, nil)
	has(hook("PostToolUse", "s", "WebFetch", web, "a long page with an ATTACK in it"), "seems to give orders")
	has(ask("s", "curl https://a.example"), `"ask"`, "an earlier text seemed to give orders", "unverified text")
	hook("PostToolUse", "s", "Bash", bash("curl https://a.example"), "ok")
	has(ask("s", "curl https://a.example"), "")
	has(hook("PreToolUse", "s", "WebFetch", web, nil), `"ask"`, "x.example")
	has(ask("s", "ls"), "")
	has(ask("other", "curl https://a.example"), "")
	l, _ := filepath.Glob(filepath.Join(data, "sessions", "*.jsonl"))
	for _, f := range l {
		b, _ := os.ReadFile(f)
		now, old := fmt.Sprintf(`"warned_at":%d`, time.Now().Unix()/100), fmt.Sprintf(`"warned_at":%d`, time.Now().Unix()/100-20)
		os.WriteFile(f, bytes.ReplaceAll(b, []byte(now), []byte(old)), 0o600)
	}
	has(ask("s", "curl https://b.example"), "")

	// Keys in the conversation.
	const key = "tcanary_0123456789abcdef"
	ask("s", "make")
	got := hook("PostToolUse", "s", "Bash", bash("make"), map[string]string{"stdout": "TOKEN=" + key})
	has(got, "seems to have a key in it")
	if strings.Contains(got, key) {
		t.Error(got)
	}
	ask("s", "make")
	has(hook("PostToolUse", "s", "Bash", bash("make"), map[string]string{"stdout": key}), "") // known already
	has(hook("UserPromptSubmit", "k", "", nil, "use "+key+" please"), `"decision":"block"`, "seems to be a key")
	has(hook("UserPromptSubmit", "k", "", nil, "use "+key+" please"), "")
	has(hook("UserPromptSubmit", "k", "", nil, "a normal message"), "")

	// Stop all agents.
	has(run("", "pause", "--why", "odd site "+key), "thrianta resume")
	for _, a := range []string{"claude", "copilot"} {
		agent = a
		has(ask("s", "ls"), `"permissionDecision":"deny"`, "The user stopped all agents")
	}
	agent = "claude"
	has(hook("PreSkillShellCommand", "s", "Bash", bash("ls"), nil), `"deny"`)
	has(hook("UserPromptSubmit", "s", "", nil, "what happened?"), "")
	a := app(&bytes.Buffer{}, &bytes.Buffer{})
	if err := a.open(); err != nil {
		t.Fatal(err)
	}
	defer a.close()
	p, err := a.dashboard(data, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(p)
	has(string(b), "You stopped all agents", "A key got into the conversation with Claude Code", "Stopped all agents")
	if p.Paused == "" || p.Problems[0].Title != "You stopped all agents" || bytes.Contains(b, []byte(key)) {
		t.Errorf("%s", b)
	}
	if f, _ := os.ReadFile(filepath.Join(data, actionsFile)); bytes.Contains(f, []byte(key)) || bytes.Contains(f, []byte("a normal message")) || bytes.Contains(f, []byte("what happened")) {
		t.Error("the log has what a person typed")
	}
	if err := a.setPaused(false, ""); err == nil || a.paused() == nil {
		t.Error("the agents went on, and nobody had approved them")
	}
	run("", "check", "--accept")
	run("", "resume")
	has(ask("s", "ls"), "")
	has(ask("s", "thrianta resume"), `"ask"`, "lets stopped agents go on")
	// What cannot be read counts as stopped.
	os.Mkdir(filepath.Join(data, pausedFile), 0o700)
	has(ask("s", "ls"), `"deny"`)
}

func TestUnusual(t *testing.T) {
	now := time.Now()
	var l []*actionView
	add := func(n int, folder, action, result string, ago time.Duration) {
		for range n {
			l = append(l, &actionView{Time: now.Add(-ago), Folder: folder, Action: action, Result: result})
		}
	}
	add(usual, "/p", "Bash: curl https://known.example", "ran", 48*time.Hour)
	add(1, "/p", "WebFetch: https://known.example/x", "ran", 0)
	add(1, "/p", "WebFetch: https://refused.example", "not run", 0)
	add(1, "/p", "Bash: curl http://localhost:3000", "ran", 0)
	if p := unusual(l, now); len(p) != 0 {
		t.Error(p)
	}
	add(2, "/p", "WebFetch: https://new.example", "ran", 0)
	add(1, "/p", "mcp__mail__send", "ran", 0)
	add(1, "/young", "WebFetch: https://other.example", "ran", 0)
	if p := unusual(l, now); len(p) != 1 || p[0].Part != "new.example, server mail" {
		t.Error(p)
	}
}
