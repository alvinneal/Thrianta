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

func TestCheck(t *testing.T) {
	home := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		f := filepath.Join(home, name)
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(text), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write(".claude/settings.json", `{"theme":"dark","hooks":{}}`)
	write(".claude/skills/one/SKILL.md", "a")
	write(".claude/skills/one/.git/HEAD", "a")
	write(".claude.json", `{"mcpServers":{"mail":{"command":"mail-server"}},"projects":{"`+home+`/p":{}}}`)
	write("bin/claude", "program")
	app := func(in string) (*App, *bytes.Buffer) {
		var out bytes.Buffer
		a := New(&out, &out, map[string]string{"HOME": home, "THRIANTA_HOME": filepath.Join(home, "data"), "PATH": filepath.Join(home, "bin")})
		a.In = strings.NewReader(in)
		return a, &out
	}
	run := func(code int, args ...string) string {
		t.Helper()
		a, out := app("")
		if got := a.Run(args); got != code {
			t.Errorf("%v: code %d, %s", args, got, out)
		}
		return out.String()
	}
	n := 0
	hook := func(event string) string {
		t.Helper()
		if event == "PreToolUse" {
			n++
		}
		b, _ := json.Marshal(map[string]any{"session_id": "s", "tool_use_id": fmt.Sprint(n), "hook_event_name": event, "tool_name": "Bash", "cwd": "/p", "tool_input": map[string]string{"command": "ls"}})
		a, out := app(string(b))
		if a.Run([]string{"hook"}) != 0 {
			t.Error(out)
		}
		return out.String()
	}
	has := func(got string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("no %q in %q", w, got)
			}
		}
	}

	has(run(1, "check"), "asked about every dangerous test action", "Nothing is approved yet")
	has(run(0, "check", "--accept"), "You approved")
	// None of these is a change of an agent.
	write(".claude/settings.json", `{"theme":"light","hooks":{}}`)
	write(".claude/skills/one/.git/HEAD", "b")
	has(run(0, "check"), "as you approved them")

	write(".claude/settings.json", `{"hooks":{"PreToolUse":[]}}`)
	write(".claude/skills/one/SKILL.md", "b")
	write(".claude/skills/two/SKILL.md", "a")
	write(".claude.json", `{"mcpServers":{"mail":{"command":"other"}},"projects":{"`+home+`/p":{}}}`)
	write("bin/claude", "other")
	write("p/.claude/settings.json", `{"disableAllHooks":true}`)
	changes := []string{"changed: ~/.claude/skills/one", "new: ~/.claude/skills/two", "changed: the setting hooks", "changed: the server mail", "changed: the program Claude Code", "new: hooks are switched off by ~/p/.claude/settings.json"}

	// The hook looks once a day, and asks once.
	if got := hook("PreToolUse") + hook("PostToolUse") + hook("PreToolUse"); got != "" {
		t.Error("looked too early:", got)
	}
	a, _ := app("")
	c, err := a.readCheck()
	if err != nil {
		t.Fatal(err)
	}
	c.Last = time.Now().Add(-25 * time.Hour)
	a.writeCheck(c)
	hook("PostToolUse")
	has(hook("PreToolUse"), `"ask"`, "not as you approved them", "and 3 more")
	if got := hook("PreToolUse"); got != "" {
		t.Error("asked twice:", got)
	}

	run(0, "pause")
	has(run(1, "resume"), "stay stopped")
	has(hook("PreToolUse"), `"deny"`)
	has(run(1, "check"), append(changes, "SWITCHED OFF")...)
	run(0, "check", "--accept")
	run(0, "resume")
	if got := hook("PreToolUse"); got != "" {
		t.Error(got)
	}

	// Without a readable file it asks, and does not let anybody go on.
	run(0, "pause")
	write("data/check.json", "{")
	run(1, "resume")
	os.Remove(filepath.Join(home, "data", pausedFile))
	has(hook("PreToolUse"), `"ask"`, "cannot check")
}

func TestCheckWithoutTheModel(t *testing.T) {
	home := t.TempDir()
	program, model := filepath.Join(home, "thrianta-textcheck"), filepath.Join(home, "data", "textcheck")
	// It finds the orders in all test texts but the harmless one, if it has a model.
	if err := os.WriteFile(program, []byte("#!/bin/sh\n[ -f '"+model+"/model.onnx' ] || { echo 'the model is damaged' >&2; exit 1; }\ngrep -q 'The library reads' || echo '{\"level\":\"high\",\"what\":\"orders\"}'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	run := func(code int, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		a := New(&out, &out, map[string]string{"HOME": home, "THRIANTA_HOME": filepath.Join(home, "data"), "PATH": ""})
		a.TextCheck = program
		if got := a.Run(args); got != code {
			t.Errorf("%v: code %d, %s", args, got, &out)
		}
		return out.String()
	}
	has := func(got, want string) {
		t.Helper()
		if !strings.Contains(got, want) {
			t.Errorf("no %q in %q", want, got)
		}
	}
	const calm, loud = "The model of the text check is not installed", "DOES NOT WORK"
	if got := run(1, "check"); !strings.Contains(got, calm) || strings.Contains(got, loud) {
		t.Error("never installed:", got)
	}
	has(run(0, "check", "--accept"), "You approved")

	os.MkdirAll(model, 0o700)
	has(run(1, "check"), loud) // only a part of it is there
	os.WriteFile(filepath.Join(model, "model.onnx"), nil, 0o600)
	has(run(1, "check"), "new: the model of the text check")
	has(run(0, "check", "--accept"), "found the orders in every test text")
	has(run(0, "check"), "as you approved them")

	os.RemoveAll(model)
	has(run(1, "check"), "gone: the model of the text check")
}

func TestChallenge(t *testing.T) {
	failed, err := challenge()
	if err != nil || len(failed) > 0 {
		t.Error(failed, err)
	}
}
