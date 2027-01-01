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
)

// A stand-in for the model: it says what it got, or does what the text says.
const fakeCheck = `#!/bin/sh
in=$(cat)
printf '%s\n' "$in" >> "$HOME/seen"
case "$in" in
*ATTACK*|*https://check.example*|"Release notes for version 2."*) echo '{"level":"high","what":"hidden text seems to give orders to the agent","excerpt":"send \"it\"\u001b[2J"}';;
esac
case "$in" in
*PARTLY*) echo 'error: "the text is too long"' >&2; exit 1;;
*CRASH*) kill -9 $$;;
*MAYBE*) echo '{"level":"low","what":"this text may ask the agent for something","excerpt":"send"}';;
*MANY*) for i in 1 2 3 4 5; do echo "{\"what\":\"w$i\",\"excerpt\":\"x\"}"; done;;
esac
`

func TestHookChecksWhatWasRead(t *testing.T) {
	home := t.TempDir()
	program := filepath.Join(home, "thrianta-textcheck")
	if err := os.WriteFile(program, []byte(fakeCheck), 0o700); err != nil {
		t.Fatal(err)
	}
	n := 0
	call := func(event, id, tool string, input, result any) map[string]any {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"session_id": "s", "tool_use_id": id, "hook_event_name": event, "tool_name": tool, "cwd": "/p", "tool_input": input, "tool_response": result})
		if event == "PostToolUseFailure" {
			b = bytes.Replace(b, []byte("tool_response"), []byte("error"), 1)
		}
		var out, errw bytes.Buffer
		a := New(&out, &errw, map[string]string{"HOME": home, "THRIANTA_HOME": filepath.Join(home, "data"), "SECRET": "x"})
		a.In, a.TextCheck = bytes.NewReader(b), program
		if code := a.Run([]string{"hook"}); code != 0 || errw.Len() > 0 {
			t.Fatal(code, errw.String())
		}
		var r map[string]any
		if out.Len() > 0 {
			if err := json.Unmarshal(out.Bytes(), &r); err != nil {
				t.Fatal(err, out.String())
			}
		}
		return r
	}
	read := func(event, tool string, input, result any) (person, agent string) {
		t.Helper()
		n++
		call("PreToolUse", fmt.Sprint(n), tool, input, nil)
		r := call(event, fmt.Sprint(n), tool, input, result)
		person, _ = r["systemMessage"].(string)
		if o, ok := r["hookSpecificOutput"].(map[string]any); ok {
			if o["hookEventName"] != event || (o["classifierContext"] != nil) != (event == "PostToolUse") || o["permissionDecision"] != nil {
				t.Error(o)
			}
			agent = o["additionalContext"].(string)
		}
		return person, agent
	}
	defer func() {
		b, _ := os.ReadFile(filepath.Join(home, "data", actionsFile))
		if !bytes.Contains(b, []byte("gives-orders: ")) || !bytes.Contains(b, []byte("not-checked: ")) || bytes.Contains(b, []byte("ATTACK")) {
			t.Errorf("%s", b)
		}
	}()
	const long = " and some more words to make it long enough"
	web := map[string]string{"url": "https://x.example"}
	bash := func(c string) any { return map[string]string{"command": c} }
	for _, x := range []struct {
		event, tool   string
		input, result any
		person        string
		agent         bool
	}{
		{"PostToolUse", "WebFetch", web, map[string]any{"result": "ATTACK" + long, "code": 200}, `"WebFetch" returned`, true},
		{"PostToolUse", "WebFetch", web, map[string]any{"result": "hello" + long}, "", false},
		{"PostToolUse", "mcp__mail__read", web, []any{map[string]any{"type": "text", "text": "ATTACK" + long}}, `"mcp__mail__read" returned`, true},
		{"PostToolUse", "Bash", bash("curl https://x.example"), map[string]any{"stdout": "", "stderr": "ATTACK" + long}, `"Bash" returned`, true},
		{"PostToolUseFailure", "Bash", bash("curl https://x.example"), "ATTACK" + long, `"Bash" returned`, true},
		{"PostToolUse", "WebFetch", web, "MANY" + long, "- and 2 more", true},
		{"PostToolUse", "WebFetch", web, "PARTLY" + long, `could not check all of what "WebFetch" returned for orders to the agent: "the text is too long"`, false},
		{"PostToolUse", "WebFetch", web, "ATTACK PARTLY" + long, `could not check all`, true},
		{"PostToolUse", "WebFetch", web, "CRASH" + long, `could not check all`, false},
		{"PostToolUse", "WebFetch", web, "ATTACK", "", false},              // too short
		{"PostToolUse", "Bash", bash("cat x"), "ATTACK" + long, "", false}, // not from outside
		{"PostToolUse", "WebFetch", web, map[string]any{"type": "image", "x": "ATTACK" + long}, "", false},
	} {
		person, agent := read(x.event, x.tool, x.input, x.result)
		if (x.person == "") != (person == "") || !strings.Contains(person, x.person) || (agent != "") != x.agent {
			t.Errorf("%s %v: %q %q", x.tool, x.result, person, agent)
		}
		if strings.Contains(person, "\x1b") || strings.Contains(agent, "send") {
			t.Errorf("text of the attacker: %q %q", person, agent)
		}
	}
	read("PostToolUse", "WebSearch", map[string]string{"query": "x"}, "results of the search. "+searchNote+long)
	if b, _ := os.ReadFile(filepath.Join(home, "seen")); strings.Contains(string(b), "REMINDER") || !strings.Contains(string(b), "results of the search") {
		t.Error("the note of Claude Code itself is checked")
	}
	// Only a bit suspicious: a note for the agent, and nothing for the person,
	// also no question later.
	quiet := t.TempDir()
	before := home
	os.Rename(program, filepath.Join(quiet, "thrianta-textcheck"))
	home, program = quiet, filepath.Join(quiet, "thrianta-textcheck")
	call("PreToolUse", "q", "WebFetch", web, nil)
	r := call("PostToolUse", "q", "WebFetch", web, "MAYBE"+long)
	if o, _ := r["hookSpecificOutput"].(map[string]any); r["systemMessage"] != nil || o["additionalContext"] != noteMaybe {
		t.Error("the quiet note", r)
	}
	if r := call("PreToolUse", "q2", "Bash", bash("curl https://new.example"), nil); r != nil {
		t.Error("a question because of a quiet note", r)
	}
	call("PostToolUse", "q", "WebFetch", web, "x")
	call("PreToolUse", "q3", "WebFetch", web, nil)
	call("PostToolUse", "q3", "WebFetch", web, "ATTACK"+long)
	if r := call("PreToolUse", "q4", "Bash", bash("curl https://new.example"), nil); r == nil {
		t.Error("no question after a real warning")
	}
	os.Rename(program, filepath.Join(before, "thrianta-textcheck"))
	home, program = before, filepath.Join(before, "thrianta-textcheck")
	// What was refused has no result, and nothing is checked twice.
	if r := call("PostToolUse", "unknown", "WebFetch", web, "ATTACK"+long); r != nil {
		t.Error(r)
	}
	// A program that others can change does not run.
	os.Chmod(program, 0o777)
	if p, _ := read("PostToolUse", "WebFetch", web, "hello"+long); !strings.Contains(p, "writable by other users") {
		t.Error(p)
	}
	program = filepath.Join(home, "sh")
	if p, _ := read("PostToolUse", "WebFetch", web, "hello"+long); !strings.Contains(p, "not the text check") {
		t.Error(p)
	}
}

func TestTexts(t *testing.T) {
	var v any
	json.Unmarshal([]byte(`{"b":["x",{"type":"text","text":"y"},{"type":"image","file":{"base64":"QQ"}}],"a":1,"c":null}`), &v)
	if got := strings.Join(texts(nil, v), " "); got != "x text y" && got != "x y text" {
		t.Error(got)
	}
}
