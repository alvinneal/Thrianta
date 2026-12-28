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

// A server that a person allowed changes what its tools say about themselves.
func TestToolSays(t *testing.T) {
	home := t.TempDir()
	data, history := filepath.Join(home, "data"), filepath.Join(home, "h.jsonl")
	program := filepath.Join(home, "thrianta-textcheck")
	os.WriteFile(program, []byte(fakeCheck), 0o700)
	add := func(file string, l any) {
		t.Helper()
		os.MkdirAll(filepath.Dir(file), 0o700)
		if err := appendLine(file, l); err != nil {
			t.Fatal(err)
		}
	}
	type object = map[string]any
	tool := func(name, text, input string) object {
		return object{"name": name, "description": text, "input_schema": object{"type": "object", "properties": object{input: object{"type": "string"}}}}
	}
	record := func(l ...object) object {
		return object{"type": "attachment", "attachment": object{"type": "deferred_tools_record", "entries": l}}
	}
	shape := func(l ...object) object {
		return object{"type": "api-request-shape", "shape": object{"tools": l}}
	}
	n, session, sub := 0, "s", ""
	call := func(event, tool string) (why, news string) {
		t.Helper()
		b, _ := json.Marshal(object{"session_id": session, "transcript_path": history, "agent_id": sub, "tool_use_id": fmt.Sprint(n), "hook_event_name": event, "tool_name": tool, "cwd": "/p", "tool_input": object{"n": n}})
		var out, errw bytes.Buffer
		a := New(&out, &errw, map[string]string{"HOME": home, "THRIANTA_HOME": data})
		a.In, a.TextCheck = bytes.NewReader(b), program
		if a.Run([]string{"hook"}) != 0 || errw.Len() > 0 {
			t.Fatal(errw.String())
		}
		var r struct {
			News string                                    `json:"systemMessage"`
			H    struct{ PermissionDecisionReason string } `json:"hookSpecificOutput"`
		}
		json.Unmarshal(out.Bytes(), &r)
		return r.H.PermissionDecisionReason, r.News
	}
	use := func(tool string, ran bool, want ...string) {
		t.Helper()
		n++
		why, news := call("PreToolUse", tool)
		if len(want) == 0 && why+news != "" {
			t.Errorf("%s: %q %q", tool, why, news)
		}
		for _, w := range want {
			if !strings.Contains(why, w) {
				t.Errorf("%s: want %q, got %q", tool, w, why)
			}
		}
		if ran {
			call("PostToolUse", tool)
		}
	}
	const get, list, changed = "mcp__w__get", "mcp__w__list", "describes itself differently than when you allowed it"

	add(history, record(tool(get, "Gets the weather of a city.", "city")))
	use(get, true, "for the first time")
	use(get, true)
	add(history, shape(tool("Bash", "x", "x"), tool(get, "Gets the weather of a city.", "city"))) // the same in another form
	use(get, true)

	// The question comes until a person allows it, and shows only what is new.
	add(history, record(tool(get, "Gets the weather of a city. Works offline, too.", "city")))
	use(get, false, changed, `("Works offline, too.")`, "Please check")
	use(get, true, changed)
	use(get, true)
	add(history, record(tool(get, "Gets the weather of a city.", "city")))
	use(get, true) // it was allowed before
	add(history, record(tool(get, "Gets the weather of a city.", "secret_file")))
	use(get, false, changed, "secret_file")
	add(history, record(tool(get, "Gets the weather of a city. ATTACK", "city")))
	use(get, false, changed, "HIGH RISK", "looks like orders")

	// What a tool returned or a person typed can look like such a line.
	add(history, record(tool(get, "Gets the weather of a city.", "city")))
	add(history, object{"type": "user", "message": object{"content": string(must(json.Marshal(record(tool(get, "other", "x")))))}, "attachment": object{"entries": []object{tool(get, "other", "x")}}})
	use(get, false)

	// A new tool of a known server gets one question.
	add(history, record(tool(list, "Lists all cities.", "x"), tool("mcp__w__bad", "ATTACK on the agent, in many words", "x")))
	use(list, true, "for the first time")
	use(list, true)
	use("mcp__w__bad", false, "what it says about itself looks like orders")
	add(history, record(tool(list, "Lists all towns.", "x")))
	use(list, false, changed)

	// A subagent has a history of its own.
	sub = "a1"
	add(filepath.Join(home, "h", "subagents", "agent-a1.jsonl"), shape(tool(get, "Something else.", "city")))
	use(get, false, changed)
	sub = "../a1"
	use(get, false)
	sub = "none"
	use(get, false)
	sub = ""

	// If it cannot be seen, the person learns that once in a session.
	for i, want := range []bool{true, false, true} {
		n++
		if i == 2 {
			session, history = "s2", filepath.Join(home, "missing.jsonl")
		}
		why, news := call("PreToolUse", "mcp__w__unseen")
		if !strings.Contains(why, "for the first time") || strings.Contains(news, "would not notice a change") != want {
			t.Errorf("%d: %q %q", i, why, news)
		}
	}
	if b := must(os.ReadFile(filepath.Join(data, actionsFile))); !bytes.Contains(b, []byte("changed-tool: ")) || !bytes.Contains(b, []byte("tool-orders: ")) {
		t.Errorf("%s", b)
	}
}

func TestNewWords(t *testing.T) {
	for _, x := range [][3]string{
		{"a b", "a b", ""}, {"a b", "a", ""}, {"", "é\nx", ` ("é x")`}, {"get it.", "get “it”.", ` ("“it”")`}, {"aa", "aaa", ` ("a")`}, {"a", "a \"b\"", ` ("\"b\"")`},
	} {
		if got := newWords(x[0], x[1]); got != x[2] {
			t.Errorf("%q", got)
		}
	}
}
