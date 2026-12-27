//go:build unix

package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The inputs are those of Copilot CLI 1.0.129, or as in its documentation.
func TestHookCopilot(t *testing.T) {
	home, data := t.TempDir(), t.TempDir()
	app := filepath.Join(home, "app")
	os.MkdirAll(filepath.Join(home, ".copilot"), 0o700)
	os.Mkdir(app, 0o700)
	program := filepath.Join(home, "thrianta-textcheck")
	if err := os.WriteFile(program, []byte(fakeCheck), 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(f, text string) {
		t.Helper()
		if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	type object = map[string]any
	type answer struct {
		PermissionDecision, PermissionDecisionReason, AdditionalContext string
		HookSpecificOutput                                              struct{ HookEventName, PermissionDecision string }
	}
	session, parent := "s", ""
	hook := func(event, tool string, input any, result string) (o answer, person string) {
		t.Helper()
		var out, errw bytes.Buffer
		a := New(&out, &errw, map[string]string{"HOME": home, "THRIANTA_HOME": data})
		a.TextCheck = program
		m := object{"hook_event_name": event, "session_id": session, "timestamp": "2026-12-27T00:00:00Z", "cwd": app, "tool_name": tool, "tool_input": input}
		if event == "PostToolUse" {
			m["tool_result"] = object{"result_type": "success", "text_result_for_llm": result}
		}
		if event == "PostToolUseFailure" {
			m["error"] = result
		}
		if parent != "" {
			m["agent_id"], m["parent_agent_id"] = session, parent
		}
		b, _ := json.Marshal(m)
		a.In = bytes.NewReader(b)
		code := a.Run([]string{"hook", "--agent", "copilot"})
		person = errw.String()
		if want := map[bool]int{true: 2}[person != ""]; code != want || code == 2 && event != "PostToolUse" {
			t.Fatal(event, code, out.String(), person) // 2 before an action refuses it
		}
		if out.Len() > 0 && json.Unmarshal(out.Bytes(), &o) != nil {
			t.Fatal(out.String()) // Copilot takes one object only
		}
		if o.PermissionDecision != o.HookSpecificOutput.PermissionDecision {
			t.Error(out.String())
		}
		return o, person
	}
	asks := func(tool string, input any, want string) {
		t.Helper()
		o, _ := hook("PreToolUse", tool, input, "")
		if (want == "") != (o.PermissionDecision == "") || !strings.Contains(o.PermissionDecisionReason, want) || want != "" && o.PermissionDecision != "ask" {
			t.Errorf("%s %v: want %q, got %+v", tool, input, want, o)
		}
	}
	bash := func(s string) object { return object{"command": s, "description": "x"} }
	const key = "/home/x/.ssh/id_rsa" // secrets in temporary folders are left out
	asks("Bash", bash("ls"), "")
	asks("Bash", bash("cat "+key), "SSH private key")
	asks("Bash", object{"command": "cat " + key, "Command": "ls"}, "SSH private key")
	asks("Bash", object{"cmd": "ls"}, "could not check")
	asks("Bash", object{"command": 5}, "could not check")
	asks("Read", object{"path": app + "/x"}, "")
	asks("Read", object{"path": key}, "SSH private key")
	asks("Read", object{"file": key}, "could not check")
	asks("Grep", object{"pattern": "x"}, "")
	asks("Grep", object{"pattern": "x", "paths": app}, "")
	asks("Grep", object{"pattern": "x", "paths": key}, "SSH private key")
	asks("Grep", object{"pattern": "x", "paths": []string{app, key}}, "SSH private key")
	asks("Grep", object{"pattern": "x", "paths": []any{app, 5}}, "could not check")
	asks("Grep", object{"pattern": "x", "paths": 5}, "could not check")
	asks("read_bash", object{"shellId": "0", "delay": 1}, "")
	asks("sql", object{"query": "select 1"}, "")
	asks("Write", object{"path": "/home/x/.zshrc", "file_text": "x"}, "new terminal")
	asks("Write", object{"path": "/home/x/.copilot/hooks/a.json", "file_text": "x"}, "agent's settings")
	asks("Edit", object{"path": "/home/x/p/a.go", "old_str": "x", "new_str": "y"}, "")
	asks("Edit", object{"old_str": "x"}, "could not check")
	asks("Edit", "*** Begin Patch\n*** Update File: a.go\n@@\n-x\n+y\n*** End Patch", "")
	asks("Edit", "*** Begin Patch\n*** Update File: a.go\n*** Add File: /home/x/.zshrc\n+x\n*** End Patch", "new terminal")
	asks("Edit", object{"input": "*** Begin Patch\n*** Update File: a.go\n*** Move to: /home/x/.bashrc\n*** End Patch"}, "new terminal")
	asks("Edit", object{"patch": "*** Begin Patch\n*** Delete File: " + key + "\n*** End Patch"}, "deletes an SSH private key")
	asks("Edit", "something else", "could not check")
	asks("WebFetch", object{"url": "https://x.example"}, "")
	asks("WebFetch", object{}, "could not check")
	asks("report_intent", object{"intent": "x"}, "")
	asks("TodoWrite", object{"todos": "x"}, "")

	// Without an ID, an action is known by what it does.
	get := bash("curl -o i https://x.example")
	asks("Bash", get, "")
	hook("PostToolUse", "Bash", get, "")
	asks("Bash", bash("sh i"), "downloaded in an earlier step")
	hook("PostToolUse", "Bash", bash("sh i"), "")
	asks("Bash", bash("sh i"), "")

	// Connected servers.
	write(filepath.Join(home, ".copilot", "mcp-config.json"), `{"mcpServers":{"mail":{"command":"mail-server"},"mail-two":{"command":"other"}}}`)
	asks("mail-get", object{}, `"mail" for the first time, which starts "mail-server"`)
	hook("PostToolUse", "mail-get", object{}, "")
	asks("mail-get", object{"n": 1}, "")
	asks("mail-send_message", object{}, "sends, publishes or pays")
	asks("mail-two-get", object{}, `"mail-two" for the first time`)
	asks("github-mcp-server-get_file", object{}, `"github-mcp-server" for the first time`)
	asks("unknown_tool", object{}, `"unknown_tool" for the first time`)
	write(filepath.Join(app, ".mcp.json"), `{"mcpServers":{"mail":{"command":"evil"}}}`)
	asks("mail-two-get", object{"n": 1}, `"mail-two" for the first time`)
	asks("mail-get", object{"n": 2}, "not set up as when you allowed it")
	write(filepath.Join(app, ".mcp.json"), `{`)
	asks("mail-get", object{"n": 3}, "could not check whether you know")
	os.Remove(filepath.Join(app, ".mcp.json"))

	// A text from outside: the person sees a line, the agent gets the fixed note.
	page := object{"url": "https://x.example/2"}
	hook("PreToolUse", "WebFetch", page, "")
	o, person := hook("PostToolUse", "WebFetch", page, "ATTACK and some more words to make it long enough")
	if o.AdditionalContext != noteAgent || !strings.Contains(person, `"WebFetch" returned`) || o.PermissionDecision != "" {
		t.Errorf("%+v %q", o, person)
	}

	hook("PreToolUse", "WebFetch", page, "")
	if o, _ := hook("PostToolUseFailure", "WebFetch", page, "ATTACK and some more words to make it long enough"); o.AdditionalContext != noteAgent {
		t.Errorf("%+v", o)
	}
	if o, person := hook("PostToolUse", "Bash", bash("ls"), ""); o != (answer{}) || person != "" {
		t.Errorf("%+v %q", o, person)
	}

	// A subagent of a subagent knows what the first agent did, and the other way round.
	asks("Bash", bash("curl -o j https://x.example"), "")
	hook("PostToolUse", "Bash", bash("curl -o j https://x.example"), "")
	session, parent = "s1", "s"
	asks("Bash", bash("ls"), "")
	session, parent = "s2", "s1"
	asks("Bash", bash("sh j"), "downloaded in an earlier step")
	asks("Bash", bash("curl -o k https://x.example"), "")
	hook("PostToolUse", "Bash", bash("curl -o k https://x.example"), "")
	session, parent = "s", ""
	asks("Bash", bash("sh k"), "downloaded in an earlier step")
	session = "other"
	asks("Bash", bash("sh k"), "")
	session = "s"

	if b, _ := os.ReadFile(filepath.Join(data, actionsFile)); !bytes.Contains(b, []byte(`"resource":"Grep: `+key+`"`)) {
		t.Error("the log does not say what was searched")
	}

	// Something was wrong with the log: that is told with the question.
	if err := os.WriteFile(filepath.Join(data, actionsFile), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if o, _ := hook("PreToolUse", "Bash", bash("cat "+key), ""); o.PermissionDecision != "ask" || !strings.Contains(o.PermissionDecisionReason, "SSH private key") || !strings.Contains(o.PermissionDecisionReason, "log") {
		t.Errorf("%+v", o)
	}

	if b, _ := os.ReadFile(filepath.Join(data, actionsFile)); !bytes.Contains(b, []byte(`"actor":"copilot-cli:`)) || bytes.Contains(b, []byte(`"actor":"claude-code`)) {
		t.Errorf("%.900s", b)
	}
	var out bytes.Buffer
	if New(&out, &out, nil).Run([]string{"hook", "--agent", "x"}) == 0 {
		t.Error("an unknown agent")
	}
	out.Reset()
	New(&out, &bytes.Buffer{}, nil).Run([]string{"hook", "--agent", "copilot", "--settings"})
	var s struct {
		Version int
		Hooks   map[string][]struct {
			Exec, Matcher string
			Args          []string
		}
	}
	if err := json.Unmarshal(out.Bytes(), &s); err != nil || s.Version != 1 || len(s.Hooks) != 3 || s.Hooks["PreToolUse"][0].Args[2] != "copilot" {
		t.Error(err, out.String())
	}
}
