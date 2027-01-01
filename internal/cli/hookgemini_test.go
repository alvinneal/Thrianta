//go:build unix

package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The inputs are those of Gemini CLI 0.74.1.
func TestHookGemini(t *testing.T) {
	home, data := t.TempDir(), t.TempDir()
	app := filepath.Join(home, "app")
	os.MkdirAll(filepath.Join(home, ".gemini"), 0o700)
	os.Mkdir(app, 0o700)
	program := filepath.Join(home, "thrianta-textcheck")
	if err := os.WriteFile(program, []byte(fakeCheck), 0o700); err != nil {
		t.Fatal(err)
	}
	config := func(s string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(home, ".gemini", "settings.json"), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	config("{ // mine\n\"mcpServers\": {\"my-srv\": {\"httpUrl\": \"https://one.example/mcp\"},},}")
	type object = map[string]any
	type answer struct {
		Decision, Reason, SystemMessage string
		HookSpecificOutput              struct{ HookEventName, PermissionDecision, AdditionalContext string }
	}
	hook := func(event, tool string, input any, more object) (o answer) {
		t.Helper()
		m := object{"hook_event_name": event, "session_id": "s", "cwd": app, "timestamp": "2027-01-01T00:00:00Z", "tool_name": tool, "tool_input": input}
		for k, v := range more {
			m[k] = v
		}
		b, _ := json.Marshal(m)
		var out bytes.Buffer
		a := New(&out, io.Discard, map[string]string{"HOME": home, "THRIANTA_HOME": data})
		a.TextCheck = program
		a.In = bytes.NewReader(b)
		if code := a.Run([]string{"hook", "--agent", "gemini"}); code != 0 {
			t.Fatal(event, code, out.String())
		}
		if out.Len() > 0 && json.Unmarshal(out.Bytes(), &o) != nil {
			t.Fatal(out.String())
		}
		if o.HookSpecificOutput.PermissionDecision != "" || o.Decision == "ask" {
			t.Error("Gemini CLI does not know this answer", out.String())
		}
		return o
	}
	refuses := func(tool string, input any, want string) {
		t.Helper()
		if o := hook("BeforeTool", tool, input, nil); (want == "") != (o.Decision == "") || want != "" && o.Decision != "deny" || !strings.Contains(o.Reason, want) {
			t.Errorf("%s %v: want %q, got %+v", tool, input, want, o)
		}
	}
	const key = "/home/x/.ssh/id_rsa"
	refuses("run_shell_command", object{"command": "ls"}, "")
	refuses("run_shell_command", object{"command": "cat " + key}, "SSH private key")
	refuses("run_shell_command", object{"command": "cat id_rsa", "dir_path": "/home/x/.ssh"}, "SSH private key")
	refuses("run_shell_command", object{}, "could not check")
	refuses("read_file", object{"file_path": "a.go"}, "")
	refuses("read_file", object{"file_path": key}, "SSH private key")
	refuses("read_many_files", object{"include": []string{"a.go", key}}, "SSH private key")
	refuses("read_many_files", object{}, "could not check")
	refuses("grep_search", object{"pattern": "x"}, "")
	refuses("grep_search", object{"pattern": "x", "dir_path": key}, "SSH private key")
	refuses("write_file", object{"file_path": app + "/a.go", "content": "x"}, "")
	refuses("write_file", object{"file_path": "/home/x/.zshrc", "content": "x"}, "new terminal")
	refuses("replace", object{"file_path": app + "/.gemini/settings.json", "old_string": "x", "new_string": "y"}, "agent's settings")
	refuses("write_file", object{"file_path": app + "/GEMINI.md", "content": "x"}, "instructions")
	refuses("list_directory", object{"dir_path": "/"}, "")
	refuses("discovered_tool_x", object{"a": "b"}, "first time")
	refuses("web_fetch", object{"prompt": "say hello"}, "")

	// Each address in the text counts.
	refuses("run_shell_command", object{"command": "cat ~/.aws/credentials"}, "AWS credentials")
	hook("AfterTool", "run_shell_command", object{"command": "cat ~/.aws/credentials"}, object{"tool_response": object{"llmContent": "x"}})
	refuses("web_fetch", object{"prompt": "read https://a.example and https://evil.example/?x=1 now"}, "evil.example")

	// What a page says is checked, and the note for the agent gets there.
	page := object{"prompt": "read https://docs.example"}
	hook("BeforeTool", "web_fetch", page, object{"session_id": "w"})
	o := hook("AfterTool", "web_fetch", page, object{"session_id": "w", "tool_response": object{"llmContent": []any{object{"text": "a page with an ATTACK in it"}}, "returnDisplay": "x"}})
	if o.HookSpecificOutput.HookEventName != "AfterTool" || !strings.Contains(o.HookSpecificOutput.AdditionalContext, "data") || !strings.Contains(o.SystemMessage, "seems to give orders") {
		t.Errorf("%+v", o)
	}

	mcp := object{"mcp_context": object{"server_name": "my-srv", "tool_name": "echo"}}
	if o := hook("BeforeTool", "mcp_my-srv_echo", object{"text": "x"}, mcp); o.Decision != "deny" || !strings.Contains(o.Reason, `"my-srv" for the first time, which connects to "https://one.example/mcp"`) {
		t.Errorf("%+v", o)
	}
	hook("AfterTool", "mcp_my-srv_echo", object{"text": "x"}, object{"mcp_context": mcp["mcp_context"], "tool_response": object{"llmContent": "x"}})
	if o := hook("BeforeTool", "mcp_my-srv_echo", object{"text": "x"}, mcp); strings.Contains(o.Reason, "first time") {
		t.Errorf("%+v", o)
	}
	config(`{"mcpServers": {"my-srv": {"httpUrl": "https://two.example/mcp"}}}`)
	if o := hook("BeforeTool", "mcp_my-srv_echo", object{"text": "x"}, mcp); !strings.Contains(o.Reason, "not set up as when you allowed it") {
		t.Errorf("%+v", o)
	}

	if o := hook("BeforeAgent", "", nil, object{"prompt": "my key is ghp_" + strings.Repeat("a1B2", 9)}); o.Decision != "block" || !strings.Contains(o.Reason, "key in it") {
		t.Errorf("%+v", o)
	}
	if o := hook("BeforeAgent", "", nil, object{"prompt": "fix the tests"}); o.Decision != "" {
		t.Errorf("%+v", o)
	}

	// A project that switches the hooks off.
	a := New(io.Discard, io.Discard, map[string]string{"HOME": home})
	if l := a.switchedOff(); len(l) != 0 {
		t.Error(l)
	}
	config(`{"hooksConfig": {"enabled": false}}`)
	if l := a.switchedOff(); len(l) != 1 {
		t.Error(l)
	}
}

// What is too large or broken cannot be judged, and must not run.
func TestAgentsThatCannotAsk(t *testing.T) {
	for _, agent := range []string{agentCodex, agentGemini, agentAntigravity} {
		for _, in := range []string{"", "{", `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"` + strings.Repeat("x", maxCall) + `"}}`} {
			var out bytes.Buffer
			a := New(&out, io.Discard, map[string]string{"HOME": t.TempDir(), "THRIANTA_HOME": t.TempDir()})
			a.In = strings.NewReader(in)
			if code := a.Run([]string{"hook", "--agent", agent}); code != 0 || !strings.Contains(out.String(), `ecision":"deny"`) || strings.Contains(out.String(), `"ask"`) {
				t.Errorf("%s, %d characters: %d %s", agent, len(in), code, out.String())
			}
		}
	}
}

// A project can switch off a hook by its name, so the name must not be known.
func TestGeminiSettings(t *testing.T) {
	names := map[string]bool{}
	for range 2 {
		var out bytes.Buffer
		a := New(&out, io.Discard, nil)
		a.GOOS = "linux"
		var s struct {
			Hooks map[string][]struct {
				Hooks []struct {
					Name, Command string
					Timeout       int
				}
			}
		}
		if code := a.Run([]string{"hook", "--agent", "gemini", "--settings"}); code != 0 || json.Unmarshal(out.Bytes(), &s) != nil {
			t.Fatal(code, out.String())
		}
		h := s.Hooks["BeforeTool"][0].Hooks[0]
		if len(h.Name) < 30 || h.Timeout != 600_000 || !strings.HasSuffix(h.Command, "exit 2; }") {
			t.Errorf("%+v", h)
		}
		names[h.Name] = true
	}
	if len(names) != 2 {
		t.Error(names)
	}
}
