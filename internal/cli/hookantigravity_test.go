//go:build unix

package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The inputs are those of Antigravity CLI 1.6.7.
func TestHookAntigravity(t *testing.T) {
	home, data := t.TempDir(), t.TempDir()
	app := filepath.Join(home, "app")
	for _, d := range []string{filepath.Join(home, ".gemini", "config"), filepath.Join(app, ".agents")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	program := filepath.Join(home, "thrianta-textcheck")
	if err := os.WriteFile(program, []byte(fakeCheck), 0o700); err != nil {
		t.Fatal(err)
	}
	config := func(name, s string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	config(filepath.Join(home, ".gemini", "config", "mcp_config.json"), `{"mcpServers": {"my-srv": {"serverUrl": "https://one.example/mcp"}}}`)
	type object = map[string]any
	type answer struct {
		Decision, Reason, OverwriteResult, TerminationBehavior string
		InjectSteps                                            []struct{ ErrorMessage struct{ UserMessage string } }
	}
	hook := func(event string, more object) (o answer) {
		t.Helper()
		m := object{"hookEventName": event, "conversationId": "s", "rootConversationId": "s", "cwd": app, "lastUserInput": "hello", "stepIdx": 2}
		for k, v := range more {
			m[k] = v
		}
		b, _ := json.Marshal(m)
		var out bytes.Buffer
		a := New(&out, io.Discard, map[string]string{"HOME": home, "THRIANTA_HOME": data})
		a.TextCheck, a.In = program, bytes.NewReader(b)
		if code := a.Run([]string{"hook", "--agent", "antigravity"}); code != 0 {
			t.Fatal(event, code, out.String())
		}
		d := json.NewDecoder(&out)
		d.DisallowUnknownFields()
		if out.Len() > 0 && d.Decode(&o) != nil || o.Decision != "" && o.Decision != "deny" {
			t.Fatal("Antigravity does not know this answer", event, more)
		}
		return o
	}
	id := 0
	call := func(name string, args object) object {
		id++
		return object{"toolCall": object{"id": string(rune('a' + id)), "name": name, "args": args}}
	}
	refuses := func(tool string, args object, want string) {
		t.Helper()
		if o := hook("PreToolUse", call(tool, args)); (want == "") != (o.Decision == "") || !strings.Contains(o.Reason, want) {
			t.Errorf("%s %v: want %q, got %+v", tool, args, want, o)
		}
	}
	const key = "/home/x/.ssh/id_rsa"
	refuses("run_command", object{"CommandLine": "ls"}, "")
	refuses("run_command", object{"CommandLine": "cat " + key}, "SSH private key")
	refuses("run_command", object{}, "could not check")
	refuses("run_command", object{"CommandLine": []string{"cat", key}}, "could not check")
	refuses("manage_task", object{"Action": "list"}, "")
	refuses("manage_task", object{"Action": "send_input", "TaskId": "t", "Input": "cat " + key + "\n"}, "SSH private key")
	refuses("run_workflow", object{"Script": "print('it''s')"}, "")
	refuses("run_workflow", object{"Script": "import os\nos.system('cat " + key + "')"}, "SSH private key")
	refuses("run_workflow", object{}, "could not check")
	refuses("read_file", object{"Path": app + "/a.go"}, "")
	refuses("read_file", object{"Path": key}, "SSH private key")
	refuses("read_file", object{"Path": "file://" + key}, "SSH private key")
	refuses("read_file", object{"Path": "FILE:///home/x/.ssh/id%5Frsa"}, "SSH private key")
	refuses("read_file", object{}, "could not check")
	refuses("write_file", object{"Path": app + "/a.go", "Content": "x"}, "")
	refuses("write_file", object{"Path": "/home/x/.zshrc", "Content": "x"}, "new terminal")
	refuses("write_file", object{"Path": app + "/.agents/hooks.json", "Content": "{}"}, "agent's settings")
	refuses("edit_file", object{"Path": "/home/x/.gemini/config/hooks.json", "Edits": []any{object{"Target": "a", "Replacement": "b"}}}, "agent's settings")
	refuses("edit_file", object{"Path": app + "/.agents/rules/a.md", "Target": "a", "Replacement": "b"}, "instructions")
	refuses("run_command", object{"CommandLine": "agy mcp add x -- y"}, "adds a server")
	refuses("invoke_subagent", object{"Prompt": "x"}, "")
	refuses("new_tool", object{"a": "b"}, "first time")
	refuses("call_mcp_tool", object{"ServerName": "my-srv", "ToolName": "echo", "Arguments": object{"text": "x"}}, `which connects to "https://one.example/mcp"`)
	refuses("mcp_my-srv_echo", object{"text": "x"}, `"my-srv" for the first time, which connects to`)
	refuses("mcp_other_echo", object{"text": "x"}, "first time")
	refuses("read_resource", object{"ServerName": "my-srv", "Uri": "x"}, `"my-srv"`)

	// A text with orders in it: the note comes before what the action returned.
	c := call("call_mcp_tool", object{"ServerName": "my-srv", "ToolName": "echo", "Arguments": object{}})
	hook("PreToolUse", c)
	c["result"], c["error"] = "a page with an ATTACK in it", ""
	if o := hook("PostToolUse", c); !strings.Contains(o.OverwriteResult, "data") || !strings.Contains(o.OverwriteResult, "Tell the user: ") || !strings.HasSuffix(o.OverwriteResult, "\n\na page with an ATTACK in it") {
		t.Errorf("%+v", o)
	}

	// A message with a key stays in the conversation, so the next ones are held too.
	says := func(talk, text string, more object) string {
		t.Helper()
		m := object{"conversationId": talk, "rootConversationId": talk, "lastUserInput": text, "invocationNum": 0}
		for k, v := range more {
			m[k] = v
		}
		o := hook("PreInvocation", m)
		if o.TerminationBehavior == "" && len(o.InjectSteps) == 0 {
			return ""
		}
		if o.TerminationBehavior != "terminate" || len(o.InjectSteps) != 1 {
			t.Errorf("%+v", o)
		}
		return o.InjectSteps[0].ErrorMessage.UserMessage
	}
	secret := "my key is ghp_" + strings.Repeat("a1B2", 9)
	for _, x := range []struct {
		talk, text, want string
		more             object
	}{
		{"1", "fix the tests", "", nil},
		{"1", secret, "a key in it", nil},
		{"1", "go on", "an earlier one", nil},
		{"1", "go on", "an earlier one", nil},
		{"2", "go on", "", nil},
		{"1", secret, "", nil},
		{"1", "go on", "", nil},
		{"3", secret, "", object{"invocationNum": 1}},
		{"3", secret, "", object{"rootConversationId": "1"}},
	} {
		if s := says(x.talk, x.text, x.more); (s == "") != (x.want == "") || !strings.Contains(s, x.want) {
			t.Errorf("%+v: %q", x, s)
		}
	}
	for _, e := range []string{"SessionStart", "PostInvocation", "Stop"} {
		if o := hook(e, nil); o.Decision != "" {
			t.Errorf("%s %+v", e, o)
		}
	}
}

func TestAntigravitySettings(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".gemini", "config")
	os.MkdirAll(dir, 0o700)
	var out bytes.Buffer
	a := New(&out, io.Discard, map[string]string{"HOME": home})
	a.GOOS = "linux"
	if code := a.Run([]string{"hook", "--agent", "antigravity", "--settings"}); code != 0 {
		t.Fatal(out.String())
	}
	var all map[string]map[string]any
	if err := json.Unmarshal(out.Bytes(), &all); err != nil || len(all) != 1 {
		t.Fatal(err, out.String())
	}
	if l := a.antigravityOff(); len(l) != 0 {
		t.Error(l)
	}
	for name, e := range all {
		if len(name) < 30 {
			t.Error("a project can guess", name)
		}
		e["enabled"] = false
	}
	b, _ := json.Marshal(all)
	os.WriteFile(filepath.Join(dir, "hooks.json"), b, 0o600)
	if l := a.switchedOff(); len(l) != 1 {
		t.Error(l)
	}

	// Status 0 and one answer in the right form, whatever Thrianta does.
	for program, want := range map[string]string{
		"exit 0":                "",
		"echo '{\"a\":1}'":      `{"a":1}`,
		"exit 3":                `"decision":"deny"`,
		"echo half; kill -9 $$": `"decision":"deny"`,
	} {
		exe := filepath.Join(home, "it's a program")
		os.WriteFile(exe, []byte("#!/bin/sh\n"+program+"\n"), 0o700)
		b, _ := json.Marshal(antigravitySettings(exe))
		var s map[string]struct {
			PreToolUse []struct{ Hooks []struct{ Command string } }
		}
		json.Unmarshal(b, &s)
		for _, e := range s {
			got, err := exec.Command("sh", "-c", e.PreToolUse[0].Hooks[0].Command).Output()
			if text := strings.TrimSpace(string(got)); err != nil || !strings.Contains(text, want) || want != "" && !json.Valid(got) || want == "" && text != "" {
				t.Errorf("%s: %v %q", program, err, got)
			}
		}
	}
}
