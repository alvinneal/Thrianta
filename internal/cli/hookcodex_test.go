//go:build unix

package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The inputs are those of Codex CLI 0.180.0.
func TestHookCodex(t *testing.T) {
	home := t.TempDir()
	data, err := os.MkdirTemp("/tmp", "thrianta") // the name of a socket must be short
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(data)
	app := filepath.Join(home, "app")
	os.MkdirAll(filepath.Join(home, ".codex"), 0o700)
	os.Mkdir(app, 0o700)
	config := func(s string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(home, ".codex", "config.toml"), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	config("[mcp_servers.my-srv]\ncommand = \"one\"\n[projects.\"/x\"]\ntrust_level = \"trusted\"\n")
	type object = map[string]any
	hook := func(event, tool, id string, input any, more object) string {
		t.Helper()
		m := object{"hook_event_name": event, "session_id": "s", "turn_id": "t", "cwd": app, "tool_name": tool, "tool_input": input, "tool_use_id": id}
		for k, v := range more {
			m[k] = v
		}
		b, _ := json.Marshal(m)
		var out bytes.Buffer
		a := New(&out, io.Discard, map[string]string{"HOME": home, "THRIANTA_HOME": data})
		a.In = bytes.NewReader(b)
		if code := a.Run([]string{"hook", "--agent", "codex"}); code != 0 {
			t.Fatal(event, code, out.String())
		}
		// Codex would go on with the action after any of these.
		for _, bad := range []string{`"ask"`, `"allow"`, "suppressOriginalPrompt"} {
			if strings.Contains(out.String(), bad) {
				t.Errorf("%s in %s", bad, out.String())
			}
		}
		return out.String()
	}
	n := 0
	refuses := func(tool string, input any, want string) {
		t.Helper()
		n++
		s := hook("PreToolUse", tool, strings.Repeat("i", n), input, nil)
		if (want == "") != (s == "") || want != "" && (!strings.Contains(s, `"permissionDecision":"deny"`) || !strings.Contains(s, want) || !strings.Contains(s, "app is not open")) {
			t.Errorf("%s %v: want %q, got %s", tool, input, want, s)
		}
	}
	bash := func(s string) object { return object{"command": s} }
	patch := func(s string) object { return bash("*** Begin Patch\n" + s + "\n*** End Patch") }
	const key = "/home/x/.ssh/id_rsa"
	refuses("Bash", bash("ls"), "")
	refuses("Bash", bash("cat "+key), "SSH private key")
	refuses("Bash", object{"cmd": "ls"}, "could not check")
	refuses("apply_patch", patch("*** Update File: a.go\n@@\n-x\n+y"), "")
	refuses("apply_patch", patch("*** Update File: a.go\n*** Add File: /home/x/.zshrc\n+x"), "new terminal")
	refuses("apply_patch", patch("*** Add File: /home/x/.codex/hooks.json\n+x"), "agent's settings")
	refuses("apply_patch", patch("*** Add File: /home/x/.codex/memories/a.md\n+x"), "instructions")
	refuses("apply_patch", bash("something else"), "could not check")
	refuses("apply_patch", object{}, "could not check")
	refuses("view_image", object{"path": app + "/a.png"}, "")
	refuses("view_image", object{"path": key}, "SSH private key")
	refuses("update_plan", object{"plan": []any{}}, "")
	refuses("read_mcp_resource", object{"server": "my-srv", "uri": "x://y"}, `"my_srv\" for the first time, which starts \"one\"`[1:])

	// What it types into a program is never shown to the hook.
	for _, s := range []string{"bash", "bash -i", "/bin/zsh -l", "python3", "cd /x && sh", "env A=1 bash"} {
		refuses("Bash", bash(s), "type commands into it")
	}
	for _, s := range []string{"bash --version", "python3 -V", "echo ls | sh", "sh x.sh", "bash -c ls", "python3 -m http.server", "sh <<'E'\nls\nE", "sh < x.sh", "node a.js"} {
		if out := hook("PreToolUse", "Bash", s, bash(s), nil); strings.Contains(out, "type commands") {
			t.Errorf("%s: %s", s, out)
		}
	}

	// A server is known after it was used once, until its command is another one.
	tool := "mcp__my_srv__echo"
	hook("PreToolUse", tool, "m1", object{"text": "x"}, nil)
	hook("PostToolUse", tool, "m1", object{"text": "x"}, object{"tool_response": object{"content": []object{{"type": "text", "text": "hi"}}}})
	if s := hook("PreToolUse", tool, "m2", object{"text": "x"}, nil); strings.Contains(s, "first time") {
		t.Error(s)
	}
	config("[mcp_servers.my-srv]\ncommand = \"two\"\n")
	refuses(tool, object{"text": "x"}, "not set up as when you allowed it")
	config("a = [")
	refuses(tool, object{"text": "x"}, "could not check whether you know this")

	// Messages: a key is held back. What the agent tells a helper is not from the person.
	if s := hook("UserPromptSubmit", "", "", nil, object{"prompt": "my key is ghp_" + strings.Repeat("a1B2", 9)}); !strings.Contains(s, `"decision":"block"`) {
		t.Error(s)
	}
	hook("UserPromptSubmit", "", "", nil, object{"prompt": "fix the tests"})
	hook("UserPromptSubmit", "", "", nil, object{"prompt": "the agent made this up", "agent_id": "h"})
	if s := hook("PreToolUse", "Bash", "p", bash("cat "+key), nil); !strings.Contains(s, "fix the tests") || strings.Contains(s, "made this up") {
		t.Error(s)
	}

	l, err := net.Listen("unix", filepath.Join(data, appSocket))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	answer, asked := "", appQuestion{}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(c).ReadBytes('\n')
			json.Unmarshal(line, &asked)
			io.WriteString(c, `{"answer":"`+answer+`"}`)
			c.Close()
		}
	}()
	for _, x := range [][2]string{{"once", ""}, {"deny", "The user denied"}, {"late", "nobody answered"}, {"odd", "app is not open"}} {
		answer = x[0]
		s := hook("PreToolUse", "apply_patch", "a"+x[0], patch("*** Add File: /home/x/.zshrc\n+evil"), nil)
		if x[1] == "" && s != "" || !strings.Contains(s, x[1]) || x[1] != "" && !strings.Contains(s, `"deny"`) {
			t.Error(x, s)
		}
		if asked.Title != "Codex CLI wants to change a file" || !strings.HasPrefix(asked.What, "/home/x/.zshrc\n") || !strings.Contains(asked.What, "+evil") {
			t.Errorf("%+v", asked)
		}
	}
}

// Codex goes on with an action unless the command of the hook ends with status 2
// and a text, also if Thrianta is not there any more.
func TestCodexSettings(t *testing.T) {
	var out bytes.Buffer
	a := New(&out, io.Discard, nil)
	a.GOOS = "linux"
	if code := a.Run([]string{"hook", "--agent", "codex", "--settings"}); code != 0 || !strings.Contains(out.String(), `"timeout": 600`) {
		t.Fatal(code, out.String())
	}
	b, _ := json.Marshal(codexSettings("/no where/it's gone"))
	var s struct {
		Hooks map[string][]struct {
			Hooks []struct{ Command string }
		}
	}
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	c := exec.Command("/bin/sh", "-c", s.Hooks["PreToolUse"][0].Hooks[0].Command)
	var errw bytes.Buffer
	c.Stderr = &errw
	if c.Run(); c.ProcessState.ExitCode() != 2 || !strings.Contains(errw.String(), "/no where/it's gone") || !strings.Contains(errw.String(), "did not work") {
		t.Error(c.ProcessState, errw.String())
	}
}
