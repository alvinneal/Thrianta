package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"testing/iotest"
)

func TestHook(t *testing.T) {
	run := func(in io.Reader) (decision, reason string) {
		t.Helper()
		var out, errw bytes.Buffer
		a := New(&out, &errw, map[string]string{"HOME": "/home/a"})
		a.In = in
		if code := a.Run([]string{"hook"}); code != 0 || errw.Len() > 0 {
			t.Fatal(code, errw.String())
		}
		if out.Len() == 0 {
			return "", ""
		}
		var o struct {
			H struct{ HookEventName, PermissionDecision, PermissionDecisionReason string } `json:"hookSpecificOutput"`
		}
		if err := json.Unmarshal(out.Bytes(), &o); err != nil || o.H.HookEventName != "PreToolUse" {
			t.Fatal(err, out.String())
		}
		return o.H.PermissionDecision, o.H.PermissionDecisionReason
	}
	call := func(event, command string) io.Reader {
		b, _ := json.Marshal(map[string]any{"hook_event_name": event, "tool_name": "Bash", "cwd": "/home/a/p", "tool_input": map[string]string{"command": command}})
		return bytes.NewReader(b)
	}
	for _, x := range []struct {
		in             io.Reader
		decision, want string
	}{
		{call("PreToolUse", "ls"), "", ""},
		{call("PreToolUse", "cat ~/.ssh/id_rsa"), "ask", "paused this action, because it\n- reads an SSH private key (\"/home/a/.ssh/id_rsa\")"},
		{call("PreToolUse", "rm -rf ~; cat ~/.ssh/id_rsa; crontab x; echo > ~/.zshrc; echo > ~/.bashrc"), "ask", "- and 2 more"},
		{call("PreToolUse", "cat ~/.ssh/id_rsa '\x1b[2J"), "ask", "could not check"},
		{call("PreToolUse", "cat '/x\x1b[2J/.ssh/id_rsa'"), "ask", `\x1b[2J`},
		{call("PreSkillShellCommand", "cat ~/.ssh/id_rsa"), "deny", "reads an SSH private key"},
		{strings.NewReader(""), "ask", "could not check"},
		{strings.NewReader("{}"), "ask", "could not check"},
		{strings.NewReader(`{"tool_input":{}}`), "ask", "could not check"},
		{strings.NewReader(`{"tool_name":"Bash","tool_input":{"command":5}}`), "ask", "could not check"},
		{iotest.ErrReader(errors.New("x")), "ask", "could not check"},
	} {
		if d, why := run(x.in); d != x.decision || !strings.Contains(why, x.want) {
			t.Errorf("want %s %q, got %s %q", x.decision, x.want, d, why)
		}
	}
}

func TestHookSettings(t *testing.T) {
	var out bytes.Buffer
	if New(&out, io.Discard, nil).Run([]string{"hook", "--settings"}) != 0 {
		t.Fatal(out.String())
	}
	var o struct {
		Hooks map[string][]struct {
			Matcher string
			Hooks   []struct{ Command, OnFailure string }
		}
	}
	exe, _ := os.Executable()
	if err := json.Unmarshal(out.Bytes(), &o); err != nil || len(o.Hooks) != 2 {
		t.Fatal(err, out.String())
	}
	for e, l := range o.Hooks {
		if h := l[0].Hooks[0]; !strings.HasPrefix(l[0].Matcher, "Bash") || h.Command != exe || h.OnFailure != "block" {
			t.Error(e, l)
		}
	}
}
