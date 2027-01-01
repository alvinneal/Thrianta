package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/alvinneal/Thrianta/internal/testfixture"
)

func TestHookTellsTheSandbox(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("there is no sandbox")
	}
	dir, err := os.MkdirTemp("", "s") // the path of a socket must be short
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	old := intentSocket
	intentSocket = filepath.Join(dir, "i")
	defer func() { intentSocket = old }()
	data := t.TempDir()
	hook := func(event, id, tool, command string) string {
		t.Helper()
		var out, errw bytes.Buffer
		a := New(&out, &errw, map[string]string{"HOME": "/nohome/a", "THRIANTA_HOME": data})
		b, _ := json.Marshal(map[string]any{"session_id": "s", "tool_use_id": id, "hook_event_name": event, "tool_name": tool, "cwd": "/nohome/a/p", "tool_input": map[string]string{"command": command}})
		a.In = bytes.NewReader(b)
		if a.Run([]string{"hook"}) != 0 {
			t.Fatal(errw.String())
		}
		return out.String()
	}
	if out := hook("PreToolUse", "0", "Bash", "ls"); out != "" { // outside of a sandbox
		t.Error(out)
	}
	l, err := net.Listen("unix", intentSocket)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan string, 99)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			for r := bufio.NewScanner(c); r.Scan(); {
				got <- r.Text()
				c.Write([]byte("ok\n"))
			}
			c.Close()
		}
	}()
	const secret = testfixture.Canary + "abcdefghijklmnop1234"
	hook("PreToolUse", "1", "Bash", "ls && mysql --password="+secret)
	hook("PostToolUse", "1", "Bash", "ls")
	hook("PostToolUseFailure", "a b", "Bash", "ls")
	hook("PreToolUse", "2", "mcp__a__b c", "x")
	hook("PreSkillShellCommand", "", "Bash", "cat ~/.ssh/id_rsa")
	l.Close()
	os.WriteFile(intentSocket, nil, 0o600) // no socket: it is not the one of the sandbox
	hook("PreToolUse", "3", "Bash", "ls")
	close(got)
	var all []string
	for s := range got {
		all = append(all, s)
	}
	text := strings.Join(all, "\n")
	if strings.Contains(text, testfixture.Canary) {
		t.Error("a secret was reported")
	}
	for i, want := range []string{`Bash","tool_call_id":"1","type":"tool_call_start"`, `"status":"ok","tool_call_id":"1","type":"tool_call_end"`, `"status":"failed"`, `"tool":"mcp__a__b?c"`, `"tool_call_start"`, `"status":"refused"`} {
		if len(all) != 6 || !strings.Contains(all[i], want) {
			t.Fatalf("%d, want %s:\n%s", i, want, text)
		}
	}
	os.Remove(intentSocket)
	dead, err := net.ListenUnix("unix", &net.UnixAddr{Name: intentSocket})
	if err != nil {
		t.Fatal(err)
	}
	dead.SetUnlinkOnClose(false)
	dead.Close()
	if out := hook("PreToolUse", "4", "Bash", "ls"); !strings.Contains(out, "could not report") || strings.Contains(out, "permissionDecision") {
		t.Error(out)
	}
}
