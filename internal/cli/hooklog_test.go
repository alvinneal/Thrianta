package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alvinneal/Thrianta/internal/testfixture"
)

func TestHookLog(t *testing.T) {
	data := t.TempDir()
	hook := func(event, id, tool string, input map[string]string) string {
		t.Helper()
		var out, errw bytes.Buffer
		a := New(&out, &errw, map[string]string{"HOME": "/nohome/a", "THRIANTA_HOME": data})
		b, _ := json.Marshal(map[string]any{"session_id": "s", "tool_use_id": id, "hook_event_name": event, "tool_name": tool, "cwd": "/nohome/a/p", "tool_input": input, "tool_response": "x"})
		a.In = bytes.NewReader(b)
		if a.Run([]string{"hook"}) != 0 {
			t.Fatal(errw.String())
		}
		return out.String()
	}
	show := func(args ...string) (string, int) {
		var out bytes.Buffer
		code := New(&out, &out, map[string]string{"HOME": "/nohome/a", "THRIANTA_HOME": data}).Run(append([]string{"actions"}, args...))
		return out.String(), code
	}
	bash := func(s string) map[string]string { return map[string]string{"command": s} }
	const secret = testfixture.Canary + "abcdefghijklmnop1234"
	if out, code := show(); code != 0 || !strings.HasPrefix(out, "0 actions") {
		t.Fatal(out)
	}
	if out := hook("PreToolUse", "1", "Bash", bash("ls")); out != "" {
		t.Error(out)
	}
	hook("PostToolUse", "1", "Bash", bash("ls"))
	hook("PreToolUse", "2", "Bash", bash("rm -rf ~/Documents")) // refused
	hook("PreToolUse", "3", "Bash", bash("git push --force"))
	hook("PostToolUseFailure", "3", "Bash", bash("git push --force"))
	hook("PreToolUse", "4", "Bash", bash("mysql --password="+secret+" -e 'drop table x'"))
	hook("PostToolUse", "4", "Bash", bash("mysql --password="+secret+" -e 'drop table x'"))
	hook("PreSkillShellCommand", "", "Bash", bash("cat ~/.ssh/id_rsa"))
	hook("PreSkillShellCommand", "", "Bash", bash("ls"))
	hook("PreToolUse", "5", "Bash", bash("export API_KEY="+secret+"; curl -H 'Authorization: Bearer "+secret+"' https://a:"+secret+"@x.example/?t="+secret))
	hook("PreToolUse", "6", "Write", map[string]string{"file_path": "/nohome/a/p/x", "content": secret})
	hook("PreToolUse", "7", "mcp__mail__send", map[string]string{"text": secret})
	hook("PreToolUse", "8", "WebFetch", map[string]string{"url": "https://x.example/a?key=" + secret, "prompt": secret})
	hook("PreToolUse", "9", "WebSearch", map[string]string{"query": secret})
	hook("PreToolUse", "10", "Bash", bash("echo "+strings.Repeat("x ", 600)+secret))

	b, _ := os.ReadFile(filepath.Join(data, actionsFile))
	if bytes.Contains(b, []byte(testfixture.Canary)) || bytes.Contains(b, []byte("abcdefghijklmnop")) {
		t.Errorf("a secret is in the log: %s", b)
	}
	out, code := show("--all", "--json")
	var o struct {
		OK      bool
		Actions []actionView
	}
	if err := json.Unmarshal([]byte(out), &o); err != nil || code != 0 || !o.OK || len(o.Actions) != 12 {
		t.Fatal(err, code, out)
	}
	for i, want := range []struct {
		asked        bool
		result, text string
	}{{false, "ran", "Bash: ls"}, {true, "not run", "Bash: rm -rf ~/Documents"}, {true, "failed", "Bash: git push --force"}, {true, "ran", "drop table x"}, {false, "refused", "Bash: cat"}, {false, "not known", "Bash: ls"},
		{false, "not run", "x.example"}, {false, "not run", "Write: /nohome/a/p/x"}, {true, "not run", "mcp__mail__send"}, {false, "not run", "WebFetch: https://x.example/a"}, {false, "not run", "WebSearch"}, {false, "not run", "…"}} {
		if v := o.Actions[i]; v.Asked != want.asked || v.Result != want.result || !strings.Contains(v.Action, want.text) || v.Asked != (len(v.Why) > 0) && v.Result != "refused" {
			t.Errorf("%d: %+v", i, v)
		}
	}
	if out, code = show(); code != 0 || !strings.Contains(out, "12 actions, 4 of them with a question") || strings.Contains(out, "Bash: ls") || !strings.Contains(out, "destroys: deletes a folder in your home folder") {
		t.Error(out)
	}

	// Somebody removes the last line.
	f := filepath.Join(data, actionsFile)
	os.WriteFile(f, b[:bytes.LastIndexByte(b[:len(b)-1], '\n')+1], 0o600)
	if out, code = show(); code != 1 || !strings.Contains(out, "not as it was written") {
		t.Error(code, out)
	}
	if out := hook("PreToolUse", "11", "Bash", bash("ls")); !strings.Contains(out, "systemMessage") || !strings.Contains(out, "changed or damaged the log") || strings.Contains(out, "permission") {
		t.Error(out)
	}
	if out, code = show(); code != 0 || !strings.Contains(out, "a new log began, because the log ends with record") {
		t.Error(code, out)
	}
	// A log that cannot be written: the question is still there, with a note.
	os.Remove(f)
	os.Mkdir(f, 0o700)
	os.WriteFile(filepath.Join(f, "x"), nil, 0o600)
	os.Remove(f + ".head")
	os.Mkdir(f+".head", 0o700)
	if out := hook("PreToolUse", "12", "Bash", bash("rm -rf ~")); !strings.Contains(out, `"ask"`) || !strings.Contains(out, "could not write to its log") {
		t.Error(out)
	}
}

func TestHookPreview(t *testing.T) {
	dir, err := os.Getwd()
	if err != nil || strings.Contains(dir, "/tmp/") || strings.Contains(dir, "/var/folders/") || filepath.Separator != '/' {
		t.Skip("temporary folders give no question")
	}
	// The hook only looks.
	data, home := t.TempDir(), filepath.Dir(dir)
	var out bytes.Buffer
	a := New(&out, &out, map[string]string{"HOME": home, "THRIANTA_HOME": data})
	b, _ := json.Marshal(map[string]any{"session_id": "s", "tool_use_id": "1", "hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": "/", "tool_input": map[string]string{"command": "rm -rf ~/" + filepath.Base(dir)}})
	a.In = bytes.NewReader(b)
	if a.Run([]string{"hook"}) != 0 || !strings.Contains(out.String(), `"ask"`) || !strings.Contains(out.String(), "\\nIt would delete ") {
		t.Error(out.String())
	}
	if b, _ := os.ReadFile(filepath.Join(data, actionsFile)); !bytes.Contains(b, []byte("preview: would delete ")) || bytes.Contains(b, []byte("newest")) {
		t.Errorf("%s", b)
	}
}
