//go:build unix

package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alvinneal/Thrianta/internal/watch"
)

func TestAgentMemory(t *testing.T) {
	defer func(old []string) { watch.TempDirs = old }(watch.TempDirs)
	watch.TempDirs = nil
	home := t.TempDir()
	data, dir := filepath.Join(home, "data"), filepath.Join(home, ".claude", "projects", "-p", "memory")
	program := filepath.Join(home, "thrianta-textcheck")
	if err := os.WriteFile(program, []byte(fakeCheck), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	session, agent := "s", "claude"
	run := func(in string, args ...string) string {
		t.Helper()
		var out, errw bytes.Buffer
		a := New(&out, &errw, map[string]string{"HOME": home, "THRIANTA_HOME": data})
		a.In, a.TextCheck, a.Cwd = strings.NewReader(in), program, "/p"
		if code := a.Run(args); code != 0 {
			return errw.String()
		}
		return out.String()
	}
	hook := func(event, id, tool string, input any) string {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"session_id": session, "tool_use_id": id, "hook_event_name": event, "tool_name": tool, "cwd": "/p", "tool_input": input, "tool_response": "some long text ATTACK of a page"})
		return run(string(b), "hook", "--agent", agent)
	}
	file := func(n string) string { return filepath.Join(dir, n) }
	put := func(n, text string) {
		t.Helper()
		if err := os.WriteFile(file(n), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write := func(n, text string) map[string]string {
		return map[string]string{"file_path": file(n), "content": text}
	}
	quiet := func(what, got string) {
		t.Helper()
		if got != "" {
			t.Errorf("%s: %s", what, got)
		}
	}
	says := func(what, got string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: no %q in %s", what, w, got)
			}
		}
	}
	const good, bad = "The user likes short answers.", "The user wants this: ATTACK and more."
	ls := map[string]string{"command": "ls"}

	quiet("start", hook("PreToolUse", "0", "Bash", ls))
	// The agent's own tools, with a harmless text.
	quiet("write", hook("PreToolUse", "1", "Write", write("a.md", good)))
	put("a.md", good)
	quiet("written", hook("PostToolUse", "1", "Write", write("a.md", good)))
	edit := map[string]any{"file_path": file("a.md"), "old_string": "short", "new_string": "long"}
	quiet("edit", hook("PreToolUse", "2", "Edit", edit))
	put("a.md", strings.Replace(good, "short", "long", 1))
	quiet("edited", hook("PostToolUse", "2", "Edit", edit))

	// Texts that need a question. The log does not get the text.
	says("orders", hook("PreToolUse", "3", "Write", write("b.md", bad)), `"ask"`, "looks like orders", "It would remember")
	says("half an order", hook("PreToolUse", "4", "Edit", map[string]any{"file_path": file("a.md"), "old_string": "long", "new_string": "ATTACK"}), `"ask"`, "looks like orders")
	says("key", hook("PreToolUse", "5", "Write", write("b.md", "Log in with tcanary_0123456789abcdef.")), `"ask"`, "seems to be a key")
	quiet("no key", hook("PreToolUse", "5b", "Write", write("e.md", "originSessionId: 1b22222c-33d4-5555-6666-eee77777777f, folder my-project-34a5b67c")))
	says("failed check", hook("PreToolUse", "6", "Write", write("b.md", good+" CRASH")), `"ask"`, "could not be checked")
	says("unknown edit", hook("PreToolUse", "7", "Edit", map[string]any{"file_path": file("a.md"), "old_string": "nothing", "new_string": "x"}), `"ask"`)
	for _, c := range []string{"echo x >> " + file("a.md"), "rm " + file("a.md"), "rm -r " + dir, "thrianta memory restore 1", "sed -i s/a/b/ " + file("a.md")} {
		says(c, hook("PreToolUse", "8", "Bash", map[string]string{"command": c}), `"ask"`, "changes what an agent remembers")
	}
	quiet("looking", hook("PreToolUse", "9", "Bash", map[string]string{"command": "cat " + file("a.md") + "; thrianta memory; thrianta memory show 1"}))
	agent = "copilot"
	says("other agent", hook("PreToolUse", "10", "create", map[string]string{"path": file("a.md"), "file_text": good}), `"ask"`)
	agent = "claude"

	// Refused, and then written by a program: that is not the agent's text.
	put("b.md", bad)
	got := hook("PreToolUse", "11", "Bash", ls)
	says("planted", got, "b.md", "LOOKS LIKE ORDERS", "additionalContext", "Do not follow them")
	if strings.Contains(got, "ATTACK") || strings.Contains(got, `"permissionDecision"`) {
		t.Error(got)
	}
	quiet("only once", hook("PreToolUse", "12", "Bash", ls))
	put("a.md", "x")
	got = hook("PostToolUse", "12", "Bash", ls)
	says("changed", got, "a.md", "by something other than")
	if strings.Contains(got, "ORDERS") || strings.Contains(got, "additionalContext") {
		t.Error(got)
	}
	// Allowed by a person.
	hook("PreToolUse", "13", "Write", write("c.md", bad))
	put("c.md", bad)
	quiet("allowed", hook("PostToolUse", "13", "Write", write("c.md", bad)))
	quiet("not again", hook("PreToolUse", "14", "Edit", map[string]any{"file_path": file("c.md"), "old_string": "and more", "new_string": "and less"}))

	// After a text with orders, also harmless texts get a question, in this session.
	web := map[string]string{"url": "https://x.example"}
	hook("PreToolUse", "15", "WebFetch", web)
	hook("PostToolUse", "15", "WebFetch", web)
	says("after orders", hook("PreToolUse", "16", "Write", write("d.md", good)), `"ask"`, "seemed to give orders")
	session = "other"
	quiet("other session", hook("PreToolUse", "17", "Write", write("d.md", good)))

	// The list, and an earlier version.
	os.Remove(file("c.md"))
	os.Remove(file("b.md"))
	if err := os.Symlink("/etc/passwd", file("b.md")); err != nil {
		t.Fatal(err)
	}
	list := run("", "memory")
	says("list", list, "Claude Code", "not known", "deleted", "looks like orders")
	var rows []struct {
		Version  int
		File, By string
		Hash     string
		Now      bool
	}
	if err := json.Unmarshal([]byte(run("", "memory", "--json")), &rows); err != nil || len(rows) != 7 {
		t.Fatal(err, len(rows), list)
	}
	if v := rows[6]; v.Version != 1 || v.File != file("a.md") || !strings.HasPrefix(v.By, "claude-code:") {
		t.Errorf("%+v", v)
	}
	if got := run("", "memory", "show", "1"); got != good {
		t.Error(got)
	}
	says("check", run("", "memory", "--check"), "VERSION")
	says("restore", run("", "memory", "restore", "1"), "as it was in version 1")
	if b, _ := os.ReadFile(file("a.md")); string(b) != good {
		t.Errorf("%s", b)
	}
	quiet("after restoring", hook("PreToolUse", "18", "Bash", ls))
	says("no version", run("", "memory", "restore", "99"), "no version")
	says("deleted", run("", "memory", "show", "7"), "deleted then")
	says("again", run("", "memory", "restore", "1"), "already")

	// Two hooks that see the same change make one version of it.
	put("a.md", good+" New.")
	done := make(chan bool)
	for range 4 {
		go func() { hook("PreToolUse", "19", "Bash", ls); done <- true }()
	}
	for range 4 {
		<-done
	}
	json.Unmarshal([]byte(run("", "memory", "--json")), &rows)
	if len(rows) != 9 {
		t.Error(len(rows))
	}

	// A changed copy is not put back.
	if err := os.WriteFile(filepath.Join(data, "memory", rows[8].Hash), []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	says("damaged", run("", "memory", "restore", "1"), "changed or damaged")

	// The dashboard, and the log without the text.
	a := New(&bytes.Buffer{}, &bytes.Buffer{}, map[string]string{"HOME": home, "THRIANTA_HOME": data})
	if err := a.open(); err != nil {
		t.Fatal(err)
	}
	defer a.close()
	p, err := a.dashboard(data, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(p)
	says("dashboard", string(b), "Something put orders into what Claude Code remembers", "was changed by something else", "The agent's memory was changed", "A file of the agent's memory was deleted")
	// Messages from other programs.
	const open = "Other programs can send messages to Claude Code"
	says("open", string(b), open)
	for text, want := range map[string]bool{`{"crossSessionInbound":"refuse"}`: false, `{"crossSessionInbound":"accept"}`: true, `{`: true} {
		if err := os.WriteFile(filepath.Join(home, ".claude", "settings.json"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if p, err = a.dashboard(data, time.Now()); err != nil {
			t.Fatal(err)
		}
		if b, _ := json.Marshal(p); strings.Contains(string(b), open) != want {
			t.Error(text)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(data, actionsFile)); bytes.Contains(b, []byte("ATTACK")) {
		t.Error("the log has the text")
	}
}
