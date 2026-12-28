//go:build unix

package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestMemoryExpires(t *testing.T) {
	home := t.TempDir()
	program := filepath.Join(home, "thrianta-textcheck")
	dir := filepath.Join(home, ".claude", "projects", "-p", "memory")
	os.WriteFile(program, []byte(fakeCheck), 0o700)
	os.MkdirAll(dir, 0o755)
	os.Chmod(dir, 0o755)
	var out bytes.Buffer
	app := func() *App {
		out.Reset()
		a := New(&out, &out, map[string]string{"HOME": home, "THRIANTA_HOME": filepath.Join(home, "data")})
		a.TextCheck, a.Cwd, a.agent = program, "/p", agentClaude
		return a
	}
	put := func(n, text string) { os.WriteFile(filepath.Join(dir, n), []byte(text), 0o600) }
	get := func(n string) string { b, _ := os.ReadFile(filepath.Join(dir, n)); return string(b) }
	start := time.Now().UTC().Add(-100 * day)
	// at writes a version as the hook would have done on that day.
	at := func(d int, n, by string, outside bool) {
		t.Helper()
		m, err := app().memoryStore()
		if err != nil {
			t.Fatal(err)
		}
		h, err := m.keep([]byte(get(n)))
		if err != nil {
			t.Fatal(err)
		}
		if err := m.add(memoryLine{Time: start.Add(time.Duration(d) * day), File: filepath.Join(dir, n), Hash: h, By: by, Outside: outside}); err != nil {
			t.Fatal(err)
		}
	}
	const agent = "claude-code:x"
	// message is the first one of a session on that day.
	message := func(d int) (string, string) {
		t.Helper()
		a := app()
		m, err := a.memoryStore()
		if err != nil {
			t.Fatal(err)
		}
		return a.memoryStart(m, filepath.Join(home, ".claude", "projects", "-p", "s.jsonl"), "/p", start.Add(time.Duration(d)*day))
	}
	put("old.md", "one")
	at(0, "old.md", agent, false)
	put("web.md", "two")
	at(0, "web.md", agent, true)
	put("MEMORY.md", "# Notes\n- old\n")
	at(0, "MEMORY.md", agent, false)
	put("MEMORY.md", "# Notes\n- old\n- new\n")
	at(20, "MEMORY.md", agent, false)

	person, hint := message(1)
	if person != "" || !strings.Contains(hint, "not confirmed these files of your memory: MEMORY.md, old.md, web.md.") {
		t.Fatal(person, hint)
	}
	// Late, but the person has to hear about it first.
	if p, _ := message(10); !strings.Contains(p, "web.md") || strings.Contains(p, "old.md") || get("web.md") == "" {
		t.Fatal(p)
	}
	if p, _ := message(11); p != "" || get("web.md") == "" {
		t.Fatal(p)
	}
	if p, _ := message(13); !strings.Contains(p, "took notes") || get("web.md") != "" {
		t.Fatal(p)
	}
	if p, _ := message(28); !strings.Contains(p, "old.md") || !strings.Contains(p, "MEMORY.md") {
		t.Fatal(p)
	}
	if p, _ := message(32); !strings.Contains(p, "took notes") || get("old.md") != "" || get("MEMORY.md") != "- new\n" {
		t.Fatal(p, get("MEMORY.md"))
	}
	// Each part gets a notice of its own.
	if p, _ := message(60); !strings.Contains(p, "MEMORY.md") || get("MEMORY.md") != "- new\n" {
		t.Fatal(p)
	}
	run := func(want string, args ...string) {
		t.Helper()
		a := app()
		a.Run(append([]string{"memory"}, args...))
		if !strings.Contains(out.String(), want) {
			t.Errorf("%v: no %q in %s", args, want, out.String())
		}
	}
	run("| - new", "confirm")
	run("You confirmed 1 notes", "confirm", "all")
	run("nothing to confirm", "confirm")
	run("confirmed", "--json")
	if p, hint := message(99); p != "" || hint != "" || get("MEMORY.md") != "- new\n" {
		t.Fatal(p, hint)
	}
	// Back to what was confirmed, if a later change is not. By hand it is one of nobody known.
	put("keep.md", "right")
	at(80, "keep.md", agent, false)
	run("You confirmed 1", "confirm", "all")
	put("keep.md", "right and wrong")
	at(81, "keep.md", "", false)
	message(90)
	if message(94); get("keep.md") != "right" {
		t.Error(get("keep.md"))
	}
	// Restoring is confirming.
	run("as it was", "restore", "1")
	run("nothing to confirm", "confirm")
	// What looks like orders is only confirmed by its number.
	put("bad.md", "ATTACK this and that, please, now")
	run("Not confirmed", "confirm", "all")
	run("only the newest", "confirm", "1")
	m, _ := app().memoryStore()
	n := len(m.versions)
	run("You confirmed 1", "confirm", string(rune('0'+n/10))+string(rune('0'+n%10)))
	if st, _ := os.Stat(dir); st.Mode().Perm() != 0o700 {
		t.Error(st.Mode())
	}
	// A file that changed just now is left alone, and the hook takes no change of its own for one of others.
	a := app()
	m, _ = a.memoryStore()
	if l, err := a.memoryChanged(m, "/p", ""); len(l) > 0 || err != nil {
		t.Error(l, err)
	}
	put("bad.md", "other")
	if done, _ := a.expireFile(m, filepath.Join(dir, "bad.md"), map[string]bool{"": true}, time.Now()); done || get("bad.md") != "other" {
		t.Error("removed a new text")
	}

	// Through the hook: once in a session, and not for a name that could be an order.
	put("do this now.md", "x")
	hook := func(session, event, tool string, input any) string {
		b, _ := json.Marshal(map[string]any{"session_id": session, "hook_event_name": event, "tool_name": tool, "tool_input": input, "tool_use_id": "1", "cwd": "/p", "prompt": "hello"})
		a := app()
		a.In = bytes.NewReader(b)
		a.Run([]string{"hook", "--agent", a.agent})
		return out.String()
	}
	var said struct {
		Specific struct{ AdditionalContext string } `json:"hookSpecificOutput"`
	}
	s := hook("a", "UserPromptSubmit", "", nil)
	if err := json.Unmarshal([]byte(s), &said); err != nil || !strings.Contains(said.Specific.AdditionalContext, "and 1 more") || strings.Contains(said.Specific.AdditionalContext, "do this") {
		t.Error(err, s)
	}
	if s := hook("a", "UserPromptSubmit", "", nil); s != "" {
		t.Error(s)
	}
	if s := hook("a", "PreToolUse", "Read", map[string]string{"file_path": filepath.Join(home, ".claude/projects/-other/memory/x.md")}); !strings.Contains(s, "about another project") {
		t.Error(s)
	}
	if s := hook("a", "PreToolUse", "Bash", map[string]string{"command": "thrianta memory confirm all"}); !strings.Contains(s, "only you should decide") {
		t.Error(s)
	}
}

func TestCopilotMemory(t *testing.T) {
	home := t.TempDir()
	program := filepath.Join(home, "thrianta-textcheck")
	os.WriteFile(program, []byte(fakeCheck), 0o700)
	for text, want := range map[string]string{"Use tabs in this project, always.": "everyone who uses Copilot", "ATTACK and other things like it": "looks like orders", "tcanary_0123456789abcdef": "a key in the text"} {
		b, _ := json.Marshal(map[string]any{"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": "store_memory", "tool_use_id": "1", "cwd": home, "tool_input": map[string]string{"fact": text}})
		var out bytes.Buffer
		a := New(&out, &out, map[string]string{"HOME": home, "THRIANTA_HOME": filepath.Join(home, "data")})
		a.TextCheck, a.In = program, bytes.NewReader(b)
		if a.Run([]string{"hook", "--agent", "copilot"}); !strings.Contains(out.String(), want) || !strings.Contains(out.String(), "ask") {
			t.Errorf("%s: %s", text, out.String())
		}
	}
}

func TestOwnMemory(t *testing.T) {
	d, _ := filepath.EvalSymlinks(t.TempDir())
	main, tree := filepath.Join(d, "main"), filepath.Join(d, "tree")
	os.MkdirAll(filepath.Join(main, ".git"), 0o700)
	os.MkdirAll(filepath.Join(tree, "sub"), 0o700)
	os.WriteFile(filepath.Join(tree, ".git"), []byte("gitdir: "+main+"/.git/worktrees/tree\n"), 0o600)
	slug := func(s string) string { return slugRE.ReplaceAllString(s, "-") }
	l := ownMemory("/h/.claude/projects/-x-y/s.jsonl", filepath.Join(tree, "sub"))
	if want := []string{"-x-y", slug(tree + "/sub"), slug(tree), slug(main)}; !slices.Equal(l, want) {
		t.Error(l, want)
	}
}

func TestEncryptedDisk(t *testing.T) {
	r := t.TempDir()
	put := func(f, text string) {
		os.MkdirAll(filepath.Dir(filepath.Join(r, f)), 0o700)
		os.WriteFile(filepath.Join(r, f), []byte(text), 0o600)
	}
	put("proc/self/mountinfo", "1 0 253:1 / / rw - ext4 /dev/mapper/root rw\n2 1 8:2 / /plain rw shared:1 - ext4 /dev/sdb rw\n3 1 0:40 / /b rw - btrfs /dev/mapper/b rw\n4 1 0:41 / /t rw - tmpfs tmpfs rw\n")
	put("sys/dev/block/253:1/dm/uuid", "LVM-abc")
	put("sys/dev/block/253:1/slaves/dm-0/dm/uuid", "CRYPT-LUKS2-abc")
	put("sys/dev/block/8:2/size", "1")
	put("sys/class/block/b/dm/uuid", "CRYPT-LUKS2-x")
	put("dev/mapper/b", "")
	for dir, want := range map[string][2]bool{"/home/u": {true, true}, "/plain/u": {false, true}, "/plainer": {true, true}, "/b": {true, true}, "/t/x": {false, false}} {
		if on, known := encryptedDisk(r, dir); on != want[0] || known != want[1] {
			t.Error(dir, on, known)
		}
	}
	put("sys/dev/block/253:1/slaves/sdc/size", "1") // half of it is not
	if on, _ := encryptedDisk(r, "/"); on {
		t.Error("only a part is encrypted")
	}
}
