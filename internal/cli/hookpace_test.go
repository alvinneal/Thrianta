package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestHookLimits(t *testing.T) {
	data := t.TempDir()
	history := filepath.Join(data, "history")
	appendLine(history, map[string]any{"type": "api-request-shape", "shape": map[string]any{"tools": []any{map[string]string{"name": "mcp__x__get"}}}})
	call := func(session, event, id, tool string, input any) string {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"session_id": session, "transcript_path": history, "tool_use_id": id, "hook_event_name": event, "tool_name": tool, "cwd": "/nohome/a/p", "tool_input": input})
		_, why := runHook(t, data, bytes.NewReader(b))
		return why
	}
	n := 0
	// next is an action unlike all others, which is allowed if ran.
	next := func(session, tool string, ran bool) string {
		n++
		in := map[string]string{"command": fmt.Sprint("echo ", n), "file_path": fmt.Sprint("/x", n), "url": fmt.Sprint("https://x.example/", n)}
		why := call(session, "PreToolUse", fmt.Sprint(n), tool, in)
		if ran {
			call(session, "PostToolUse", fmt.Sprint(n), tool, in)
		}
		return why
	}
	quiet := func(session, tool string, times int) {
		t.Helper()
		for i := range times {
			if why := next(session, tool, true); why != "" {
				t.Fatal(session, i, why)
			}
		}
	}
	asks := func(why, want string) {
		t.Helper()
		if !strings.Contains(why, want) || want == "" && why != "" {
			t.Errorf("want %q, got %q", want, why)
		}
	}
	const minute, hour, web, same = "more than 60 actions within a minute", "more than 400 actions within an hour", "more than 150 uses of the web", "more than 15 others within ten minutes"
	// older makes all that a session did so far older.
	older := func(session string, by time.Duration) {
		t.Helper()
		s := pacesOf(t, data, session)
		l, err := s.readPace()
		if err != nil {
			t.Fatal(err)
		}
		os.Remove(s.paceFile())
		for _, x := range l {
			x.time -= int64(by / time.Second)
			s.addPace(x)
		}
	}

	quiet("a", "Bash", 60)
	quiet("b", "Bash", 1)                  // another session
	asks(next("a", "Bash", false), minute) // refused
	asks(next("a", "Read", true), minute)  // so it asks again, and this one is allowed
	quiet("a", "Bash", 60)
	asks(next("a", "Bash", false), minute)
	older("a", 61*time.Second)
	asks(next("a", "Bash", true), "")

	for range 6 {
		quiet("c", "Bash", 60)
		older("c", 2*time.Minute)
	}
	quiet("c", "Bash", 40)
	asks(next("c", "Bash", false), hour)
	older("c", time.Hour)
	asks(next("c", "Bash", false), "")

	next("z", "mcp__x__get", true) // the first use of a server gives a question
	for range 3 {
		quiet("d", "mcp__x__get", 50)
		older("d", 2*time.Minute)
	}
	asks(next("d", "WebFetch", false), web)
	asks(next("d", "Bash", true), "") // not one of them
	asks(next("d", "WebFetch", true), web)
	asks(next("d", "WebFetch", true), "")

	ls := map[string]string{"command": "ls"}
	for i := range 15 {
		asks(call("e", "PreToolUse", fmt.Sprint(i), "Bash", ls), "")
	}
	asks(call("e", "PreToolUse", "15", "Bash", ls), same)
	asks(call("e", "PreToolUse", "16", "Bash", map[string]string{"command": "ls -l"}), "")
	asks(call("e", "PreToolUse", "17", "Bash", map[string]string{"command": "rm -rf ~"}), "deletes")

	// A danger and a limit are both named, and what cannot be read is said.
	quiet("f", "Bash", 60)
	why := call("f", "PreToolUse", "x", "Bash", map[string]string{"command": "cat ~/.ssh/id_rsa '\x1b[2J"})
	asks(why, minute)
	asks(why, "could not be checked completely")
	why = call("f", "PreToolUse", "y", "Bash", map[string]string{"command": "cat ~/.ssh/id_rsa"})
	asks(why, "SSH private key")
	asks(why, minute)

	// Many at the same time: none is lost.
	var wg sync.WaitGroup
	for i := range 60 {
		wg.Go(func() {
			call("g", "PreToolUse", fmt.Sprint("g", i), "Bash", map[string]string{"command": fmt.Sprint("echo ", i)})
		})
	}
	wg.Wait()
	asks(next("g", "Bash", false), minute)

	// The commands of a skill count, and are not refused.
	for i := range 61 {
		asks(call("h", "PreSkillShellCommand", "", "Bash", map[string]string{"command": fmt.Sprint("echo ", i)}), "")
	}
	asks(next("h", "Bash", false), minute)

	// A file that was damaged or replaced.
	s := pacesOf(t, data, "g")
	os.WriteFile(s.paceFile(), []byte("x\na 1 2\n"), 0o600)
	asks(next("g", "Bash", false), "")
	os.Remove(s.paceFile())
	os.Mkdir(s.paceFile(), 0o700)
	asks(next("g", "Bash", false), "could not read or write what it remembers")

	// Much more than is read of the file.
	s = pacesOf(t, data, "i")
	os.WriteFile(s.paceFile(), bytes.Repeat(fmt.Appendf(nil, paceForm, paceAction, time.Now().Unix(), 1, 2, false), 5000), 0o600)
	asks(next("i", "Bash", true), minute)
	asks(next("i", "Bash", true), "")

	b, _ := os.ReadFile(filepath.Join(data, actionsFile))
	if !bytes.Contains(b, []byte("over-limit: is one of more than 60")) {
		t.Error("not in the log")
	}
}

func pacesOf(t *testing.T, data, id string) *session {
	t.Helper()
	s, err := New(nil, nil, map[string]string{"HOME": "/nohome/a", "THRIANTA_HOME": data}).openSession(id)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
