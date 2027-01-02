package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestHookAsksTheApp(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the app does not listen there")
	}
	data, err := os.MkdirTemp("/tmp", "thrianta") // the name of a socket must be short
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(data)
	run := func(event, tool string, in any, args ...string) string {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"session_id": "s", "hook_event_name": event, "tool_name": tool, "cwd": "/nohome/a/p", "tool_input": in})
		var out bytes.Buffer
		a := New(&out, io.Discard, map[string]string{"HOME": "/nohome/a", "THRIANTA_HOME": data})
		a.In = bytes.NewReader(b)
		if code := a.Run(append([]string{"hook"}, args...)); code != 0 {
			t.Fatal(code)
		}
		return out.String()
	}
	type object = map[string]string
	key := object{"command": "cat ~/.ssh/id_rsa"}
	if s := run("PreToolUse", "Bash", key, "--app"); !strings.Contains(s, `"ask"`) {
		t.Error("without the app, the terminal asks", s)
	}

	l, err := net.Listen("unix", filepath.Join(data, appSocket))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	answers, asked := make(chan string, 1), make(chan appQuestion, 1)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			var q appQuestion
			line, _ := bufio.NewReader(c).ReadBytes('\n')
			json.Unmarshal(line, &q)
			asked <- q
			if s := <-answers; s == "wait" {
				time.Sleep(300 * time.Millisecond)
			} else {
				io.WriteString(c, s)
			}
			c.Close()
		}
	}()
	ask := func(answer, tool string, in any) (string, appQuestion) {
		t.Helper()
		answers <- answer
		s := run("PreToolUse", tool, in, "--app")
		select {
		case q := <-asked:
			return s, q
		default:
			t.Fatal("the app was not asked")
			return s, appQuestion{}
		}
	}
	for answer, want := range map[string]string{
		`{"answer":"once"}`: "", `{"answer":"task"}`: "",
		`{"answer":"deny"}`: "The user denied", `{"answer":"late"}`: "nobody answered",
		`{"answer":"allow"}`: `"ask"`, `{`: `"ask"`, "": `"ask"`,
	} {
		s, q := ask(answer, "Bash", key)
		if want == "" && s != "" || !strings.Contains(s, want) || strings.Contains(s, `"allow"`) {
			t.Errorf("%s: %s", answer, s)
		}
		if q.What != key["command"] || q.Kind != "program" || q.Key == "" || !strings.Contains(q.Why, "SSH private key") || !strings.Contains(q.Rule, "Allow it only if") {
			t.Errorf("%+v", q)
		}
	}
	defer func(d time.Duration) { appWithin = d }(appWithin)
	appWithin = 100 * time.Millisecond
	if s, _ := ask("wait", "Bash", key); !strings.Contains(s, "nobody answered") {
		t.Error(s)
	}
	appWithin = 5 * time.Second

	// The person sees all of a change, and "for this task" is about the file.
	file := "/nohome/a/.zshrc"
	_, one := ask(`{"answer":"deny"}`, "Write", object{"file_path": file, "content": "one"})
	_, two := ask(`{"answer":"deny"}`, "Write", object{"file_path": file, "content": "two"})
	_, other := ask(`{"answer":"deny"}`, "Write", object{"file_path": "/nohome/a/.bashrc", "content": "two"})
	if !strings.Contains(one.What, file) || !strings.Contains(one.What, "one") || one.Key != two.Key || one.Key == other.Key {
		t.Errorf("%+v\n%+v\n%+v", one, two, other)
	}
	if _, q := ask(`{"answer":"deny"}`, "Bash", object{"command": "cat ~/.ssh/id_rsa " + strings.Repeat("x", appShows)}); !strings.Contains(q.What, "too long to show") {
		t.Error("nothing says that it was cut")
	}

	// Without --app, and where nobody can be asked, the app is not used.
	for _, s := range []string{run("PreToolUse", "Bash", key), run("PreSkillShellCommand", "Bash", key, "--app"), run("PreToolUse", "Bash", object{"command": "ls"}, "--app")} {
		if len(asked) > 0 {
			t.Fatal("the app was asked", s)
		}
	}
}

func TestHookSettingsForTheApp(t *testing.T) {
	var out bytes.Buffer
	if New(&out, io.Discard, nil).Run([]string{"hook", "--settings", "--app"}) != 0 || strings.Count(out.String(), `"--app"`) != 1 || strings.Count(out.String(), `"timeout": 600`) != 1 {
		t.Error(out.String())
	}
	if answerWithin+appWithin+2*reportWithin >= appWait*time.Second {
		t.Error("Claude Code stops waiting before the hook answers")
	}
	if New(io.Discard, io.Discard, nil).Run([]string{"hook", "--app", "--agent", "copilot"}) != 2 {
		t.Error("Copilot goes on if a hook takes long")
	}
}
