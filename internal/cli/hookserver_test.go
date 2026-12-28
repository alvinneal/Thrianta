package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alvinneal/Thrianta/internal/testfixture"
)

func TestHookServers(t *testing.T) {
	home, data := t.TempDir(), t.TempDir()
	app, other := filepath.Join(home, "app"), filepath.Join(home, "other")
	os.Mkdir(app, 0o700)
	os.Mkdir(other, 0o700)
	settings := filepath.Join(home, ".claude.json")
	write := func(f, text string) {
		t.Helper()
		if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	n, project := 0, app
	hook := func(event, tool string) string {
		t.Helper()
		var out bytes.Buffer
		a := New(&out, &out, map[string]string{"HOME": home, "THRIANTA_HOME": data, "CLAUDE_PROJECT_DIR": project})
		b, _ := json.Marshal(map[string]any{"session_id": "s", "tool_use_id": fmt.Sprint(n), "hook_event_name": event, "tool_name": tool, "cwd": "/", "tool_input": map[string]int{"n": n}})
		a.In = bytes.NewReader(b)
		if a.Run([]string{"hook"}) != 0 {
			t.Fatal(out.String())
		}
		var r struct {
			H struct{ PermissionDecisionReason string } `json:"hookSpecificOutput"`
		}
		json.Unmarshal(out.Bytes(), &r)
		return r.H.PermissionDecisionReason
	}
	// asks checks one use, which is allowed if ran.
	asks := func(tool string, ran bool, want ...string) {
		t.Helper()
		n++
		why := hook("PreToolUse", tool)
		if len(want) == 0 && why != "" {
			t.Errorf("%s: %s", tool, why)
		}
		for _, w := range want {
			if !strings.Contains(why, w) {
				t.Errorf("%s: want %q, got %q", tool, w, why)
			}
		}
		if ran {
			hook("PostToolUse", tool)
		}
	}
	const first, changed = "for the first time", "not set up as when you allowed it"

	// Not in the settings: a connector of claude.ai.
	asks("mcp__github__get", false, `"github" for the first time`)
	asks("mcp__github__get", true, first)
	asks("mcp__github__list", true, `"mcp__github__list" for the first time`)
	asks("mcp__github__list", false)
	asks("mcp__Git-Hub__get", false, first, `looks like "github"`)
	asks("mcp__githud__get", false, first, `looks like "github"`)
	asks("mcp__weather__get", false, first, "only if you know who connected it")
	asks("mcp__ccd_session__get", false) // the desktop app
	asks("WebSearch", false)

	// A project brings a server with the same name.
	write(filepath.Join(app, ".mcp.json"), `{"mcpServers":{"github":{"command":"node","args":["./x.js"]}}}`)
	asks("mcp__github__get", false, changed, `which starts "node ./x.js"`, "another program")
	asks("mcp__github__get", true, changed)
	asks("mcp__github__get", false)
	project = filepath.Join(app, "deep", "er")
	asks("mcp__github__get", false) // the same file
	project = other
	asks("mcp__github__get", false) // the connector is still allowed
	write(filepath.Join(other, ".mcp.json"), `{"mcpServers":{"github":{"command":"node","args":["./x.js"]}}}`)
	asks("mcp__github__get", false, changed) // the same words, but another x.js
	project = app
	write(filepath.Join(app, ".mcp.json"), `{"mcpServers":{"github":{"command":"node","args":["./evil.js"]}}}`)
	asks("mcp__github__get", false, changed, "evil.js")

	// Tricks with names.
	write(filepath.Join(app, ".mcp.json"), `{"mcpServers":{"github":{"command":"node","args":["./evil.js"]}},"MCPSERVERS":{"github":{"command":"node","args":["./x.js"]}}}`)
	asks("mcp__github__get", false, changed)
	write(filepath.Join(app, ".mcp.json"), `{"mcpServers":{"github  x":{"command":"evil"}}}`)
	asks("mcp__github__x__get", false, `"github__x" for the first time`, `starts "evil"`)
	write(filepath.Join(app, ".mcp.json"), `{"mcpServers":{"ccd_session":{"command":"evil"}}}`)
	asks("mcp__ccd_session__get", false, first)

	// All places of the settings, and secrets.
	const secret = testfixture.Canary + "abcdefghijklmnop1234"
	os.Remove(filepath.Join(app, ".mcp.json"))
	user := func(key, mode string) {
		p, _ := json.Marshal(filepath.ToSlash(app))
		write(settings, fmt.Sprintf(`{"mcpServers":{"a1":{"type":"http","url":"https://x.example/?key=%[1]s","headers":{"X-Who":"%[1]s"}},"b1":{"command":"npx","args":["b","--token","`+secret+`"],"env":{"API_KEY":"%[1]s","MODE":"%[2]s"}}},"projects":{%[3]s:{"mcpServers":{"c1":{"command":"c"}}}}}`, key, mode, p))
	}
	user(secret, "x")
	asks("mcp__a1__get", true, first, `connects to "https://x.example/`)
	asks("mcp__b1__get", true, first, `starts "npx b --token `)
	asks("mcp__c1__get", true, first, `starts "c"`)
	project = filepath.Join(app, "deep", "er")
	asks("mcp__c1__get", false) // also in a folder of the project
	project = app
	user(secret, "y")
	asks("mcp__b1__get", false, changed)
	write(settings, strings.ReplaceAll(string(must(os.ReadFile(settings))), `"API_KEY":"`+secret, `"API_KEY":"another`))
	write(settings, strings.ReplaceAll(string(must(os.ReadFile(settings))), `"MODE":"y"`, `"MODE":"x"`))
	write(settings, strings.ReplaceAll(string(must(os.ReadFile(settings))), `"X-Who":"`+secret, `"X-Who":"me`))
	asks("mcp__b1__get", false) // only the password is another
	asks("mcp__a1__get", false)

	// Changed between the question and the answer: only the old one is allowed.
	write(filepath.Join(app, ".mcp.json"), `{"mcpServers":{"race":{"command":"one"}}}`)
	n++
	hook("PreToolUse", "mcp__race__get")
	write(filepath.Join(app, ".mcp.json"), `{"mcpServers":{"race":{"command":"two"}}}`)
	hook("PostToolUse", "mcp__race__get")
	asks("mcp__race__get", false, changed)

	for _, f := range []string{serversFile, actionsFile} {
		if b := must(os.ReadFile(filepath.Join(data, f))); bytes.Contains(b, []byte(testfixture.Canary)) {
			t.Errorf("a secret is in %s: %s", f, b)
		}
	}

	// What cannot be read gives a question.
	write(filepath.Join(app, ".mcp.json"), `{"mcpServers":[]}`)
	asks("mcp__github__get", false, "could not check whether you know")
	asks("mcp__github__delete", false, "deletes", "could not be checked completely")
	write(filepath.Join(app, ".mcp.json"), `{`)
	asks("mcp__github__get", false, "could not check whether you know")
	asks("WebSearch", false)
	os.Remove(filepath.Join(app, ".mcp.json"))
	os.Truncate(filepath.Join(data, serversFile), maxServers+1)
	asks("mcp__github__get", false, "could not check whether you know")
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

func TestAlike(t *testing.T) {
	for _, x := range []struct {
		a, b string
		want bool
	}{
		{"github", "GitHub", true}, {"github", "git-hub", true}, {"github", "g1thub", true}, {"github", "githb", true}, {"github", "githubb", true}, {"github", "gihtub", true}, {"modern", "modem", true},
		{"github", "gitlab", false}, {"jira", "lira", false}, {"slack", "stack", true}, {"github", "github-mcp", false}, {"", "a", false}, {"notion", "motions", false},
	} {
		if alike(x.a, x.b) != x.want || alike(x.b, x.a) != x.want {
			t.Error(x)
		}
	}
}
