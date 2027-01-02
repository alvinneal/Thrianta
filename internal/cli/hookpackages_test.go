package cli

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHookPackages(t *testing.T) {
	home, data := t.TempDir(), t.TempDir()
	project := filepath.Join(home, "p")
	write := func(name, text string) string {
		f := filepath.Join(home, filepath.FromSlash(name))
		os.MkdirAll(filepath.Dir(f), 0o700)
		if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return f
	}
	list := func(eco string, entries ...string) string {
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		for i, e := range entries {
			name, versions, _ := strings.Cut(e, " ")
			w, _ := z.Create(fmt.Sprintf("MAL-2026-%d.json", i))
			fmt.Fprintf(w, `{"id":"MAL-2026-%d","modified":"2026-01-01T00:00:00Z","affected":[{"package":{"ecosystem":%q,"name":%q},%s}]}`, i, eco, name, versions)
		}
		z.Close()
		return write(".local/state/thrianta/guard/malware/"+eco+".zip", b.String())
	}
	n := 0
	send := func(session, command, event string) (decision, why, note string) {
		t.Helper()
		in, _ := json.Marshal(map[string]any{"session_id": session, "hook_event_name": event, "tool_use_id": fmt.Sprint(n), "tool_name": "Bash", "cwd": project,
			"tool_input": map[string]string{"command": command}, "tool_response": map[string]string{"stdout": ""}})
		var out, errw bytes.Buffer
		a := New(&out, &errw, map[string]string{"HOME": home, "THRIANTA_HOME": data})
		a.In = bytes.NewReader(in)
		if code := a.Run([]string{"hook"}); code != 0 || errw.Len() > 0 {
			t.Fatal(code, errw.String())
		}
		var o struct {
			H struct{ PermissionDecision, PermissionDecisionReason string } `json:"hookSpecificOutput"`
			M string                                                        `json:"systemMessage"`
		}
		if out.Len() > 0 {
			if err := json.Unmarshal(out.Bytes(), &o); err != nil {
				t.Fatal(err, out.String())
			}
		}
		return o.H.PermissionDecision, o.H.PermissionDecisionReason, o.M
	}
	check := func(session, command, decision, want string) {
		t.Helper()
		n++
		if d, why, _ := send(session, command, "PreToolUse"); d != decision || !strings.Contains(why, want) {
			t.Errorf("%s: want %q %q, got %q %q", command, decision, want, d, why)
		}
	}

	// Without a list: names are compared, and it says once what is missing.
	check("s0", "npm install crossenv", "ask", `gets the package "crossenv", which is not the well-known "cross-env"`)
	n++
	if d, _, note := send("s1", "npm install react", "PreToolUse"); d != "" || !strings.Contains(note, "no list of known malware") {
		t.Error(d, note)
	}
	send("s1", "npm install react", "PostToolUse")
	n++
	if d, _, note := send("s1", "npm install lodash", "PreToolUse"); d != "" || note != "" {
		t.Error("said twice:", d, note)
	}

	every := `"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]`
	npm := list("npm", "bad-thing "+every, `chalk "versions":["5.6.1"]`, `some-tool-x "versions":["2.0.0"]`)
	list("PyPI", "bad-snake "+every)
	for _, x := range [][3]string{
		{"npm install bad-thing", "deny", "refused this action, because it gets known malware: bad-thing (https://osv.dev/MAL-2026-0)"},
		{"npx -y bad-thing", "deny", "known malware"},
		{"npm install ok@npm:bad-thing@1.0.0", "deny", "known malware"},
		{"cd /tmp && sh -c 'npm i -g bad-thing'", "deny", "known malware"},
		{"pip install Bad_Snake==1.0", "deny", "known malware"},
		{"npm install chalk", "", ""}, // well-known, and repaired since
		{"npm install chalk@5.6.1", "deny", "chalk@5.6.1"},
		{"npm install some-tool-x", "ask", "some-tool-x, of which some versions were malware"},
		{"npm install some-tool-x@1.0.0", "", ""},
		{"npm install react express @types/node", "", ""},
		{"npm install ./local https://github.com/a/b", "", ""},
		{"npm install", "", ""}, // no project yet
		{"pip install -r missing.txt", "", ""},
	} {
		check("s2", x[0], x[1], x[2])
	}

	// What the files of a project name. Look-alikes in them give no question.
	write("p/package.json", `{"dependencies":{"crossenv":"^1.0.0","a":5},"devDependencies":{"bad-thing":"*"}}`)
	check("s3", "npm install", "deny", "bad-thing in package.json")
	lock := write("p/package-lock.json", `{"packages":{"":{"name":"p"},"node_modules/a/node_modules/chalk":{"version":"5.6.1"},"lib":{"version":"1.0.0"}}}`)
	check("s3", "npm ci", "deny", "chalk@5.6.1 in package-lock.json")
	os.WriteFile(lock, []byte(`{"packages":{"node_modules/chalk":{"version":"5.6.2"}}}`), 0o600)
	check("s3", "npm ci", "", "")
	os.WriteFile(lock, []byte(`{`), 0o600)
	check("s3", "npm ci", "ask", "could not be checked for known malware")
	write("p/r.txt", "# x\n--index-url https://pypi.org/simple\nrequests==2.0 \\\n  --hash=sha256:00\n-r sub/more.txt\n")
	write("p/sub/more.txt", "bad.snake ; python_version > '3' # y\n-r ../r.txt\n")
	check("s3", "pip install -r r.txt", "deny", "bad.snake in more.txt")

	// Allowed once in a session is enough.
	check("s4", "npm install crossenv", "ask", "cross-env")
	check("s4", "npm install crossenv", "ask", "cross-env") // not known to have run
	send("s4", "npm install crossenv", "PostToolUse")
	check("s4", "npm install crossenv && npm test", "", "")
	check("s5", "npm install crossenv", "ask", "cross-env")

	old := time.Now().Add(-30 * 24 * time.Hour)
	os.Chtimes(npm, old, old)
	n++
	if d, _, note := send("s6", "npm install lodash", "PreToolUse"); d != "" || !strings.Contains(note, "does not know newer malware") {
		t.Error(d, note)
	}
	os.WriteFile(npm, []byte("x"), 0o600)
	check("s7", "npm install lodash", "ask", "could not be checked for known malware")
}
