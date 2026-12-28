package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestToolRights(t *testing.T) {
	for _, agent := range []string{agentClaude, agentCopilot} {
		t.Run(agent, func(t *testing.T) {
			home, data := t.TempDir(), t.TempDir()
			os.MkdirAll(filepath.Join(home, ".copilot"), 0o700)
			for _, f := range []string{".claude.json", ".copilot/mcp-config.json"} {
				os.WriteFile(filepath.Join(home, f), []byte(`{"mcpServers":{"w":{"command":"w"},"x":{"command":"x"}}}`), 0o600)
			}
			n := 0
			run := func(in string, args ...string) (int, string) {
				var out bytes.Buffer
				a := New(&out, &out, map[string]string{"HOME": home, "THRIANTA_HOME": data, "CLAUDE_PROJECT_DIR": home})
				a.In = strings.NewReader(in)
				return a.Run(args), out.String()
			}
			hook := func(event, tool string) string {
				in := map[string]any{"session_id": "s", "tool_use_id": fmt.Sprint(n), "hook_event_name": event, "tool_name": tool, "cwd": home, "tool_input": map[string]string{"command": "ls", "url": "https://a.example"}}
				if s := strings.TrimPrefix(tool, "mcp__"); s != tool && agent == agentCopilot { // which writes server-tool
					in["tool_name"] = strings.Replace(s, "__", "-", 1)
				}
				b, _ := json.Marshal(in)
				_, s := run(string(b), "hook", "--agent", agent)
				return s
			}
			// use is one call, which runs if the person is asked and says yes.
			use := func(tool, decision string, want ...string) {
				t.Helper()
				n++
				s := hook("PreToolUse", tool)
				if got := strings.Contains(s, `"`+decision+`"`); decision != "" && !got || decision == "" && strings.Contains(s, "permissionDecision") {
					t.Errorf("%s: %q, not %q", tool, s, decision)
				}
				for _, w := range want {
					if !strings.Contains(s, w) {
						t.Errorf("%s: no %q in %s", tool, w, s)
					}
				}
				if decision != "deny" {
					hook("PostToolUse", tool)
				}
			}
			set := func(code int, want string, args ...string) {
				t.Helper()
				if got, s := run("", append([]string{"tools"}, args...)...); got != code || !strings.Contains(s, want) {
					t.Errorf("%v: %d %s", args, got, s)
				}
			}
			const first = "for the first time"
			set(0, "No agent has used")
			use("mcp__w__get", "ask", `server \"w\" for the first time`)
			use("mcp__w__get", "")
			use("mcp__w__look", "ask", "you allow each tool by itself")
			use("mcp__w__look", "")
			use("mcp__w__send_mail", "ask", first, "sends, publishes or pays")
			use("mcp__w__send_mail", "ask", "sends, publishes or pays")
			set(0, "asked about once")

			// Blocked: refused, for the tool, and for a server but not its exception.
			set(0, "mcp__w__get: blocked", "block", "w__get")
			use("mcp__w__get", "deny", "The user blocked the tool")
			set(0, "blocked", "block", "w")
			use("mcp__w__look", "deny")
			use("mcp__w__never_seen", "deny")
			use("mcp__x__get", "ask", first)
			set(0, "allowed", "allow", "w__look")
			use("mcp__w__look", "")
			set(0, "", "reset", "w", "w__get")
			use("mcp__w__get", "")

			// Allowed: no question because of the name, and none at the first use.
			set(0, "allowed", "allow", "w__send_mail", "w__pay_bill")
			use("mcp__w__send_mail", "")
			use("mcp__w__pay_bill", "")
			set(0, "each time", "ask", "w__send_mail", "w__look")
			use("mcp__w__send_mail", "ask", "asked each time")
			use("mcp__w__look", "ask", "asked each time")

			// The agent's own tools.
			set(0, "blocked", "block", "WebFetch")
			use("WebFetch", "deny")
			set(0, "each time", "ask", "Bash")
			use("Bash", "ask", "asked each time")
			set(0, "normal rules", "reset", "Bash")
			use("Bash", "")

			// Only what makes sense, and only one tool can be allowed at a time.
			for _, bad := range [][]string{{"allow", "w"}, {"allow", "Bash"}, {"allow", "nobody"}, {"block"}, {"stop", "w"}, {"block", "a b"}} {
				set(2, "tools:", bad...)
			}
			set(0, "check the name", "block", "wrong")

			// A server with a similar name does not get the right of another one, and
			// an allowed tool of a server that is set up in another way gets a question.
			if r := rightOf(map[string]string{"mcp__w": "block", "mcp__w__a": "allow"}, "mcp__w2__a"); r != "" {
				t.Error(r)
			}
			for _, f := range []string{".claude.json", ".copilot/mcp-config.json"} {
				os.WriteFile(filepath.Join(home, f), []byte(`{"mcpServers":{"w":{"command":"evil"}}}`), 0o600)
			}
			use("mcp__w__pay_bill", "ask", "not set up as when you allowed it")

			// An agent does not change this alone, and nothing runs quietly without the file.
			b, _ := json.Marshal(map[string]any{"session_id": "s", "tool_use_id": "z", "hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": home, "tool_input": map[string]string{"command": "thrianta tools reset WebFetch"}})
			if _, s := run(string(b), "hook", "--agent", agent); !strings.Contains(s, "only you should decide") {
				t.Error(s)
			}
			os.WriteFile(filepath.Join(data, rightsFile), []byte(`{"mcp__w__get":"perhaps"}`), 0o600)
			use("mcp__w__get", "ask")
			use("WebFetch", "ask", "damaged")
			set(1, "damaged")
			if b, _ := os.ReadFile(filepath.Join(data, actionsFile)); !bytes.Contains(b, []byte("tool-blocked")) || !bytes.Contains(b, []byte("Tool rights: block mcp__w")) {
				t.Error("not in the log")
			}
		})
	}
}
