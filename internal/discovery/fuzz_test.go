package discovery

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/alvinneal/Thrianta/internal/redact"
)

const fuzzSecret = "tcanary_FUZZSECRET_9a8b7c"

// FuzzParseConfig: arbitrary documents never panic, and a secret placed as
// the value of an env/header/secret-named key never survives.
func FuzzParseConfig(f *testing.F) {
	f.Add(`{"mcpServers":{"a":{"command":"npx","args":["-y","x"],"env":{"K":"V"}}}}`, "mcp_json")
	f.Add(`{"servers":{"a":{"type":"http","url":"https://h/p?x=1","headers":{"A":"B"}}}} // c`, "vscode_mcp")
	f.Add("[mcp_servers.a]\ncommand = \"uvx\"\nargs = [\"p==1\"]\n", "codex_toml")
	f.Add(`{"mcp":{"servers":{"a":{"type":"local","command":["node","s.js"],"environment":{"X":"Y"}}}}}`, "opencode")
	f.Add(`{"projects":{"/p":{"mcpServers":{"a":{"command":"c"}}}}}`, "claude_json")
	f.Fuzz(func(t *testing.T, doc, format string) {
		switch format {
		case "mcp_json", "vscode_mcp", "codex_toml", "opencode", "claude_json", "gemini_settings", "vscode_settings":
		default:
			format = "mcp_json"
		}
		_, _ = parseConfig([]byte(doc), format, "mcp")
		_, _ = parseConfig([]byte(doc), "json", "credentials")
		// structured secret placement must always be redacted
		for _, tmpl := range []string{
			`{"mcpServers":{"s":{"command":"x","env":{"%s":"` + fuzzSecret + `"}}}}`,
			`{"mcpServers":{"s":{"url":"https://h","headers":{"%s":"` + fuzzSecret + `"}}}}`,
		} {
			key := strings.Map(func(r rune) rune {
				if r == '"' || r == '\\' || r < 0x20 {
					return -1
				}
				return r
			}, doc)
			if len(key) > 40 {
				key = key[:40]
			}
			pc, err := parseConfig([]byte(strings.Replace(tmpl, "%s", key, 1)), "mcp_json", "mcp")
			if err != nil {
				continue
			}
			b, _ := json.Marshal(pc)
			if strings.Contains(string(b), fuzzSecret) {
				t.Fatalf("secret survived parsing with key %q: %s", key, b)
			}
		}
	})
}

// FuzzRedactArgs: secrets after secret-named flags, in env assignments and
// in URL credentials never survive, whatever surrounds them.
func FuzzRedactArgs(f *testing.F) {
	f.Add("npx -y pkg --token", "x")
	f.Add("docker run -e", "A")
	f.Add("curl -H", "Authorization:")
	f.Fuzz(func(t *testing.T, prefix, glue string) {
		pre := strings.Fields(prefix)
		cases := [][]string{
			append(append([]string{}, pre...), "--api-key", fuzzSecret),
			append(append([]string{}, pre...), "--token="+fuzzSecret),
			append(append([]string{}, pre...), "-e", "X="+fuzzSecret),
			append(append([]string{}, pre...), "https://u:"+fuzzSecret+"@h/p"),
			append(append([]string{}, pre...), "https://h/p?"+strings.Map(safeQ, glue)+"k="+fuzzSecret),
			append(append([]string{}, pre...), fuzzSecret),
			{"sh", "-c", strings.Join(pre, " ") + " --api-key " + fuzzSecret},
			{"sh", "-c", strings.Join(pre, " ") + " API_TOKEN=" + fuzzSecret},
			{"bash", "-c", strings.Join(pre, " ") + " https://u:" + fuzzSecret + "@h/p"},
		}
		for _, c := range cases {
			out, _ := redact.Args(c)
			if strings.Contains(strings.Join(out, " "), fuzzSecret) {
				t.Fatalf("secret survived: %q -> %q", c, out)
			}
		}
		// a short secret without a known prefix, inside a longer argument
		const short = "Zq7hunter2"
		for _, a := range []string{
			`{"token":"` + short + `"}`, "Server=h;Password=" + short + ";x=1", "bob:" + short + "@db:5432/x", "Authorization: Bearer " + short,
		} {
			c := append(append([]string{}, pre...), a)
			out, _ := redact.Args(c)
			if strings.Contains(strings.Join(out, " "), short) {
				t.Fatalf("secret survived: %q -> %q", c, out)
			}
		}
	})
}

func safeQ(r rune) rune {
	if (r >= 'a' && r <= 'z') || r == '&' {
		return r
	}
	return -1
}
