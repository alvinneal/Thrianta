package redact

import (
	"strings"
	"testing"
)

// The secret here is short and has no known prefix, so that only the rule for
// each shape can catch it; token detection does not help.
func TestShortSecretsInEveryShape(t *testing.T) {
	const s = "hunter2"
	for _, in := range [][]string{
		// user:password
		{"curl", "-u", "bob:hunter2", "https://h/"}, {"curl", "--user=bob:hunter2"}, {"curl", "-ubob:hunter2"}, {"curl", "--proxy-user", "bob:hunter2"},
		{"curl", "-U", "bob:hunter2"}, {"smbclient", "-U", "a%hunter2"}, {"srv", "--login", "bob:hunter2"}, {"sh", "-c", "curl -u " + "bob:hunter2 https://h"},
		{"srv", "bob:hunter2@db:5432/x"}, {"srv", "--db=bob:hunter2@db:5432/x"}, {"srv", "--dsn", "root:hunter2@tcp(127.0.0.1:3306)/db"}, {"srv", "//bob:hunter2@h/x"},
		// connection strings
		{"srv", "--dsn=Server=tcp:db;User=sa;Password=hunter2"}, {"srv", "--dsn=host=db password=hunter2"}, {"srv", "cache:6379,password=hunter2,ssl=True"},
		{"srv", "jdbc:sqlserver://h;user=sa;password=hunter2"}, {"srv", "https://h/x;password=hunter2"}, {"srv", "h.com/x?token=hunter2"}, {"srv", "https://h/token/hunter2/mcp"},
		// JSON and code
		{"srv", `{"token":"hunter2"}`}, {"srv", `--config={"apiKey":"hunter2"}`}, {"srv", "--config", `{"a": {"X":1}, "password": "hunter2"}`},
		{"srv", `{\"token\":\"hunter2\"}`}, {"srv", `{"password":"ab\"hunter2"}`}, {"srv", "map[token:hunter2]"},
		{"node", "-e", "fetch('x',{headers:{Authorization:'Bearer hunter2'}})"}, {"python", "-c", "client(api_key = 'hunter2')"},
		// headers
		{"srv", "--headers", "Authorization: Bearer hunter2"}, {"srv", "--headers=Authorization: Bearer hunter2"}, {"curl", "-HAuthorization: Bearer hunter2"}, {"curl", "-HX-Custom:hunter2"},
		{"srv", "Authorization: Bearer hunter2"}, {"srv", "X-Api-Key: hunter2"}, {"srv", "Authorization:", "Bearer", "hunter2"}, {"srv", "Bearer hunter2"}, {"srv", "Cookie: a=1; b=hunter2"},
		// assignments
		{"docker", "run", "-eAPI=hunter2", "img"}, {"docker", "--build-arg=TOKEN=hunter2"}, {"srv", "db.password=hunter2"}, {"srv", "api-key=hunter2"}, {"srv", "ключ=hunter2"},
		{"-e", "API_TOKEN=abc\nhunter2"}, {"API_TOKEN=abc\nhunter2"}, {"API_TOKEN=abc hunter2 x"}, {"-e", "PASS=abc hunter2"}, {"sh", "-c", `TOKEN="abc hunter2" npx x`},
		// flags
		{"srv", "--password", "-hunter2"}, {"srv", "--token:hunter2"}, {"srv", "/password:hunter2"}, {"srv", "--token-value", "hunter2"}, {"srv", "--jwt", "hunter2"},
		{"srv", "--passcode", "hunter2"}, {"srv", "--pin=hunter2"}, {"srv", "--secret-id", "hunter2"},
		{"mongosh", "-u", "a", "-p", "hunter2"}, {"mongosh", "-phunter2"}, {"sqlcmd", "-S", "h", "-P", "hunter2"}, {"docker", "login", "-u", "a", "-p", "hunter2"},
		// standard input and keys
		{"sh", "-c", "echo 'hunter2' | docker login --password-stdin"}, {"sh", "-c", "gh auth login --with-token <<< hunter2"},
		{"srv", "-----BEGIN " + "PRIVATE KEY-----\nhunter2\n-----END"},
	} {
		got, finds := Args(in)
		if j := strings.Join(got, " "); strings.Contains(j, s) || len(finds) == 0 {
			t.Errorf("Args(%q) leaked: %q (findings %d)", in, got, len(finds))
		}
		// listers and the process scanner both redact: doing it twice is stable
		if again, _ := Args(got); strings.Join(again, " ") != strings.Join(got, " ") {
			t.Errorf("not stable: %q -> %q", got, again)
		}
	}
}

func TestOrdinaryArgumentsAreKept(t *testing.T) {
	for _, in := range [][]string{
		{"docker", "run", "-i", "--rm", "-u", "1000:1000", "-p", "8080:80", "ghcr.io/org/github-auth:1.2.3"},
		{"docker", "run", "mcp/postgres@sha256:" + strings.Repeat("ab", 32)}, {"docker", "run", "reg.io/x/app:1.0@sha256:" + strings.Repeat("ab", 32)},
		{"npx", "-y", "npm:@scope/pkg@1.2.3"}, {"npx", "-y", "@modelcontextprotocol/server-github@2025.4.8"}, {"uvx", "mcp-server-git==1.2.3"},
		{`C:\Program Files\nodejs\node.exe`, `C:\Users\a\npm\node_modules\@openai\codex\bin\codex.js`},
		{"python", "-u", "server.py"}, {"node", "--inspect=127.0.0.1:9229", "srv.js"}, {"psql", "-p", "5432", "-U", "bob"},
		{"git", "clone", "git@github.com:org/repo"}, {"srv", "--transport", "basic"}, {"/Applications/Claude.app/Contents/MacOS/Claude"},
		{"node", "/Users/a/.npm/_npx/6583fba12287d067/node_modules/.bin/mcp-pdf-server", "--stdio"},
	} {
		if got, _ := Args(in); strings.Join(got, "|") != strings.Join(in, "|") {
			t.Errorf("over-redacted %q -> %q", in, got)
		}
	}
}

func TestTokenShapes(t *testing.T) {
	for _, v := range []string{
		"00000000111111112222222233333333", "8f14e45f-ceea-467a-9a36-dedd4bea2543", "abcd/EFGH/" + strings.Repeat("aB3", 10),
	} {
		if !LooksLikeSecretValue(v) {
			t.Errorf("%q not recognized", v)
		}
	}
	if got := Value("mcp.example.com/s/00000000111111112222222233333333/mcp"); got != "mcp.example.com/s/REDACTED/mcp" {
		t.Error(got)
	}
	for _, v := range []string{"$hunter2", "%hunter2%"} {
		if ref := ValueRef(v); ref != "" {
			t.Errorf("password %q taken for a variable name", v)
		}
	}
}
