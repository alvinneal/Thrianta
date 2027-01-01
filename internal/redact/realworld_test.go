package redact

import (
	"strings"
	"testing"
)

// Secrets shaped the way real MCP configs and process command lines carry
// them. Each case names the secret that must not survive and the parts
// that must (to catch over-redaction that would make the inventory useless).
func TestRealWorldShapes(t *testing.T) {
	const s = "Zx9Qw3Er5Ty7Ui9Op1As3Df5"
	urls := []struct{ in, keep string }{
		{"https://actions.zapier.com/mcp/sk-ak-" + s + "/sse", "actions.zapier.com"},
		{"https://server.smithery.ai/@x/y/mcp?api_key=" + s + "&profile=p", "server.smithery.ai"},
		{"https://mcp.example.com/v1/8f14e45fceea167a5a36dedd4bea2543d0a1b2c3/mcp", "/v1/"},
		{"https://user:" + s + "@h.example/p", "h.example/p"},
		{"https://h.example/p#access_token=" + s, "h.example/p"},
	}
	for _, c := range urls {
		got, _ := URL(c.in)
		if strings.Contains(got, s) || strings.Contains(got, "8f14e45fceea") || !strings.Contains(got, c.keep) {
			t.Errorf("URL(%q) = %q", c.in, got)
		}
	}
	for _, u := range []string{"https://mcp.linear.app/sse", "https://api.githubcopilot.com/mcp/"} {
		if got, _ := URL(u); got != u {
			t.Errorf("over-redacted %q -> %q", u, got)
		}
	}

	args := []struct {
		in     []string
		secret string
		keep   []string
	}{
		{[]string{"docker", "run", "-e", "GITHUB_PERSONAL_ACCESS_TOKEN=" + s, "img"}, s, []string{"GITHUB_PERSONAL_ACCESS_TOKEN", "img"}},
		{[]string{"docker", "run", "--env=API_KEY=" + s, "img"}, s, []string{"API_KEY"}},
		{[]string{"node", "s.js", "--auth", "Bearer " + s}, s, []string{"--auth"}},
		{[]string{"mcp-remote", "https://h/mcp", "--header", "Authorization: Bearer " + s}, s, []string{"Authorization"}},
		{[]string{"python", "srv.py", "postgresql://admin:" + s + "@db:5432/x"}, s, []string{"db:5432"}},
		{[]string{"mysql", "-uroot", "-pS3cretPw!", "db"}, "S3cretPw!", []string{"-uroot", "db"}},
		{[]string{"/usr/bin/mysqldump.exe", "-pS3cretPw!"}, "S3cretPw!", nil},
		{[]string{"sshpass", "-p", "hunter2xyz", "ssh", "host"}, "hunter2xyz", []string{"ssh", "host"}},
		{[]string{"redis-cli", "-a", "hunter2xyz", "-p", "6379"}, "hunter2xyz", []string{"6379"}},
		{[]string{"sh", "-c", "mysql -uroot -pS3cretPw! db"}, "S3cretPw!", []string{"mysql -uroot"}},
		{[]string{"bash", "-c", "curl -H 'Authorization: Bearer " + s + "' https://x"}, s, []string{"curl"}},
		{[]string{"cmd", "/c", "npx -y pkg --api-key " + s}, s, []string{"npx -y pkg"}},
		{[]string{"sh", "-c", "GITHUB_TOKEN=" + s + " npx -y @modelcontextprotocol/server-github"}, s, []string{"server-github", "GITHUB_TOKEN"}},
		{[]string{"x", "--connection-string", "Server=db;Password=" + s + ";User=a"}, s, nil},
	}
	for _, c := range args {
		got, _ := Args(c.in)
		j := strings.Join(got, " ")
		if strings.Contains(j, c.secret) {
			t.Errorf("Args(%q) leaked: %q", c.in, got)
		}
		for _, k := range c.keep {
			if !strings.Contains(j, k) {
				t.Errorf("Args(%q) = %q, lost %q", c.in, got, k)
			}
		}
	}
	// -p is a port for most programs; must not be redacted
	for _, in := range [][]string{{"node", "srv.js", "-p", "8080"}, {"mariadb", "-p", "dbname"}, {"ssh", "-p", "2222", "h"}} {
		if got, _ := Args(in); strings.Join(got, " ") != strings.Join(in, " ") {
			t.Errorf("over-redacted %q -> %q", in, got)
		}
	}
}

func TestShellWords(t *testing.T) {
	w, ok := shellWords(`a 'b c' "d \"e\"" f\ g`)
	if !ok || strings.Join(w, "|") != `a|b c|d "e"|f g` {
		t.Fatalf("%q %v", w, ok)
	}
	if _, ok := shellWords(`unbalanced "quote`); ok {
		t.Fatal("unbalanced quote accepted")
	}
}
