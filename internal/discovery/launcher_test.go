package discovery

import "testing"

func TestAnalyzeLauncher(t *testing.T) {
	cases := []struct {
		cmd     string
		args    []string
		pkg     string
		pinKind string
		pinned  bool
	}{
		{"npx", []string{"-y", "@modelcontextprotocol/server-filesystem", "/tmp"}, "@modelcontextprotocol/server-filesystem", "none", false},
		{"npx", []string{"-y", "@modelcontextprotocol/server-github@2025.4.8"}, "@modelcontextprotocol/server-github", "exact", true},
		{"npx", []string{"-y", "@upstash/context7-mcp@1.0.14"}, "@upstash/context7-mcp", "exact", true},
		{"npx", []string{"mcp-remote@latest", "https://x"}, "mcp-remote", "none", false},
		{"npx", []string{"-p", "pkg@^1.2.0", "bin"}, "pkg", "none", false},
		{`C:\Program Files\nodejs\npx.cmd`, []string{"-y", "a@1.2.3"}, "a", "exact", true},
		{"cmd", []string{"/c", "npx", "-y", "@modelcontextprotocol/server-filesystem", `C:\Users\a`}, "@modelcontextprotocol/server-filesystem", "none", false},
		{"uvx", []string{"mcp-server-fetch"}, "mcp-server-fetch", "none", false},
		{"uvx", []string{"mcp-server-git==0.6.2"}, "mcp-server-git", "exact", true},
		{"uvx", []string{"--from", "pkg@1.0.0", "cmd"}, "pkg", "exact", true},
		{"uv", []string{"tool", "run", "x>=1"}, "x", "none", false},
		{"pipx", []string{"run", "--spec", "tool==2.0", "tool"}, "tool", "exact", true},
		{"pipx", []string{"run", "tool"}, "tool", "none", false},
		{"docker", []string{"run", "-i", "--rm", "-e", "GITHUB_TOKEN", "ghcr.io/github/github-mcp-server"}, "ghcr.io/github/github-mcp-server", "none", false},
		{"docker", []string{"run", "--rm", "localhost:5000/img:1.2"}, "localhost:5000/img", "tag", false},
		{"podman", []string{"run", "img:latest"}, "img", "none", false},
		{"docker", []string{"run", "img@sha256:" + "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"}, "img", "digest", true},
	}
	for _, c := range cases {
		l := AnalyzeLauncher(c.cmd, c.args)
		if l == nil {
			t.Errorf("%s %v: no launcher", c.cmd, c.args)
			continue
		}
		if l.Package != c.pkg || l.PinKind != c.pinKind || l.Pinned != c.pinned {
			t.Errorf("%s %v: got %+v", c.cmd, c.args, *l)
		}
	}
	if AnalyzeLauncher("node", []string{"server.js"}) != nil || AnalyzeLauncher("docker", []string{"ps"}) != nil {
		t.Error("non-launchers must return nil")
	}
}
