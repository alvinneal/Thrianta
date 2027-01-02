package sbom

import "testing"

func TestLookalike(t *testing.T) {
	for _, x := range [][3]string{
		{"npm", "expresss", "express"},
		{"npm", "lodahs", "lodash"},
		{"npm", "cross_env", "cross-env"},
		{"npm", "crossenv", "cross-env"},
		{"npm", "Express", "express"},
		{"npm", "postmark-mcp", "@activecampaign/postmark-mcp"},
		{"npm", "playwright-mcp", "@playwright/mcp"},
		{"npm", "modelcontextprotocol-server-filesystem", "@modelcontextprotocol/server-filesystem"},
		{"npm", "@modelcontextprotcol/server-filesystem", "@modelcontextprotocol"},
		{"npm", "@model-context-protocol/server-new", "@modelcontextprotocol"},
		{"pypi", "reqeusts", "requests"},
		{"pypi", "lang-chain", "langchain"},
		{"pypi", "llama-indx", "llama-index"},
		{"pypi", "mcp_server_fetchh", "mcp-server-fetch"},
		{"npm", "express", ""},
		{"npm", "react", ""},
		{"npm", "preact", ""},
		{"npm", "@modelcontextprotocol/anything-new", ""},
		{"npm", "@acme/express", ""},
		{"npm", "acme-internal-tool", ""},
		{"npm", "", ""},
		{"pypi", "Typing_Extensions", ""},
		{"plugin", "expresss", ""},
	} {
		if got := lookalike(x[0], x[1]); got != x[2] {
			t.Errorf("%s %s: %q, want %q", x[0], x[1], got, x[2])
		}
	}
	for _, x := range []struct {
		a, b string
		want bool
	}{{"abc", "abc", true}, {"abc", "abd", true}, {"abc", "ab", true}, {"ab", "xab", true}, {"abcd", "acbd", true}, {"abcd", "badc", false}, {"abc", "abcde", false}, {"abc", "axd", false}, {"", "a", true}, {"ab", "ba", true}} {
		if oneEdit(x.a, x.b) != x.want || oneEdit(x.b, x.a) != x.want {
			t.Errorf("oneEdit(%q, %q) is not %t", x.a, x.b, x.want)
		}
	}
}
