package redact

import (
	"strings"
	"testing"
)

const canary = "tcanary_REDACTME_0123456789"

func TestArgs(t *testing.T) {
	cases := []struct {
		in   []string
		want []string
	}{
		{[]string{"-y", "@modelcontextprotocol/server-filesystem", "/home/a"}, []string{"-y", "@modelcontextprotocol/server-filesystem", "/home/a"}},
		{[]string{"--api-key", "abc"}, []string{"--api-key", Marker}},
		{[]string{"--token=abc"}, []string{"--token=" + Marker}},
		{[]string{"run", "-i", "--rm", "-e", "GITHUB_TOKEN=xyz", "-e", "PLAIN", "ghcr.io/x/y"}, []string{"run", "-i", "--rm", "-e", "GITHUB_TOKEN=" + Marker, "-e", "PLAIN", "ghcr.io/x/y"}},
		{[]string{"--env=FOO=bar"}, []string{"--env=FOO=" + Marker}},
		{[]string{"-H", "Authorization: Bearer xyz"}, []string{"-H", "Authorization: " + Marker}},
		{[]string{"--header=X-Api-Key: xyz"}, []string{"--header=X-Api-Key: " + Marker}},
		{[]string{"https://u:p@host/x?token=abc&b=2"}, []string{"https://host/x?b=" + Marker + "&token=" + Marker}},
		{[]string{"--url=https://h/p?key=abc"}, []string{"--url=https://h/p?key=" + Marker}},
		{[]string{fakeGHToken}, []string{Marker}},
		{[]string{"DB_PASSWORD=hunter2"}, []string{"DB_PASSWORD=" + Marker}},
		{[]string{"--port", "8080", "--verbose"}, []string{"--port", "8080", "--verbose"}},
		{[]string{"server-everything"}, []string{"server-everything"}},
		{[]string{"mcp-server-postgres==0.3.1"}, []string{"mcp-server-postgres==0.3.1"}},
		{[]string{"@modelcontextprotocol/server-memory@2025.4.25"}, []string{"@modelcontextprotocol/server-memory@2025.4.25"}},
		{[]string{"x9fK2mQ7vLp3Rt8wZb4nY6cH1sD5"}, []string{Marker}},
		{[]string{"a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"}, []string{Marker}},
		{[]string{"--password"}, []string{"--password"}},
		{[]string{"-e", "--token=abc"}, []string{"-e", "--token=" + Marker}},
		{[]string{"-H", "--api-key", "abc"}, []string{"-H", "--api-key", Marker}},
		{[]string{"-e", fakeGHToken}, []string{"-e", Marker}},
		{[]string{"--token", "--port", "80"}, []string{"--token", "--port", "80"}},
		{[]string{"--api-key-file", "/run/secrets/k"}, []string{"--api-key-file", "/run/secrets/k"}},
	}
	for _, c := range cases {
		got, _ := Args(c.in)
		if strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("Args(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestCanaryNeverSurvives(t *testing.T) {
	inputs := [][]string{
		{"--token", canary}, {"--api-key=" + canary}, {canary},
		{"-e", "X=" + canary}, {"https://user:" + canary + "@h/"}, {"https://h/?k=" + canary},
		{"https://h/p/" + canary + "/x"}, {"-H", "Authorization: Bearer " + canary},
		{"--secret", canary}, {"Bearer " + canary},
	}
	for _, in := range inputs {
		got, _ := Args(in)
		if strings.Contains(strings.Join(got, " "), "REDACTME") {
			t.Errorf("canary survived: %q -> %q", in, got)
		}
	}
}

func TestIsSecretName(t *testing.T) {
	for _, n := range []string{"GITHUB_TOKEN", "OPENAI_API_KEY", "api-key", "Authorization", "X-API-Key", "DB_PASSWORD", "client_secret", "accessToken", "refreshToken", "token", "AWS_SECRET_ACCESS_KEY", "BRAVE_API_KEY", "GITHUB_PERSONAL_ACCESS_TOKEN", "PGPASSWORD", "X-Auth", "Cookie", "DB_PASS", "MYSQL_PWD", "client-secret", "privateKey", "AWS_SESSION_TOKEN"} {
		if !IsSecretName(n) {
			t.Errorf("%s should be secret", n)
		}
	}
	for _, n := range []string{"PATH", "HOME", "SSH_AUTH_SOCK", "DEBUG", "PORT", "LOG_LEVEL", "NODE_ENV", "verbose", "y", "MEMORY_FILE_PATH", "API_KEY_FILE", "AWS_ACCESS_KEY_ID", "bearer_token_env_var", "max_tokens", "PGHOST", "X-Figma-Region", "keyboard", "oauth", "DISABLE_TELEMETRY", "expiresAt", "PWD", "OLDPWD", "GIT_ASKPASS", "SSH_ASKPASS", "SUDO_ASKPASS"} {
		if IsSecretName(n) {
			t.Errorf("%s should not be secret", n)
		}
	}
}

func TestValueRef(t *testing.T) {
	for in, want := range map[string]string{"${GITHUB_TOKEN}": "GITHUB_TOKEN", "$FOO": "FOO", "${env:BAR}": "BAR", "${input:pat}": "input:pat", "%APPDATA%": "APPDATA", "{env:X}": "X", "literal": "", "pre${X}": ""} {
		if got := ValueRef(in); got != want {
			t.Errorf("ValueRef(%q)=%q want %q", in, got, want)
		}
	}
}

func TestURLUnparseable(t *testing.T) {
	if got, _ := URL("not a url ?token=" + canary); strings.Contains(got, "REDACTME") {
		t.Fatal(got)
	}
}

func TestIsStrongSecretName(t *testing.T) {
	for _, n := range []string{"apiKey", "accessToken", "refreshToken", "ANTHROPIC_API_KEY", "client_secret", "oauth_token", "token", "password", "GITHUB_TOKEN"} {
		if !IsStrongSecretName(n) {
			t.Errorf("%s should be strong secret", n)
		}
	}
	for _, n := range []string{"impressionKey", "sortKey", "cacheKey", "primaryKey", "MEMORY_FILE_PATH"} {
		if IsStrongSecretName(n) {
			t.Errorf("%s should not be strong secret", n)
		}
	}
}

// fakeGHToken is assembled at runtime so no token-shaped literal is committed.
var fakeGHToken = "gh" + "p_" + strings.Repeat("a", 26)
